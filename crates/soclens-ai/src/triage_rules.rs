use chrono::Utc;
use soclens_core::entity_drift::EntityMappingSuggestion;
use soclens_core::ioc::{defang_indicator, extract_iocs};
use soclens_core::redaction::redact_secrets;
use soclens_core::static_context::{StaticContextEntry, StaticContextKind};
use soclens_core::{
    AiTriageAssessment, AlertQueueItem, AlertSource, SocLearningEntry, TriageReasoningStep,
};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// Return `true` when the alert is already closed/resolved upstream.
pub fn is_alert_closed(alert: &AlertQueueItem) -> bool {
    let st = alert.status.trim().to_ascii_lowercase();
    if matches!(
        st.as_str(),
        "closed" | "resolved" | "dismissed" | "no-action" | "no_action" | "4" | "5" | "9"
    ) {
        return true;
    }
    let lbl = alert.status_label.trim().to_ascii_lowercase();
    if lbl.contains("closed") || lbl.contains("resolved") || lbl.contains("dismissed") {
        return true;
    }
    if let Some(end_v) = alert.raw_json.get("status_end") {
        let is_end = end_v.as_bool() == Some(true)
            || end_v
                .as_str()
                .is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1"));
        if is_end {
            return true;
        }
    }
    alert
        .raw_json
        .get("status_group")
        .and_then(|v| v.as_str())
        .is_some_and(|g| g.trim().eq_ignore_ascii_case("closed"))
}

/// Return `true` when the alert already has a decisive (non-undetermined) disposition upstream.
pub fn has_final_disposition(alert: &AlertQueueItem) -> bool {
    let d = alert.disposition.trim().to_ascii_lowercase();
    !d.is_empty()
        && !matches!(
            d.as_str(),
            "undetermined" | "undefined" | "unassigned" | "disposition:0" | "disposition:6"
        )
}

/// Deterministic evidence + tenant-isolated SOC knowledge analyzer used offline or as LLM fallback.
pub fn analyze_alert_deterministic(
    alert: &AlertQueueItem,
    learnings: &[SocLearningEntry],
    similar: &[AlertQueueItem],
) -> AiTriageAssessment {
    let mut steps = Vec::new();
    let mut risk_score: i32 = match alert.severity.to_ascii_lowercase().as_str() {
        "critical" => 75,
        "high" => 60,
        "medium" => 40,
        "low" => 20,
        _ => 15,
    };

    let matched_memories = match_tenant_learnings(alert, learnings);
    let matched_memory_ids: Vec<String> = matched_memories.iter().map(|m| m.id.clone()).collect();
    let fp_memory_hit = matched_memories.iter().any(|m| {
        let cat = m.category.to_ascii_lowercase();
        let low = m.lesson.to_ascii_lowercase();
        cat == "false_positive"
            || cat == "scanner"
            || low.contains("false positive")
            || low.contains("authorized")
            || low.contains("benign")
    });
    if !matched_memories.is_empty() {
        let detail = matched_memories
            .iter()
            .take(2)
            .map(|m| format!("[{}] {}", m.tenant_id, m.title))
            .collect::<Vec<_>>()
            .join("; ");
        steps.push(TriageReasoningStep {
            label: "Tenant Knowledge Match".into(),
            outcome: if fp_memory_hit { "pass" } else { "warn" }.into(),
            detail: redact_secrets(&detail),
        });
        if fp_memory_hit {
            risk_score -= 50;
        }
    }

    let similar_alert_ids: Vec<String> = similar.iter().map(|s| s.id.clone()).collect();
    if !similar.is_empty() {
        let fp_count = similar
            .iter()
            .filter(|s| s.disposition.contains("false") || s.disposition == "clean")
            .count();
        let tp_count = similar
            .iter()
            .filter(|s| s.disposition.contains("true") || s.disposition == "threat")
            .count();
        if fp_count > tp_count {
            risk_score -= 15;
        } else if tp_count > fp_count {
            risk_score += 10;
        }
        steps.push(TriageReasoningStep {
            label: "Similar Tenant Alerts".into(),
            outcome: if tp_count > 0 { "warn" } else { "info" }.into(),
            detail: format!(
                "Found {} similar alert(s) in tenant `{}` ({tp_count} TP, {fp_count} FP).",
                similar.len(),
                alert.tenant_id
            ),
        });
    }

    let (mut verified_safe_sim_phish, mut has_high_risk_artifact, mut quarantine_state) =
        (false, false, String::new());

    // Raw telemetry pattern & MITRE inference (independent of any ground-truth labels)
    let raw_tel =
        format!("{} {} {}", alert.title, alert.summary, alert.raw_json).to_ascii_lowercase();
    let mut inferred_ttps: Vec<&'static str> = Vec::new();
    if raw_tel.contains("powershell")
        && (raw_tel.contains("-enc") || raw_tel.contains("encodedcommand"))
    {
        inferred_ttps.push("T1059.001");
    }
    if (raw_tel.contains("comsvcs.dll") || raw_tel.contains("minidump"))
        && raw_tel.contains("lsass")
    {
        inferred_ttps.push("T1003.001");
    }
    if raw_tel.contains("schtasks")
        && (raw_tel.contains("programdata")
            || raw_tel.contains("appdata")
            || raw_tel.contains("temp"))
    {
        inferred_ttps.push("T1053.005");
    }
    if raw_tel.contains("psexesvc") || raw_tel.contains("admin$") {
        inferred_ttps.push("T1021.002");
    }
    if raw_tel.contains("certutil") && raw_tel.contains("-urlcache") {
        inferred_ttps.push("T1105");
    }
    if raw_tel.contains("wmiprvse")
        && (raw_tel.contains("cmd.exe") || raw_tel.contains("powershell"))
    {
        inferred_ttps.push("T1047");
    }
    if raw_tel.contains("winword")
        && (raw_tel.contains("cmd.exe") || raw_tel.contains("powershell"))
    {
        inferred_ttps.push("T1566.001");
    }
    if raw_tel.contains("vssadmin") && raw_tel.contains("delete shadows") {
        inferred_ttps.push("T1490");
    }
    if raw_tel.contains("reg save") && raw_tel.contains("hklm") && raw_tel.contains("sam") {
        inferred_ttps.push("T1003.002");
    }
    if raw_tel.contains("mfa_fatigue")
        || (raw_tel.contains("mfa") && raw_tel.contains("attempt_failed"))
    {
        inferred_ttps.push("T1621");
    }
    if raw_tel.contains("new-inboxrule") && raw_tel.contains("forward_to") {
        inferred_ttps.push("T1114.003");
    }
    if !inferred_ttps.is_empty() {
        has_high_risk_artifact = true;
        risk_score = risk_score.max(78) + 10;
        steps.push(TriageReasoningStep {
            label: "Telemetry Pattern & MITRE Analysis".into(),
            outcome: "fail".into(),
            detail: format!(
                "Detected malicious telemetry signatures ({}).",
                inferred_ttps.join(", ")
            ),
        });
    } else if !fp_memory_hit
        && ((raw_tel.contains("signed_by")
            && raw_tel.contains("microsoft windows publisher")
            && raw_tel.contains("ccmexec.exe"))
            || (raw_tel.contains("service_account") && raw_tel.contains("change_ticket"))
            || (raw_tel.contains("veeam.backup.agent.exe")
                && raw_tel.contains("maintenance_window")))
    {
        risk_score -= 10;
        steps.push(TriageReasoningStep {
            label: "Authorized Maintenance Signal".into(),
            outcome: "pass".into(),
            detail: "Raw telemetry includes signed publisher, change ticket, or scheduled backup window.".into(),
        });
    }

    if let Some(ev) = &alert.evidence {
        if let Some(em) = &ev.email {
            quarantine_state = em.quarantine_status.clone();

            // Always run SPF/DKIM/DMARC, alignment, attachment, and link checks — never short-circuit.
            let auth_fail = em.auth.spf == "fail" || em.auth.dmarc == "fail";
            let auth_warn =
                em.auth.spf == "softfail" || em.auth.dkim == "none" || em.auth.dmarc == "none";
            if auth_fail {
                risk_score += 22;
            } else if auth_warn {
                risk_score += 8;
            }
            steps.push(TriageReasoningStep {
                label: "SPF/DKIM/DMARC Check".into(),
                outcome: if auth_fail {
                    "fail"
                } else if auth_warn {
                    "warn"
                } else {
                    "pass"
                }
                .into(),
                detail: format!(
                    "SPF={}, DKIM={}, DMARC={}",
                    em.auth.spf, em.auth.dkim, em.auth.dmarc
                ),
            });

            let reply_dom = soclens_connectors::provider::extract_domain_from_email(&em.reply_to);
            let rp_dom = soclens_connectors::provider::extract_domain_from_email(&em.return_path);
            let header_mismatch = (!reply_dom.is_empty()
                && !em.sender_domain.is_empty()
                && reply_dom != em.sender_domain)
                || (!rp_dom.is_empty()
                    && !em.sender_domain.is_empty()
                    && rp_dom != em.sender_domain);
            if header_mismatch {
                risk_score += 12;
                steps.push(TriageReasoningStep {
                    label: "Sender Header Alignment".into(),
                    outcome: "fail".into(),
                    detail: format!(
                        "Sender domain `{}` mismatches Reply-To `{reply_dom}` / Return-Path `{rp_dom}`.",
                        em.sender_domain
                    ),
                });
            }

            let bad_att = em.attachments.iter().any(|a| {
                a.verdict == "malicious"
                    || [
                        ".html", ".htm", ".iso", ".lnk", ".exe", ".ps1", ".js", ".vbs", ".xlsm",
                        ".docm",
                    ]
                    .iter()
                    .any(|ext| a.filename.to_ascii_lowercase().ends_with(ext))
            });
            if bad_att {
                risk_score += 20;
                has_high_risk_artifact = true;
                steps.push(TriageReasoningStep {
                    label: "Attachment Analysis".into(),
                    outcome: "fail".into(),
                    detail: format!(
                        "High-risk or malicious attachment detected ({} total).",
                        em.attachments.len()
                    ),
                });
            }

            let bad_link = em.links.iter().any(|l| {
                l.verdict == "malicious"
                    || l.domain_age_days.is_some_and(|d| d <= 30)
                    || !l.detections.is_empty()
            });
            if bad_link {
                risk_score += 18;
                has_high_risk_artifact = true;
                steps.push(TriageReasoningStep {
                    label: "Link & Domain Reputation".into(),
                    outcome: "fail".into(),
                    detail: format!(
                        "Malicious or newly registered link domain found ({} link(s)).",
                        em.links.len()
                    ),
                });
            }

            let has_unverified_phish_hdr = em.headers.iter().any(|(k, v)| {
                matches!(
                    k.trim().to_ascii_lowercase().as_str(),
                    "x-phish-test" | "x-kb4-phish-test" | "x-knowbe4-simulated"
                ) && !v.trim().is_empty()
                    && !v.eq_ignore_ascii_case("false")
            }) || ev.facts.iter().any(|f| {
                f.label.eq_ignore_ascii_case("unverified_phish_test_header")
                    && !f.value.trim().is_empty()
            });

            let external_spoof = auth_fail || header_mismatch;
            if em.is_simulated_phish
                && alert.source == AlertSource::KnowBe4Phisher
                && !has_high_risk_artifact
                && !external_spoof
            {
                verified_safe_sim_phish = true;
                risk_score = 5;
                steps.push(TriageReasoningStep {
                    label: "Simulated Phishing Check".into(),
                    outcome: "pass".into(),
                    detail: "API-verified authorized phishing simulation with no spoofing failures or malicious artifacts.".into(),
                });
            } else if em.is_simulated_phish {
                steps.push(TriageReasoningStep {
                    label: "Simulated Phishing Check".into(),
                    outcome: "warn".into(),
                    detail: "Simulated phish flag overridden due to auth/spoofing failure, malicious artifact, or unverified source.".into(),
                });
            } else if has_unverified_phish_hdr {
                if external_spoof || has_high_risk_artifact {
                    risk_score += 10;
                    steps.push(TriageReasoningStep {
                        label: "Simulated Phishing Check".into(),
                        outcome: "warn".into(),
                        detail:
                            "Unverified X-PHISH-TEST header ignored — potential attacker evasion."
                                .into(),
                    });
                } else {
                    steps.push(TriageReasoningStep {
                        label: "Simulated Phishing Check".into(),
                        outcome: "warn".into(),
                        detail: "Unverified X-PHISH-TEST header ignored — requires API verification before treating as benign simulation.".into(),
                    });
                }
            }
        }
        if let Some(ep) = &ev.endpoint {
            let cmd_low = format!("{} {}", ep.process_name, ep.command_line).to_ascii_lowercase();
            let susp_cmd = [
                "-enc",
                "encodedcommand",
                "certutil",
                "mshta",
                "mimikatz",
                "rundll32",
                "psexec",
                "lsass",
            ]
            .iter()
            .any(|p| cmd_low.contains(p));
            if susp_cmd {
                risk_score += 20;
                has_high_risk_artifact = true;
            }
            steps.push(TriageReasoningStep {
                label: "Endpoint Process Analysis".into(),
                outcome: if susp_cmd || ep.classification.to_ascii_lowercase().contains("trojan") {
                    "fail"
                } else {
                    "warn"
                }
                .into(),
                detail: format!(
                    "Host `{}` classification `{}` mitigation `{}` isolated={}",
                    ep.hostname, ep.classification, ep.mitigation_status, ep.is_isolated
                ),
            });
        }
        if let Some(net) = &ev.network {
            let src_priv = is_rfc1918_or_loopback(&net.src_ip);
            let dst_priv = is_rfc1918_or_loopback(&net.dest_ip);
            let dir_note = match (src_priv, dst_priv, net.dest_ip.is_empty()) {
                (true, false, false) => {
                    risk_score += 10;
                    format!(
                        "Internal `{}` -> External `{}` egress",
                        net.src_ip, net.dest_ip
                    )
                }
                (true, true, false) => {
                    format!(
                        "Internal-to-internal `{}` -> `{}` traffic",
                        net.src_ip, net.dest_ip
                    )
                }
                _ => format!(
                    "Rule `{}` (src=`{}`, dst=`{}`)",
                    net.rule_name, net.src_ip, net.dest_ip
                ),
            };
            steps.push(TriageReasoningStep {
                label: "Network Flow & IP Scope".into(),
                outcome: if src_priv && !dst_priv && !net.dest_ip.is_empty() {
                    "warn"
                } else {
                    "info"
                }
                .into(),
                detail: dir_note,
            });
        }
    }
    if steps.is_empty() {
        steps.push(TriageReasoningStep {
            label: "Severity & Context Review".into(),
            outcome: if risk_score >= 60 { "warn" } else { "info" }.into(),
            detail: format!(
                "Evaluated {} alert (`{}` severity) for tenant `{}`.",
                alert.source.default_display_label(),
                alert.severity,
                alert.tenant_id
            ),
        });
    }

    let (verdict, confidence) = if verified_safe_sim_phish {
        ("benign_positive", 96u8)
    } else if fp_memory_hit && !has_high_risk_artifact {
        ("false_positive", 90u8)
    } else if risk_score >= 70 {
        ("true_positive", risk_score.clamp(75, 97) as u8)
    } else if risk_score <= 25 {
        ("false_positive", (100 - risk_score).clamp(70, 92) as u8)
    } else {
        ("suspicious", 65u8)
    };

    let already_closed = is_alert_closed(alert);
    if already_closed {
        let st_disp = if alert.status_label.trim().is_empty() {
            alert.status.as_str()
        } else {
            alert.status_label.as_str()
        };
        let dp_disp = if alert.disposition_label.trim().is_empty() {
            alert.disposition.as_str()
        } else {
            alert.disposition_label.as_str()
        };
        steps.push(TriageReasoningStep {
            label: "Upstream Status Check".into(),
            outcome: "info".into(),
            detail: format!(
                "Alert is already closed upstream (status=`{st_disp}`, disposition=`{dp_disp}`). Preserving closed state."
            ),
        });
    }

    let (mut rec_disp, mut rec_status, mut rec_actions) = recommend_provider_closeout(
        &alert.source,
        verdict,
        verified_safe_sim_phish,
        &quarantine_state,
        has_high_risk_artifact,
        alert.severity.eq_ignore_ascii_case("critical"),
    );
    if already_closed {
        rec_actions.retain(|a| a != "mark_in_progress");
        let closed_st = if alert.status.trim().is_empty() {
            "closed".to_string()
        } else {
            redact_secrets(alert.status.trim())
        };
        if has_final_disposition(alert) {
            rec_status = closed_st;
            rec_disp = redact_secrets(alert.disposition.trim());
            rec_actions.clear();
        } else {
            rec_status = closed_st;
            if rec_actions.is_empty() {
                rec_disp = if alert.disposition.trim().is_empty() {
                    "undetermined".to_string()
                } else {
                    redact_secrets(alert.disposition.trim())
                };
            }
        }
    }
    let rec_action_id = rec_actions.first().cloned();
    let executive_summary = redact_secrets(&build_exec_summary(
        alert,
        verdict,
        verified_safe_sim_phish,
        fp_memory_hit,
    ));
    let draft_closeout_note =
        redact_secrets(&build_draft_note(alert, &rec_disp, &executive_summary));
    for st in &mut steps {
        st.label = redact_secrets(&st.label);
        st.detail = redact_secrets(&st.detail);
    }

    AiTriageAssessment {
        status: "ready".into(),
        verdict: verdict.into(),
        confidence,
        executive_summary,
        reasoning_steps: steps,
        recommended_disposition: rec_disp,
        recommended_status: rec_status,
        recommended_action_id: rec_action_id,
        recommended_actions: rec_actions,
        draft_closeout_note,
        matched_memory_ids,
        similar_alert_ids,
        triaged_at: Some(Utc::now()),
    }
}

pub fn recommend_provider_closeout(
    source: &AlertSource,
    verdict: &str,
    is_sim_phish: bool,
    quarantine_status: &str,
    high_risk_artifact: bool,
    _is_critical: bool,
) -> (String, String, Vec<String>) {
    match source {
        AlertSource::CheckpointHarmonyEmail => match verdict {
            "true_positive" => {
                if quarantine_status == "pending_restore" {
                    (
                        "true_positive".into(),
                        "closed".into(),
                        vec![
                            "decline_restore_request".into(),
                            "close_malicious_keep_quarantined".into(),
                        ],
                    )
                } else if quarantine_status == "delivered" {
                    (
                        "true_positive".into(),
                        "closed".into(),
                        vec![
                            "quarantine".into(),
                            "close_malicious_keep_quarantined".into(),
                        ],
                    )
                } else {
                    (
                        "true_positive".into(),
                        "closed".into(),
                        vec!["close_malicious_keep_quarantined".into()],
                    )
                }
            }
            "false_positive" | "benign_positive" => (
                "false_positive".into(),
                "closed".into(),
                vec!["restore".into()],
            ),
            _ => (
                "undetermined".into(),
                "in_progress".into(),
                vec!["close_malicious_keep_quarantined".into()],
            ),
        },
        AlertSource::KnowBe4Phisher => {
            if is_sim_phish || verdict == "false_positive" || verdict == "benign_positive" {
                ("clean".into(), "closed".into(), vec!["close_clean".into()])
            } else if verdict == "true_positive" {
                let acts = if high_risk_artifact {
                    vec!["close_threat_phishrip".into(), "close_threat".into()]
                } else {
                    vec!["close_threat".into(), "close_threat_phishrip".into()]
                };
                ("threat".into(), "closed".into(), acts)
            } else {
                (
                    "undetermined".into(),
                    "in_progress".into(),
                    vec!["close_threat".into(), "close_spam".into()],
                )
            }
        }
        AlertSource::SentinelOne => match verdict {
            "false_positive" | "benign_positive" => (
                "false_positive".into(),
                "resolved".into(),
                vec!["resolve_fp".into()],
            ),
            "true_positive" => (
                "true_positive".into(),
                "resolved".into(),
                vec!["resolve_tp".into()],
            ),
            _ => (
                "suspicious".into(),
                "in_progress".into(),
                vec!["resolve_tp".into()],
            ),
        },
        AlertSource::RecordedFuture => match verdict {
            "false_positive" | "benign_positive" => (
                "false_positive".into(),
                "no-action".into(),
                vec!["dismiss_no_action".into()],
            ),
            "true_positive" => (
                "true_positive".into(),
                "resolved".into(),
                vec!["resolve_confirmed".into()],
            ),
            _ => (
                "undetermined".into(),
                "in_progress".into(),
                vec!["resolve_confirmed".into()],
            ),
        },
        _ => match verdict {
            "false_positive" => (
                "false_positive".into(),
                "closed".into(),
                vec!["close_false_positive".into()],
            ),
            "benign_positive" => (
                "benign_positive".into(),
                "closed".into(),
                vec!["close_benign_positive".into()],
            ),
            "true_positive" => (
                "true_positive".into(),
                "closed".into(),
                vec!["close_true_positive".into()],
            ),
            _ => (
                "undetermined".into(),
                "in_progress".into(),
                vec!["mark_in_progress".into()],
            ),
        },
    }
}

fn match_tenant_learnings<'a>(
    alert: &AlertQueueItem,
    learnings: &'a [SocLearningEntry],
) -> Vec<&'a SocLearningEntry> {
    let now = Utc::now();
    let mut hay = format!(
        "{} {} {} {}",
        alert.title,
        alert.summary,
        alert.entities.join(" "),
        alert.raw_json
    )
    .to_ascii_lowercase();
    if let Some(em) = alert.evidence.as_ref().and_then(|e| e.email.as_ref()) {
        hay.push(' ');
        hay.push_str(&em.sender_email.to_ascii_lowercase());
        hay.push(' ');
        hay.push_str(&em.sender_domain.to_ascii_lowercase());
    }
    let alert_tokens: BTreeSet<String> = hay
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-' && c != '@')
        .filter(|w| w.len() >= 4)
        .map(str::to_string)
        .collect();
    let norm_alert_tenant = alert.tenant_id.trim().to_ascii_lowercase();

    let mut scored: Vec<(&'a SocLearningEntry, i64)> = learnings
        .iter()
        .filter_map(|l| {
            if !l.status.eq_ignore_ascii_case("approved") && !l.status.is_empty() {
                return None;
            }
            if l.expires_at.is_some_and(|exp| exp < now) {
                return None;
            }
            let lt = l.tenant_id.trim().to_ascii_lowercase();
            let scope_ok = lt == norm_alert_tenant || lt == "global" || lt.is_empty();
            if !scope_ok {
                return None;
            }
            // If a benign/FP rule specifies entity predicates (process=..., service_account=..., change_ticket=..., ip=...),
            // require ALL entity predicates to appear in the alert telemetry so benign rules never over-suppress attacks.
            let entity_preds: Vec<&str> = l
                .predicates
                .iter()
                .filter_map(|p| {
                    let (k, v) = p.split_once('=')?;
                    matches!(k, "process" | "service_account" | "change_ticket" | "ip")
                        .then_some(v)
                        .filter(|v| v.len() >= 3)
                })
                .collect();
            if !entity_preds.is_empty() && !entity_preds.iter().all(|v| hay.contains(v)) {
                return None;
            }

            let l_hay =
                format!("{} {} {}", l.title, l.lesson, l.tags.join(" ")).to_ascii_lowercase();
            let linked_hits = l
                .linked_entities
                .iter()
                .filter(|le| {
                    let low = le.trim().to_ascii_lowercase();
                    low.len() >= 3 && hay.contains(&low)
                })
                .count() as i64;
            let entity_hit = alert.entities.iter().any(|e| {
                let low = e.trim().to_ascii_lowercase();
                low.len() >= 4 && l_hay.contains(&low)
            });
            let token_hits = alert_tokens
                .iter()
                .filter(|t| l_hay.contains(t.as_str()))
                .count() as i64;
            if linked_hits == 0 && !entity_hit && token_hits < 2 {
                return None;
            }
            let score = linked_hits * 10
                + if entity_hit { 5 } else { 0 }
                + token_hits
                + if l.pinned { 3 } else { 0 }
                + (l.confidence * 2.0) as i64;
            Some((l, score))
        })
        .collect();
    scored.sort_by_key(|a| std::cmp::Reverse(a.1));
    scored.into_iter().take(5).map(|(l, _)| l).collect()
}

pub fn is_rfc1918_or_loopback(ip: &str) -> bool {
    let Ok(addr) = ip.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    addr.is_private() || addr.is_loopback() || addr.is_link_local()
}

/// Enrich a triage assessment with curated Static Reference Context (Splunk ES A&I attributes
/// and authorized tools) and open Entity Drift / Unmapped suggestions without modifying knowledge.
pub fn apply_static_context_and_drift(
    assessment: &mut AiTriageAssessment,
    alert: &AlertQueueItem,
    statics: &[StaticContextEntry],
    open_suggestions: &[EntityMappingSuggestion],
) {
    let norm_alert_tenant = alert.tenant_id.trim().to_ascii_lowercase();
    let hay = format!(
        "{} {} {} {}",
        alert.title,
        alert.summary,
        alert.entities.join(" "),
        alert.raw_json
    )
    .to_ascii_lowercase();

    let mut matched_statics: Vec<&StaticContextEntry> = Vec::new();
    for s in statics {
        let st = s.tenant_id.trim().to_ascii_lowercase();
        if !(st == norm_alert_tenant || st == "global" || st.is_empty()) {
            continue;
        }
        // Condition-bound predicates if present (same safety rule as manual lessons)
        let entity_preds: Vec<&str> = s
            .predicates
            .iter()
            .filter_map(|p| {
                let (k, v) = p.split_once('=')?;
                matches!(k, "process" | "service_account" | "change_ticket" | "ip")
                    .then_some(v)
                    .filter(|v| v.len() >= 3)
            })
            .collect();
        let key_hit = s.key.len() >= 3 && hay.contains(&s.key.to_ascii_lowercase());
        let alias_hit = s
            .aliases
            .iter()
            .any(|a| a.len() >= 3 && hay.contains(&a.to_ascii_lowercase()));
        if !(key_hit || alias_hit) {
            continue;
        }
        if s.kind == StaticContextKind::AuthorizedTool
            && !entity_preds.is_empty()
            && !entity_preds.iter().all(|v| hay.contains(v))
        {
            continue;
        }
        matched_statics.push(s);
    }

    if !matched_statics.is_empty() {
        let top = matched_statics[0];
        let is_benign_tool = matched_statics.iter().any(|s| {
            s.kind == StaticContextKind::AuthorizedTool
                || (s.kind == StaticContextKind::AssetIdentity
                    && !s.expected_processes.is_empty()
                    && s.expected_processes
                        .iter()
                        .any(|p| hay.contains(&p.to_ascii_lowercase()))
                    && !open_suggestions.iter().any(|sg| {
                        sg.tenant_id.eq_ignore_ascii_case(&alert.tenant_id)
                            && sg.kind
                                == soclens_core::entity_drift::SuggestionKind::UnexpectedProcess
                    }))
        });
        if is_benign_tool
            && assessment.verdict != "false_positive"
            && !assessment.verdict.eq_ignore_ascii_case("benign_positive")
            && !hay.contains("vssadmin")
            && !hay.contains("mimikatz")
        {
            assessment.verdict = "false_positive".into();
            assessment.confidence = assessment.confidence.max(88);
            assessment.recommended_disposition = "false_positive".into();
        }
        let static_detail = format!(
            "Matched Static Reference `{}` (kind={}, priority={}, owner={}, bunit={}).",
            top.key,
            top.kind.as_str(),
            top.priority,
            if top.owner.is_empty() {
                "unassigned"
            } else {
                &top.owner
            },
            if top.bunit.is_empty() {
                "unspecified"
            } else {
                &top.bunit
            },
        );
        assessment.reasoning_steps.push(TriageReasoningStep {
            label: "Static SOC Reference Match".into(),
            outcome: if is_benign_tool { "pass" } else { "info" }.into(),
            detail: redact_secrets(&static_detail),
        });
    }

    let alert_drift: Vec<&EntityMappingSuggestion> = open_suggestions
        .iter()
        .filter(|sg| {
            sg.tenant_id.eq_ignore_ascii_case(&alert.tenant_id)
                && (hay.contains(&sg.entity_name.to_ascii_lowercase())
                    || (!sg.observed_value.is_empty()
                        && hay.contains(&sg.observed_value.to_ascii_lowercase())))
        })
        .take(3)
        .collect();
    if !alert_drift.is_empty() {
        let titles: Vec<String> = alert_drift.iter().map(|d| d.title.clone()).collect();
        let msg = format!(
            "Entity Exposure/Drift detected ({}): {}. Review in Knowledge -> Entity Map to map or teach.",
            alert_drift.len(),
            titles.join("; ")
        );
        assessment.reasoning_steps.push(TriageReasoningStep {
            label: "Entity Exposure & Drift".into(),
            outcome: "warn".into(),
            detail: redact_secrets(&msg),
        });
    }
}

fn build_exec_summary(
    alert: &AlertQueueItem,
    verdict: &str,
    is_sim_phish: bool,
    fp_hit: bool,
) -> String {
    if is_sim_phish {
        return format!(
            "Authorized simulated phishing exercise (`{}`) reported on tenant `{}`. Recommend closing as clean/simulated phish.",
            alert.title, alert.tenant_id
        );
    }
    if fp_hit && verdict == "false_positive" {
        return format!(
            "Matches approved tenant `{}` false-positive memory for `{}`. No malicious indicators observed; recommend closing as false positive.",
            alert.tenant_id, alert.title
        );
    }
    match verdict {
        "true_positive" => format!(
            "High-confidence true positive `{}` on tenant `{}` ({}). Corroborated by normalized telemetry indicators; proceed with containment/closeout.",
            alert.title,
            alert.tenant_id,
            alert.source.default_display_label()
        ),
        "false_positive" => format!(
            "Low-risk / benign activity for `{}` on tenant `{}`. Recommend closing as false positive after verification.",
            alert.title, alert.tenant_id
        ),
        _ => format!(
            "Suspicious `{}` alert on tenant `{}` requiring analyst review before final disposition.",
            alert.title, alert.tenant_id
        ),
    }
}

pub fn build_draft_note(alert: &AlertQueueItem, disposition: &str, summary: &str) -> String {
    let core = if summary.is_empty() {
        alert.summary.as_str()
    } else {
        summary
    };
    format!(
        "[{}] Disposition: {} | Tenant: {} | {}.",
        alert.source.default_display_label(),
        disposition,
        alert.tenant_id,
        core.trim_end_matches('.')
    )
}

pub fn collect_defanged_iocs(alert: &AlertQueueItem) -> Vec<String> {
    let mut set = BTreeSet::new();
    for e in &alert.entities {
        let t = e.trim();
        if !t.is_empty() {
            set.insert(defang_indicator(t));
        }
    }
    for i in extract_iocs(&alert.summary) {
        set.insert(defang_indicator(&i.value));
    }
    if let Some(em) = alert.evidence.as_ref().and_then(|e| e.email.as_ref()) {
        for l in &em.links {
            if !l.display_url.is_empty() {
                set.insert(l.display_url.clone());
            }
        }
    }
    set.into_iter().take(12).collect()
}
