use chrono::Utc;
use soclens_core::ioc::{defang_indicator, extract_iocs};
use soclens_core::redaction::redact_secrets;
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
    let mut hay = format!(
        "{} {} {}",
        alert.title,
        alert.summary,
        alert.entities.join(" ")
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

    learnings
        .iter()
        .filter(|l| {
            let lt = l.tenant_id.trim().to_ascii_lowercase();
            let scope_ok = lt == norm_alert_tenant || lt == "global" || lt.is_empty();
            if !scope_ok {
                return false;
            }
            let l_hay =
                format!("{} {} {}", l.title, l.lesson, l.tags.join(" ")).to_ascii_lowercase();
            let entity_hit = alert.entities.iter().any(|e| {
                let low = e.trim().to_ascii_lowercase();
                low.len() >= 4 && l_hay.contains(&low)
            });
            let token_hits = alert_tokens
                .iter()
                .filter(|t| l_hay.contains(t.as_str()))
                .count();
            entity_hit || token_hits >= 2
        })
        .take(5)
        .collect()
}

pub fn is_rfc1918_or_loopback(ip: &str) -> bool {
    let Ok(addr) = ip.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    addr.is_private() || addr.is_loopback() || addr.is_link_local()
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
