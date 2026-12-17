use crate::orchestrator::{check_tool_allowed, ChatTurnParams, KillSwitchController};
use crate::AiError;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use soclens_connectors::osint::lookup_ioc_across_16_feeds_with_tls_options;
use soclens_connectors::splunk::validate_readonly_spl;
use soclens_core::ioc::extract_iocs;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    ChatToolConfig, ForensicAuditLog, LearningProposalCard, LiveChatState, Persona, SigmaEmbedCard,
    ToolTrace,
};
use soclens_sigma::{convert_sigma_yaml, SigmaConversionProfile};
use soclens_storage::{audit_repo, channels_repo, presence_repo, StorageEngine};
use std::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

async fn record_fast_path_audit(
    storage: &StorageEngine,
    params: &ChatTurnParams,
    tool_name: &str,
    raw_input: &str,
    status: &str,
    summary: &str,
) {
    let preview: String = soclens_connectors::osint::redact_indicator_for_display(raw_input)
        .chars()
        .take(240)
        .collect();
    let detail = redact_secrets(&format!(
        "skill={tool_name} tenant={} summary={} input={preview}",
        params.tenant_id, summary
    ));
    let actor = if !params.caller_id.trim().is_empty() {
        &params.caller_id
    } else {
        &params.analyst
    };
    if let Err(err) = audit_repo::append_audit_log(
        &storage.pool,
        &ForensicAuditLog {
            id: format!("aud_{}", Uuid::new_v4().simple()),
            actor: redact_secrets(actor),
            action: "ai_fast_path_skill".into(),
            target: redact_secrets(&format!(
                "{}:{}:{}:{}",
                params.scope_type, params.scope_id, params.sub_id, tool_name
            )),
            status: status.to_string(),
            detail,
            created_at: Utc::now(),
        },
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatSkillDefinition {
    pub command: String,
    pub aliases: Vec<String>,
    pub label: String,
    pub category: String,
    pub arg_hint: String,
    pub description: String,
    pub kind: String,
}

#[derive(Debug, Default)]
pub struct FastPathOutcome {
    pub thinking: String,
    pub content: String,
    pub tool_calls: Vec<ToolTrace>,
    pub matched_findings: Vec<String>,
    pub sigma_card: Option<SigmaEmbedCard>,
    pub learning_proposal: Option<LearningProposalCard>,
}

fn skill(
    command: &str,
    aliases: &[&str],
    label: &str,
    category: &str,
    arg_hint: &str,
    description: &str,
    kind: &str,
) -> ChatSkillDefinition {
    ChatSkillDefinition {
        command: command.into(),
        aliases: aliases.iter().map(|s| (*s).to_string()).collect(),
        label: label.into(),
        category: category.into(),
        arg_hint: arg_hint.into(),
        description: description.into(),
        kind: kind.into(),
    }
}

pub fn list_chat_skills() -> Vec<ChatSkillDefinition> {
    vec![
        skill(
            "/ioc",
            &["/lookup"],
            "IOC Enrichment",
            "soc_skills",
            "<ip|domain|hash|url>",
            "Query 16 passive OSINT feeds & enrich indicators",
            "fast_path",
        ),
        skill(
            "/sigma",
            &[],
            "Sigma Compiler",
            "detection_query",
            "<yaml>",
            "Compile Sigma YAML to SPL, CIM tstats, ES stanza & S1QL",
            "fast_path",
        ),
        skill(
            "/spl",
            &[],
            "SPL Guard",
            "detection_query",
            "<splunk query>",
            "Validate & normalize read-only Splunk SPL",
            "fast_path",
        ),
        skill(
            "/learn",
            &[],
            "Learn from Chat",
            "knowledge_actions",
            "[optional focus or note]",
            "AI reviews chat & input, then proposes SOC knowledge for approval",
            "prompt_skill",
        ),
        skill(
            "/triage",
            &[],
            "Alert Triage",
            "soc_skills",
            "[alert context]",
            "Structured SOC alert triage (BLUF, severity, IOCs, MITRE, closeout note)",
            "prompt_skill",
        ),
        skill(
            "/hunt",
            &[],
            "Threat Hunt",
            "soc_skills",
            "<hypothesis>",
            "Hypothesis-driven threat hunt queries & pivot plan",
            "prompt_skill",
        ),
        skill(
            "/report",
            &[],
            "Incident Report",
            "soc_skills",
            "[scope]",
            "Executive & technical incident report synthesis",
            "prompt_skill",
        ),
        skill(
            "/mitre",
            &[],
            "MITRE Mapping",
            "detection_query",
            "<behavior|technique>",
            "MITRE ATT&CK tactic/technique mapping & detections",
            "prompt_skill",
        ),
        skill(
            "/decode",
            &[],
            "Payload Decode",
            "detection_query",
            "<payload>",
            "Safe Base64/URL/hex/defang payload analysis",
            "fast_path",
        ),
        skill(
            "/help",
            &[],
            "Skills & Personas",
            "knowledge_actions",
            "",
            "Concise inline reference of / skills & @ personas",
            "fast_path",
        ),
        skill(
            "/swarm",
            &[],
            "Multi-Agent Swarm",
            "soc_skills",
            "<objective>",
            "Launch parallel specialist swarm (@siem-hunter, @edr-forensics, @ti-osint, @skeptic-verifier)",
            "fast_path",
        ),
        skill(
            "/research",
            &[],
            "Deep Research",
            "soc_skills",
            "<target|topic>",
            "Multi-source correlation across local queue, knowledge, and enabled integrations",
            "prompt_skill",
        ),
        skill(
            "/compact",
            &[],
            "Compact Context",
            "knowledge_actions",
            "[optional focus]",
            "Compact older turns into an Anchored Case-Ledger preserving IOCs & entities",
            "fast_path",
        ),
        skill(
            "/watch",
            &[],
            "Bounded Watch",
            "soc_skills",
            "[ttl_secs<=28800] <prompt>",
            "Schedule a time-bounded (<=8h) autonomous watch hunt",
            "fast_path",
        ),
    ]
}

pub fn parse_persona_mention(prompt: &str, personas: &[Persona]) -> Option<(Persona, String)> {
    let trimmed = prompt.trim_start();
    let after_at = trimmed.strip_prefix('@')?;
    let mut split = after_at.splitn(2, char::is_whitespace);
    let handle = split.next()?.trim();
    if handle.is_empty() {
        return None;
    }
    let clean_handle = handle.trim_end_matches([',', ':']);
    let persona = personas
        .iter()
        .find(|p| p.handle.eq_ignore_ascii_case(clean_handle))?
        .clone();
    let rest = split.next().unwrap_or("").trim_start().to_string();
    Some((persona, rest))
}

pub fn parse_slash_skill(prompt: &str) -> Option<(String, String)> {
    let trimmed = prompt.trim_start();
    if !trimmed.starts_with('/') {
        return None;
    }
    let mut split = trimmed.splitn(2, char::is_whitespace);
    let raw_cmd = split.next()?.trim().to_ascii_lowercase();
    let rest = split.next().unwrap_or("").trim().to_string();

    for def in list_chat_skills() {
        if def.command == raw_cmd || def.aliases.iter().any(|a| a == &raw_cmd) {
            return Some((def.command, rest));
        }
    }
    None
}

pub fn build_skill_system_augmentation(cmd: &str, body: &str) -> Option<String> {
    let context_note = if body.trim().is_empty() {
        "Apply this to the active conversation or alert context."
    } else {
        "Focus on the analyst's provided context."
    };
    match cmd {
        "/triage" => Some(format!(
            "[Skill /triage] Deliver a structured SOC Alert Triage response ({context_note}) with sections:\n\
             1. **BLUF Verdict** (True Positive / Benign Positive / False Positive / Needs Escalation)\n\
             2. **Severity & Confidence**\n\
             3. **Key IOCs & Entities**\n\
             4. **MITRE ATT&CK Mapping**\n\
             5. **Recommended Next Steps & Closeout Note**"
        )),
        "/hunt" => Some(format!(
            "[Skill /hunt] Deliver a Hypothesis-Driven Threat Hunt plan ({context_note}) with:\n\
             1. **Hunt Hypothesis**\n\
             2. **Telemetry Sources** (SIEM / EDR)\n\
             3. **Read-Only Hunt Queries** (Splunk SPL / CIM `tstats` and SentinelOne S1QL)\n\
             4. **Pivot Plan & False-Positive Filters**"
        )),
        "/report" => Some(format!(
            "[Skill /report] Synthesize an Executive & Technical Incident Report ({context_note}) with:\n\
             1. **Executive Summary**\n\
             2. **Timeline & Scope**\n\
             3. **Technical Findings & IOCs**\n\
             4. **Impact & Containment Actions**\n\
             5. **Follow-Up Recommendations**"
        )),
        "/mitre" => Some(format!(
            "[Skill /mitre] Provide a MITRE ATT&CK Mapping & Detection Engineering brief ({context_note}) with:\n\
             1. **Tactics & Techniques Table** (Tactic, Technique ID, Name, Confidence)\n\
             2. **Observed / Suspected Behaviors**\n\
             3. **Detection & Hunt Ideas** (Sigma logic, SPL / S1QL pivots)"
        )),
        "/research" => Some(format!(
            "[Skill /research] Perform deep multi-source SOC research ({context_note}) correlating local queue history, tenant knowledge, static reference context, 16 passive OSINT feeds, and enabled integrations. Cite only verified tool outputs."
        )),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_fast_path_skill(
    cmd: &str,
    body: &str,
    storage: &StorageEngine,
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
    live: &mut LiveChatState,
    cancel_token: &CancellationToken,
    kill_switch: &KillSwitchController,
) -> Result<Option<FastPathOutcome>, AiError> {
    if matches!(cmd, "/swarm" | "/watch") && !params.caller_can_operate_swarm {
        let audit_tool = if cmd == "/swarm" {
            "swarm_mission"
        } else {
            "swarm_watch"
        };
        record_fast_path_audit(
            storage,
            params,
            audit_tool,
            body,
            "denied",
            "Tier-2 analyst or administrator role is required for /swarm and /watch",
        )
        .await;
        return Err(AiError::PermissionDenied(format!(
            "Tier-2 analyst or administrator role is required for `{cmd}`."
        )));
    }
    match cmd {
        "/sigma" => Ok(Some(
            run_sigma_skill(body, storage, params, effective_cfg, live).await,
        )),
        "/ioc" => Ok(Some(
            run_ioc_skill(body, storage, params, effective_cfg).await,
        )),
        "/spl" => Ok(Some(
            run_spl_skill(body, storage, params, effective_cfg).await,
        )),
        "/learn" => crate::learn_skill::run_ai_learn_skill(
            body,
            storage,
            params,
            effective_cfg,
            cancel_token,
        )
        .await
        .map(Some),
        "/decode" => Ok(Some(run_decode_skill(body))),
        "/compact" => crate::skills_compact::run_compact_skill(body, storage, params, kill_switch)
            .await
            .map(Some),
        "/help" => Ok(Some(run_help_skill(storage).await)),
        "/swarm" => Ok(Some(
            run_swarm_skill(
                body,
                storage,
                params,
                effective_cfg,
                cancel_token,
                kill_switch,
            )
            .await?,
        )),
        "/watch" => Ok(Some(run_watch_skill(body, storage, params).await)),
        _ => Ok(None),
    }
}

async fn run_swarm_skill(
    objective: &str,
    storage: &StorageEngine,
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
    cancel_token: &CancellationToken,
    kill_switch: &KillSwitchController,
) -> Result<FastPathOutcome, AiError> {
    let t0 = Instant::now();
    let clean_obj = redact_secrets(objective.trim());
    if clean_obj.is_empty() {
        return Ok(FastPathOutcome {
            thinking: "Checked /swarm objective.".into(),
            content: "Provide an investigation objective, e.g. `/swarm Investigate suspicious PowerShell on host-01`.".into(),
            ..Default::default()
        });
    }
    if kill_switch.is_engaged() || params.policy.kill_switch_engaged {
        return Err(AiError::KillSwitchEngaged);
    }
    let prior_context = crate::compaction::build_swarm_prior_context(
        storage,
        &params.scope_type,
        &params.scope_id,
        &params.sub_id,
        &params.tenant_id,
    )
    .await;
    let cfg = crate::swarm::SwarmRunConfig {
        workspace_id: "ws_default".into(),
        tenant_id: params.tenant_id.clone(),
        scope_type: params.scope_type.clone(),
        scope_id: params.scope_id.clone(),
        sub_id: params.sub_id.clone(),
        title: crate::naming::generate_chat_title(&format!("/swarm {clean_obj}")),
        objective: clean_obj.clone(),
        prior_context,
        created_by: params.analyst.clone(),
        settings: params.settings.clone(),
        secrets: params.secrets.clone(),
        policy: params.policy.clone(),
        effective_cfg: effective_cfg.clone(),
        ..Default::default()
    };
    let mission =
        crate::swarm::run_swarm_mission(storage, kill_switch, cancel_token, cfg, None).await?;
    let events = soclens_storage::swarm_repo::list_board_events(
        &storage.pool,
        &mission.id,
        &mission.tenant_id,
        50,
    )
    .await
    .unwrap_or_default();
    let mut lines = vec![format!(
        "### Swarm Mission `{}` ({})\n- **Coordinator Model:** `{}`\n- **Tenant:** `{}`",
        mission.id, mission.status, mission.coordinator_model, mission.tenant_id
    )];
    for ev in &events {
        lines.push(format!(
            "- **{}** ({}): {}",
            ev.author,
            ev.event_kind,
            redact_secrets(&ev.content)
        ));
    }
    record_fast_path_audit(
        storage,
        params,
        "swarm_mission",
        &clean_obj,
        "ok",
        &format!("Completed swarm mission {}", mission.id),
    )
    .await;
    Ok(FastPathOutcome {
        thinking: format!(
            "Orchestrated swarm mission {} across {} board events.",
            mission.id,
            events.len()
        ),
        content: lines.join("\n"),
        tool_calls: vec![ToolTrace {
            tool_name: "swarm_orchestrator".into(),
            summary: format!("Mission {} ({})", mission.id, mission.status),
            status: "ok".into(),
            duration_ms: t0.elapsed().as_millis() as u64,
        }],
        ..Default::default()
    })
}

async fn run_watch_skill(
    body: &str,
    storage: &StorageEngine,
    params: &ChatTurnParams,
) -> FastPathOutcome {
    let t0 = Instant::now();
    let trimmed = body.trim();
    let (ttl_secs, prompt) = if let Some((first, rest)) = trimmed.split_once(char::is_whitespace) {
        if let Ok(parsed_ttl) = first.trim().parse::<i64>() {
            (parsed_ttl, rest.trim())
        } else {
            (3600, trimmed)
        }
    } else {
        (3600, trimmed)
    };
    let mut out = FastPathOutcome::default();
    match crate::swarm::create_watch_schedule(
        storage,
        "ws_default",
        &params.tenant_id,
        prompt,
        ttl_secs,
        &params.analyst,
    )
    .await
    {
        Ok(sched) => {
            record_fast_path_audit(
                storage,
                params,
                "swarm_watch",
                prompt,
                "ok",
                &format!("Scheduled watch {} (ttl={}s)", sched.id, ttl_secs),
            )
            .await;
            out.thinking = format!("Created bounded /watch schedule {}.", sched.id);
            out.content = format!(
                "Scheduled watch `{}` for tenant `{}` (TTL: {}s): `{}`",
                sched.id, sched.tenant_id, ttl_secs, sched.prompt
            );
            out.tool_calls.push(ToolTrace {
                tool_name: "swarm_scheduler".into(),
                summary: format!("Watch {} scheduled", sched.id),
                status: "ok".into(),
                duration_ms: t0.elapsed().as_millis() as u64,
            });
        }
        Err(e) => {
            let msg = redact_secrets(&e.to_string());
            record_fast_path_audit(storage, params, "swarm_watch", prompt, "blocked", &msg).await;
            out.thinking = "Rejected invalid /watch schedule.".into();
            out.content = format!("Watch schedule rejected: {msg}");
            out.tool_calls.push(ToolTrace {
                tool_name: "swarm_scheduler".into(),
                summary: msg,
                status: "blocked".into(),
                duration_ms: t0.elapsed().as_millis() as u64,
            });
        }
    }
    out
}

async fn run_sigma_skill(
    yaml_body: &str,
    storage: &StorageEngine,
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
    live: &mut LiveChatState,
) -> FastPathOutcome {
    let mut out = FastPathOutcome::default();
    if let Err(blocked_msg) = check_tool_allowed("sigma_convert_rule", params, effective_cfg) {
        out.content = blocked_msg;
        out.tool_calls.push(ToolTrace {
            tool_name: "sigma_convert_rule".into(),
            summary: "Skipped (Ask-Only / disabled by policy)".into(),
            status: "blocked".into(),
            duration_ms: 0,
        });
        record_fast_path_audit(
            storage,
            params,
            "sigma_convert_rule",
            yaml_body,
            "blocked",
            "Skipped (Ask-Only / disabled by policy)",
        )
        .await;
        return out;
    }

    let t0 = Instant::now();
    out.thinking = "Compiling Sigma YAML natively via soclens-sigma...".into();
    live.thinking = vec![out.thinking.clone()];
    let _ = presence_repo::upsert_live_chat_state(&storage.pool, live).await;
    storage.emit_sync(
        "chat_live_state",
        &params.scope_type,
        &params.scope_id,
        &params.sub_id,
    );

    let yaml_src = yaml_body.trim();
    let target_yaml = if yaml_src.is_empty() {
        soclens_sigma::list_starter_rules()[0].yaml.clone()
    } else {
        yaml_src.to_string()
    };

    let profile: &SigmaConversionProfile = &params.sigma_profile;
    match convert_sigma_yaml(&target_yaml, profile) {
        Ok(mut compiled) if !compiled.is_empty() => {
            let first = compiled.remove(0);
            out.sigma_card = Some(SigmaEmbedCard {
                title: first.title.clone(),
                pipeline: profile.pipeline.clone(),
                spl: first.spl.clone(),
                cim_tstats: first.cim_tstats.clone(),
                savedsearch: first.savedsearch_stanza.clone(),
                s1ql: first.s1ql.clone(),
            });
            out.content = format!(
                "Converted **{}** (`{}`) across Splunk SPL, CIM `tstats`, ES `savedsearches.conf`, and SentinelOne S1QL.",
                first.title, first.level
            );
            let summary = format!("Converted '{}' (4 target queries)", first.title);
            out.tool_calls.push(ToolTrace {
                tool_name: "sigma_convert_rule".into(),
                summary: summary.clone(),
                status: "ok".into(),
                duration_ms: t0.elapsed().as_millis() as u64,
            });
            record_fast_path_audit(
                storage,
                params,
                "sigma_convert_rule",
                &target_yaml,
                "ok",
                &summary,
            )
            .await;
        }
        Ok(_) => {
            out.content = "No Sigma documents found in input.".into();
            record_fast_path_audit(
                storage,
                params,
                "sigma_convert_rule",
                &target_yaml,
                "error",
                "No Sigma documents found",
            )
            .await;
        }
        Err(e) => {
            let err_summary = format!("Sigma conversion error: {e}");
            out.content = err_summary.clone();
            record_fast_path_audit(
                storage,
                params,
                "sigma_convert_rule",
                &target_yaml,
                "error",
                &err_summary,
            )
            .await;
        }
    }
    out
}

async fn run_ioc_skill(
    ioc_body: &str,
    storage: &StorageEngine,
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
) -> FastPathOutcome {
    let mut out = FastPathOutcome::default();
    if let Err(blocked_msg) = check_tool_allowed("osint_lookup_ioc", params, effective_cfg) {
        out.content = blocked_msg;
        out.tool_calls.push(ToolTrace {
            tool_name: "osint_lookup_ioc".into(),
            summary: "Skipped (Ask-Only / disabled by policy)".into(),
            status: "blocked".into(),
            duration_ms: 0,
        });
        record_fast_path_audit(
            storage,
            params,
            "osint_lookup_ioc",
            ioc_body,
            "blocked",
            "Skipped (Ask-Only / disabled by policy)",
        )
        .await;
        return out;
    }

    let target = ioc_body.trim();
    if target.is_empty() {
        out.content = "Usage: `/ioc <ip|domain|hash|url>` (alias `/lookup`).".into();
        return out;
    }

    let t0 = Instant::now();
    let safe_target = soclens_connectors::osint::redact_indicator_for_display(target);
    out.thinking = redact_secrets(&format!(
        "Querying 16 passive OSINT feeds for {safe_target}..."
    ));
    let ca_bundle = params
        .settings
        .custom_fields
        .get("ca_bundle")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            (!params.settings.splunk_ca_bundle.trim().is_empty())
                .then_some(params.settings.splunk_ca_bundle.as_str())
        });
    let https_proxy = params
        .settings
        .custom_fields
        .get("https_proxy")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty());
    let osint_keys = soclens_connectors::osint::filter_osint_16_feed_secrets(&params.secrets);
    let bundle = lookup_ioc_across_16_feeds_with_tls_options(
        target,
        &osint_keys,
        params.settings.effective_verify_ssl(),
        ca_bundle,
        https_proxy,
    )
    .await;
    if !bundle.feeds.is_empty() && bundle.feeds.iter().all(|f| f.status == "blocked") {
        let reason = bundle
            .feeds
            .first()
            .map(|f| f.summary.clone())
            .unwrap_or_else(|| "Blocked outbound OSINT lookup for non-public target.".into());
        out.content = format!(
            "OSINT Enrichment **BLOCKED** for `{}`: {reason}",
            bundle.indicator
        );
        out.tool_calls.push(ToolTrace {
            tool_name: "osint_lookup_ioc".into(),
            summary: reason.clone(),
            status: "blocked".into(),
            duration_ms: t0.elapsed().as_millis() as u64,
        });
        record_fast_path_audit(
            storage,
            params,
            "osint_lookup_ioc",
            &safe_target,
            "blocked",
            &reason,
        )
        .await;
        return out;
    }
    let active_hits: Vec<String> = bundle
        .feeds
        .iter()
        .filter(|f| f.status == "ok")
        .map(|f| format!("- **{}** ({}): {}", f.feed, f.verdict, f.summary))
        .collect();
    out.matched_findings
        .push(format!("{} ({})", bundle.indicator, bundle.kind));
    out.content = format!(
        "OSINT Enrichment for `{}` (`{}`):\n{}",
        bundle.indicator,
        bundle.kind,
        if active_hits.is_empty() {
            "All 16 passive feeds checked (configure API keys in Settings for keyed feeds).".into()
        } else {
            active_hits.join("\n")
        }
    );
    let any_ok = bundle.feeds.iter().any(|f| f.status == "ok");
    let any_error = bundle
        .feeds
        .iter()
        .any(|f| f.status == "error" || f.status == "unavailable");
    let status_str = if !any_ok && any_error { "error" } else { "ok" };
    let summary = format!("Checked 16 feeds for {}", bundle.indicator);
    out.tool_calls.push(ToolTrace {
        tool_name: "osint_lookup_ioc".into(),
        summary: summary.clone(),
        status: status_str.into(),
        duration_ms: t0.elapsed().as_millis() as u64,
    });
    record_fast_path_audit(
        storage,
        params,
        "osint_lookup_ioc",
        &safe_target,
        status_str,
        &summary,
    )
    .await;
    out
}

async fn run_spl_skill(
    spl_body: &str,
    storage: &StorageEngine,
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
) -> FastPathOutcome {
    let mut out = FastPathOutcome::default();
    if let Err(blocked_msg) = check_tool_allowed("spl_readonly_guard", params, effective_cfg) {
        out.content = blocked_msg;
        out.tool_calls.push(ToolTrace {
            tool_name: "spl_readonly_guard".into(),
            summary: "Skipped (Ask-Only / disabled by policy)".into(),
            status: "blocked".into(),
            duration_ms: 0,
        });
        record_fast_path_audit(
            storage,
            params,
            "spl_readonly_guard",
            spl_body,
            "blocked",
            "Skipped (Ask-Only / disabled by policy)",
        )
        .await;
        return out;
    }

    let t0 = Instant::now();
    match validate_readonly_spl(spl_body) {
        Ok(safe) => {
            out.content =
                format!("Read-only SPL Guard **PASSED**.\nNormalized query:\n```spl\n{safe}\n```");
            out.tool_calls.push(ToolTrace {
                tool_name: "spl_readonly_guard".into(),
                summary: "Validated read-only SPL".into(),
                status: "ok".into(),
                duration_ms: t0.elapsed().as_millis() as u64,
            });
            record_fast_path_audit(
                storage,
                params,
                "spl_readonly_guard",
                spl_body,
                "ok",
                "Validated read-only SPL",
            )
            .await;
        }
        Err(err) => {
            out.content = format!("Read-only SPL Guard **BLOCKED**: {err}");
            out.tool_calls.push(ToolTrace {
                tool_name: "spl_readonly_guard".into(),
                summary: "Blocked mutating SPL".into(),
                status: "blocked".into(),
                duration_ms: t0.elapsed().as_millis() as u64,
            });
            record_fast_path_audit(
                storage,
                params,
                "spl_readonly_guard",
                spl_body,
                "blocked",
                &format!("Blocked mutating SPL: {err}"),
            )
            .await;
        }
    }
    out
}

fn run_decode_skill(body: &str) -> FastPathOutcome {
    let mut out = FastPathOutcome::default();
    let raw = redact_secrets(body.trim());
    if raw.is_empty() {
        out.content = "Usage: `/decode <base64|url-encoded|hex|defanged-ioc>`".into();
        return out;
    }

    out.thinking = "Analyzing encoded/defanged payload safely offline...".into();
    let mut sections: Vec<String> = Vec::new();
    let mut combined_for_iocs = raw.clone();

    let refanged = refang_text(&raw);
    if refanged != raw {
        sections.push(format!("- **Refanged:** `{}`", refanged));
        combined_for_iocs.push('\n');
        combined_for_iocs.push_str(&refanged);
    }

    if let Some(url_dec) = url_percent_decode(&raw) {
        if url_dec != raw {
            let safe = redact_secrets(&url_dec);
            sections.push(format!("- **URL Decoded:**\n```\n{}\n```", safe));
            combined_for_iocs.push('\n');
            combined_for_iocs.push_str(&safe);
        }
    }

    if let Some((label, b64_dec)) = try_decode_base64_text(&raw) {
        let safe = redact_secrets(&b64_dec);
        sections.push(format!("- **{label}:**\n```\n{}\n```", safe));
        combined_for_iocs.push('\n');
        combined_for_iocs.push_str(&safe);
    }

    if let Some(hex_dec) = try_decode_hex(&raw) {
        let safe = redact_secrets(&hex_dec);
        sections.push(format!("- **Hex Decoded:**\n```\n{}\n```", safe));
        combined_for_iocs.push('\n');
        combined_for_iocs.push_str(&safe);
    }

    let iocs = extract_iocs(&combined_for_iocs);
    if !iocs.is_empty() {
        out.matched_findings = iocs.iter().map(|i| i.value.clone()).collect();
        let list: Vec<String> = iocs.iter().map(|i| format!("`{}`", i.value)).collect();
        sections.push(format!("- **Extracted IOCs:** {}", list.join(", ")));
    }

    if sections.is_empty() {
        out.content =
            format!("No Base64, URL-encoding, hex, or defanged IOCs detected in:\n```\n{raw}\n```");
    } else {
        out.content = format!("**Safe Payload Analysis:**\n{}", sections.join("\n"));
    }
    out
}

async fn run_help_skill(storage: &StorageEngine) -> FastPathOutcome {
    let mut out = FastPathOutcome::default();
    let skills_lines: Vec<String> = list_chat_skills()
        .into_iter()
        .map(|s| {
            let alias_note = if s.aliases.is_empty() {
                String::new()
            } else {
                format!(" (alias: {})", s.aliases.join(", "))
            };
            let arg = if s.arg_hint.is_empty() {
                String::new()
            } else {
                format!(" `{}`", s.arg_hint)
            };
            format!("- `{}`{}{} — {}", s.command, arg, alias_note, s.description)
        })
        .collect();

    let personas = channels_repo::list_personas(&storage.pool)
        .await
        .unwrap_or_else(|_| channels_repo::default_persona_seeds());
    let persona_lines: Vec<String> = personas
        .into_iter()
        .map(|p| format!("- `@{}` — **{}** ({})", p.handle, p.name, p.role_title))
        .collect();

    out.content = format!(
        "### `/` Cybersecurity Skills\n{}\n\n### `@` Analyst Personas\n{}\n\n*Tip: Chain them together, e.g. `@threat-hunter /ioc 203.0.113.42`*",
        skills_lines.join("\n"),
        persona_lines.join("\n")
    );
    out
}

fn refang_text(input: &str) -> String {
    input
        .replace("hxxps://", "https://")
        .replace("hxxp://", "http://")
        .replace("HXXPS://", "https://")
        .replace("HXXP://", "http://")
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("[:]", ":")
        .replace("[@]", "@")
}

fn url_percent_decode(input: &str) -> Option<String> {
    if !input.contains('%') {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut changed = false;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                changed = true;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    if changed {
        Some(String::from_utf8_lossy(&out).to_string())
    } else {
        None
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn try_decode_hex(input: &str) -> Option<String> {
    let cleaned: String = input
        .trim()
        .strip_prefix("0x")
        .unwrap_or(input.trim())
        .replace("\\x", "")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if cleaned.len() < 4
        || !cleaned.len().is_multiple_of(2)
        || !cleaned.bytes().all(|b| hex_val(b).is_some())
    {
        return None;
    }
    let mut bytes = Vec::with_capacity(cleaned.len() / 2);
    for &[hi, lo] in cleaned.as_bytes().as_chunks::<2>().0 {
        bytes.push((hex_val(hi)? << 4) | hex_val(lo)?);
    }
    let printable = bytes
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        .count();
    if printable * 2 >= bytes.len() {
        Some(String::from_utf8_lossy(&bytes).to_string())
    } else {
        None
    }
}

fn try_decode_base64_text(input: &str) -> Option<(&'static str, String)> {
    let compact: String = input
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if compact.len() < 8 {
        return None;
    }
    let bytes = decode_b64(&compact)?;
    if bytes.is_empty() {
        return None;
    }
    // Check UTF-16LE (common in PowerShell -EncodedCommand)
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) {
        let odd_zeros = bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        if odd_zeros * 4 >= bytes.len() {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
                .collect();
            let text = String::from_utf16_lossy(&units);
            if !text.trim().is_empty() {
                return Some(("Base64 (UTF-16LE)", text));
            }
        }
    }
    let printable = bytes
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        .count();
    if printable * 2 >= bytes.len() {
        Some((
            "Base64 Decoded",
            String::from_utf8_lossy(&bytes).to_string(),
        ))
    } else {
        None
    }
}

fn decode_b64(input: &str) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            buf.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(buf)
}
