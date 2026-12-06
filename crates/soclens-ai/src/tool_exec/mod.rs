mod handlers_external;
mod handlers_local;

pub use handlers_external::filter_threats_for_tenant;

use crate::orchestrator::{check_tool_allowed, ChatTurnParams, KillSwitchController};
use crate::prompt_safety::wrap_untrusted_tool_json;
use chrono::Utc;
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{ChatToolConfig, ForensicAuditLog, SigmaEmbedCard};
use soclens_storage::{audit_repo, StorageEngine};
use uuid::Uuid;

pub(crate) const MAX_TOOL_JSON_BYTES: usize = 12_288;

#[derive(Debug, Clone)]
pub struct ToolExecutionOutput {
    pub summary: String,
    pub result_json: Value,
    pub status: String,
    pub matched_findings: Vec<String>,
    pub sigma_card: Option<SigmaEmbedCard>,
}

/// Strictly enforce cross-tenant isolation:
/// - When `active_tenant` is `"global"` or empty, ONLY `"global"` (or empty) items match.
/// - When `active_tenant` is a specific tenant, ONLY that tenant plus `"global"` items match.
pub fn tenant_matches_scope(item_tenant: &str, active_tenant: &str) -> bool {
    let active = active_tenant.trim();
    let item_t = item_tenant.trim();
    let item_is_global = item_t.is_empty() || item_t.eq_ignore_ascii_case("global");
    if active.is_empty() || active.eq_ignore_ascii_case("global") {
        return item_is_global;
    }
    item_t.eq_ignore_ascii_case(active) || item_is_global
}

fn str_prop(desc: &str) -> Value {
    json!({ "type": "STRING", "description": desc })
}

fn int_prop(desc: &str) -> Value {
    json!({ "type": "INTEGER", "description": desc })
}

fn decl(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    json!({
        "name": name,
        "description": description,
        "parameters": {
            "type": "OBJECT",
            "properties": properties,
            "required": required,
        }
    })
}

/// Build Gemini-compatible `functionDeclarations` for enabled, executable read-only SOC tools.
pub fn build_native_tool_declarations(
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
) -> Vec<Value> {
    if !params.enable_tools || !effective_cfg.tools_enabled || params.policy.kill_switch_engaged {
        return Vec::new();
    }

    let candidates = vec![
        decl(
            "osint_lookup_ioc",
            "Look up an IP, domain, URL, or hash across 16 passive OSINT feeds.",
            json!({ "indicator": str_prop("IP address, domain, URL, or file hash to investigate") }),
            &["indicator"],
        ),
        decl(
            "osint_enrich_target",
            "Enrich an indicator across passive OSINT feeds and Recorded Future risk intelligence.",
            json!({ "indicator": str_prop("IP address, domain, URL, or file hash") }),
            &["indicator"],
        ),
        decl(
            "unified_research_target",
            "Correlate an indicator across local alert history, tenant SOC knowledge, 16 OSINT feeds, Recorded Future, and Splunk.",
            json!({ "indicator": str_prop("IP address, domain, URL, hash, or host/user") }),
            &["indicator"],
        ),
        decl(
            "rf_lookup_ioc_or_cve",
            "Query Recorded Future risk score, criticality, and evidence for an IP, domain, hash, or CVE.",
            json!({
                "indicator": str_prop("Indicator value (IP, domain, hash, or CVE ID)"),
                "entity_type": str_prop("Optional RF entity type: ip, domain, hash, url, or vulnerability")
            }),
            &["indicator"],
        ),
        decl(
            "rf_search_alerts",
            "Fetch recent Recorded Future alerts.",
            json!({ "limit": int_prop("Maximum alerts to return (default 15, max 50)") }),
            &[],
        ),
        decl(
            "rf_search_playbook_alerts",
            "Fetch recent Recorded Future playbook alerts.",
            json!({ "limit": int_prop("Maximum playbook alerts to return (default 15, max 50)") }),
            &[],
        ),
        decl(
            "splunk_search",
            "Run a read-only Splunk SPL search query.",
            json!({
                "spl": str_prop("Read-only Splunk SPL query"),
                "earliest": str_prop("Optional earliest time modifier such as -24h or -7d")
            }),
            &["spl"],
        ),
        decl(
            "splunk_list_indexes",
            "List available Splunk indexes and event counts.",
            json!({}),
            &[],
        ),
        decl(
            "spl_readonly_guard",
            "Validate and normalize a Splunk SPL query against read-only safety rules.",
            json!({ "spl": str_prop("SPL query to validate") }),
            &["spl"],
        ),
        decl(
            "s1_get_threat_timeline",
            "Fetch recent SentinelOne threats and detection metadata.",
            json!({ "limit": int_prop("Maximum threats to return (default 15, max 50)") }),
            &[],
        ),
        decl(
            "local_search_alerts_history",
            "Search alerts currently synced in the local/shared SOCLens queue.",
            json!({ "query": str_prop("Optional keyword, IP, host, or user filter") }),
            &[],
        ),
        decl(
            "local_search_soc_knowledge",
            "Search tenant-isolated SOC knowledge entries and baselined false positives.",
            json!({ "query": str_prop("Keyword or indicator to search in approved SOC knowledge") }),
            &["query"],
        ),
        decl(
            "local_lookup_ioc_sightings",
            "Search local queue alerts and tenant SOC knowledge for sightings of an indicator.",
            json!({ "indicator": str_prop("IOC or entity to search") }),
            &["indicator"],
        ),
        decl(
            "sigma_convert_rule",
            "Compile a Sigma YAML rule to Splunk SPL, CIM tstats, savedsearches.conf, and S1QL.",
            json!({ "yaml": str_prop("Sigma YAML rule text") }),
            &["yaml"],
        ),
    ];

    candidates
        .into_iter()
        .filter(|d| {
            d.get("name")
                .and_then(|v| v.as_str())
                .map(|name| check_tool_allowed(name, params, effective_cfg).is_ok())
                .unwrap_or(false)
        })
        .collect()
}

pub(crate) fn arg_str(args: &Value, key: &str) -> String {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

pub(crate) fn arg_limit(args: &Value, default: usize) -> usize {
    args.get("limit")
        .and_then(|v| v.as_u64())
        .map(|n| (n as usize).clamp(1, 50))
        .unwrap_or(default)
}

async fn record_tool_audit(
    storage: &StorageEngine,
    params: &ChatTurnParams,
    tool_name: &str,
    args: &Value,
    status: &str,
    summary: &str,
) {
    let args_preview: String = redact_secrets(&args.to_string())
        .chars()
        .take(240)
        .collect();
    let detail = redact_secrets(&format!(
        "tool={tool_name} tenant={} summary={} args={args_preview}",
        params.tenant_id, summary
    ));
    let _ = audit_repo::append_audit_log(
        &storage.pool,
        &ForensicAuditLog {
            id: format!("aud_{}", Uuid::new_v4().simple()),
            actor: redact_secrets(&params.analyst),
            action: "ai_tool_call".into(),
            target: redact_secrets(&format!(
                "{}:{}:{}:{}",
                params.scope_type, params.scope_id, params.sub_id, tool_name
            )),
            status: status.to_string(),
            detail,
            created_at: Utc::now(),
        },
    )
    .await;
}

pub async fn execute_native_tool(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutput {
    if kill_switch.is_engaged() {
        let out = ToolExecutionOutput {
            summary: "Blocked by AI Kill Switch".into(),
            result_json: wrap_untrusted_tool_json(
                tool_name,
                json!({ "error": "AI Kill Switch is engaged." }),
                MAX_TOOL_JSON_BYTES,
            ),
            status: "blocked".into(),
            matched_findings: vec![],
            sigma_card: None,
        };
        record_tool_audit(storage, params, tool_name, args, &out.status, &out.summary).await;
        return out;
    }
    if let Err(reason) = check_tool_allowed(tool_name, params, effective_cfg) {
        let clean = redact_secrets(&reason);
        let out = ToolExecutionOutput {
            summary: clean.clone(),
            result_json: wrap_untrusted_tool_json(
                tool_name,
                json!({ "error": clean }),
                MAX_TOOL_JSON_BYTES,
            ),
            status: "blocked".into(),
            matched_findings: vec![],
            sigma_card: None,
        };
        record_tool_audit(storage, params, tool_name, args, &out.status, &out.summary).await;
        return out;
    }

    let raw_out = match tool_name {
        "unified_research_target"
        | "local_search_alerts_history"
        | "local_search_soc_knowledge"
        | "local_lookup_ioc_sightings" => {
            handlers_local::execute_local_or_unified_tool(storage, params, tool_name, args).await
        }
        _ => handlers_external::execute_external_tool(params, tool_name, args).await,
    };

    let final_out = ToolExecutionOutput {
        summary: redact_secrets(&raw_out.summary),
        result_json: wrap_untrusted_tool_json(tool_name, raw_out.result_json, MAX_TOOL_JSON_BYTES),
        status: raw_out.status,
        matched_findings: raw_out
            .matched_findings
            .into_iter()
            .map(|f| redact_secrets(&f))
            .collect(),
        sigma_card: raw_out.sigma_card,
    };
    record_tool_audit(
        storage,
        params,
        tool_name,
        args,
        &final_out.status,
        &final_out.summary,
    )
    .await;
    final_out
}
