use super::declarations_integrations::{integration_tool_declarations, rf_tool_capability_id};
use crate::orchestrator::{check_tool_allowed, ChatTurnParams};
use serde_json::{json, Value};
use soclens_connectors::recorded_future::{RfCapabilitiesReport, RfCapabilityStatus};
use soclens_core::ChatToolConfig;

pub(super) fn sp(desc: &str) -> Value {
    json!({ "type": "STRING", "description": desc })
}

pub(super) fn ip(desc: &str) -> Value {
    json!({ "type": "INTEGER", "description": desc })
}

pub(super) fn bp(desc: &str) -> Value {
    json!({ "type": "BOOLEAN", "description": desc })
}

pub(super) fn d(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    json!({
        "name": name,
        "description": description,
        "parameters": { "type": "OBJECT", "properties": properties, "required": required }
    })
}

/// Returns `false` if `tool_name` maps to a probed Recorded Future entitlement whose
/// status is `401`/`403`/blocked/separate-auth. Non-RF tools always return `true`.
pub fn is_rf_tool_permitted_by_capabilities(
    tool_name: &str,
    rf_caps: &RfCapabilitiesReport,
) -> bool {
    let Some(cap_id) = rf_tool_capability_id(tool_name) else {
        return true;
    };
    let entry = rf_caps
        .capabilities
        .iter()
        .chain(rf_caps.separate_auth_modules.iter())
        .find(|e| e.id.eq_ignore_ascii_case(cap_id));
    let Some(entry) = entry else {
        return true;
    };
    !matches!(
        entry.status,
        RfCapabilityStatus::Unauthorized
            | RfCapabilityStatus::MissingApiPrivileges
            | RfCapabilityStatus::MissingDataPermissions
            | RfCapabilityStatus::Blocked
            | RfCapabilityStatus::SeparateAuthRequired
    )
}

/// Build Gemini-compatible `functionDeclarations`, dynamically omitting Recorded Future
/// AI tools whose probed entitlement status is `401`/`403`, blocked, or separate-auth.
pub fn build_native_tool_declarations_with_rf_capabilities(
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
    rf_caps: Option<&RfCapabilitiesReport>,
) -> Vec<Value> {
    let mut decls = build_native_tool_declarations(params, effective_cfg);
    if let Some(report) = rf_caps {
        decls.retain(|decl| {
            decl.get("name")
                .and_then(Value::as_str)
                .is_none_or(|name| is_rf_tool_permitted_by_capabilities(name, report))
        });
    }
    decls
}

/// Build Gemini-compatible `functionDeclarations` for all enabled, allowlisted read-only tools.
pub fn build_native_tool_declarations(
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
) -> Vec<Value> {
    if !params.enable_tools || !effective_cfg.tools_enabled || params.policy.kill_switch_engaged {
        return Vec::new();
    }
    let lim = || json!({ "limit": ip("Max rows (default 15, max 50)") });
    let qlim =
        || json!({ "query": sp("Search filter"), "limit": ip("Max rows (default 15, max 50)") });
    let ind = || json!({ "indicator": sp("IP, domain, URL, file hash, or CVE") });

    let mut candidates = vec![
        // Local DB & Watchlists/OSINT & Sigma (9)
        d(
            "local_lookup_ioc_sightings",
            "Search local queue alerts for IOC sightings.",
            ind(),
            &["indicator"],
        ),
        d(
            "local_search_alerts_history",
            "Search alerts in the local/shared SOCLens queue.",
            json!({ "query": sp("Keyword, IP, host, or user filter") }),
            &[],
        ),
        d(
            "local_search_soc_knowledge",
            "Search tenant-isolated SOC knowledge entries.",
            json!({ "query": sp("Keyword or indicator") }),
            &["query"],
        ),
        d(
            "local_lookup_entity_graph",
            "Look up tenant-isolated SOC entities (hosts, IPs, users, processes, tickets, MITRE TTPs) and their relationships.",
            json!({
                "query": sp("Entity name, alias, IP, host, user, process, or ticket"),
                "kind": sp("Optional entity kind filter (host, ip, user, service_account, process, change_ticket, mitre_technique, etc.)")
            }),
            &["query"],
        ),
        d(
            "local_lookup_static_context",
            "Look up curated tenant-isolated Static Reference Context (Splunk ES assets & identities, authorized tools, network zones, escalation contacts, runbooks).",
            json!({
                "query": sp("Hostname, IP, username, tool name, or keyword"),
                "kind": sp("Optional kind filter (asset_identity, authorized_tool, network_zone, escalation_contact, environment_runbook)")
            }),
            &[],
        ),
        d(
            "osint_enrich_target",
            "Enrich an indicator across 16 passive OSINT feeds and Recorded Future.",
            ind(),
            &["indicator"],
        ),
        d(
            "osint_lookup_ioc",
            "Look up an IP, domain, URL, hash, or CVE across 16 passive OSINT feeds.",
            ind(),
            &["indicator"],
        ),
        d(
            "rf_get_watchlist_entities",
            "List monitored entities inside a Recorded Future watchlist.",
            qlim(),
            &[],
        ),
        d(
            "rf_get_watchlists",
            "List Recorded Future watchlists and monitored alert rules.",
            lim(),
            &[],
        ),
        d(
            "unified_research_target",
            "Correlate an indicator across local queue, SOC knowledge, 16 OSINT feeds, and RF.",
            ind(),
            &["indicator"],
        ),
        d(
            "sigma_convert_rule",
            "Compile Sigma YAML to Splunk SPL, CIM tstats, savedsearches.conf, and S1QL.",
            json!({ "yaml": sp("Sigma YAML rule text") }),
            &["yaml"],
        ),
        // Splunk & Splunk ES (11)
        d(
            "spl_readonly_guard",
            "Validate and normalize a Splunk SPL query against read-only safety rules.",
            json!({ "spl": sp("SPL query") }),
            &["spl"],
        ),
        d(
            "splunk_list_indexes",
            "List available Splunk indexes and event counts.",
            json!({}),
            &[],
        ),
        d(
            "splunk_list_saved_searches",
            "List Splunk scheduled/saved searches (read-only).",
            lim(),
            &[],
        ),
        d(
            "splunk_search",
            "Run a validated read-only Splunk SPL search query.",
            json!({ "spl": sp("Read-only SPL query"), "earliest": sp("Earliest modifier e.g. -24h") }),
            &["spl"],
        ),
        d(
            "splunk_es_get_finding",
            "Fetch Splunk ES notable finding details and notes.",
            json!({ "event_id": sp("Splunk ES notable event_id") }),
            &["event_id"],
        ),
        d(
            "splunk_es_list_investigations",
            "List Splunk ES Mission Control investigations.",
            lim(),
            &[],
        ),
        d(
            "splunk_es_list_notables",
            "List recent Splunk ES notable events.",
            lim(),
            &[],
        ),
        d(
            "splunk_es_list_risk_events",
            "Query Splunk ES Risk-Based Alerting (RBA) risk events.",
            qlim(),
            &[],
        ),
        d(
            "splunk_es_lookup_asset",
            "Look up an asset in Splunk ES asset inventory.",
            qlim(),
            &["query"],
        ),
        d(
            "splunk_es_lookup_identity",
            "Look up a user identity in Splunk ES identity table.",
            qlim(),
            &["query"],
        ),
        d(
            "splunk_es_query_threat_intel",
            "Query Splunk ES threat intelligence collections.",
            qlim(),
            &["query"],
        ),
        // Recorded Future (8)
        d(
            "rf_get_alert",
            "Fetch Recorded Future alert details and review notes.",
            json!({ "alert_id": sp("RF alert ID") }),
            &["alert_id"],
        ),
        d(
            "rf_get_playbook_alert",
            "Fetch Recorded Future playbook alert details and notes.",
            json!({ "alert_id": sp("RF playbook alert ID") }),
            &["alert_id"],
        ),
        d(
            "rf_links_search",
            "Inspect entity relationship links in Recorded Future.",
            ind(),
            &["indicator"],
        ),
        d(
            "rf_lookup_ioc_or_cve",
            "Query Recorded Future risk score and evidence for an IOC or CVE.",
            json!({ "indicator": sp("IOC or CVE"), "entity_type": sp("Optional: ip, domain, hash, url, vulnerability") }),
            &["indicator"],
        ),
        d(
            "rf_search_alerts",
            "Fetch recent Recorded Future alerts.",
            lim(),
            &[],
        ),
        d(
            "rf_search_analyst_notes",
            "Search Recorded Future analyst notes and alert intelligence.",
            qlim(),
            &[],
        ),
        d(
            "rf_search_playbook_alerts",
            "Fetch recent Recorded Future playbook alerts.",
            lim(),
            &[],
        ),
        d(
            "rf_soar_enrich",
            "Run Recorded Future SOAR risk enrichment on an indicator.",
            ind(),
            &["indicator"],
        ),
        // SentinelOne (7)
        d(
            "s1_dv_query",
            "Run a read-only SentinelOne Deep Visibility S1QL query.",
            json!({
                "query": sp("Read-only S1QL query"),
                "from_date": sp("Optional RFC 3339 start timestamp (default 24h before to_date, max 30-day span)"),
                "to_date": sp("Optional RFC 3339 end timestamp (default now)"),
                "limit": ip("Max rows (default 50, max 100)")
            }),
            &["query"],
        ),
        d(
            "s1_get_agent",
            "Fetch SentinelOne endpoint agent metadata.",
            json!({ "agent_id": sp("Agent ID or hostname") }),
            &["agent_id"],
        ),
        d(
            "s1_get_threat_timeline",
            "Fetch SentinelOne threat timeline, detection metadata, activities, and notes.",
            json!({
                "threat_id": sp("Optional SentinelOne threat ID to scope timeline and notes"),
                "limit": ip("Max rows (default 15, max 50)")
            }),
            &[],
        ),
        d(
            "s1_list_activities",
            "Query SentinelOne threat notes and audit activities.",
            json!({ "threat_id": sp("Optional threat ID"), "limit": ip("Max rows") }),
            &[],
        ),
        d(
            "s1_list_agents",
            "Search SentinelOne sites/agents inventory.",
            qlim(),
            &[],
        ),
        d(
            "s1_list_cloud_alerts",
            "List SentinelOne Cloud Detection & Response alerts.",
            lim(),
            &[],
        ),
        d(
            "s1_list_threats",
            "List tenant-scoped SentinelOne endpoint threats.",
            lim(),
            &[],
        ),
    ];
    candidates.extend(integration_tool_declarations());

    let mut out: Vec<Value> = candidates
        .into_iter()
        .filter(|decl| {
            decl.get("name")
                .and_then(|v| v.as_str())
                .map(|name| {
                    crate::orchestrator::is_tool_enabled_by_registry_and_integrations(
                        name,
                        &params.settings,
                        Some(&params.secrets),
                    )
                    .is_ok()
                        && check_tool_allowed(name, params, effective_cfg).is_ok()
                })
                .unwrap_or(false)
        })
        .collect();
    for decl in &mut out {
        let Some(name) = decl.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let is_multi = soclens_core::tools::tool_integration(name)
            .is_some_and(soclens_core::multi_instance::is_multi_instance_integration);
        if !is_multi {
            continue;
        }
        if let Some(props) = decl
            .get_mut("parameters")
            .and_then(|p| p.get_mut("properties"))
            .and_then(|p| p.as_object_mut())
        {
            props.entry("instance_id".to_string()).or_insert_with(|| {
                sp("Optional integration instance ID slug (defaults to primary or active alert instance)")
            });
        }
    }
    out.sort_by(|a, b| {
        let na = a.get("name").and_then(Value::as_str).unwrap_or("");
        let nb = b.get("name").and_then(Value::as_str).unwrap_or("");
        na.cmp(nb)
    });
    out
}

const MAX_SCHEMA_DEPTH: usize = 32;

fn lowercase_schema_types(value: &Value, depth: usize) -> Value {
    if depth >= MAX_SCHEMA_DEPTH {
        return value.clone();
    }
    match value {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if k == "type" {
                    if let Value::String(s) = v {
                        out.insert(k.clone(), Value::String(s.to_ascii_lowercase()));
                        continue;
                    }
                }
                out.insert(k.clone(), lowercase_schema_types(v, depth + 1));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| lowercase_schema_types(v, depth + 1))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Convert canonical read-only SOCLens tool declarations into standard OpenAI Chat Completions
/// `tools` definitions (`{"type": "function", "function": {...}}`) with lowercase JSON Schema types.
pub fn convert_declarations_to_openai_tools(decls: &[Value]) -> Vec<Value> {
    decls
        .iter()
        .filter_map(|decl| {
            let fn_src = if decl.get("type").and_then(Value::as_str) == Some("function") {
                decl.get("function")?
            } else {
                decl
            };
            let name = fn_src
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            let description = fn_src
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let parameters = fn_src
                .get("parameters")
                .map(|p| lowercase_schema_types(p, 0))
                .unwrap_or_else(|| json!({ "type": "object", "properties": {}, "required": [] }));
            Some(json!({
                "type": "function",
                "function": {
                    "name": name,
                    "description": description,
                    "parameters": parameters,
                }
            }))
        })
        .collect()
}

/// Scope tool declarations for compact local models (`< 65K` context) to `<= max_tools`
/// while preserving core local/knowledge/IOC/Sigma tools and prompt-matched domain tools.
pub fn scope_compact_model_tools(
    mut decls: Vec<Value>,
    prompt: &str,
    max_tools: usize,
) -> Vec<Value> {
    if decls.len() <= max_tools {
        return decls;
    }
    let low = prompt.to_ascii_lowercase();
    let want_splunk = low.contains("splunk") || low.contains("spl") || low.contains("siem");
    let want_s1 = low.contains("s1") || low.contains("sentinel") || low.contains("endpoint");
    let want_cloud = low.contains("okta")
        || low.contains("entra")
        || low.contains("m365")
        || low.contains("cloud")
        || low.contains("wiz");
    let want_email = low.contains("email") || low.contains("phish");
    let want_ticket =
        low.contains("servicenow") || low.contains("salesforce") || low.contains("ticket");
    let want_grafana = low.contains("grafana") || low.contains("loki") || low.contains("promql");

    decls.retain(|decl| {
        let name = decl
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        name.starts_with("local_")
            || name.starts_with("osint_")
            || name.starts_with("unified_")
            || name == "sigma_convert_rule"
            || name == "spl_readonly_guard"
            || (want_splunk && name.starts_with("splunk_"))
            || (want_s1 && (name.starts_with("s1_") || name.starts_with("sentinelone_")))
            || (want_cloud
                && (name.starts_with("okta_")
                    || name.starts_with("entra_")
                    || name.starts_with("m365_")
                    || name.starts_with("wiz_")
                    || name.starts_with("defender_")))
            || (want_email && name.contains("email"))
            || (want_ticket && (name.starts_with("servicenow_") || name.starts_with("salesforce_")))
            || (want_grafana && (name.starts_with("grafana_") || name.starts_with("loki_")))
    });
    decls.sort_by(|a, b| {
        let na = a.get("name").and_then(Value::as_str).unwrap_or("");
        let nb = b.get("name").and_then(Value::as_str).unwrap_or("");
        na.cmp(nb)
    });
    decls.truncate(max_tools);
    decls
}
