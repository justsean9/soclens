mod declarations;
mod declarations_integrations;
mod handlers_comm7;
mod handlers_core_extra;
mod handlers_external;
mod handlers_free10;
mod handlers_grafana;
mod handlers_local;
mod handlers_rf_cti;
mod handlers_s1;
mod handlers_s1_threats;
mod handlers_salesforce;
mod handlers_trio;
mod helpers;
mod instance_routing;
mod tenant_filter;

pub use declarations::{
    build_native_tool_declarations, build_native_tool_declarations_with_rf_capabilities,
    convert_declarations_to_openai_tools, is_rf_tool_permitted_by_capabilities,
    scope_compact_model_tools,
};
pub use handlers_external::filter_threats_for_tenant;
pub use tenant_filter::{
    check_grafana_alert_rule_tenant, check_iris_case_tenant, check_snow_contact_tenant,
    check_snow_incident_tenant, filter_crowdstrike_alerts_for_scope,
    filter_crowdstrike_alerts_for_tenant, filter_defender_incidents_for_scope,
    filter_defender_incidents_for_tenant, filter_grafana_alerts_for_scope,
    filter_grafana_alerts_for_tenant, filter_grafana_annotations_for_scope,
    filter_grafana_annotations_for_tenant, filter_iris_cases_for_scope,
    filter_iris_cases_for_tenant, filter_rf_alerts_for_scope, filter_rf_alerts_for_tenant,
    filter_snow_contacts_for_scope, filter_snow_contacts_for_tenant,
    filter_snow_incidents_for_scope, filter_snow_incidents_for_tenant, filter_wiz_issues_for_scope,
    filter_wiz_issues_for_tenant, guard_grafana_alert_rule, guard_grafana_alert_rule_for_scope,
    guard_snow_incident_detail, guard_snow_incident_detail_for_scope, tenant_matches_tool_scope,
    ToolTenantScope,
};

use crate::orchestrator::{check_tool_allowed, ChatTurnParams, KillSwitchController};
use crate::prompt_safety::wrap_untrusted_tool_json;
use chrono::Utc;
use serde_json::{json, Value};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;
use soclens_core::tools::{is_forbidden_mutating_method, is_known_readonly_tool};
use soclens_core::{ChatToolConfig, ForensicAuditLog, SigmaEmbedCard};
use soclens_storage::{admin_settings_repo, audit_repo, StorageEngine};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Default)]
struct ToolTestOverrides<'a> {
    grafana_tx: Option<&'a dyn HttpJsonTransport>,
    salesforce_tx: Option<&'a dyn HttpJsonTransport>,
    s1_tx: Option<&'a dyn HttpJsonTransport>,
    s1_site_map: Option<&'a HashMap<String, String>>,
    tenant_scope: Option<&'a ToolTenantScope>,
}

pub(crate) const MAX_TOOL_JSON_BYTES: usize = 12_288;
pub const RF_CAPABILITIES_CACHE_KEY: &str = "rf_capabilities_report_json";
const MAX_RF_CAPABILITIES_JSON_BYTES: usize = 64 * 1024;

pub(crate) fn load_rf_capabilities_from_settings(
    settings: &soclens_core::ConnectorSettings,
) -> Option<soclens_connectors::recorded_future::RfCapabilitiesReport> {
    let raw = settings
        .custom_fields
        .get(RF_CAPABILITIES_CACHE_KEY)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= MAX_RF_CAPABILITIES_JSON_BYTES)?;
    match serde_json::from_str(raw) {
        Ok(report) => Some(report),
        Err(_) => {
            eprintln!("[soclens-ai] Ignoring invalid cached {RF_CAPABILITIES_CACHE_KEY}");
            None
        }
    }
}

/// Load a cached `RfCapabilitiesReport` from `admin_settings_repo` if present,
/// falling back to `settings.custom_fields["rf_capabilities_report_json"]`.
pub async fn load_cached_rf_capabilities(
    pool: &soclens_storage::DbPool,
    settings: &soclens_core::ConnectorSettings,
) -> Option<soclens_connectors::recorded_future::RfCapabilitiesReport> {
    if let Ok(rows) = admin_settings_repo::load_effective_admin_rows(pool, None).await {
        if let Some(row) = rows
            .iter()
            .find(|r| r.key == RF_CAPABILITIES_CACHE_KEY && !r.value_text.trim().is_empty())
        {
            let trimmed = row.value_text.trim();
            if trimmed.len() <= MAX_RF_CAPABILITIES_JSON_BYTES {
                if let Ok(report) = serde_json::from_str(trimmed) {
                    return Some(report);
                }
            }
            eprintln!("[soclens-ai] Ignoring invalid admin-cached {RF_CAPABILITIES_CACHE_KEY}");
            return None;
        }
    }
    load_rf_capabilities_from_settings(settings)
}

#[derive(Debug, Clone, Default)]
pub struct ToolExecutionOutput {
    pub summary: String,
    pub result_json: Value,
    pub status: String,
    pub matched_findings: Vec<String>,
    pub sigma_card: Option<SigmaEmbedCard>,
    pub bisection_window: Option<String>,
}

impl ToolExecutionOutput {
    pub fn with_bisection_window(mut self, bisection_window: Option<String>) -> Self {
        self.bisection_window = bisection_window;
        self
    }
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
    if let Err(err) = audit_repo::append_audit_log(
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
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
}

pub async fn execute_native_tool(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutput {
    execute_native_tool_inner(
        storage,
        kill_switch,
        params,
        effective_cfg,
        tool_name,
        args,
        ToolTestOverrides::default(),
    )
    .await
}

/// Execute a native tool under an explicit `ToolTenantScope` (`UnscopedHunt` for Hunt /
/// standalone Swarms, `Scoped(tenant_id)` for Queue triage / alert-launched Swarms).
pub async fn execute_native_tool_with_scope(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
    scope: &ToolTenantScope,
    tool_name: &str,
    args: &Value,
) -> ToolExecutionOutput {
    execute_native_tool_inner(
        storage,
        kill_switch,
        params,
        effective_cfg,
        tool_name,
        args,
        ToolTestOverrides {
            tenant_scope: Some(scope),
            ..Default::default()
        },
    )
    .await
}

/// Execute a native tool with an injected pure-Rust `HttpJsonTransport` for
/// offline Grafana tests (zero network sockets).
pub async fn execute_grafana_tool_with_transport(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
    tool_name: &str,
    args: &Value,
    tx: &dyn HttpJsonTransport,
) -> ToolExecutionOutput {
    execute_native_tool_inner(
        storage,
        kill_switch,
        params,
        effective_cfg,
        tool_name,
        args,
        ToolTestOverrides {
            grafana_tx: Some(tx),
            ..Default::default()
        },
    )
    .await
}

/// Execute a native tool with an injected pure-Rust `HttpJsonTransport` for
/// offline Salesforce tests (zero network sockets).
pub async fn execute_native_tool_with_salesforce_transport(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
    tool_name: &str,
    args: &Value,
    tx: &dyn HttpJsonTransport,
) -> ToolExecutionOutput {
    execute_native_tool_inner(
        storage,
        kill_switch,
        params,
        effective_cfg,
        tool_name,
        args,
        ToolTestOverrides {
            salesforce_tx: Some(tx),
            ..Default::default()
        },
    )
    .await
}

/// Execute a native SentinelOne tool through the full `execute_native_tool_inner` pipeline
/// (kill switch, allowlist, untrusted-data framing, 12 KiB cap, audit logging) using an
/// injected pure-Rust `HttpJsonTransport` (zero network sockets).
pub async fn execute_s1_tool_with_transport(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
    tool_name: &str,
    args: &Value,
    tx: &dyn HttpJsonTransport,
) -> ToolExecutionOutput {
    execute_native_tool_inner(
        storage,
        kill_switch,
        params,
        effective_cfg,
        tool_name,
        args,
        ToolTestOverrides {
            s1_tx: Some(tx),
            ..Default::default()
        },
    )
    .await
}

#[cfg(test)]
pub(crate) async fn execute_s1_tool_with_transport_and_site_map(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
    tool_name: &str,
    args: &Value,
    s1_mock: (&dyn HttpJsonTransport, &HashMap<String, String>),
) -> ToolExecutionOutput {
    execute_native_tool_inner(
        storage,
        kill_switch,
        params,
        effective_cfg,
        tool_name,
        args,
        ToolTestOverrides {
            s1_tx: Some(s1_mock.0),
            s1_site_map: Some(s1_mock.1),
            ..Default::default()
        },
    )
    .await
}

async fn execute_native_tool_inner(
    storage: &StorageEngine,
    kill_switch: &KillSwitchController,
    params: &ChatTurnParams,
    effective_cfg: &ChatToolConfig,
    tool_name: &str,
    args: &Value,
    overrides: ToolTestOverrides<'_>,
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
            bisection_window: None,
        };
        record_tool_audit(storage, params, tool_name, args, &out.status, &out.summary).await;
        return out;
    }
    if is_forbidden_mutating_method(tool_name) {
        let clean = redact_secrets(&format!(
            "Mutating method `{tool_name}` is strictly forbidden for AI execution."
        ));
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
            bisection_window: None,
        };
        record_tool_audit(storage, params, tool_name, args, &out.status, &out.summary).await;
        return out;
    }
    if let Err(reason) = crate::orchestrator::is_tool_enabled_by_registry_and_integrations(
        tool_name,
        &params.settings,
        Some(&params.secrets),
    ) {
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
            bisection_window: None,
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
            bisection_window: None,
        };
        record_tool_audit(storage, params, tool_name, args, &out.status, &out.summary).await;
        return out;
    }
    if !is_known_readonly_tool(tool_name) {
        let clean = redact_secrets(&format!(
            "Tool `{tool_name}` is not in the read-only SOC tool allowlist."
        ));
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
            bisection_window: None,
        };
        record_tool_audit(storage, params, tool_name, args, &out.status, &out.summary).await;
        return out;
    }
    if let Some(rf_caps) = load_cached_rf_capabilities(&storage.pool, &params.settings).await {
        if !is_rf_tool_permitted_by_capabilities(tool_name, &rf_caps) {
            let clean = redact_secrets(&format!(
                "Recorded Future tool `{tool_name}` is blocked by cached entitlement probe."
            ));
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
                bisection_window: None,
            };
            record_tool_audit(storage, params, tool_name, args, &out.status, &out.summary).await;
            return out;
        }
    }

    let routed_params = match instance_routing::resolve_params_for_multi_instance_tool(
        storage, params, tool_name, args,
    )
    .await
    {
        Ok(p) => p,
        Err(err_out) => {
            let final_out = ToolExecutionOutput {
                summary: redact_secrets(&err_out.summary),
                result_json: wrap_untrusted_tool_json(
                    tool_name,
                    err_out.result_json,
                    MAX_TOOL_JSON_BYTES,
                ),
                status: err_out.status,
                matched_findings: vec![],
                sigma_card: None,
                bisection_window: None,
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
            return final_out;
        }
    };
    let params = routed_params.as_ref();

    let raw_out = match tool_name {
        "unified_research_target"
        | "local_search_alerts_history"
        | "local_search_soc_knowledge"
        | "local_lookup_entity_graph"
        | "local_lookup_static_context"
        | "local_lookup_splunk_catalog"
        | "local_lookup_ioc_sightings" => {
            handlers_local::execute_local_or_unified_tool_with_scope(
                storage,
                params,
                tool_name,
                args,
                overrides.tenant_scope,
            )
            .await
        }
        "rf_search_playbook_alerts"
        | "rf_get_threat_maps"
        | "rf_search_vulnerabilities"
        | "rf_search_detection_rules"
        | "rf_search_analyst_notes"
        | "rf_search_lists"
        | "rf_search_identity_credentials"
        | "rf_search_collective_insights" => {
            handlers_rf_cti::execute_rf_cti_tool_with_scope(
                params,
                tool_name,
                args,
                overrides.tenant_scope,
            )
            .await
        }
        "snow_search_incidents"
        | "snow_get_incident"
        | "snow_lookup_ci"
        | "snow_lookup_user"
        | "snow_lookup_contacts"
        | "snow_lookup_products"
        | "snow_list_catalog_items"
        | "snow_search_cases_ritms"
        | "xm_list_on_call"
        | "xm_list_incidents"
        | "xm_list_events"
        | "xm_search_groups"
        | "xm_search_people"
        | "slack_list_channels"
        | "slack_read_channel_history"
        | "slack_read_thread"
        | "slack_lookup_user" => handlers_trio::execute_trio_tool(params, tool_name, args).await,
        "wazuh_list_agents"
        | "wazuh_search_alerts"
        | "wazuh_search_vulns"
        | "elastic_search_alerts"
        | "opensearch_list_findings"
        | "misp_search_attributes"
        | "opencti_search_observables"
        | "iris_search_cases"
        | "jira_search_issues"
        | "github_list_security_alerts"
        | "okta_search_logs"
        | "okta_get_user"
        | "cloudflare_list_security_events" => {
            handlers_free10::execute_free10_tool(params, tool_name, args).await
        }
        "tenable_list_vulns"
        | "crowdstrike_search_alerts"
        | "crowdstrike_get_device"
        | "defender_list_incidents"
        | "sentinel_query_kql"
        | "cortex_list_incidents"
        | "wiz_search_issues"
        | "proofpoint_get_siem_events" => {
            handlers_comm7::execute_comm7_tool(params, tool_name, args).await
        }
        "grafana_list_alerts"
        | "grafana_get_alert_rule"
        | "grafana_list_annotations"
        | "grafana_list_datasources"
        | "grafana_search_dashboards"
        | "grafana_get_dashboard"
        | "grafana_loki_query"
        | "grafana_loki_labels"
        | "grafana_promql_query"
        | "grafana_promql_labels" => match overrides.grafana_tx {
            Some(tx) => {
                handlers_grafana::execute_grafana_tool_with_transport(params, tool_name, args, tx)
                    .await
            }
            None => handlers_grafana::execute_grafana_tool(params, tool_name, args).await,
        },
        "sf_search_cases"
        | "sf_get_case"
        | "sf_list_hydrated_users"
        | "sf_list_hydrated_accounts"
        | "sf_get_case_comments" => match overrides.salesforce_tx {
            Some(tx) => {
                handlers_salesforce::execute_salesforce_tool_with_transport(
                    storage, params, tool_name, args, tx,
                )
                .await
            }
            None => {
                handlers_salesforce::execute_salesforce_tool(storage, params, tool_name, args).await
            }
        },
        "s1_list_threats"
        | "s1_list_cloud_alerts"
        | "s1_get_agent"
        | "s1_dv_query"
        | "s1_list_agents"
        | "s1_list_activities"
        | "s1_get_threat_timeline" => {
            let db_map = match overrides.s1_site_map {
                Some(m) => m.clone(),
                None => admin_settings_repo::load_s1_site_tenant_map(&storage.pool).await,
            };
            handlers_s1::execute_s1_tool(params, tool_name, args, &db_map, overrides.s1_tx).await
        }
        "splunk_list_saved_searches"
        | "splunk_es_list_notables"
        | "splunk_es_get_finding"
        | "splunk_es_list_investigations"
        | "splunk_es_list_risk_events"
        | "splunk_es_lookup_asset"
        | "splunk_es_lookup_identity"
        | "splunk_es_query_threat_intel"
        | "rf_get_alert"
        | "rf_get_playbook_alert"
        | "rf_links_search"
        | "rf_soar_enrich"
        | "rf_get_watchlists"
        | "rf_get_watchlist_entities" => {
            handlers_core_extra::execute_core_extra_tool(params, tool_name, args).await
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
        bisection_window: raw_out.bisection_window.map(|w| redact_secrets(&w)),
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
