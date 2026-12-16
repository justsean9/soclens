//! Tauri v2 IPC commands for multi-instance Grafana (OSS, Enterprise, Cloud),
//! Loki LogQL, PromQL, dashboard inspection, and trusted deep-link construction.

pub use crate::commands::grafana_ops::{
    dispatch_grafana_writeback, dispatch_grafana_writeback_with_transport,
};
pub use crate::commands::grafana_store::{
    list_grafana_instances_inner, save_grafana_instances_inner,
};

use crate::commands::connectors::connector_not_disabled;
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use soclens_connectors::grafana::{
    build_grafana_dashboard_url, build_grafana_explore_url, resolve_grafana_instances,
    GrafanaClient, GrafanaConfig, GrafanaDashboardDetail, GrafanaDashboardSummary,
    LokiQueryRequest, LokiQueryResult, PromQueryRequest, PromQueryResult,
};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::redact_url_userinfo;
use soclens_core::{BootstrapState, ConnectorSettings};
use soclens_storage::audit_repo;
use std::collections::HashMap;
use tauri::State;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrafanaInstanceSummary {
    pub id: String,
    pub name: String,
    pub base_url: String,
    pub auth_mode: String,
    pub username: String,
    pub org_id: String,
    pub default_loki_uid: String,
    pub default_prom_uid: String,
    pub loki_direct_url: String,
    pub enabled: bool,
    pub has_token: bool,
    pub has_password: bool,
    pub secret_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrafanaInstanceInput {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub auth_mode: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub org_id: String,
    #[serde(default)]
    pub default_loki_uid: String,
    #[serde(default)]
    pub default_prom_uid: String,
    #[serde(default)]
    pub loki_direct_url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GrafanaInstanceSecretInput {
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub clear_token: bool,
    #[serde(default)]
    pub clear_password: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrafanaInstanceTestResult {
    pub instance_id: String,
    pub name: String,
    pub base_url: String,
    pub ok: bool,
    pub detail: String,
    pub error: Option<String>,
    pub loki_datasources: usize,
    pub prom_datasources: usize,
    pub total_datasources: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrafanaConnectionTestReport {
    pub ok: bool,
    pub results: Vec<GrafanaInstanceTestResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrafanaDatasourceOption {
    pub uid: String,
    pub name: String,
    pub ds_type: String,
    pub is_default: bool,
}

fn default_true() -> bool {
    true
}

pub(crate) fn resolve_target_grafana_config(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    instance_id: Option<&str>,
) -> Result<GrafanaConfig, String> {
    if !connector_not_disabled(settings, "grafana_enabled") {
        return Err("Grafana connector is disabled in settings.".into());
    }
    let instances = resolve_grafana_instances(settings, secrets);
    if let Some(wanted) = instance_id.map(str::trim).filter(|s| !s.is_empty()) {
        return instances
            .into_iter()
            .find(|g| g.instance_id.eq_ignore_ascii_case(wanted))
            .ok_or_else(|| {
                format!(
                    "Grafana instance '{}' is not configured or disabled.",
                    redact_secrets(wanted)
                )
            });
    }
    instances
        .into_iter()
        .next()
        .ok_or_else(|| "No enabled Grafana instance is configured.".into())
}

#[tauri::command]
pub async fn list_grafana_instances(
    state: State<'_, AppState>,
) -> Result<Vec<GrafanaInstanceSummary>, crate::ipc_error::IpcError> {
    list_grafana_instances_inner(&state).map_err(crate::ipc_error::IpcError::from)
}

#[tauri::command]
pub async fn list_grafana_datasources(
    state: State<'_, AppState>,
    instance_id: Option<String>,
    refresh: Option<bool>,
) -> Result<Vec<GrafanaDatasourceOption>, crate::ipc_error::IpcError> {
    let _ = refresh;
    crate::commands::auth::require_unlocked(&state)?;
    let _actor =
        crate::commands::rbac::authorize_analyst_or_admin(&state, "list_grafana_datasources")
            .await?;
    let snap = state.snapshot()?;
    let cfg = resolve_target_grafana_config(
        &snap.settings,
        &snap.effective_secrets,
        instance_id.as_deref(),
    )?;
    let client = GrafanaClient::new(cfg);
    let list = client
        .list_datasources()
        .await
        .map_err(|e| crate::ipc_error::IpcError::upstream(redact_secrets(&e.to_string())))?;
    Ok(list
        .into_iter()
        .filter(|d| !d.uid.trim().is_empty())
        .map(|d| GrafanaDatasourceOption {
            uid: d.uid,
            name: redact_secrets(&d.name),
            ds_type: d.ds_type,
            is_default: d.is_default,
        })
        .collect())
}

#[tauri::command]
pub async fn save_grafana_instances(
    state: State<'_, AppState>,
    profile: String,
    instances: Vec<GrafanaInstanceInput>,
    instance_secrets: Option<HashMap<String, GrafanaInstanceSecretInput>>,
) -> Result<BootstrapState, crate::ipc_error::IpcError> {
    save_grafana_instances_inner(&state, profile, instances, instance_secrets, true)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn test_grafana_connection_with_transport(
    state: &AppState,
    instance_id: Option<String>,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> Result<GrafanaConnectionTestReport, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let snap = state.snapshot()?;
    if !connector_not_disabled(&snap.settings, "grafana_enabled") {
        return Err("Grafana integration is disabled by admin policy.".into());
    }
    let all = resolve_grafana_instances(&snap.settings, &snap.effective_secrets);
    let targets: Vec<GrafanaConfig> = if let Some(wanted) = instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let found: Vec<_> = all
            .into_iter()
            .filter(|g| g.instance_id.eq_ignore_ascii_case(wanted))
            .collect();
        if found.is_empty() {
            return Err(format!(
                "Grafana instance '{}' is not configured or disabled.",
                redact_secrets(wanted)
            ));
        }
        found
    } else {
        all
    };

    let mut results = Vec::with_capacity(targets.len());
    for cfg in targets {
        let iid = cfg.instance_id.clone();
        let name = cfg.name.clone();
        let safe_url = redact_secrets(&redact_url_userinfo(&cfg.base_url));
        let client = GrafanaClient::new(cfg);
        let conn_res = match tx_opt {
            Some(tx) => client.check_connection_with_transport(tx).await,
            None => client.check_connection().await,
        };
        let item = match conn_res {
            Ok(detail) => {
                let ds_list = match tx_opt {
                    Some(tx) => client
                        .list_datasources_with_transport(tx)
                        .await
                        .unwrap_or_default(),
                    None => client.list_datasources().await.unwrap_or_default(),
                };
                let loki_datasources = ds_list
                    .iter()
                    .filter(|d| d.ds_type.to_ascii_lowercase().contains("loki"))
                    .count();
                let prom_datasources = ds_list
                    .iter()
                    .filter(|d| {
                        let t = d.ds_type.to_ascii_lowercase();
                        t.contains("prometheus") || t.contains("mimir")
                    })
                    .count();
                GrafanaInstanceTestResult {
                    instance_id: iid,
                    name,
                    base_url: safe_url,
                    ok: true,
                    detail: redact_secrets(&detail),
                    error: None,
                    loki_datasources,
                    prom_datasources,
                    total_datasources: ds_list.len(),
                }
            }
            Err(err) => {
                let msg = redact_secrets(&err.to_string());
                GrafanaInstanceTestResult {
                    instance_id: iid,
                    name,
                    base_url: safe_url,
                    ok: false,
                    detail: msg.clone(),
                    error: Some(msg),
                    loki_datasources: 0,
                    prom_datasources: 0,
                    total_datasources: 0,
                }
            }
        };
        results.push(item);
    }

    let ok = !results.is_empty() && results.iter().all(|r| r.ok);
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "grafana_connection_tested",
            instance_id.as_deref().unwrap_or("all"),
            if ok { "ok" } else { "error" },
            &format!(
                "Tested {} Grafana instance(s); {} healthy",
                results.len(),
                results.iter().filter(|r| r.ok).count()
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    Ok(GrafanaConnectionTestReport { ok, results })
}

#[tauri::command]
pub async fn test_grafana_connection(
    state: State<'_, AppState>,
    instance_id: Option<String>,
) -> Result<GrafanaConnectionTestReport, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    test_grafana_connection_with_transport(&state, instance_id, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn query_grafana_loki_with_transport(
    state: &AppState,
    instance_id: Option<String>,
    query: String,
    datasource_uid: Option<String>,
    lookback_minutes: Option<u64>,
    limit: Option<usize>,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> Result<LokiQueryResult, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let snap = state.snapshot()?;
    let cfg = resolve_target_grafana_config(
        &snap.settings,
        &snap.effective_secrets,
        instance_id.as_deref(),
    )?;
    let target = cfg.instance_id.clone();
    let req = LokiQueryRequest {
        query: query.clone(),
        datasource_uid,
        lookback_minutes,
        limit,
        ..LokiQueryRequest::default()
    };
    let client = GrafanaClient::new(cfg);
    let res = match tx_opt {
        Some(tx) => client.query_loki_with_transport(&req, tx).await,
        None => client.query_loki(&req).await,
    }
    .map_err(|e| redact_secrets(&e.to_string()));
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "grafana_loki_query",
            &target,
            if res.is_ok() { "ok" } else { "error" },
            &format!(
                "Executed read-only LogQL query: {}",
                query.chars().take(180).collect::<String>()
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    res
}

#[tauri::command]
pub async fn query_grafana_loki(
    state: State<'_, AppState>,
    instance_id: Option<String>,
    query: String,
    datasource_uid: Option<String>,
    lookback_minutes: Option<u64>,
    limit: Option<usize>,
) -> Result<LokiQueryResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    query_grafana_loki_with_transport(
        &state,
        instance_id,
        query,
        datasource_uid,
        lookback_minutes,
        limit,
        None,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}

#[allow(clippy::too_many_arguments)]
pub async fn query_grafana_promql_with_transport(
    state: &AppState,
    instance_id: Option<String>,
    query: String,
    datasource_uid: Option<String>,
    range_query: Option<bool>,
    lookback_minutes: Option<u64>,
    step_secs: Option<u64>,
    baseline_offset_secs: Option<u64>,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> Result<PromQueryResult, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let snap = state.snapshot()?;
    let cfg = resolve_target_grafana_config(
        &snap.settings,
        &snap.effective_secrets,
        instance_id.as_deref(),
    )?;
    let target = cfg.instance_id.clone();
    let req = PromQueryRequest {
        query: query.clone(),
        datasource_uid,
        range_query: range_query.unwrap_or(false),
        lookback_minutes,
        step_secs,
        baseline_offset_secs,
        ..PromQueryRequest::default()
    };
    let client = GrafanaClient::new(cfg);
    let res = match tx_opt {
        Some(tx) => client.query_promql_with_transport(&req, tx).await,
        None => client.query_promql(&req).await,
    }
    .map_err(|e| redact_secrets(&e.to_string()));
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "grafana_promql_query",
            &target,
            if res.is_ok() { "ok" } else { "error" },
            &format!(
                "Executed read-only PromQL query: {}",
                query.chars().take(180).collect::<String>()
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    res
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn query_grafana_promql(
    state: State<'_, AppState>,
    instance_id: Option<String>,
    query: String,
    datasource_uid: Option<String>,
    range_query: Option<bool>,
    lookback_minutes: Option<u64>,
    step_secs: Option<u64>,
    baseline_offset_secs: Option<u64>,
) -> Result<PromQueryResult, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    query_grafana_promql_with_transport(
        &state,
        instance_id,
        query,
        datasource_uid,
        range_query,
        lookback_minutes,
        step_secs,
        baseline_offset_secs,
        None,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}

pub async fn search_grafana_dashboards_with_transport(
    state: &AppState,
    instance_id: Option<String>,
    query: Option<String>,
    tag: Option<String>,
    limit: Option<usize>,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> Result<Vec<GrafanaDashboardSummary>, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let snap = state.snapshot()?;
    let cfg = resolve_target_grafana_config(
        &snap.settings,
        &snap.effective_secrets,
        instance_id.as_deref(),
    )?;
    let target = cfg.instance_id.clone();
    let client = GrafanaClient::new(cfg);
    let res = match tx_opt {
        Some(tx) => {
            client
                .search_dashboards_with_transport(
                    query.as_deref(),
                    tag.as_deref(),
                    None,
                    limit.unwrap_or(25),
                    tx,
                )
                .await
        }
        None => {
            client
                .search_dashboards(query.as_deref(), tag.as_deref(), None, limit.unwrap_or(25))
                .await
        }
    }
    .map_err(|e| redact_secrets(&e.to_string()));
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "grafana_search_dashboards",
            &target,
            if res.is_ok() { "ok" } else { "error" },
            "Searched Grafana dashboards (read-only)",
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    res
}

#[tauri::command]
pub async fn search_grafana_dashboards(
    state: State<'_, AppState>,
    instance_id: Option<String>,
    query: Option<String>,
    tag: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<GrafanaDashboardSummary>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    search_grafana_dashboards_with_transport(&state, instance_id, query, tag, limit, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

pub async fn get_grafana_dashboard_with_transport(
    state: &AppState,
    instance_id: Option<String>,
    uid: String,
    tx_opt: Option<&dyn HttpJsonTransport>,
) -> Result<GrafanaDashboardDetail, String> {
    let actor = resolve_verified_identity(state)?.analyst_id;
    let snap = state.snapshot()?;
    let cfg = resolve_target_grafana_config(
        &snap.settings,
        &snap.effective_secrets,
        instance_id.as_deref(),
    )?;
    let target = cfg.instance_id.clone();
    let client = GrafanaClient::new(cfg);
    let res = match tx_opt {
        Some(tx) => client.get_dashboard_with_transport(&uid, tx).await,
        None => client.get_dashboard(&uid).await,
    }
    .map_err(|e| redact_secrets(&e.to_string()));
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "grafana_get_dashboard",
            &target,
            if res.is_ok() { "ok" } else { "error" },
            &format!("Fetched Grafana dashboard UID '{}'", uid.trim()),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    res
}

#[tauri::command]
pub async fn get_grafana_dashboard(
    state: State<'_, AppState>,
    instance_id: Option<String>,
    uid: String,
) -> Result<GrafanaDashboardDetail, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    get_grafana_dashboard_with_transport(&state, instance_id, uid, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

#[allow(clippy::too_many_arguments)]
pub fn build_grafana_deep_link_inner(
    state: &AppState,
    instance_id: Option<String>,
    kind: String,
    target_uid: Option<String>,
    expr: Option<String>,
    from_ms: Option<i64>,
    to_ms: Option<i64>,
    vars: Option<HashMap<String, String>>,
) -> Result<String, String> {
    let snap = state.snapshot()?;
    let cfg = resolve_target_grafana_config(
        &snap.settings,
        &snap.effective_secrets,
        instance_id.as_deref(),
    )?;
    let base = cfg
        .normalized_base_url()
        .map_err(|e| redact_secrets(&e.to_string()))?;
    let org_id = cfg.org_id_opt();
    match kind.trim().to_ascii_lowercase().as_str() {
        "dashboard" => {
            let uid = target_uid.as_deref().unwrap_or("").trim();
            let mut var_pairs: Vec<(String, String)> =
                vars.unwrap_or_default().into_iter().collect();
            var_pairs.sort_by(|a, b| a.0.cmp(&b.0));
            build_grafana_dashboard_url(&base, uid, org_id, from_ms, to_ms, &var_pairs)
                .map_err(|e| redact_secrets(&e.to_string()))
        }
        "explore" => {
            let ds_uid = target_uid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    (!cfg.default_loki_uid.trim().is_empty()).then_some(cfg.default_loki_uid.trim())
                })
                .or_else(|| {
                    (!cfg.default_prom_uid.trim().is_empty()).then_some(cfg.default_prom_uid.trim())
                })
                .unwrap_or("");
            let query_expr = expr.as_deref().unwrap_or("").trim();
            build_grafana_explore_url(&base, ds_uid, query_expr, org_id, from_ms, to_ms)
                .map_err(|e| redact_secrets(&e.to_string()))
        }
        other => Err(format!(
            "Unsupported Grafana deep-link kind '{}'; expected 'dashboard' or 'explore'.",
            redact_secrets(other)
        )),
    }
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn build_grafana_deep_link(
    state: State<'_, AppState>,
    instance_id: Option<String>,
    kind: String,
    target_uid: Option<String>,
    expr: Option<String>,
    from_ms: Option<i64>,
    to_ms: Option<i64>,
    vars: Option<HashMap<String, String>>,
) -> Result<String, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state)?;
    build_grafana_deep_link_inner(
        &state,
        instance_id,
        kind,
        target_uid,
        expr,
        from_ms,
        to_ms,
        vars,
    )
    .map_err(crate::ipc_error::IpcError::from)
}
