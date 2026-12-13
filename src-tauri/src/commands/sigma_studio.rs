//! RBAC-authorized Sigma Studio IPC commands: multi-dialect transpilation
//! (`sigma-studio`) and bounded read-only live validation against Splunk and Loki.

use crate::commands::connectors::resolve_connector_http_options;
use crate::commands::rbac::{authorize_analyst_or_admin, redacted_audit_log};
use crate::commands::sigma_studio_config::{
    audit_error, lk_tx, resolve_loki_target_config, resolve_splunk_target_config,
    snapshot_settings_and_secrets, sp_tx,
};
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use sigma_studio::{
    available_pipelines, parse_sigma_rule, transpile_rule, Dialect, LogqlParser, TranspileOptions,
};
use soclens_connectors::http_client::contains_forbidden_invisible_char;
use soclens_connectors::sigma_validation::{
    check_loki_health_with_transport, check_splunk_health_with_transport,
    validate_loki_live_with_transport, validate_splunk_live_with_transport, SigmaLiveTarget,
    SigmaLiveValidationRequest, SigmaLiveValidationResult, SigmaValidationTargetStatus,
};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;
use soclens_storage::audit_repo;
use tauri::State;

const MAX_PIPELINE_NAME_LEN: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaTranspileTargetResult {
    pub target: Dialect,
    pub query: Option<String>,
    pub warnings: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaTranspileResponse {
    pub rule_title: Option<String>,
    pub rule_id: Option<String>,
    pub results: Vec<SigmaTranspileTargetResult>,
}

pub fn available_sigma_pipelines() -> &'static [&'static str] {
    available_pipelines()
}

pub(crate) fn normalize_pipeline_name(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.len() > MAX_PIPELINE_NAME_LEN
        || trimmed.chars().any(char::is_control)
        || contains_forbidden_invisible_char(trimmed)
    {
        return Err("Invalid Sigma pipeline name.".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    let canonical = match lower.as_str() {
        "splunk_windows_sysmon" => "splunk_windows",
        "sentinel_kql" => "sentinel_windows",
        "sentinelone" => "sentinelone_dv",
        other if available_pipelines().contains(&other) => other,
        _ => {
            return Err(format!(
                "Unsupported Sigma pipeline '{lower}'. Available pipelines: {}",
                available_pipelines().join(", ")
            ));
        }
    };
    Ok(Some(canonical.to_string()))
}

pub async fn sigma_transpile_inner(
    state: &AppState,
    yaml: String,
    targets: Vec<Dialect>,
    pipeline: Option<String>,
) -> Result<SigmaTranspileResponse, String> {
    let actor = authorize_analyst_or_admin(state, "sigma_transpile").await?;
    if contains_forbidden_invisible_char(&yaml) {
        let msg = "Sigma YAML contains forbidden invisible or BiDi Unicode characters.";
        return Err(audit_error(state, &actor, "sigma_transpile", "sigma_studio", msg).await);
    }
    let clean_pipeline = match normalize_pipeline_name(pipeline.as_deref()) {
        Ok(p) => p,
        Err(msg) => {
            return Err(audit_error(state, &actor, "sigma_transpile", "sigma_studio", &msg).await);
        }
    };

    let logql_parser = if clean_pipeline.as_deref() == Some("loki_logfmt") {
        LogqlParser::Logfmt
    } else {
        LogqlParser::Json
    };
    let options = TranspileOptions {
        pipeline: clean_pipeline,
        logql_parser,
        ..Default::default()
    };

    let mut unique_targets = Vec::with_capacity(targets.len().min(4));
    for t in targets {
        if !unique_targets.contains(&t) {
            unique_targets.push(t);
        }
    }

    let parsed = match parse_sigma_rule(&yaml) {
        Ok(rule) => rule,
        Err(err) => {
            let e = err.to_string();
            let err_msg = audit_error(state, &actor, "sigma_transpile", "sigma_studio", &e).await;
            return Err(err_msg);
        }
    };

    let rule_title = Some(parsed.title.clone());
    let rule_id = parsed.id.clone();
    let results: Vec<SigmaTranspileTargetResult> = unique_targets
        .into_iter()
        .map(|target| match transpile_rule(&parsed, target, &options) {
            Ok(out) => SigmaTranspileTargetResult {
                target,
                query: Some(out.query),
                warnings: out.warnings.into_iter().map(|w| w.to_string()).collect(),
                error: None,
            },
            Err(e) => SigmaTranspileTargetResult {
                target,
                query: None,
                warnings: Vec::new(),
                error: Some(redact_secrets(&e.to_string())),
            },
        })
        .collect();

    let ok = results.iter().filter(|r| r.error.is_none()).count();
    let status = match ok {
        n if n == results.len() => "ok",
        0 => "error",
        _ => "partial",
    };
    let msg = format!(
        "Transpiled Sigma rule across {} target(s) ({ok} succeeded)",
        results.len()
    );
    let rec = redacted_audit_log(&actor, "sigma_transpile", "sigma_studio", status, &msg);
    if let Err(err) = audit_repo::append_audit_log(&state.storage.pool, &rec).await {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }

    Ok(SigmaTranspileResponse {
        rule_title,
        rule_id,
        results,
    })
}

#[tauri::command]
pub async fn sigma_transpile(
    state: State<'_, AppState>,
    yaml: String,
    targets: Vec<Dialect>,
    pipeline: Option<String>,
) -> Result<SigmaTranspileResponse, crate::ipc_error::IpcError> {
    sigma_transpile_inner(&state, yaml, targets, pipeline)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

async fn sigma_validate_live_exec(
    state: &AppState,
    target: SigmaLiveTarget,
    query: String,
    earliest: Option<String>,
    latest: Option<String>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<SigmaLiveValidationResult, String> {
    let actor = authorize_analyst_or_admin(state, "sigma_validate_live").await?;
    let (settings, secrets) =
        snapshot_settings_and_secrets(state, &actor, "sigma_validate_live", target.as_str())
            .await?;
    let (_, https_proxy) = resolve_connector_http_options(&settings);
    let req = SigmaLiveValidationRequest {
        target,
        query,
        earliest,
        latest,
    };

    let res = match target {
        SigmaLiveTarget::Splunk => {
            let cfg = resolve_splunk_target_config(&settings, &secrets.0);
            if let Some(tx) = tx_override {
                validate_splunk_live_with_transport(&cfg, &req, tx).await
            } else {
                let tx = sp_tx(&cfg, https_proxy);
                validate_splunk_live_with_transport(&cfg, &req, &tx).await
            }
        }
        SigmaLiveTarget::Loki => {
            let cfg = resolve_loki_target_config(&settings, &secrets.0);
            if let Some(tx) = tx_override {
                validate_loki_live_with_transport(&cfg, &req, tx).await
            } else {
                let tx = lk_tx(&cfg, https_proxy);
                validate_loki_live_with_transport(&cfg, &req, &tx).await
            }
        }
    };

    let status = if res.valid { "ok" } else { "failed" };
    let detail = format!(
        "target={} valid={} syntax_ok={} execution_ms={}",
        target.as_str(),
        res.valid,
        res.syntax_ok,
        res.execution_ms
    );
    let rec = redacted_audit_log(
        &actor,
        "sigma_validate_live",
        target.as_str(),
        status,
        &detail,
    );
    if let Err(err) = audit_repo::append_audit_log(&state.storage.pool, &rec).await {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    Ok(res)
}

pub async fn sigma_validate_live_with_transport(
    state: &AppState,
    target: SigmaLiveTarget,
    query: String,
    earliest: Option<String>,
    latest: Option<String>,
    tx: &dyn HttpJsonTransport,
) -> Result<SigmaLiveValidationResult, String> {
    sigma_validate_live_exec(state, target, query, earliest, latest, Some(tx)).await
}

#[tauri::command]
pub async fn sigma_validate_live(
    state: State<'_, AppState>,
    target: SigmaLiveTarget,
    query: String,
    earliest: Option<String>,
    latest: Option<String>,
) -> Result<SigmaLiveValidationResult, crate::ipc_error::IpcError> {
    sigma_validate_live_exec(&state, target, query, earliest, latest, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}

async fn sigma_validation_targets_exec(
    state: &AppState,
    tx_override: Option<(&dyn HttpJsonTransport, &dyn HttpJsonTransport)>,
) -> Result<Vec<SigmaValidationTargetStatus>, String> {
    let actor = authorize_analyst_or_admin(state, "sigma_validation_targets").await?;
    let (settings, secrets) =
        snapshot_settings_and_secrets(state, &actor, "sigma_validation_targets", "sigma_studio")
            .await?;
    let (_, https_proxy) = resolve_connector_http_options(&settings);
    let splunk_cfg = resolve_splunk_target_config(&settings, &secrets.0);
    let loki_cfg = resolve_loki_target_config(&settings, &secrets.0);

    let (sp_st, lk_st) = if let Some((sp_o, lk_o)) = tx_override {
        tokio::join!(
            check_splunk_health_with_transport(&splunk_cfg, sp_o),
            check_loki_health_with_transport(&loki_cfg, lk_o)
        )
    } else {
        let s_tx = sp_tx(&splunk_cfg, https_proxy.clone());
        let l_tx = lk_tx(&loki_cfg, https_proxy);
        tokio::join!(
            check_splunk_health_with_transport(&splunk_cfg, &s_tx),
            check_loki_health_with_transport(&loki_cfg, &l_tx)
        )
    };
    let msg = format!(
        "splunk_healthy={} loki_healthy={}",
        sp_st.healthy, lk_st.healthy
    );
    let rec = redacted_audit_log(
        &actor,
        "sigma_validation_targets",
        "sigma_studio",
        "ok",
        &msg,
    );
    if let Err(err) = audit_repo::append_audit_log(&state.storage.pool, &rec).await {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
    Ok(vec![sp_st, lk_st])
}

pub async fn sigma_validation_targets_with_transport(
    state: &AppState,
    splunk_tx: &dyn HttpJsonTransport,
    loki_tx: &dyn HttpJsonTransport,
) -> Result<Vec<SigmaValidationTargetStatus>, String> {
    sigma_validation_targets_exec(state, Some((splunk_tx, loki_tx))).await
}

#[tauri::command]
pub async fn sigma_validation_targets(
    state: State<'_, AppState>,
) -> Result<Vec<SigmaValidationTargetStatus>, crate::ipc_error::IpcError> {
    sigma_validation_targets_exec(&state, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
