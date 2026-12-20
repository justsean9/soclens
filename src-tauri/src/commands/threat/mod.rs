//! Recorded Future Threat workbench IPC commands and bounded offline payload decoder.

pub mod decode;

pub use decode::{decode_offline_payload_sync, DecodedIoc, OfflineDecodeResult, MAX_DECODE_BYTES};

use crate::commands::auth::{ensure_still_unlocked_at_epoch, require_unlocked_epoch};
use crate::commands::connectors::{build_rf_connector, resolve_connector_http_options};
use crate::commands::rbac::{authorize_analyst_or_admin, redacted_audit_log};
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use soclens_connectors::recorded_future::{
    RecordedFutureConnector, RfAnalystNotesResponse, RfCapabilitiesReport,
    RfCollectiveInsightsResponse, RfDetectionRulesResponse, RfIdentityCredentialsResponse,
    RfListsResponse, RfThreatMapsResponse, RfVulnerabilitiesResponse, RF_MAX_QUERY_LIMIT,
};
use soclens_core::multi_instance::resolve_integration_instances;
use soclens_core::redaction::{is_forbidden_invisible_char, redact_secrets};
use soclens_storage::audit_repo;
use tauri::State;

const DEFAULT_CTI_LIMIT: usize = 25;
const MAX_TENANT_FILTER_LEN: usize = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "module", content = "data", rename_all = "snake_case")]
pub enum RfCtiQueryResult {
    ThreatMaps(RfThreatMapsResponse),
    #[serde(rename = "vulnerabilities_v2")]
    VulnerabilitiesV2(RfVulnerabilitiesResponse),
    DetectionRules(RfDetectionRulesResponse),
    AnalystNotes(RfAnalystNotesResponse),
    Lists(RfListsResponse),
    IdentityCredentials(RfIdentityCredentialsResponse),
    CollectiveInsights(RfCollectiveInsightsResponse),
}

fn scrub_rf(raw: &str, token: &str) -> String {
    let t = token.trim();
    let s = if t.is_empty() {
        raw.to_string()
    } else {
        raw.replace(t, "[REDACTED]")
    };
    redact_secrets(&s)
}

fn scrub_url_for_display(raw: &str, token: &str) -> String {
    let Ok(mut parsed) = url::Url::parse(&scrub_rf(raw, token)) else {
        return "[invalid_url]".to_string();
    };
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_query(None);
    parsed.set_fragment(None);
    parsed.to_string().trim_end_matches('/').to_string()
}

async fn audit_threat(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    status: &str,
    detail: &str,
) {
    let entry = redacted_audit_log(actor, action, target, status, detail);
    if let Err(err) = audit_repo::append_audit_log(&state.pool(), &entry).await {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }
}

fn resolve_enabled_rf(
    state: &AppState,
) -> Result<(RecordedFutureConnector, Option<String>, Option<String>), String> {
    let snap = state.snapshot()?;
    let inst =
        resolve_integration_instances("recorded_future", &snap.settings, &snap.effective_secrets)
            .into_iter()
            .find(|i| i.enabled)
            .ok_or_else(|| {
                "Recorded Future integration is disabled or not configured.".to_string()
            })?;
    let rf = build_rf_connector(&inst.settings, &inst.secrets);
    if rf.api_token.trim().is_empty() {
        return Err("Recorded Future API token is not configured in the unlocked vault.".into());
    }
    let (ca, proxy) = resolve_connector_http_options(&inst.settings);
    Ok((rf, ca, proxy))
}

fn validate_optional_tenant(tenant_id: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = tenant_id else {
        return Ok(None);
    };
    if raw
        .chars()
        .any(|c| c.is_control() || is_forbidden_invisible_char(c))
    {
        return Err("Validation error: tenant_id contains forbidden characters.".into());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_TENANT_FILTER_LEN {
        return Err("Validation error: tenant_id exceeds 128 characters.".into());
    }
    Ok(Some(trimmed.to_string()))
}

pub async fn probe_rf_capabilities_inner(state: &AppState) -> Result<RfCapabilitiesReport, String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let probe_id = format!("rf-probe-{}", uuid::Uuid::new_v4());
    let cancel_token = tokio_util::sync::CancellationToken::new();
    {
        let mut tokens = state
            .swarm_cancel_tokens
            .lock()
            .map_err(|_| "Cancellation state unavailable.".to_string())?;
        tokens.insert(probe_id.clone(), cancel_token.clone());
    }
    struct ProbeCancelGuard<'a> {
        state: &'a AppState,
        probe_id: String,
    }
    impl Drop for ProbeCancelGuard<'_> {
        fn drop(&mut self) {
            if let Ok(mut tokens) = self.state.swarm_cancel_tokens.lock() {
                tokens.remove(&self.probe_id);
            }
        }
    }
    let _cancel_guard = ProbeCancelGuard { state, probe_id };
    // Close the race window against a concurrent lock that drained `swarm_cancel_tokens`.
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let actor = authorize_analyst_or_admin(state, "probe_rf_capabilities").await?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let (rf, ca, proxy) = match resolve_enabled_rf(state) {
        Ok(v) => v,
        Err(msg) => {
            audit_threat(
                state,
                &actor,
                "probe_rf_capabilities",
                "recorded_future",
                "unconfigured",
                &msg,
            )
            .await;
            return Err(redact_secrets(&msg));
        }
    };
    let tok = rf.api_token.clone();
    let res = rf
        .probe_capabilities_with_options_cancellable(
            ca.as_deref(),
            proxy.as_deref(),
            soclens_connectors::recorded_future::RfProbeRetryConfig::default(),
            Some(&cancel_token),
        )
        .await;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    match res {
        Ok(mut report) => {
            report.base_url = scrub_url_for_display(&report.base_url, &tok);
            for e in report
                .capabilities
                .iter_mut()
                .chain(report.separate_auth_modules.iter_mut())
            {
                e.detail = scrub_rf(&e.detail, &tok);
            }
            let summary = format!(
                "Probed {} RF capabilities ({} active)",
                report.total_probed, report.active_count
            );
            audit_threat(
                state,
                &actor,
                "probe_rf_capabilities",
                "recorded_future",
                "ok",
                &summary,
            )
            .await;
            Ok(report)
        }
        Err(err) => {
            let safe = scrub_rf(&err.to_string(), &tok);
            audit_threat(
                state,
                &actor,
                "probe_rf_capabilities",
                "recorded_future",
                "error",
                &safe,
            )
            .await;
            Err(safe)
        }
    }
}

#[tauri::command]
pub async fn probe_rf_capabilities(
    state: State<'_, AppState>,
) -> Result<RfCapabilitiesReport, String> {
    crate::commands::auth::require_unlocked(state.inner())?;
    let _start_epoch = state.current_auth_epoch();
    probe_rf_capabilities_inner(state.inner()).await
}

pub async fn query_rf_cti_inner(
    state: &AppState,
    module: String,
    query: Option<String>,
    limit: Option<u32>,
    tenant_id: Option<String>,
) -> Result<RfCtiQueryResult, String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let actor = authorize_analyst_or_admin(state, "query_rf_cti").await?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let mod_id = module.trim().to_ascii_lowercase();
    if !matches!(
        mod_id.as_str(),
        "threat_maps"
            | "vulnerabilities_v2"
            | "detection_rules"
            | "analyst_notes"
            | "lists"
            | "identity_credentials"
            | "collective_insights"
    ) {
        return Err(format!(
            "Validation error: unsupported RF CTI module `{mod_id}`."
        ));
    }
    let clean_tenant = validate_optional_tenant(tenant_id.as_deref())?;
    let lim = match limit {
        Some(0) => return Err("Validation error: limit must be >= 1.".into()),
        Some(v) if (v as usize) > RF_MAX_QUERY_LIMIT => {
            return Err(format!(
                "Validation error: limit must be <= {RF_MAX_QUERY_LIMIT}."
            ));
        }
        Some(v) => v as usize,
        None => DEFAULT_CTI_LIMIT,
    };
    let (rf, ca, proxy) = match resolve_enabled_rf(state) {
        Ok(v) => v,
        Err(msg) => {
            audit_threat(state, &actor, "query_rf_cti", &mod_id, "unconfigured", &msg).await;
            return Err(redact_secrets(&msg));
        }
    };
    let (tok, q, ca_r, px_r) = (
        rf.api_token.clone(),
        query.as_deref(),
        ca.as_deref(),
        proxy.as_deref(),
    );
    let res = match mod_id.as_str() {
        "threat_maps" => {
            if let Some(raw_q) = q.map(str::trim).filter(|s| !s.is_empty()) {
                soclens_connectors::http_client::validate_external_ioc_target(raw_q, None)
                    .map_err(|e| scrub_rf(&e.to_string(), &tok))?;
            }
            rf.get_threat_maps_with_http_options(ca_r, px_r)
                .await
                .map(RfCtiQueryResult::ThreatMaps)
        }
        "vulnerabilities_v2" => rf
            .search_vulnerabilities_with_http_options(q, lim, ca_r, px_r)
            .await
            .map(RfCtiQueryResult::VulnerabilitiesV2),
        "detection_rules" => rf
            .search_detection_rules_with_http_options(q, lim, ca_r, px_r)
            .await
            .map(RfCtiQueryResult::DetectionRules),
        "analyst_notes" => rf
            .search_analyst_notes_with_http_options(q, lim, ca_r, px_r)
            .await
            .map(RfCtiQueryResult::AnalystNotes),
        "lists" => rf
            .search_lists_with_http_options(q, lim, ca_r, px_r)
            .await
            .map(RfCtiQueryResult::Lists),
        "identity_credentials" => rf
            .search_identity_credentials_with_http_options(q, lim, ca_r, px_r)
            .await
            .map(RfCtiQueryResult::IdentityCredentials),
        "collective_insights" => rf
            .search_collective_insights_with_http_options(q, lim, ca_r, px_r)
            .await
            .map(RfCtiQueryResult::CollectiveInsights),
        _ => unreachable!(),
    };
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    let scope = clean_tenant.as_deref().unwrap_or("global");
    match res {
        Ok(payload) => {
            let msg = format!("Queried RF `{mod_id}` (limit={lim}, tenant={scope})");
            audit_threat(state, &actor, "query_rf_cti", &mod_id, "ok", &msg).await;
            Ok(payload)
        }
        Err(err) => {
            let safe = scrub_rf(&err.to_string(), &tok);
            audit_threat(state, &actor, "query_rf_cti", &mod_id, "error", &safe).await;
            Err(safe)
        }
    }
}

#[tauri::command]
pub async fn query_rf_cti(
    state: State<'_, AppState>,
    module: String,
    query: Option<String>,
    limit: Option<u32>,
    tenant_id: Option<String>,
) -> Result<RfCtiQueryResult, String> {
    crate::commands::auth::require_unlocked(state.inner())?;
    let _start_epoch = state.current_auth_epoch();
    query_rf_cti_inner(state.inner(), module, query, limit, tenant_id).await
}

pub async fn decode_offline_payload_inner(
    state: &AppState,
    input: String,
    mode: String,
) -> Result<OfflineDecodeResult, String> {
    let start_epoch = require_unlocked_epoch(state)?;
    let res = decode_offline_payload_sync(&input, &mode)?;
    ensure_still_unlocked_at_epoch(state, start_epoch)?;
    Ok(res)
}

#[tauri::command]
pub async fn decode_offline_payload(
    state: State<'_, AppState>,
    input: String,
    mode: String,
) -> Result<OfflineDecodeResult, String> {
    crate::commands::auth::require_unlocked(state.inner())?;
    let _start_epoch = state.current_auth_epoch();
    decode_offline_payload_inner(state.inner(), input, mode).await
}

#[cfg(test)]
mod threat_tests;
