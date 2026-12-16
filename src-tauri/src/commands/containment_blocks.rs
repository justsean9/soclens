//! Tenant- and workspace-scoped Tauri IPC commands for listing durable containment
//! blocks and expiring overdue blocks (deleting live upstream Cloudflare rules before
//! transitioning records to `'expired'`), with fail-closed RBAC and redacted audits.

use crate::commands::closeout_containment::normalize_scope;
use crate::commands::connectors_extra::connector_not_disabled;
use crate::commands::connectors_top25::{build_cloudflare_connector, build_reqwest_transport};
use crate::commands::rbac::{redacted_audit_log, require_admin, resolve_verified_identity};
use crate::state::AppState;
use chrono::{DateTime, Utc};
use serde::Serialize;
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;
use soclens_storage::audit_repo;
use soclens_storage::containment_blocks_repo::{self, ContainmentBlockRecord};
use tauri::State;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpireBlockFailure {
    pub block_id: String,
    pub provider: String,
    pub external_rule_id: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpireContainmentBlocksResult {
    pub workspace_id: String,
    pub tenant_id: String,
    pub scanned: usize,
    pub expired_count: usize,
    pub upstream_deleted_count: usize,
    pub failed_count: usize,
    pub failures: Vec<ExpireBlockFailure>,
}

fn validate_optional_filter<'a>(
    raw: Option<&'a str>,
    allowed: &[&str],
    label: &str,
) -> Result<Option<&'a str>, String> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if allowed.iter().any(|a| a.eq_ignore_ascii_case(val)) {
        Ok(Some(val))
    } else {
        Err(format!(
            "Validation error: unsupported containment {label} filter `{}`.",
            redact_secrets(val)
        ))
    }
}

pub async fn list_containment_blocks_inner(
    state: &AppState,
    workspace_id: Option<String>,
    tenant_id: Option<String>,
    status_filter: Option<String>,
    provider_filter: Option<String>,
    limit: Option<i64>,
) -> Result<Vec<ContainmentBlockRecord>, String> {
    let identity = resolve_verified_identity(state)?;
    let (ws, tid) = normalize_scope(
        workspace_id.as_deref().unwrap_or(""),
        tenant_id.as_deref().unwrap_or(""),
    );
    let status = validate_optional_filter(
        status_filter.as_deref(),
        &["active", "unblocked", "expired"],
        "status",
    )?;
    let provider = validate_optional_filter(
        provider_filter.as_deref(),
        &["cloudflare", "wazuh", "ms_defender_xdr"],
        "provider",
    )?;
    let eff_limit = limit.unwrap_or(100).clamp(1, 500);

    let rows = containment_blocks_repo::list_containment_blocks(
        &state.pool(),
        &ws,
        &tid,
        status,
        provider,
        eff_limit,
    )
    .await
    .map_err(|e| redact_secrets(&e.to_string()))?;

    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &identity.analyst_id,
            "containment_blocks_listed",
            &format!("{ws}/{tid}"),
            "ok",
            &format!(
                "Listed {} containment block(s) (status={}, provider={})",
                rows.len(),
                status.unwrap_or("any"),
                provider.unwrap_or("any")
            ),
        ),
    )
    .await
    {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }

    Ok(rows)
}

#[tauri::command]
pub async fn list_containment_blocks(
    state: State<'_, AppState>,
    workspace_id: Option<String>,
    tenant_id: Option<String>,
    status_filter: Option<String>,
    provider_filter: Option<String>,
    limit: Option<i64>,
) -> Result<Vec<ContainmentBlockRecord>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    list_containment_blocks_inner(
        &state,
        workspace_id,
        tenant_id,
        status_filter,
        provider_filter,
        limit,
    )
    .await
    .map_err(crate::ipc_error::IpcError::from)
}

pub async fn expire_containment_blocks_with_transport(
    state: &AppState,
    workspace_id: Option<String>,
    tenant_id: Option<String>,
    limit: Option<i64>,
    now_override: Option<DateTime<Utc>>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Result<ExpireContainmentBlocksResult, String> {
    let actor = require_admin(state, "expire_containment_blocks").await?;
    let (ws, tid) = normalize_scope(
        workspace_id.as_deref().unwrap_or(""),
        tenant_id.as_deref().unwrap_or(""),
    );
    let eff_limit = limit.unwrap_or(200).clamp(1, 500);
    let now = now_override.unwrap_or_else(Utc::now);

    let due = containment_blocks_repo::list_due_expired_containment_blocks(
        &state.pool(),
        &ws,
        &tid,
        now,
        eff_limit,
    )
    .await
    .map_err(|e| redact_secrets(&e.to_string()))?;

    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let cf = build_cloudflare_connector(&settings, &secrets);
    let cf_configured =
        cf.config.has_credentials() && connector_not_disabled(&settings, "cloudflare_enabled");
    let owned_cf_tx = build_reqwest_transport(&settings, cf.config.verify_ssl);
    let cf_tx: &dyn HttpJsonTransport = tx_override.unwrap_or(&owned_cf_tx);

    let scanned = due.len();
    let mut expired_count = 0usize;
    let mut upstream_deleted_count = 0usize;
    let mut failures = Vec::new();

    for block in due {
        if block.provider == "cloudflare" {
            let rule_id = block.external_rule_id.trim();
            if rule_id.is_empty() {
                failures.push(ExpireBlockFailure {
                    block_id: block.id,
                    provider: block.provider,
                    external_rule_id: String::new(),
                    error: "Cloudflare containment block is missing external_rule_id".into(),
                });
                continue;
            }
            if !cf_configured {
                failures.push(ExpireBlockFailure {
                    block_id: block.id,
                    provider: block.provider,
                    external_rule_id: redact_secrets(rule_id),
                    error: "Cloudflare connector is not configured or disabled; live upstream rule not deleted".into(),
                });
                continue;
            }
            if let Err(e) = cf
                .delete_ip_access_rule_with_transport(rule_id, cf_tx)
                .await
            {
                failures.push(ExpireBlockFailure {
                    block_id: block.id,
                    provider: block.provider,
                    external_rule_id: redact_secrets(rule_id),
                    error: format!(
                        "Cloudflare upstream delete failed (kept active): {}",
                        redact_secrets(&e.to_string())
                    ),
                });
                continue;
            }
            upstream_deleted_count += 1;
        }

        match containment_blocks_repo::update_containment_block_status(
            &state.pool(),
            &ws,
            &tid,
            &block.id,
            "expired",
        )
        .await
        {
            Ok(true) => expired_count += 1,
            Ok(false) => failures.push(ExpireBlockFailure {
                block_id: block.id,
                provider: block.provider,
                external_rule_id: redact_secrets(&block.external_rule_id),
                error: "Containment block row no longer matched active workspace/tenant".into(),
            }),
            Err(e) => failures.push(ExpireBlockFailure {
                block_id: block.id,
                provider: block.provider,
                external_rule_id: redact_secrets(&block.external_rule_id),
                error: format!(
                    "Failed to mark containment block expired: {}",
                    redact_secrets(&e.to_string())
                ),
            }),
        }
    }

    let failed_count = failures.len();
    let status = if failed_count == 0 {
        "ok"
    } else if expired_count > 0 {
        "partial_error"
    } else {
        "error"
    };
    if let Err(err) = audit_repo::append_audit_log(
        &state.pool(),
        &redacted_audit_log(
            &actor,
            "containment_blocks_expired",
            &format!("{ws}/{tid}"),
            status,
            &format!(
                "scanned={scanned} expired={expired_count} upstream_deleted={upstream_deleted_count} failed={failed_count}"
            ),
        ),
    ).await {
        eprintln!("[soclens] Forensic audit write failed: {err}");
    }

    Ok(ExpireContainmentBlocksResult {
        workspace_id: ws,
        tenant_id: tid,
        scanned,
        expired_count,
        upstream_deleted_count,
        failed_count,
        failures,
    })
}

#[tauri::command]
pub async fn expire_containment_blocks(
    state: State<'_, AppState>,
    workspace_id: Option<String>,
    tenant_id: Option<String>,
    limit: Option<i64>,
) -> Result<ExpireContainmentBlocksResult, crate::ipc_error::IpcError> {
    expire_containment_blocks_with_transport(&state, workspace_id, tenant_id, limit, None, None)
        .await
        .map_err(crate::ipc_error::IpcError::from)
}
