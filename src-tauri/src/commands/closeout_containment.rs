//! Guarded containment closeout & unblock execution (Cloudflare, Wazuh, Defender XDR)
//! enforcing allowlist unions, strictest duration caps, strict Wazuh command allowlists,
//! destructive confirmations, `(workspace_id, tenant_id)` isolation, normalized target
//! lookup, non-swallowed DB persistence errors, and redacted forensic audits.

pub(crate) use crate::commands::closeout_containment_policy::normalize_scope;
use crate::commands::closeout_containment_policy::{
    build_wazuh_alert_payload, cf_target_ip, email_block_target, extract_requested_duration_days,
    load_containment_policies, normalize_email_or_domain_for_lookup, normalize_ip_for_lookup,
    source_provider, ContainmentPolicies,
};
use crate::commands::closeout_top25::{extra_str, find_agent_id, need_confirm, wb_res};
use crate::commands::connectors_extra::connector_not_disabled;
use crate::commands::connectors_top25::{
    build_cloudflare_connector, build_ms_defender_xdr_connector, build_reqwest_transport,
    build_wazuh_connector, wazuh_has_manager,
};
use crate::commands::rbac::redacted_audit_log;
use crate::state::AppState;
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::Value;
use soclens_connectors::containment_guard::resolve_block_duration_days;
use soclens_connectors::provider::CloseoutWritebackResult;
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, AlertSource, ConnectorSettings};
use soclens_storage::audit_repo;
use soclens_storage::containment_blocks_repo::{self, ContainmentBlockRecord};
use std::collections::HashMap;
use uuid::Uuid;

struct ContainmentCtx<'a> {
    state: &'a AppState,
    settings: &'a ConnectorSettings,
    secrets: &'a HashMap<String, String>,
    alert: &'a AlertQueueItem,
    action_id: &'a str,
    note: &'a str,
    extra: Option<&'a Value>,
    confirmed: bool,
    actor: &'a str,
    tx_override: Option<&'a dyn HttpJsonTransport>,
}

fn local_msg(reason: &str) -> (bool, String) {
    (false, format!("Saved locally ({reason})."))
}

fn resolve_policies_and_ttl(
    ctx: &ContainmentCtx<'_>,
) -> Result<(ContainmentPolicies, u32), (bool, String)> {
    let policies = load_containment_policies(ctx.state, ctx.settings)
        .map_err(|e| local_msg(&redact_secrets(&e)))?;
    let max_s = policies.max_duration_days.to_string();
    let req =
        extract_requested_duration_days(ctx.extra).map_err(|e| local_msg(&redact_secrets(&e)))?;
    let ttl = resolve_block_duration_days(req, Some(&max_s))
        .map_err(|e| local_msg(&redact_secrets(&e.to_string())))?;
    Ok((policies, ttl))
}

async fn save_blk(
    ctx: &ContainmentCtx<'_>,
    target: &str,
    external_rule_id: &str,
    ttl_days: u32,
    wb: CloseoutWritebackResult,
) -> (bool, String) {
    let (provider, _) = source_provider(&ctx.alert.source);
    let (workspace_id, tenant_id) = normalize_scope(&ctx.alert.workspace_id, &ctx.alert.tenant_id);
    let rec = ContainmentBlockRecord {
        id: format!("blk_{}", Uuid::new_v4().simple()),
        workspace_id: workspace_id.clone(),
        tenant_id: tenant_id.clone(),
        action_id: ctx.action_id.into(),
        provider: provider.into(),
        target: target.into(),
        external_rule_id: external_rule_id.into(),
        actor: ctx.actor.into(),
        reason: ctx.note.into(),
        ticket_number: extra_str(ctx.extra, "ticket_number").unwrap_or_default(),
        created_at: Utc::now(),
        expires_at: Some(Utc::now() + ChronoDuration::days(i64::from(ttl_days))),
        status: "active".into(),
    };
    match containment_blocks_repo::insert_containment_block(&ctx.state.storage.pool, &rec).await {
        Ok(()) => (wb.synced, redact_secrets(&wb.message)),
        Err(e) => {
            let err_clean = redact_secrets(&e.to_string());
            let ext_clean = redact_secrets(external_rule_id);
            let msg = format!(
                "{}; local containment block persistence failed (external_rule_id={ext_clean}): {err_clean}",
                redact_secrets(&wb.message)
            );
            if let Err(err) = audit_repo::append_audit_log(
                &ctx.state.storage.pool,
                &redacted_audit_log(
                    ctx.actor,
                    "containment_block_persist_failed",
                    &ctx.alert.id,
                    "error",
                    &format!(
                        "provider={provider} workspace={workspace_id} tenant={tenant_id} external_rule_id={ext_clean} err={err_clean}"
                    ),
                ),
            ).await {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            (false, msg)
        }
    }
}

async fn resolve_unblock(
    ctx: &ContainmentCtx<'_>,
    normalized_target: Option<&str>,
    missing_msg: &str,
) -> Result<(String, Option<String>), (bool, String)> {
    let (provider, _) = source_provider(&ctx.alert.source);
    let (workspace_id, tenant_id) = normalize_scope(&ctx.alert.workspace_id, &ctx.alert.tenant_id);
    let pool = &ctx.state.storage.pool;
    let bid = extra_str(ctx.extra, "block_id");
    let explicit_rule_id = ["rule_id", "submission_id", "external_rule_id"]
        .into_iter()
        .find_map(|k| extra_str(ctx.extra, k));

    if let Some(id) = bid.as_deref() {
        let row =
            containment_blocks_repo::get_containment_block(pool, &workspace_id, &tenant_id, id)
                .await
                .map_err(|e| {
                    local_msg(&format!(
                        "containment block lookup failed: {}",
                        redact_secrets(&e.to_string())
                    ))
                })?
                .ok_or_else(|| {
                    local_msg("Containment block_id not found in active workspace/tenant")
                })?;
        if row.provider != provider
            || row.workspace_id != workspace_id
            || row.tenant_id != tenant_id
        {
            return Err(local_msg(
                "Containment block_id does not belong to active provider/workspace/tenant",
            ));
        }
        if let Some(ex) = explicit_rule_id.as_deref() {
            if row.external_rule_id != ex {
                return Err(local_msg(
                    "Containment block_id does not match supplied rule_id/submission_id",
                ));
            }
        }
        if row.external_rule_id.trim().is_empty() {
            return Err(local_msg(missing_msg));
        }
        return Ok((row.external_rule_id, Some(row.id)));
    }

    let lookup_res = if let Some(ex) = explicit_rule_id.as_deref() {
        containment_blocks_repo::find_active_block_by_rule_or_target(
            pool,
            &workspace_id,
            &tenant_id,
            provider,
            Some(ex),
            None,
        )
        .await
    } else {
        containment_blocks_repo::find_active_block_by_rule_or_target(
            pool,
            &workspace_id,
            &tenant_id,
            provider,
            None,
            normalized_target,
        )
        .await
    };
    let row = lookup_res.map_err(|e| {
        local_msg(&format!(
            "containment block lookup failed: {}",
            redact_secrets(&e.to_string())
        ))
    })?;
    match row {
        Some(r) if !r.external_rule_id.trim().is_empty() => Ok((r.external_rule_id, Some(r.id))),
        _ => Err(local_msg(missing_msg)),
    }
}

async fn finish_unblock(
    ctx: &ContainmentCtx<'_>,
    rule_id: &str,
    bid: Option<&str>,
    res: Result<CloseoutWritebackResult, soclens_connectors::ConnectorError>,
) -> (bool, String) {
    let (provider, lbl) = source_provider(&ctx.alert.source);
    let (workspace_id, tenant_id) = normalize_scope(&ctx.alert.workspace_id, &ctx.alert.tenant_id);
    if let Ok(wb) = res {
        let pool = &ctx.state.storage.pool;
        let mut storage_err: Option<String> = None;
        if let Some(b) = bid {
            if let Err(e) = containment_blocks_repo::update_containment_block_status(
                pool,
                &workspace_id,
                &tenant_id,
                b,
                "unblocked",
            )
            .await
            {
                storage_err = Some(redact_secrets(&e.to_string()));
            }
        }
        if let Err(e) = containment_blocks_repo::mark_unblocked_by_external_rule_id(
            pool,
            &workspace_id,
            &tenant_id,
            provider,
            rule_id,
        )
        .await
        {
            if storage_err.is_none() {
                storage_err = Some(redact_secrets(&e.to_string()));
            }
        }
        if let Some(err_clean) = storage_err {
            let ext_clean = redact_secrets(rule_id);
            if let Err(err) = audit_repo::append_audit_log(
                pool,
                &redacted_audit_log(
                    ctx.actor,
                    "containment_block_status_update_failed",
                    &ctx.alert.id,
                    "error",
                    &format!(
                        "provider={provider} workspace={workspace_id} tenant={tenant_id} external_rule_id={ext_clean} err={err_clean}"
                    ),
                ),
            ).await {
                eprintln!("[soclens] Forensic audit write failed: {err}");
            }
            return (
                false,
                format!(
                    "{}; local containment block status update failed (external_rule_id={ext_clean}): {err_clean}",
                    redact_secrets(&wb.message)
                ),
            );
        }
        return (wb.synced, redact_secrets(&wb.message));
    }
    wb_res(lbl, res)
}

async fn run_cloudflare(ctx: &ContainmentCtx<'_>) -> Result<(bool, String), (bool, String)> {
    if !ctx.confirmed {
        return Err(need_confirm(if ctx.action_id == "unblock_ip" {
            "Cloudflare IP unblock"
        } else {
            "Cloudflare IP block"
        }));
    }
    let c = build_cloudflare_connector(ctx.settings, ctx.secrets);
    if !c.config.has_credentials() || !connector_not_disabled(ctx.settings, "cloudflare_enabled") {
        return Err(local_msg("Cloudflare not configured"));
    }
    let owned_tx = build_reqwest_transport(ctx.settings, c.config.verify_ssl);
    let tx: &dyn HttpJsonTransport = ctx.tx_override.unwrap_or(&owned_tx);
    let tgt_ip = cf_target_ip(ctx.alert, ctx.extra).map_err(|e| local_msg(&redact_secrets(&e)))?;
    if ctx.action_id == "unblock_ip" {
        let norm_ip = tgt_ip.as_deref().map(normalize_ip_for_lookup);
        let msg = "Cloudflare unblock_ip requires an active scoped rule_id/block_id or target IP";
        let (rid, bid) = resolve_unblock(ctx, norm_ip.as_deref(), msg).await?;
        let res = c.delete_ip_access_rule_with_transport(&rid, tx).await;
        return Ok(finish_unblock(ctx, &rid, bid.as_deref(), res).await);
    }
    let (policies, ttl) = resolve_policies_and_ttl(ctx)?;
    let ip = tgt_ip.ok_or_else(|| local_msg("Cloudflare block_ip requires IP"))?;
    match c
        .create_ip_access_rule_with_guard_and_transport(
            &ip,
            "block",
            ctx.note,
            &policies.protected_cidrs,
            tx,
        )
        .await
    {
        Ok(r) => Ok(save_blk(ctx, &r.ip, &r.rule_id, ttl, r.writeback).await),
        Err(e) => Ok(wb_res("Cloudflare", Err(e))),
    }
}

async fn run_wazuh(ctx: &ContainmentCtx<'_>) -> Result<(bool, String), (bool, String)> {
    if ctx.action_id != "active_response_block" {
        return Err(local_msg("Wazuh Indexer alerts are read-only"));
    }
    if !ctx.confirmed {
        return Err(need_confirm("Wazuh Active Response"));
    }
    let c = build_wazuh_connector(ctx.settings, ctx.secrets);
    if !wazuh_has_manager(&c) || !connector_not_disabled(ctx.settings, "wazuh_enabled") {
        return Err(local_msg("Wazuh Manager not configured"));
    }
    let (policies, ttl) = resolve_policies_and_ttl(ctx)?;
    let aid = find_agent_id(ctx.alert, ctx.extra, &["agent_id"])
        .ok_or_else(|| local_msg("Wazuh agent_id missing on alert"))?;
    let cmd = extra_str(ctx.extra, "command").unwrap_or_else(|| "firewall-drop".into());
    let aj = build_wazuh_alert_payload(ctx.alert, ctx.extra)
        .map_err(|e| local_msg(&redact_secrets(&e)))?;
    let owned_tx = build_reqwest_transport(ctx.settings, c.config.verify_ssl);
    let tx: &dyn HttpJsonTransport = ctx.tx_override.unwrap_or(&owned_tx);
    let res = c
        .trigger_active_response_guarded_with_transport(
            &aid,
            &cmd,
            Some(aj),
            &policies.protected_cidrs,
            &policies.wazuh_allowed_commands,
            tx,
        )
        .await;
    match res {
        Ok(r) => Ok(save_blk(ctx, &r.canonical_ip, &r.command, ttl, r.writeback).await),
        Err(e) => Ok(wb_res("Wazuh", Err(e))),
    }
}

async fn run_defender(ctx: &ContainmentCtx<'_>) -> Result<(bool, String), (bool, String)> {
    if !ctx.confirmed {
        return Err(need_confirm(&format!("Defender XDR {}", ctx.action_id)));
    }
    let c = build_ms_defender_xdr_connector(ctx.settings, ctx.secrets);
    if !c.config.has_credentials() || !connector_not_disabled(ctx.settings, "ms_defender_enabled") {
        return Err(local_msg("Microsoft Defender XDR not configured"));
    }
    let owned_tx = build_reqwest_transport(ctx.settings, c.config.verify_ssl);
    let tx: &dyn HttpJsonTransport = ctx.tx_override.unwrap_or(&owned_tx);
    let tgt = email_block_target(ctx.alert, ctx.extra);
    if ctx.action_id == "unblock_email_sender" {
        let norm_tgt = tgt.as_deref().map(normalize_email_or_domain_for_lookup);
        let msg = "Defender XDR unblock_email_sender requires an active scoped submission_id/block_id or target";
        let (sid, bid) = resolve_unblock(ctx, norm_tgt.as_deref(), msg).await?;
        let res = c.delete_email_threat_block_with_transport(&sid, tx).await;
        return Ok(finish_unblock(ctx, &sid, bid.as_deref(), res).await);
    }
    let (policies, ttl) = resolve_policies_and_ttl(ctx)?;
    let target = tgt.ok_or_else(|| {
        local_msg("Defender XDR block_email_sender requires sender email or domain")
    })?;
    let max_s = policies.max_duration_days.to_string();
    let res = c
        .submit_email_threat_block_with_transport(
            &target,
            ctx.note,
            &policies.protected_email_domains,
            Some(ttl),
            Some(&max_s),
            tx,
        )
        .await;
    match res {
        Ok(r) => Ok(save_blk(
            ctx,
            &r.target,
            &r.submission_id,
            r.expiration_days,
            r.writeback,
        )
        .await),
        Err(e) => Ok(wb_res("Defender XDR", Err(e))),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_provider_containment_with_transport(
    state: &AppState,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    alert: &AlertQueueItem,
    action_id: &str,
    note: &str,
    extra: Option<&Value>,
    confirmed: bool,
    actor: &str,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> (bool, String) {
    let ctx = ContainmentCtx {
        state,
        settings,
        secrets,
        alert,
        action_id,
        note,
        extra,
        confirmed,
        actor,
        tx_override,
    };
    match &alert.source {
        AlertSource::Cloudflare => run_cloudflare(&ctx).await,
        AlertSource::Wazuh => run_wazuh(&ctx).await,
        AlertSource::MicrosoftDefenderXdr => run_defender(&ctx).await,
        _ => Ok(local_msg("Unsupported containment source")),
    }
    .unwrap_or_else(|e| e)
}
