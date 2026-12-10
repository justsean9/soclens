//! Guarded containment closeout & unblock execution (Cloudflare, Wazuh, Defender XDR)
//! enforcing allowlist unions, strictest duration caps, destructive confirmations,
//! verified identity RBAC, durable `containment_blocks` persistence, and redacted audits.

use crate::commands::closeout_top25::{
    extra_str, find_agent_id, json_ptr_str, need_confirm, wb_res,
};
use crate::commands::connectors_extra::connector_not_disabled;
use crate::commands::connectors_top25::{
    build_cloudflare_connector, build_ms_defender_xdr_connector, build_reqwest_transport,
    build_wazuh_connector, wazuh_has_manager,
};
#[cfg(test)]
use crate::commands::queue_v2_validate::has_destructive_confirmation;
#[cfg(test)]
use crate::commands::rbac::{redacted_audit_log, resolve_verified_identity};
use crate::state::AppState;
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use soclens_connectors::containment_guard::{
    parse_protected_list, resolve_block_duration_days, DEFAULT_BLOCK_DURATION_DAYS,
};
use soclens_connectors::provider::CloseoutWritebackResult;
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, AlertSource, ConnectorSettings};
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
#[cfg(test)]
use soclens_storage::audit_repo;
use soclens_storage::containment_blocks_repo::{self, ContainmentBlockRecord};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub(crate) struct ContainmentPolicies {
    pub protected_cidrs: Vec<String>,
    pub protected_email_domains: Vec<String>,
    pub max_duration_days: u32,
}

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

fn source_provider(src: &AlertSource) -> (&'static str, &'static str) {
    match src {
        AlertSource::Cloudflare => ("cloudflare", "Cloudflare"),
        AlertSource::Wazuh => ("wazuh", "Wazuh"),
        AlertSource::MicrosoftDefenderXdr => ("ms_defender_xdr", "Defender XDR"),
        _ => ("unknown", "Unknown"),
    }
}

fn for_each_setting(
    s: &ConnectorSettings,
    db: &[AdminControlledSettingRow],
    key: &str,
    mut f: impl FnMut(&str) -> Result<(), String>,
) -> Result<(), String> {
    for (k, v) in &s.custom_fields {
        if k.trim().eq_ignore_ascii_case(key) {
            f(v)?;
        }
    }
    for r in db {
        if r.key.trim().eq_ignore_ascii_case(key) {
            f(&r.value_text)?;
        }
    }
    Ok(())
}

fn collect_list_union(
    s: &ConnectorSettings,
    db: &[AdminControlledSettingRow],
    key: &str,
) -> Vec<String> {
    let (mut out, mut seen) = (Vec::new(), HashSet::new());
    let _ = for_each_setting(s, db, key, |raw| {
        for item in parse_protected_list(raw) {
            if seen.insert(item.clone()) {
                out.push(item);
            }
        }
        Ok(())
    });
    out
}

pub(crate) fn load_containment_policies(
    state: &AppState,
    settings: &ConnectorSettings,
) -> Result<ContainmentPolicies, String> {
    let db = state
        .db_admin_rows
        .lock()
        .map_err(|_| "Permission denied: administrator allowlist state unavailable.".to_string())?
        .clone();
    let protected_cidrs = collect_list_union(settings, &db, "protected_blocklist_cidrs");
    let protected_email_domains = collect_list_union(settings, &db, "protected_email_domains");
    let mut min_days: Option<u32> = None;
    for_each_setting(settings, &db, "max_ip_block_duration_days", |raw| {
        let t = raw.trim();
        if !t.is_empty() {
            let v = resolve_block_duration_days(t.parse::<u32>().ok(), Some(t))
                .map_err(|e| e.to_string())?;
            min_days = Some(min_days.map_or(v, |cur| cur.min(v)));
        }
        Ok(())
    })?;
    Ok(ContainmentPolicies {
        protected_cidrs,
        protected_email_domains,
        max_duration_days: min_days.unwrap_or(DEFAULT_BLOCK_DURATION_DAYS),
    })
}

fn extract_requested_duration_days(extra: Option<&Value>) -> Result<Option<u32>, String> {
    let Some(val) = extra.and_then(|e| e.get("duration_days").or_else(|| e.get("ttl_days"))) else {
        return Ok(None);
    };
    let err = || "Validation error: invalid block duration_days.".to_string();
    match val {
        Value::Null => Ok(None),
        Value::Number(n) => n
            .as_u64()
            .and_then(|u| u32::try_from(u).ok())
            .map(Some)
            .ok_or_else(err),
        Value::String(s) if s.trim().is_empty() => Ok(None),
        Value::String(s) => s.trim().parse::<u32>().map(Some).map_err(|_| err()),
        _ => Err(err()),
    }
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

fn network_src_ip(alert: &AlertQueueItem) -> Option<String> {
    let ip = alert.evidence.as_ref()?.network.as_ref()?.src_ip.trim();
    (!ip.is_empty()).then(|| ip.to_string())
}

fn cf_target_ip(alert: &AlertQueueItem, extra: Option<&Value>) -> Option<String> {
    extra_str(extra, "ip")
        .or_else(|| network_src_ip(alert))
        .or_else(|| json_ptr_str(&alert.raw_json, "/clientIP"))
}

fn email_block_target(alert: &AlertQueueItem, extra: Option<&Value>) -> Option<String> {
    ["target", "sender", "domain"]
        .into_iter()
        .find_map(|k| extra_str(extra, k))
        .or_else(|| {
            let em = alert.evidence.as_ref()?.email.as_ref()?;
            let s = em.sender_email.trim();
            let d = em.sender_domain.trim();
            (!s.is_empty())
                .then(|| s.to_string())
                .or_else(|| (!d.is_empty()).then(|| d.to_string()))
        })
        .or_else(|| json_ptr_str(&alert.raw_json, "/sender"))
}

const WAZUH_IP_PTRS: [&str; 4] = ["/data/srcip", "/data/src_ip", "/srcip", "/target_ip"];

fn wazuh_ip_from_json(alert_json: &Value) -> Option<String> {
    WAZUH_IP_PTRS
        .iter()
        .find_map(|p| json_ptr_str(alert_json, p))
}

fn build_wazuh_alert_payload(alert: &AlertQueueItem, extra: Option<&Value>) -> Value {
    let mut base = if alert.raw_json.is_object() {
        alert.raw_json.clone()
    } else {
        json!({})
    };
    if wazuh_ip_from_json(&base).is_none() {
        let ip = extra_str(extra, "target_ip")
            .or_else(|| extra_str(extra, "ip"))
            .or_else(|| network_src_ip(alert));
        if let (Some(ip), Some(obj)) = (ip, base.as_object_mut()) {
            obj.insert("target_ip".into(), json!(ip));
        }
    }
    base
}

async fn save_blk(
    ctx: &ContainmentCtx<'_>,
    target: &str,
    external_rule_id: &str,
    ttl_days: u32,
    wb: CloseoutWritebackResult,
) -> (bool, String) {
    let (provider, _) = source_provider(&ctx.alert.source);
    let rec = ContainmentBlockRecord {
        id: format!("blk_{}", Uuid::new_v4().simple()),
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
    let _ = containment_blocks_repo::insert_containment_block(&ctx.state.storage.pool, &rec).await;
    (wb.synced, redact_secrets(&wb.message))
}

async fn resolve_unblock(
    ctx: &ContainmentCtx<'_>,
    fallback_target: Option<&str>,
    missing_msg: &str,
) -> Result<(String, Option<String>), (bool, String)> {
    let (provider, _) = source_provider(&ctx.alert.source);
    let bid = extra_str(ctx.extra, "block_id");
    for k in ["rule_id", "submission_id", "external_rule_id"] {
        if let Some(ex) = extra_str(ctx.extra, k) {
            return Ok((ex, bid));
        }
    }
    let pool = &ctx.state.storage.pool;
    let by_id = match bid.as_deref() {
        Some(id) => containment_blocks_repo::get_containment_block(pool, id)
            .await
            .ok()
            .flatten()
            .filter(|r| r.provider == provider),
        None => None,
    };
    let row = match by_id {
        Some(r) => Some(r),
        None => containment_blocks_repo::find_active_block_by_rule_or_target(
            pool,
            provider,
            None,
            fallback_target,
        )
        .await
        .ok()
        .flatten(),
    };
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
    if res.is_ok() {
        let pool = &ctx.state.storage.pool;
        if let Some(b) = bid {
            let _ = containment_blocks_repo::update_containment_block_status(pool, b, "unblocked")
                .await;
        }
        let _ =
            containment_blocks_repo::mark_unblocked_by_external_rule_id(pool, provider, rule_id)
                .await;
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
    let tgt_ip = cf_target_ip(ctx.alert, ctx.extra);
    if ctx.action_id == "unblock_ip" {
        let msg = "Cloudflare unblock_ip requires rule_id";
        let (rid, bid) = resolve_unblock(ctx, tgt_ip.as_deref(), msg).await?;
        let res = c.delete_ip_access_rule_with_transport(&rid, tx).await;
        return Ok(finish_unblock(ctx, &rid, bid.as_deref(), res).await);
    }
    let (policies, ttl) = resolve_policies_and_ttl(ctx)?;
    let ip = tgt_ip.ok_or_else(|| local_msg("Cloudflare block_ip requires IP"))?;
    let cidrs = &policies.protected_cidrs;
    match c
        .create_ip_access_rule_with_guard_and_transport(&ip, "block", ctx.note, cidrs, tx)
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
    let aj = build_wazuh_alert_payload(ctx.alert, ctx.extra);
    let owned_tx = build_reqwest_transport(ctx.settings, c.config.verify_ssl);
    let tx: &dyn HttpJsonTransport = ctx.tx_override.unwrap_or(&owned_tx);
    let cidrs = &policies.protected_cidrs;
    let res = c
        .trigger_active_response_with_guard_and_transport(&aid, &cmd, Some(aj.clone()), cidrs, tx)
        .await;
    match res {
        Ok(wb) => Ok(save_blk(ctx, &wazuh_ip_from_json(&aj).unwrap_or(aid), &cmd, ttl, wb).await),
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
        let msg = "Defender XDR unblock_email_sender requires submission_id";
        let (sid, bid) = resolve_unblock(ctx, tgt.as_deref(), msg).await?;
        let res = c.delete_email_threat_block_with_transport(&sid, tx).await;
        return Ok(finish_unblock(ctx, &sid, bid.as_deref(), res).await);
    }
    let (policies, ttl) = resolve_policies_and_ttl(ctx)?;
    let target = tgt.ok_or_else(|| {
        local_msg("Defender XDR block_email_sender requires sender email or domain")
    })?;
    let max_s = policies.max_duration_days.to_string();
    let doms = &policies.protected_email_domains;
    let res = c
        .submit_email_threat_block_with_transport(
            &target,
            ctx.note,
            doms,
            Some(ttl),
            Some(&max_s),
            tx,
        )
        .await;
    match res {
        Ok(r) => {
            let days = r.expiration_days;
            Ok(save_blk(ctx, &r.target, &r.submission_id, days, r.writeback).await)
        }
        Err(e) => Ok(wb_res("Defender XDR", Err(e))),
    }
}

#[cfg(test)]
async fn log_audit(state: &AppState, actor: &str, id: &str, out: &str, detail: &str) {
    let e = redacted_audit_log(actor, "containment_writeback", id, out, detail);
    let _ = audit_repo::append_audit_log(&state.storage.pool, &e).await;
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

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_containment_writeback_with_transport(
    state: &AppState,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    alert: &AlertQueueItem,
    action_id: &str,
    clean_comment: &str,
    extra: Option<&Value>,
    tx_override: Option<&dyn HttpJsonTransport>,
) -> Option<(bool, String)> {
    let act = action_id.trim().to_ascii_lowercase();
    let ok = matches!(
        (&alert.source, act.as_str()),
        (AlertSource::Cloudflare, "block_ip" | "unblock_ip")
            | (AlertSource::Wazuh, "active_response_block")
            | (
                AlertSource::MicrosoftDefenderXdr,
                "block_email_sender" | "unblock_email_sender"
            )
    );
    if !ok {
        return None;
    }
    let actor = match resolve_verified_identity(state) {
        Ok(id) if !id.analyst_id.trim().is_empty() => id.analyst_id,
        _ => {
            let m = "Blocked containment writeback: verified analyst identity unavailable";
            log_audit(state, "unknown", &alert.id, "denied", m).await;
            let err = "Permission denied: analyst identity could not be verified.";
            return Some((false, err.into()));
        }
    };
    let note = redact_secrets(clean_comment.trim());
    let conf = has_destructive_confirmation(extra);
    let outcome = execute_provider_containment_with_transport(
        state,
        settings,
        secrets,
        alert,
        &act,
        &note,
        extra,
        conf,
        &actor,
        tx_override,
    )
    .await;
    let src = alert.source.as_str();
    let detail = format!(
        "source={src} action={act} synced={} msg={}",
        outcome.0, outcome.1
    );
    let st = if outcome.0 { "synced" } else { "local" };
    log_audit(state, &actor, &alert.id, st, &detail).await;
    Some(outcome)
}
