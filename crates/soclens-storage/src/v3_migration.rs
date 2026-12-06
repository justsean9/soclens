use crate::{audit_repo, knowledge_repo, queue_repo, DbPool};
use chrono::{DateTime, Utc};
use soclens_core::{AIPolicyConfig, AlertQueueItem, AlertSource, ForensicAuditLog, UiBranding};
use sqlx::{PgPool, Row};

async fn public_table_exists(pg: &PgPool, table: &str) -> bool {
    let full = format!("public.{table}");
    sqlx::query_scalar::<_, Option<String>>("SELECT to_regclass($1)::text")
        .bind(&full)
        .fetch_one(pg)
        .await
        .ok()
        .flatten()
        .is_some()
}

fn epoch_to_utc(epoch: f64) -> DateTime<Utc> {
    if epoch <= 0.0 || !epoch.is_finite() {
        return Utc::now();
    }
    let secs = epoch.trunc() as i64;
    let nanos = ((epoch.fract().abs()) * 1_000_000_000.0) as u32;
    DateTime::<Utc>::from_timestamp(secs, nanos).unwrap_or_else(Utc::now)
}

/// Idempotently migrate legacy v3 `public.*` data into `soclens_v4.*` tables.
pub async fn sync_v3_public_tables_into_v4(pool: &DbPool) {
    let DbPool::Postgres(pg) = pool else {
        return;
    };
    migrate_soc_learnings(pg).await;
    migrate_discovered_tenants(pg, pool).await;
    migrate_ai_policy(pg, pool).await;
    migrate_ui_branding(pg, pool).await;
    migrate_recent_audit_logs(pg, pool).await;
    migrate_alerts_history(pg, pool).await;
}

async fn migrate_soc_learnings(pg: &PgPool) {
    if !public_table_exists(pg, "soc_learnings").await {
        return;
    }
    let _ = sqlx::query(
        "INSERT INTO soclens_v4.soc_learnings (id, tenant_id, tenant_field, tenant_scope, category, title, lesson, status, source, tags_json, created_at)
         SELECT id,
                COALESCE(NULLIF(tenant_id, ''), 'global'),
                COALESCE(tenant_field, ''),
                COALESCE(NULLIF(tenant_scope, ''), 'global'),
                COALESCE(category, 'environment_fact'),
                COALESCE(title, ''),
                COALESCE(content, ''),
                CASE WHEN status = 'active' THEN 'approved' ELSE COALESCE(status, 'pending') END,
                COALESCE(source, 'v3_migration'),
                COALESCE(tags_json, '[]'),
                to_char(to_timestamp(COALESCE(created_at, 0)), 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
         FROM public.soc_learnings
         ON CONFLICT (id) DO NOTHING",
    )
    .execute(pg)
    .await;
}

async fn migrate_discovered_tenants(pg: &PgPool, pool: &DbPool) {
    if public_table_exists(pg, "discovered_tenants").await {
        if let Ok(rows) = sqlx::query(
            "SELECT tenant_id, tenant_field, sources_json, last_seen_at FROM public.discovered_tenants",
        )
        .fetch_all(pg)
        .await
        {
            for r in rows {
                let tid: String = r.try_get("tenant_id").unwrap_or_default();
                let tfield: String = r.try_get("tenant_field").unwrap_or_default();
                let sources_json: String = r.try_get("sources_json").unwrap_or_default();
                let last_seen: f64 = r.try_get("last_seen_at").unwrap_or(0.0);
                if tid.trim().is_empty() {
                    continue;
                }
                let src = serde_json::from_str::<Vec<String>>(&sources_json)
                    .ok()
                    .and_then(|v| v.into_iter().next())
                    .unwrap_or_else(|| "v3_migration".into());
                let seen_str = epoch_to_utc(last_seen).to_rfc3339();
                let _ = sqlx::query(
                    "INSERT INTO soclens_v4.discovered_tenants (tenant_id, tenant_field, source, last_seen_at)
                     VALUES ($1, $2, $3, $4)
                     ON CONFLICT (tenant_id) DO NOTHING",
                )
                .bind(tid.trim())
                .bind(if tfield.trim().is_empty() { "tenant" } else { tfield.trim() })
                .bind(src)
                .bind(seen_str)
                .execute(pg)
                .await;
            }
        }
    }

    if public_table_exists(pg, "s1_site_mappings").await {
        if let Ok(rows) =
            sqlx::query("SELECT site_id, site_name, tenant_id FROM public.s1_site_mappings")
                .fetch_all(pg)
                .await
        {
            for r in rows {
                let tid: String = r.try_get("tenant_id").unwrap_or_default();
                let sname: String = r.try_get("site_name").unwrap_or_default();
                let label = if !tid.trim().is_empty() {
                    tid.trim()
                } else {
                    sname.trim()
                };
                if !label.is_empty() {
                    let _ = knowledge_repo::upsert_discovered_tenant(
                        pool,
                        label,
                        "s1_site",
                        "s1_site_mappings",
                    )
                    .await;
                }
            }
        }
    }
}

pub fn parse_v3_policy_json(raw: &str) -> Option<AIPolicyConfig> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = val.as_object()?;
    let mut cfg = AIPolicyConfig::default();
    if let Some(b) = obj
        .get("ai_kill_switch_active")
        .or_else(|| obj.get("kill_switch_engaged"))
        .and_then(|v| v.as_bool())
    {
        cfg.kill_switch_engaged = b;
    }
    if let Some(n) = obj.get("max_tool_steps").and_then(|v| v.as_u64()) {
        cfg.max_tool_steps = n as u32;
    }
    if let Some(s) = obj
        .get("learning_mode")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cfg.learning_mode = s.to_string();
    }
    if let Some(arr) = obj.get("env_tenant_fields").and_then(|v| v.as_array()) {
        let fields: Vec<String> = arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if !fields.is_empty() {
            cfg.env_tenant_fields = fields;
        }
    }
    if let Some(b) = obj
        .get("auto_splunk_learning_enabled")
        .and_then(|v| v.as_bool())
    {
        cfg.auto_splunk_learning_enabled = b;
    }
    if let Some(b) = obj
        .get("auto_s1_learning_enabled")
        .and_then(|v| v.as_bool())
    {
        cfg.auto_s1_learning_enabled = b;
    }
    if let Some(b) = obj
        .get("auto_rf_learning_enabled")
        .and_then(|v| v.as_bool())
    {
        cfg.auto_rf_learning_enabled = b;
    }
    if let Some(b) = obj
        .get("auto_checkpoint_email_learning_enabled")
        .and_then(|v| v.as_bool())
    {
        cfg.auto_checkpoint_email_learning_enabled = b;
    }
    if let Some(b) = obj
        .get("auto_knowbe4_learning_enabled")
        .and_then(|v| v.as_bool())
    {
        cfg.auto_knowbe4_learning_enabled = b;
    }
    if let Some(arr) = obj.get("disabled_tools").and_then(|v| v.as_array()) {
        cfg.disabled_tools = arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    }
    if let Some(n) = obj.get("max_identical_tool_calls").and_then(|v| v.as_u64()) {
        cfg.max_identical_tool_calls = n as u32;
    }
    if let Some(n) = obj.get("max_same_tool_failures").and_then(|v| v.as_u64()) {
        cfg.max_same_tool_failures = n as u32;
    }
    Some(cfg)
}

async fn migrate_ai_policy(pg: &PgPool, pool: &DbPool) {
    if audit_repo::get_kv_setting(pool, "ai_policy")
        .await
        .ok()
        .flatten()
        .is_some()
    {
        return;
    }
    if !public_table_exists(pg, "ai_policies").await {
        return;
    }
    if let Ok(Some(policy_json)) = sqlx::query_scalar::<_, String>(
        "SELECT policy_json FROM public.ai_policies WHERE profile_name = 'default' ORDER BY updated_at DESC LIMIT 1",
    )
    .fetch_optional(pg)
    .await
    {
        if let Some(cfg) = parse_v3_policy_json(&policy_json) {
            if let Ok(serialized) = serde_json::to_string(&cfg) {
                let _ = audit_repo::set_kv_setting(pool, "ai_policy", &serialized).await;
            }
        }
    }
}

pub fn parse_v3_branding_json(raw: &str) -> Option<UiBranding> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = val.as_object()?;
    let mut b = UiBranding::default();
    if let Some(s) = obj
        .get("app_title")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        b.app_title = s.to_string();
    }
    if let Some(s) = obj
        .get("subtitle")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        b.subtitle = s.to_string();
    }
    if let Some(s) = obj
        .get("logo_text")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        b.logo_text = s.to_string();
    }
    if let Some(s) = obj
        .get("accent_color")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        b.accent_color = s.to_string();
    }
    if let Some(s) = obj.get("banner_text").and_then(|v| v.as_str()) {
        b.banner_text = s.trim().to_string();
    }
    if let Some(s) = obj
        .get("banner_tone")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        b.banner_tone = s.to_string();
    }
    Some(b)
}

async fn migrate_ui_branding(pg: &PgPool, pool: &DbPool) {
    if audit_repo::get_kv_setting(pool, "ui_branding")
        .await
        .ok()
        .flatten()
        .is_some()
    {
        return;
    }
    if !public_table_exists(pg, "ui_branding").await {
        return;
    }
    if let Ok(Some(raw)) = sqlx::query_scalar::<_, String>(
        "SELECT branding_json FROM public.ui_branding WHERE profile_name = 'default' ORDER BY updated_at DESC LIMIT 1",
    )
    .fetch_optional(pg)
    .await
    {
        if let Some(branding) = parse_v3_branding_json(&raw) {
            if let Ok(serialized) = serde_json::to_string(&branding) {
                let _ = audit_repo::set_kv_setting(pool, "ui_branding", &serialized).await;
            }
        }
    }
}

async fn migrate_recent_audit_logs(pg: &PgPool, pool: &DbPool) {
    if !public_table_exists(pg, "audit_logs").await {
        return;
    }
    let existing_cnt: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM soclens_v4.forensic_audit_logs")
            .fetch_one(pg)
            .await
            .unwrap_or(0);
    if existing_cnt > 0 {
        return;
    }
    let Ok(rows) = sqlx::query(
        "SELECT entry_id, analyst_id, event_type, tool_name, event_key, allowed, reason, created_at
         FROM public.audit_logs
         ORDER BY created_at DESC
         LIMIT 250",
    )
    .fetch_all(pg)
    .await
    else {
        return;
    };
    for r in rows {
        let id: String = r.try_get("entry_id").unwrap_or_default();
        if id.trim().is_empty() {
            continue;
        }
        let actor: String = r.try_get("analyst_id").unwrap_or_default();
        let event_type: String = r.try_get("event_type").unwrap_or_default();
        let tool_name: String = r.try_get("tool_name").unwrap_or_default();
        let event_key: String = r.try_get("event_key").unwrap_or_default();
        let allowed: Option<bool> = r.try_get("allowed").ok().flatten();
        let reason: String = r.try_get("reason").unwrap_or_default();
        let created_at: f64 = r.try_get("created_at").unwrap_or(0.0);
        let log = ForensicAuditLog {
            id,
            actor: if actor.trim().is_empty() {
                "system".into()
            } else {
                actor
            },
            action: if event_type.trim().is_empty() {
                "audit".into()
            } else {
                event_type
            },
            target: if !tool_name.trim().is_empty() {
                tool_name
            } else {
                event_key
            },
            status: match allowed {
                Some(false) => "blocked".into(),
                _ => "ok".into(),
            },
            detail: reason,
            created_at: epoch_to_utc(created_at),
        };
        let _ = audit_repo::append_audit_log(pool, &log).await;
    }
}

fn normalize_splunk_status(raw: &str, payload: &serde_json::Value) -> String {
    if let Some(lbl) = payload
        .get("status_label")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return lbl.to_lowercase().replace(' ', "_");
    }
    match raw.trim() {
        "1" => "new".into(),
        "2" => "in_progress".into(),
        "3" => "pending".into(),
        "4" => "resolved".into(),
        "5" => "closed".into(),
        other if !other.is_empty() => other.to_lowercase(),
        _ => "new".into(),
    }
}

async fn load_configured_tenant_fields(pg: &PgPool) -> Vec<String> {
    let mut fields = Vec::new();
    if public_table_exists(pg, "admin_controlled_settings").await {
        if let Ok(rows) = sqlx::query_scalar::<_, String>(
            "SELECT value_text FROM public.admin_controlled_settings
             WHERE setting_key IN ('splunk_es_tenant_field', 'splunk_es_tenant_aliases')",
        )
        .fetch_all(pg)
        .await
        {
            for raw in rows {
                for part in raw.split(',') {
                    let clean = part.trim();
                    if !clean.is_empty()
                        && !fields
                            .iter()
                            .any(|f: &String| f.eq_ignore_ascii_case(clean))
                    {
                        fields.push(clean.to_string());
                    }
                }
            }
        }
    }
    fields
}

fn extract_v3_alert_tenant(payload: &serde_json::Value, configured_fields: &[String]) -> String {
    let mut keys: Vec<&str> = configured_fields.iter().map(String::as_str).collect();
    keys.extend_from_slice(&[
        "tenant_id",
        "tenantId",
        "tenant",
        "siteName",
        "site_name",
        "customer",
        "client",
        "org",
    ]);
    for key in &keys {
        if let Some(v) = payload.get(*key).and_then(|x| x.as_str()) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    if let Some(raw_obj) = payload.get("raw") {
        for key in &keys {
            if let Some(v) = raw_obj.get(*key).and_then(|x| x.as_str()) {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
    }
    if let Some(desc) = payload.get("rule_description").and_then(|v| v.as_str()) {
        for field in configured_fields {
            let marker = format!("{field}=");
            if let Some(idx) = desc.find(&marker) {
                let tail = &desc[idx + marker.len()..];
                let token: String = tail
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                if !token.is_empty() {
                    return token;
                }
            }
        }
    }
    if let Some(title) = payload.get("title").and_then(|v| v.as_str()) {
        if let Some(rest) = title.strip_prefix('[') {
            if let Some(end) = rest.find(']') {
                let cand = rest[..end].trim();
                if !cand.is_empty() && cand.len() <= 32 {
                    return cand.to_string();
                }
            }
        }
    }
    "global".into()
}

fn extract_v3_entities(payload: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    for key in [
        "computerName",
        "src",
        "dest",
        "host",
        "user",
        "entity_name",
        "entity",
        "sha256",
        "sha1",
    ] {
        if let Some(s) = payload
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !out.iter().any(|existing: &String| existing == s) {
                out.push(s.to_string());
            }
        }
    }
    out
}

async fn migrate_alerts_history(pg: &PgPool, pool: &DbPool) {
    if !public_table_exists(pg, "alerts_history").await {
        return;
    }
    let non_demo_cnt: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM soclens_v4.queue_items WHERE source <> 'demo'")
            .fetch_one(pg)
            .await
            .unwrap_or(0);
    if non_demo_cnt > 0 {
        return;
    }

    let configured_tenant_fields = load_configured_tenant_fields(pg).await;
    let Ok(rows) = sqlx::query(
        "SELECT source, alert_id, title, severity, status, occurred_at, fetched_at, payload_json
         FROM public.alerts_history
         ORDER BY occurred_at DESC
         LIMIT 200",
    )
    .fetch_all(pg)
    .await
    else {
        return;
    };

    let mut migrated = 0usize;
    for r in rows {
        let src_raw: String = r.try_get("source").unwrap_or_default();
        let alert_id: String = r.try_get("alert_id").unwrap_or_default();
        let title: String = r.try_get("title").unwrap_or_default();
        let severity: String = r.try_get("severity").unwrap_or_default();
        let status_raw: String = r.try_get("status").unwrap_or_default();
        let occurred_at: f64 = r.try_get("occurred_at").unwrap_or(0.0);
        let fetched_at: f64 = r.try_get("fetched_at").unwrap_or(0.0);
        let payload_str: String = r.try_get("payload_json").unwrap_or_default();
        if alert_id.trim().is_empty() {
            continue;
        }
        let payload: serde_json::Value =
            serde_json::from_str(&payload_str).unwrap_or_else(|_| serde_json::json!({}));

        let (source, id_prefix) = if src_raw.starts_with("es_") {
            (AlertSource::SplunkEs, "splunk")
        } else if src_raw.starts_with("s1_") {
            (AlertSource::SentinelOne, "s1")
        } else if src_raw.starts_with("rf_playbook") {
            (AlertSource::RecordedFuture, "rf_pb")
        } else if src_raw.starts_with("rf_") {
            (AlertSource::RecordedFuture, "rf")
        } else if src_raw.trim().is_empty() {
            (AlertSource::Demo, "hist")
        } else {
            (AlertSource::from_str_lossy(&src_raw), "hist")
        };

        let status = if source == AlertSource::SplunkEs {
            normalize_splunk_status(&status_raw, &payload)
        } else {
            status_raw.trim().to_lowercase()
        };
        let norm_sev = match severity.trim().to_lowercase().as_str() {
            "critical" | "malicious" | "very high" => "critical",
            "high" => "high",
            "moderate" | "medium" | "suspicious" => "medium",
            "low" => "low",
            "informational" | "info" => "info",
            _ => "medium",
        }
        .to_string();

        let assignee = payload
            .get("assignee")
            .or_else(|| payload.get("owner"))
            .or_else(|| payload.get("assignedTo"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.eq_ignore_ascii_case("unassigned"))
            .unwrap_or("")
            .to_string();
        let disposition = payload
            .get("disposition")
            .or_else(|| payload.get("analystVerdict"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "undetermined".into());
        let summary = payload
            .get("rule_description")
            .or_else(|| payload.get("commandLine"))
            .or_else(|| payload.get("rule_name"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Imported from PostgreSQL alert history")
            .to_string();

        let source_label = source.default_display_label();
        let source_category = source.default_category().to_string();
        let item = AlertQueueItem {
            id: format!("{id_prefix}_{alert_id}"),
            workspace_id: "ws_default".into(),
            source,
            external_id: alert_id,
            title: if title.trim().is_empty() {
                "SOC Alert".into()
            } else {
                title
            },
            severity: norm_sev,
            status,
            disposition,
            assignee,
            tenant_id: extract_v3_alert_tenant(&payload, &configured_tenant_fields),
            entities: extract_v3_entities(&payload),
            summary,
            raw_json: payload,
            occurred_at: epoch_to_utc(occurred_at),
            updated_at: epoch_to_utc(if fetched_at > 0.0 {
                fetched_at
            } else {
                occurred_at
            }),
            unread: true,
            source_label,
            source_category,
            ..AlertQueueItem::default()
        };
        if queue_repo::upsert_queue_item(pool, &item).await.is_ok() {
            migrated += 1;
        }
    }

    if migrated > 0 {
        let _ = queue_repo::delete_demo_queue_items(pool, "ws_default").await;
    }
}
