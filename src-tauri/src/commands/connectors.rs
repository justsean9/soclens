use crate::commands::connectors_extra::{append_extended_health_cards, cf_str, sec_str};
pub use crate::commands::connectors_extra::{
    build_checkpoint_email_connector, build_http_client_config, build_knowbe4_connector,
    connector_not_disabled, is_connector_enabled, resolve_connector_http_options,
};
use crate::commands::queue_v2::{
    load_custom_providers, resolve_custom_provider_secret, validate_custom_auth_header,
    validate_custom_poll_url,
};
use crate::state::AppState;
use soclens_ai::providers::{
    discover_ai_models, is_keyless_loopback_openai, resolve_effective_provider, resolve_llm_api_key,
};
use soclens_connectors::generic_ingest::poll_custom_http_provider;
use soclens_connectors::recorded_future::RecordedFutureConnector;
use soclens_connectors::sentinelone::SentinelOneConnector;
use soclens_connectors::splunk::{normalize_and_dedupe_notes, EsClosingSchema, SplunkConnector};
use soclens_connectors::ConnectorError;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, ConnectorSettings, ConnectorSyncReport, ConnectorSyncSourceResult,
    DiscoveredTenant,
};
use soclens_storage::{admin_settings_repo, knowledge_repo, queue_repo, DbPool};
use std::collections::{HashMap, HashSet};
use tauri::{AppHandle, State};
use tauri_plugin_notification::NotificationExt;

pub fn build_splunk_connector(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> SplunkConnector {
    let opt = |s: String| (!s.is_empty()).then_some(s);
    let (ca_bundle, _) = resolve_connector_http_options(settings);
    SplunkConnector {
        base_url: settings.splunk_base_url.clone(),
        token: sec_str(secrets, "splunk_token"),
        username: opt(cf_str(settings, "splunk_username")),
        password: opt(sec_str(secrets, "splunk_password")),
        app: opt(cf_str(settings, "splunk_app")),
        verify_ssl: settings.effective_verify_ssl(),
        ca_bundle,
    }
}

pub fn build_s1_connector(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> SentinelOneConnector {
    let token = secrets
        .get("s1_token")
        .or_else(|| secrets.get("s1_api_token"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    SentinelOneConnector {
        base_url: settings.s1_base_url.clone(),
        api_token: token,
        verify_ssl: settings.effective_verify_ssl(),
    }
}

pub fn build_rf_connector(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> RecordedFutureConnector {
    let token = secrets
        .get("rf_token")
        .or_else(|| secrets.get("rf_api_token"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let verify_ssl = settings.effective_verify_ssl();
    RecordedFutureConnector {
        base_url: settings.rf_base_url.clone(),
        api_token: token,
        verify_ssl,
    }
}

pub async fn get_or_fetch_es_closing_schema_for_instance(
    state: &AppState,
    instance_id: &str,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> Option<EsClosingSchema> {
    if !is_connector_enabled("splunk", settings, secrets) {
        return None;
    }
    let splunk = build_splunk_connector(settings, secrets);
    let base = splunk.base_url.trim();
    if base.is_empty() || !splunk.has_auth() {
        return None;
    }
    let app_key = splunk.app.as_deref().unwrap_or("").trim();
    let norm_inst = instance_id.trim().to_ascii_lowercase();
    let cache_key =
        if norm_inst.is_empty() || norm_inst == soclens_core::multi_instance::DEFAULT_INSTANCE_ID {
            base.to_string()
        } else {
            format!("{norm_inst}::{base}")
        };
    if let Some(cached) = state.get_cached_es_schema(&cache_key, app_key) {
        return Some(cached);
    }
    let (ca_bundle, https_proxy) = resolve_connector_http_options(settings);
    match splunk
        .fetch_es_closing_schema_with_http_options(ca_bundle.as_deref(), https_proxy.as_deref())
        .await
    {
        Ok(schema) => {
            state.set_cached_es_schema(&cache_key, app_key, schema.clone());
            Some(schema)
        }
        Err(_) => None,
    }
}

pub async fn get_or_fetch_es_closing_schema(
    state: &AppState,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> Option<EsClosingSchema> {
    get_or_fetch_es_closing_schema_for_instance(
        state,
        soclens_core::multi_instance::DEFAULT_INSTANCE_ID,
        settings,
        secrets,
    )
    .await
}

fn collect_tenant_fields(settings: &ConnectorSettings, policy_fields: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |raw: &str| {
        let p = raw.trim();
        if !p.is_empty() && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(p)) {
            out.push(p.to_string());
        }
    };
    if let Some(primary) = settings.custom_fields.get("splunk_es_tenant_field") {
        push_unique(primary);
    }
    if let Some(aliases) = settings.custom_fields.get("splunk_es_tenant_aliases") {
        for a in aliases.split(',') {
            push_unique(a);
        }
    }
    for f in policy_fields {
        push_unique(f);
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_sync_batch(
    pool: &DbPool,
    source: &str,
    tenant_field: Option<&str>,
    tenant_src: Option<&str>,
    res: Result<Vec<AlertQueueItem>, ConnectorError>,
    total_synced: &mut usize,
    discovered_set: &mut HashSet<(String, String, String)>,
    sources: &mut Vec<ConnectorSyncSourceResult>,
) {
    match res {
        Ok(items) => {
            let mut count = 0usize;
            for item in items {
                if let (Some(tf), Some(ts)) = (tenant_field, tenant_src) {
                    if !item.tenant_id.trim().is_empty()
                        && !item.tenant_id.eq_ignore_ascii_case("global")
                    {
                        discovered_set.insert((item.tenant_id.clone(), tf.into(), ts.into()));
                    }
                }
                if queue_repo::upsert_queue_item(pool, &item).await.is_ok() {
                    let _ = soclens_storage::entity_repo::ingest_alert_entities(pool, &item).await;
                    count += 1;
                }
            }
            *total_synced += count;
            sources.push(ConnectorSyncSourceResult {
                source: source.into(),
                ok: true,
                synced: count,
                error: None,
            });
        }
        Err(err) => sources.push(ConnectorSyncSourceResult {
            source: source.into(),
            ok: false,
            synced: 0,
            error: Some(redact_secrets(&err.to_string())),
        }),
    }
}

pub async fn sync_connectors_detailed_inner(
    state: &AppState,
) -> Result<ConnectorSyncReport, String> {
    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let policy = state.snapshot()?.policy.clone();
    let tenant_fields = collect_tenant_fields(&settings, &policy.env_tenant_fields);
    let primary_tf = tenant_fields
        .first()
        .cloned()
        .unwrap_or_else(|| "tenant".into());

    let instance_source = |base: &str, inst_id: &str| {
        if inst_id == soclens_core::multi_instance::DEFAULT_INSTANCE_ID {
            base.to_string()
        } else {
            format!("{base}:{inst_id}")
        }
    };
    let stamp_batch = |res: Result<Vec<AlertQueueItem>, ConnectorError>,
                       integ: &str,
                       inst_id: &str,
                       inst_name: &str| {
        res.map(|mut items| {
            for item in &mut items {
                soclens_core::multi_instance::stamp_alert_instance_provenance(
                    item, integ, inst_id, inst_name,
                );
            }
            items
        })
    };

    let mut total_synced = 0usize;
    let mut discovered_set: HashSet<(String, String, String)> = HashSet::new();
    let mut sources = Vec::new();
    let pool = &state.pool();
    let site_map = admin_settings_repo::load_s1_site_tenant_map(pool).await;

    for inst in
        soclens_core::multi_instance::resolve_integration_instances("splunk", &settings, &secrets)
            .into_iter()
            .filter(|i| i.enabled)
    {
        let splunk = build_splunk_connector(&inst.settings, &inst.secrets);
        if splunk.base_url.trim().is_empty() || !splunk.has_auth() {
            continue;
        }
        let inst_tf = collect_tenant_fields(&inst.settings, &policy.env_tenant_fields);
        let inst_primary_tf = inst_tf
            .first()
            .cloned()
            .unwrap_or_else(|| primary_tf.clone());
        let (inst_ca, inst_px) = resolve_connector_http_options(&inst.settings);
        let (mut splunk_res, _es_schema) = tokio::join!(
            splunk.fetch_es_notables_with_http_options(
                "ws_default",
                50,
                &inst_tf,
                inst_px.as_deref(),
            ),
            get_or_fetch_es_closing_schema_for_instance(
                state,
                &inst.instance_id,
                &inst.settings,
                &inst.secrets,
            ),
        );
        if let Ok(ref mut notables) = splunk_res {
            let eids: Vec<String> = notables
                .iter()
                .map(|n| n.external_id.trim().to_string())
                .filter(|id| !id.is_empty())
                .collect();
            if let Ok(mut notes_map) = splunk
                .fetch_notes_bulk_with_http_options(&eids, inst_ca.as_deref(), inst_px.as_deref())
                .await
            {
                for item in notables.iter_mut() {
                    if let Some(fetched) = notes_map.remove(item.external_id.trim()) {
                        let mut combined = std::mem::take(&mut item.notes);
                        combined.extend(fetched);
                        item.notes = normalize_and_dedupe_notes(combined);
                    }
                }
            }
        }
        let src = instance_source("splunk_es", &inst.instance_id);
        record_sync_batch(
            pool,
            &src,
            Some(inst_primary_tf.as_str()),
            Some("splunk_es"),
            stamp_batch(splunk_res, "splunk", &inst.instance_id, &inst.instance_name),
            &mut total_synced,
            &mut discovered_set,
            &mut sources,
        )
        .await;
    }

    for inst in soclens_core::multi_instance::resolve_integration_instances(
        "sentinelone",
        &settings,
        &secrets,
    )
    .into_iter()
    .filter(|i| i.enabled)
    {
        let s1 = build_s1_connector(&inst.settings, &inst.secrets);
        if s1.base_url.trim().is_empty() || s1.api_token.trim().is_empty() {
            continue;
        }
        let (inst_ca, inst_px) = resolve_connector_http_options(&inst.settings);
        let (mut s1_res, s1_sites_res) = tokio::join!(
            s1.fetch_threats_with_site_map_and_http_options(
                "ws_default",
                50,
                &site_map,
                inst_ca.as_deref(),
                inst_px.as_deref(),
            ),
            s1.fetch_sites_with_http_options(100, inst_ca.as_deref(), inst_px.as_deref()),
        );
        if let Ok(sites) = s1_sites_res {
            for site in sites {
                let tid = if !site.tenant_id.trim().is_empty() {
                    site.tenant_id
                } else {
                    site.site_name
                };
                if !tid.trim().is_empty() && !tid.eq_ignore_ascii_case("global") {
                    discovered_set.insert((tid, "s1_site".into(), "sentinelone".into()));
                }
            }
        }
        if let Ok(ref mut threats) = s1_res {
            for chunk in threats.chunks_mut(6) {
                let mut set = tokio::task::JoinSet::new();
                for (idx, item) in chunk.iter().enumerate() {
                    let conn = s1.clone();
                    let tid = item.external_id.clone();
                    let ca = inst_ca.clone();
                    let px = inst_px.clone();
                    set.spawn(async move {
                        let notes = conn
                            .list_threat_notes_with_http_options(&tid, ca.as_deref(), px.as_deref())
                            .await
                            .ok();
                        (idx, notes)
                    });
                }
                while let Some(res) = set.join_next().await {
                    if let Ok((idx, Some(notes))) = res {
                        if !notes.is_empty() {
                            chunk[idx].notes = notes;
                        }
                    }
                }
            }
        }
        let src = instance_source("sentinel_one", &inst.instance_id);
        record_sync_batch(
            pool,
            &src,
            Some("s1_site"),
            Some("sentinelone"),
            stamp_batch(
                s1_res,
                "sentinelone",
                &inst.instance_id,
                &inst.instance_name,
            ),
            &mut total_synced,
            &mut discovered_set,
            &mut sources,
        )
        .await;
    }

    for inst in soclens_core::multi_instance::resolve_integration_instances(
        "recorded_future",
        &settings,
        &secrets,
    )
    .into_iter()
    .filter(|i| i.enabled)
    {
        let rf = build_rf_connector(&inst.settings, &inst.secrets);
        if rf.api_token.trim().is_empty() {
            continue;
        }
        let (inst_ca, inst_px) = resolve_connector_http_options(&inst.settings);
        let (rf_res, rf_pb_res) = tokio::join!(
            rf.fetch_alerts_with_http_options(
                "ws_default",
                50,
                inst_ca.as_deref(),
                inst_px.as_deref(),
            ),
            rf.fetch_playbook_alerts_with_http_options(
                "ws_default",
                50,
                inst_ca.as_deref(),
                inst_px.as_deref(),
            ),
        );
        let src_alerts = instance_source("recorded_future", &inst.instance_id);
        let src_pb = instance_source("recorded_future_playbooks", &inst.instance_id);
        record_sync_batch(
            pool,
            &src_alerts,
            None,
            None,
            stamp_batch(
                rf_res,
                "recorded_future",
                &inst.instance_id,
                &inst.instance_name,
            ),
            &mut total_synced,
            &mut discovered_set,
            &mut sources,
        )
        .await;
        record_sync_batch(
            pool,
            &src_pb,
            None,
            None,
            stamp_batch(
                rf_pb_res,
                "recorded_future",
                &inst.instance_id,
                &inst.instance_name,
            ),
            &mut total_synced,
            &mut discovered_set,
            &mut sources,
        )
        .await;
    }

    for inst in soclens_core::multi_instance::resolve_integration_instances(
        "checkpoint_email",
        &settings,
        &secrets,
    )
    .into_iter()
    .filter(|i| i.enabled)
    {
        let cp = build_checkpoint_email_connector(&inst.settings, &inst.secrets);
        if !cp.config.has_credentials() {
            continue;
        }
        let cp_res = cp.fetch_events("ws_default", 50).await;
        let src = instance_source("checkpoint_harmony_email", &inst.instance_id);
        record_sync_batch(
            pool,
            &src,
            Some("checkpoint_tenant"),
            Some("checkpoint_harmony_email"),
            stamp_batch(
                cp_res,
                "checkpoint_email",
                &inst.instance_id,
                &inst.instance_name,
            ),
            &mut total_synced,
            &mut discovered_set,
            &mut sources,
        )
        .await;
    }

    for inst in
        soclens_core::multi_instance::resolve_integration_instances("knowbe4", &settings, &secrets)
            .into_iter()
            .filter(|i| i.enabled)
    {
        let kb4 = build_knowbe4_connector(&inst.settings, &inst.secrets);
        if !kb4.config.has_phisher() {
            continue;
        }
        let kb4_res = kb4.fetch_phisher_messages("ws_default", 50).await;
        let src = instance_source("knowbe4_phisher", &inst.instance_id);
        record_sync_batch(
            pool,
            &src,
            Some("knowbe4_tenant"),
            Some("knowbe4_phisher"),
            stamp_batch(kb4_res, "knowbe4", &inst.instance_id, &inst.instance_name),
            &mut total_synced,
            &mut discovered_set,
            &mut sources,
        )
        .await;
    }
    let _ = &policy;
    crate::commands::connectors_top25::sync_top25_connectors(
        pool,
        &settings,
        &secrets,
        &mut total_synced,
        &mut discovered_set,
        &mut sources,
    )
    .await;
    crate::commands::grafana_sync::sync_grafana_connectors(
        pool,
        &settings,
        &secrets,
        &tenant_fields,
        &mut total_synced,
        &mut discovered_set,
        &mut sources,
    )
    .await;

    let http_cfg = build_http_client_config(&settings, 20);
    let mut custom_set = tokio::task::JoinSet::new();
    for (idx, cfg) in load_custom_providers(pool).await.into_iter().enumerate() {
        if cfg.poll_url.trim().is_empty() {
            continue;
        }
        if let Err(reason) = validate_custom_poll_url(&cfg.poll_url)
            .and_then(|()| validate_custom_auth_header(&cfg.auth_header).map(|_| ()))
        {
            sources.push(ConnectorSyncSourceResult {
                source: cfg.id,
                ok: false,
                synced: 0,
                error: Some(reason),
            });
            continue;
        }
        let sec = match resolve_custom_provider_secret(&cfg, &secrets) {
            Ok(s) => s,
            Err(reason) => {
                sources.push(ConnectorSyncSourceResult {
                    source: cfg.id,
                    ok: false,
                    synced: 0,
                    error: Some(reason),
                });
                continue;
            }
        };
        let hc = http_cfg.clone();
        custom_set.spawn(async move {
            let res = poll_custom_http_provider(&cfg, sec.as_deref(), &hc).await;
            (idx, cfg.id, res)
        });
    }
    let mut custom_results = Vec::with_capacity(custom_set.len());
    while let Some(joined) = custom_set.join_next().await {
        if let Ok(item) = joined {
            custom_results.push(item);
        }
    }
    custom_results.sort_by_key(|(idx, _, _)| *idx);
    for (_, cfg_id, res) in custom_results {
        record_sync_batch(
            pool,
            &cfg_id,
            Some("tenant"),
            Some(&cfg_id),
            res,
            &mut total_synced,
            &mut discovered_set,
            &mut sources,
        )
        .await;
    }

    let mut tenants_discovered = 0usize;
    for (tid, field, src) in discovered_set {
        if knowledge_repo::upsert_discovered_tenant(pool, &tid, &field, &src)
            .await
            .is_ok()
        {
            tenants_discovered += 1;
        }
    }
    if total_synced > 0 {
        let _ = queue_repo::delete_demo_queue_items(pool, "ws_default").await;
        state
            .storage()
            .emit_sync("queue_updated", "queue", "ws_default", "default");
    }
    Ok(ConnectorSyncReport {
        total_synced,
        tenants_discovered,
        sources,
    })
}

#[tauri::command]
pub async fn sync_connectors_detailed<R: tauri::Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppState>,
) -> Result<ConnectorSyncReport, String> {
    crate::commands::auth::require_unlocked(&state)?;
    let report = sync_connectors_detailed_inner(&state).await?;
    let prefs = state.snapshot()?.preferences.clone();
    if report.total_synced > 0 && prefs.desktop_notifications {
        let _ = app
            .notification()
            .builder()
            .title("SOCLens Queue Sync")
            .body(format!(
                "Synced {} alerts from configured connectors.",
                report.total_synced
            ))
            .show();
    }
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn health_card(
    id: &str,
    label: &str,
    configured: bool,
    ok: bool,
    status: &str,
    detail: String,
    error: String,
    source: String,
) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "label": label,
        "configured": configured,
        "ok": ok,
        "status": status,
        "detail": redact_secrets(&detail),
        "error": redact_secrets(&error),
        "source": source,
    })
}

pub(crate) fn probe_res(
    res: Result<String, ConnectorError>,
) -> (bool, &'static str, String, String) {
    match res {
        Ok(detail) => (true, "healthy", detail, String::new()),
        Err(e) => {
            let msg = redact_secrets(&e.to_string());
            (false, "error", msg.clone(), msg)
        }
    }
}

pub async fn test_connector_health_inner(
    state: &AppState,
) -> Result<Vec<serde_json::Value>, String> {
    test_connector_health_mode_inner(state, false).await
}

pub async fn test_connector_health_mode_inner(
    state: &AppState,
    live: bool,
) -> Result<Vec<serde_json::Value>, String> {
    let is_admin = crate::commands::rbac::is_caller_admin(state)?;
    let settings = state.snapshot()?.settings.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let secret_sources = state.effective_secret_sources_snapshot()?;
    let db_ctrl_count = if is_admin {
        state.snapshot().map(|s| s.db_admin_rows.len()).unwrap_or(0)
    } else {
        0
    };

    let db_dialect = match &state.pool() {
        DbPool::Sqlite(_) => "sqlite",
        DbPool::Postgres(_) => "postgres",
    };
    let llm_prov = resolve_effective_provider(&settings, None);
    let ai_cfg = !llm_prov.is_empty()
        && (!resolve_llm_api_key(&llm_prov, &secrets).is_empty()
            || llm_prov == "ollama"
            || is_keyless_loopback_openai(
                &llm_prov,
                &soclens_ai::providers::resolve_provider_base_url(&llm_prov, &settings),
            ));
    let src_of = |key: &str| {
        secret_sources
            .get(key)
            .cloned()
            .unwrap_or_else(|| "unset".into())
    };
    let inst_src_of = |integ: &str, inst_id: &str, canon_key: &str| {
        let k = soclens_core::multi_instance::integration_instance_secret_key(
            integ, inst_id, canon_key,
        );
        secret_sources
            .get(&k)
            .or_else(|| {
                (inst_id == soclens_core::multi_instance::DEFAULT_INSTANCE_ID)
                    .then(|| secret_sources.get(canon_key))
                    .flatten()
            })
            .cloned()
            .unwrap_or_else(|| "unset".into())
    };
    let inst_card_id = |base: &str, inst_id: &str| {
        if inst_id == soclens_core::multi_instance::DEFAULT_INSTANCE_ID {
            base.to_string()
        } else {
            format!("{base}:{inst_id}")
        }
    };
    let inst_card_label = |base_label: &str, inst_id: &str, inst_name: &str| {
        if inst_id == soclens_core::multi_instance::DEFAULT_INSTANCE_ID {
            base_label.to_string()
        } else {
            format!("{base_label} · {inst_name}")
        }
    };
    let cfg_st = |b: bool, en: bool| {
        if !en {
            "disabled"
        } else if b {
            "configured"
        } else {
            "unconfigured"
        }
    };
    let ai_src = match llm_prov.as_str() {
        "gemini" => src_of("gemini_api_key"),
        "anthropic" => src_of("anthropic_api_key"),
        "openai" => {
            let dedicated = src_of("openai_api_key");
            if dedicated == "unset" {
                src_of("rf_llm_api_key")
            } else {
                dedicated
            }
        }
        "ollama" => {
            let dedicated = src_of("ollama_api_key");
            if dedicated == "unset" {
                "local".into()
            } else {
                dedicated
            }
        }
        _ => src_of("rf_llm_api_key"),
    };
    let (db_ok, db_err) = if is_admin {
        match state.storage().list_workspaces().await {
            Ok(_) => (true, String::new()),
            Err(e) => (false, redact_secrets(&e.to_string())),
        }
    } else {
        (true, String::new())
    };

    let ai_st = if !live {
        let ai_dt = if !ai_cfg {
            "No LLM provider configured".into()
        } else if settings.llm_model.trim().is_empty() {
            llm_prov.clone()
        } else {
            format!("{llm_prov}/{}", settings.llm_model)
        };
        (ai_cfg, cfg_st(ai_cfg, true), ai_dt, String::new())
    } else if !ai_cfg {
        (
            false,
            "unconfigured",
            "No LLM provider configured".into(),
            String::new(),
        )
    } else {
        let cat = discover_ai_models(&settings, &secrets, Some(&llm_prov), None, true).await;
        if let Some(e) = cat
            .get("providers")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
        {
            let ok = e.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            let cnt = e
                .get("models")
                .and_then(|v| v.as_array())
                .map(Vec::len)
                .unwrap_or(0);
            let err = e
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let dialect = e
                .get("detected_dialect")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if ok {
                let model_part = if settings.llm_model.trim().is_empty() {
                    format!("{llm_prov} ({cnt} models)")
                } else {
                    format!("{llm_prov}/{} ({cnt} models)", settings.llm_model)
                };
                let lbl = if let Some(d) = dialect {
                    format!("{model_part} [{d}]")
                } else {
                    model_part
                };
                (true, "healthy", lbl, String::new())
            } else {
                (false, "error", err.clone(), err)
            }
        } else {
            (true, "configured", llm_prov.clone(), String::new())
        }
    };

    let mut cards = Vec::new();

    let rf_instances = soclens_core::multi_instance::resolve_integration_instances(
        "recorded_future",
        &settings,
        &secrets,
    );
    if rf_instances.is_empty() {
        let rf_en = is_connector_enabled("recorded_future", &settings, &secrets);
        let rf_dt = if !rf_en {
            "Recorded Future integration is disabled".into()
        } else {
            "No RF token configured".into()
        };
        cards.push(health_card(
            "recorded_future",
            "Recorded Future",
            false,
            false,
            cfg_st(false, rf_en),
            rf_dt,
            String::new(),
            src_of("rf_api_token"),
        ));
    } else {
        for inst in rf_instances {
            let rf = build_rf_connector(&inst.settings, &inst.secrets);
            let rf_cfg = inst.enabled && !rf.api_token.trim().is_empty();
            let (inst_ca, inst_px) = resolve_connector_http_options(&inst.settings);
            let (ok, st, dt, er) = if !live {
                let dt = if !inst.enabled {
                    "Recorded Future integration is disabled".into()
                } else if !rf_cfg {
                    "No RF token configured".into()
                } else if inst.settings.rf_base_url.is_empty() {
                    "RF API token configured".into()
                } else {
                    inst.settings.rf_base_url.clone()
                };
                (rf_cfg, cfg_st(rf_cfg, inst.enabled), dt, String::new())
            } else if rf_cfg {
                probe_res(
                    rf.check_connection_with_http_options(inst_ca.as_deref(), inst_px.as_deref())
                        .await,
                )
            } else {
                (
                    false,
                    cfg_st(false, inst.enabled),
                    "No RF token configured".into(),
                    String::new(),
                )
            };
            cards.push(health_card(
                &inst_card_id("recorded_future", &inst.instance_id),
                &inst_card_label("Recorded Future", &inst.instance_id, &inst.instance_name),
                rf_cfg,
                ok,
                st,
                dt,
                er,
                inst_src_of("recorded_future", &inst.instance_id, "rf_api_token"),
            ));
        }
    }

    let sp_instances =
        soclens_core::multi_instance::resolve_integration_instances("splunk", &settings, &secrets);
    if sp_instances.is_empty() {
        let sp_en = is_connector_enabled("splunk", &settings, &secrets);
        let sp_st_str = cfg_st(false, sp_en);
        let sp_dt = if !sp_en {
            "Splunk integration is disabled"
        } else {
            "Splunk host/token unset"
        };
        let es_dt = if !sp_en {
            "Splunk integration is disabled"
        } else {
            "Splunk ES host/token unset"
        };
        cards.push(health_card(
            "splunk",
            "Splunk Core",
            false,
            false,
            sp_st_str,
            sp_dt.into(),
            String::new(),
            src_of("splunk_token"),
        ));
        cards.push(health_card(
            "splunk_es",
            "Splunk ES",
            false,
            false,
            sp_st_str,
            es_dt.into(),
            String::new(),
            src_of("splunk_token"),
        ));
    } else {
        for inst in sp_instances {
            let splunk = build_splunk_connector(&inst.settings, &inst.secrets);
            let sp_cfg = inst.enabled && !splunk.base_url.trim().is_empty() && splunk.has_auth();
            let (_, inst_px) = resolve_connector_http_options(&inst.settings);
            let (sp_st, es_st) = if !live {
                let sp_dt = if !inst.enabled {
                    "Splunk integration is disabled".into()
                } else if sp_cfg {
                    inst.settings.splunk_base_url.clone()
                } else {
                    "Splunk host/token unset".into()
                };
                let es_dt = if !inst.enabled {
                    "Splunk integration is disabled".into()
                } else if sp_cfg {
                    "Enterprise Security notables ready".into()
                } else {
                    "Splunk ES host/token unset".into()
                };
                (
                    (sp_cfg, cfg_st(sp_cfg, inst.enabled), sp_dt, String::new()),
                    (sp_cfg, cfg_st(sp_cfg, inst.enabled), es_dt, String::new()),
                )
            } else if sp_cfg {
                tokio::join!(
                    async {
                        probe_res(
                            splunk
                                .check_connection_with_http_options(inst_px.as_deref())
                                .await,
                        )
                    },
                    async {
                        probe_res(
                            splunk
                                .check_es_access_with_http_options(inst_px.as_deref())
                                .await,
                        )
                    },
                )
            } else {
                (
                    (
                        false,
                        cfg_st(false, inst.enabled),
                        "Splunk host/token unset".into(),
                        String::new(),
                    ),
                    (
                        false,
                        cfg_st(false, inst.enabled),
                        "Splunk ES host/token unset".into(),
                        String::new(),
                    ),
                )
            };
            let src = inst_src_of("splunk", &inst.instance_id, "splunk_token");
            cards.push(health_card(
                &inst_card_id("splunk", &inst.instance_id),
                &inst_card_label("Splunk Core", &inst.instance_id, &inst.instance_name),
                sp_cfg,
                sp_st.0,
                sp_st.1,
                sp_st.2,
                sp_st.3,
                src.clone(),
            ));
            cards.push(health_card(
                &inst_card_id("splunk_es", &inst.instance_id),
                &inst_card_label("Splunk ES", &inst.instance_id, &inst.instance_name),
                sp_cfg,
                es_st.0,
                es_st.1,
                es_st.2,
                es_st.3,
                src,
            ));
        }
    }

    let s1_instances = soclens_core::multi_instance::resolve_integration_instances(
        "sentinelone",
        &settings,
        &secrets,
    );
    if s1_instances.is_empty() {
        let s1_en = is_connector_enabled("sentinelone", &settings, &secrets);
        let s1_dt = if !s1_en {
            "SentinelOne integration is disabled"
        } else {
            "S1 URL/token unset"
        };
        cards.push(health_card(
            "sentinelone",
            "SentinelOne",
            false,
            false,
            cfg_st(false, s1_en),
            s1_dt.into(),
            String::new(),
            src_of("s1_api_token"),
        ));
    } else {
        for inst in s1_instances {
            let s1 = build_s1_connector(&inst.settings, &inst.secrets);
            let s1_cfg =
                inst.enabled && !s1.base_url.trim().is_empty() && !s1.api_token.trim().is_empty();
            let (inst_ca, inst_px) = resolve_connector_http_options(&inst.settings);
            let (ok, st, dt, er) = if !live {
                let dt = if !inst.enabled {
                    "SentinelOne integration is disabled".into()
                } else if s1_cfg {
                    inst.settings.s1_base_url.clone()
                } else {
                    "S1 URL/token unset".into()
                };
                (s1_cfg, cfg_st(s1_cfg, inst.enabled), dt, String::new())
            } else if s1_cfg {
                probe_res(
                    s1.check_connection_with_http_options(inst_ca.as_deref(), inst_px.as_deref())
                        .await,
                )
            } else {
                (
                    false,
                    cfg_st(false, inst.enabled),
                    "S1 URL/token unset".into(),
                    String::new(),
                )
            };
            cards.push(health_card(
                &inst_card_id("sentinelone", &inst.instance_id),
                &inst_card_label("SentinelOne", &inst.instance_id, &inst.instance_name),
                s1_cfg,
                ok,
                st,
                dt,
                er,
                inst_src_of("sentinelone", &inst.instance_id, "s1_api_token"),
            ));
        }
    }

    cards.push(health_card(
        "database",
        "Database",
        true,
        db_ok,
        if db_ok { "healthy" } else { "error" },
        format!("{db_dialect} active pool ({db_ctrl_count} DB-controlled keys)"),
        db_err,
        db_dialect.into(),
    ));
    cards.push(health_card(
        "ai",
        "LLM Provider",
        ai_cfg,
        ai_st.0,
        ai_st.1,
        ai_st.2,
        ai_st.3,
        ai_src,
    ));
    append_extended_health_cards(
        &state.pool(),
        &settings,
        &secrets,
        &secret_sources,
        live,
        &mut cards,
    )
    .await;
    Ok(cards)
}

#[tauri::command]
pub async fn list_discovered_tenants(
    state: State<'_, AppState>,
) -> Result<Vec<DiscoveredTenant>, crate::ipc_error::IpcError> {
    crate::commands::auth::require_unlocked(&state).map_err(crate::ipc_error::IpcError::from)?;
    knowledge_repo::list_discovered_tenants(&state.pool())
        .await
        .map_err(|e| crate::ipc_error::IpcError::from(e.to_string()))
}
