use crate::commands::connectors_extra::{append_extended_health_cards, cf_str, sec_str};
pub use crate::commands::connectors_extra::{
    build_checkpoint_email_connector, build_http_client_config, build_knowbe4_connector,
    connector_not_disabled, resolve_connector_http_options,
};
use crate::commands::queue_v2::{
    load_custom_providers, resolve_custom_provider_secret, validate_custom_auth_header,
    validate_custom_poll_url,
};
use crate::state::AppState;
use soclens_ai::learning::can_run_background_env_scan;
use soclens_ai::providers::{discover_ai_models, resolve_llm_api_key};
use soclens_connectors::generic_ingest::poll_custom_http_provider;
use soclens_connectors::recorded_future::RecordedFutureConnector;
use soclens_connectors::sentinelone::SentinelOneConnector;
use soclens_connectors::splunk::{normalize_and_dedupe_notes, EsClosingSchema, SplunkConnector};
use soclens_connectors::ConnectorError;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, ConnectorSettings, ConnectorSyncReport, ConnectorSyncSourceResult,
    DiscoveredTenant, KnowledgeDiscoveryReport,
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
        verify_ssl: settings.splunk_verify_ssl,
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
        verify_ssl: settings.s1_verify_ssl,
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
    let verify_ssl = settings
        .custom_fields
        .get("rf_verify_ssl")
        .or_else(|| settings.custom_fields.get("verify_ssl"))
        .map(|v| !v.eq_ignore_ascii_case("false") && v != "0")
        .unwrap_or(true);
    RecordedFutureConnector {
        base_url: settings.rf_base_url.clone(),
        api_token: token,
        verify_ssl,
    }
}

pub async fn get_or_fetch_es_closing_schema(
    state: &AppState,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> Option<EsClosingSchema> {
    let splunk = build_splunk_connector(settings, secrets);
    let base = splunk.base_url.trim();
    if base.is_empty() || !splunk.has_auth() {
        return None;
    }
    let app_key = splunk.app.as_deref().unwrap_or("").trim();
    if let Some(cached) = state.get_cached_es_schema(base, app_key) {
        return Some(cached);
    }
    let (ca_bundle, https_proxy) = resolve_connector_http_options(settings);
    match splunk
        .fetch_es_closing_schema_with_http_options(ca_bundle.as_deref(), https_proxy.as_deref())
        .await
    {
        Ok(schema) => {
            state.set_cached_es_schema(base, app_key, schema.clone());
            Some(schema)
        }
        Err(_) => None,
    }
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
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let policy = state.policy.lock().map_err(|e| e.to_string())?.clone();
    let tenant_fields = collect_tenant_fields(&settings, &policy.env_tenant_fields);
    let primary_tf = tenant_fields
        .first()
        .cloned()
        .unwrap_or_else(|| "tenant".into());

    let (ca_bundle, https_proxy) = resolve_connector_http_options(&settings);
    let splunk = build_splunk_connector(&settings, &secrets);
    let s1 = build_s1_connector(&settings, &secrets);
    let rf = build_rf_connector(&settings, &secrets);
    let cp = build_checkpoint_email_connector(&settings, &secrets);
    let kb4 = build_knowbe4_connector(&settings, &secrets);
    let cp_on = cp.config.has_credentials()
        && connector_not_disabled(&settings, "checkpoint_email_enabled");
    let kb4_on = kb4.config.has_phisher() && connector_not_disabled(&settings, "knowbe4_enabled");
    let site_map = admin_settings_repo::load_s1_site_tenant_map(&state.storage.pool).await;

    let (mut splunk_res, mut s1_res, s1_sites_res, rf_res, rf_pb_res, cp_res, kb4_res, _es_schema) = tokio::join!(
        async {
            if splunk.base_url.trim().is_empty() || !splunk.has_auth() {
                None
            } else {
                Some(
                    splunk
                        .fetch_es_notables_with_http_options(
                            "ws_default",
                            50,
                            &tenant_fields,
                            https_proxy.as_deref(),
                        )
                        .await,
                )
            }
        },
        async {
            if s1.base_url.trim().is_empty() || s1.api_token.trim().is_empty() {
                None
            } else {
                Some(
                    s1.fetch_threats_with_site_map_and_http_options(
                        "ws_default",
                        50,
                        &site_map,
                        ca_bundle.as_deref(),
                        https_proxy.as_deref(),
                    )
                    .await,
                )
            }
        },
        async {
            if s1.base_url.trim().is_empty() || s1.api_token.trim().is_empty() {
                None
            } else {
                Some(
                    s1.fetch_sites_with_http_options(
                        100,
                        ca_bundle.as_deref(),
                        https_proxy.as_deref(),
                    )
                    .await,
                )
            }
        },
        async {
            if rf.api_token.trim().is_empty() {
                None
            } else {
                Some(
                    rf.fetch_alerts_with_http_options(
                        "ws_default",
                        50,
                        ca_bundle.as_deref(),
                        https_proxy.as_deref(),
                    )
                    .await,
                )
            }
        },
        async {
            if rf.api_token.trim().is_empty() {
                None
            } else {
                Some(
                    rf.fetch_playbook_alerts_with_http_options(
                        "ws_default",
                        50,
                        ca_bundle.as_deref(),
                        https_proxy.as_deref(),
                    )
                    .await,
                )
            }
        },
        async {
            if cp_on {
                Some(cp.fetch_events("ws_default", 50).await)
            } else {
                None
            }
        },
        async {
            if kb4_on {
                Some(kb4.fetch_phisher_messages("ws_default", 50).await)
            } else {
                None
            }
        },
        get_or_fetch_es_closing_schema(state, &settings, &secrets),
    );

    if let Some(Ok(ref mut notables)) = splunk_res {
        let eids: Vec<String> = notables
            .iter()
            .map(|n| n.external_id.trim().to_string())
            .filter(|id| !id.is_empty())
            .collect();
        if let Ok(mut notes_map) = splunk
            .fetch_notes_bulk_with_http_options(&eids, ca_bundle.as_deref(), https_proxy.as_deref())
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

    if let Some(Ok(ref mut threats)) = s1_res {
        for chunk in threats.chunks_mut(6) {
            let mut set = tokio::task::JoinSet::new();
            for (idx, item) in chunk.iter().enumerate() {
                let conn = s1.clone();
                let tid = item.external_id.clone();
                let ca = ca_bundle.clone();
                let px = https_proxy.clone();
                set.spawn(async move {
                    let notes = conn
                        .list_threat_notes_with_http_options(&tid, ca.as_deref(), px.as_deref())
                        .await
                        .ok();
                    (idx, notes)
                });
            }
            while let Some(Ok((idx, Some(notes)))) = set.join_next().await {
                if !notes.is_empty() {
                    chunk[idx].notes = notes;
                }
            }
        }
    }

    let mut total_synced = 0usize;
    let mut discovered_set: HashSet<(String, String, String)> = HashSet::new();
    let mut sources = Vec::new();
    let pool = &state.storage.pool;

    if let Some(Ok(sites)) = s1_sites_res {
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

    let batches = [
        (
            "splunk_es",
            Some(primary_tf.as_str()),
            Some("splunk_es"),
            splunk_res,
        ),
        ("sentinel_one", Some("s1_site"), Some("sentinelone"), s1_res),
        ("recorded_future", None, None, rf_res),
        ("recorded_future_playbooks", None, None, rf_pb_res),
        (
            "checkpoint_harmony_email",
            Some("checkpoint_tenant"),
            Some("checkpoint_harmony_email"),
            cp_res,
        ),
        (
            "knowbe4_phisher",
            Some("knowbe4_tenant"),
            Some("knowbe4_phisher"),
            kb4_res,
        ),
    ];
    for (src, tf, ts, res_opt) in batches {
        if let Some(res) = res_opt {
            record_sync_batch(
                pool,
                src,
                tf,
                ts,
                res,
                &mut total_synced,
                &mut discovered_set,
                &mut sources,
            )
            .await;
        }
    }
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
    for cfg in load_custom_providers(pool).await {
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
        let res = poll_custom_http_provider(&cfg, sec.as_deref(), &http_cfg).await;
        record_sync_batch(
            pool,
            &cfg.id,
            Some("tenant"),
            Some(&cfg.id),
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
            .storage
            .emit_sync("queue_updated", "queue", "ws_default", "default");
    }
    Ok(ConnectorSyncReport {
        total_synced,
        tenants_discovered,
        sources,
    })
}

#[tauri::command]
pub async fn sync_connectors_detailed(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ConnectorSyncReport, String> {
    let report = sync_connectors_detailed_inner(&state).await?;
    let prefs = state.preferences.lock().map_err(|e| e.to_string())?.clone();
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
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let secret_sources = state.effective_secret_sources_snapshot()?;
    let db_ctrl_count = if is_admin {
        state.db_admin_rows.lock().map(|g| g.len()).unwrap_or(0)
    } else {
        0
    };

    let (ca_bundle, https_proxy) = resolve_connector_http_options(&settings);
    let splunk = build_splunk_connector(&settings, &secrets);
    let s1 = build_s1_connector(&settings, &secrets);
    let rf = build_rf_connector(&settings, &secrets);

    let rf_cfg = !rf.api_token.trim().is_empty();
    let sp_cfg = !splunk.base_url.trim().is_empty() && splunk.has_auth();
    let s1_cfg = !s1.base_url.trim().is_empty() && !s1.api_token.trim().is_empty();
    let db_dialect = match &state.storage.pool {
        DbPool::Sqlite(_) => "sqlite",
        DbPool::Postgres(_) => "postgres",
    };
    let llm_prov = settings.llm_provider.trim().to_lowercase();
    let ai_cfg = !llm_prov.is_empty()
        && (!resolve_llm_api_key(&llm_prov, &secrets).is_empty() || llm_prov == "ollama");
    let src_of = |key: &str| {
        secret_sources
            .get(key)
            .cloned()
            .unwrap_or_else(|| "unset".into())
    };
    let ai_src = match llm_prov.as_str() {
        "gemini" => src_of("gemini_api_key"),
        "anthropic" => src_of("anthropic_api_key"),
        "ollama" => "local".into(),
        _ => src_of("rf_llm_api_key"),
    };
    let (db_ok, db_err) = if is_admin {
        match state.storage.list_workspaces().await {
            Ok(_) => (true, String::new()),
            Err(e) => (false, redact_secrets(&e.to_string())),
        }
    } else {
        (true, String::new())
    };

    let (rf_st, sp_st, es_st, s1_st, ai_st) = if !live {
        let rf_dt = if !rf_cfg {
            "No RF token configured".into()
        } else if settings.rf_base_url.is_empty() {
            "RF API token configured".into()
        } else {
            settings.rf_base_url.clone()
        };
        let ai_dt = if !ai_cfg {
            "No LLM provider configured".into()
        } else if settings.llm_model.trim().is_empty() {
            llm_prov.clone()
        } else {
            format!("{llm_prov}/{}", settings.llm_model)
        };
        let cfg_st = |b: bool| if b { "configured" } else { "unconfigured" };
        (
            (rf_cfg, cfg_st(rf_cfg), rf_dt, String::new()),
            (
                sp_cfg,
                cfg_st(sp_cfg),
                if sp_cfg {
                    settings.splunk_base_url.clone()
                } else {
                    "Splunk host/token unset".into()
                },
                String::new(),
            ),
            (
                sp_cfg,
                cfg_st(sp_cfg),
                if sp_cfg {
                    "Enterprise Security notables ready".into()
                } else {
                    "Splunk ES host/token unset".into()
                },
                String::new(),
            ),
            (
                s1_cfg,
                cfg_st(s1_cfg),
                if s1_cfg {
                    settings.s1_base_url.clone()
                } else {
                    "S1 URL/token unset".into()
                },
                String::new(),
            ),
            (ai_cfg, cfg_st(ai_cfg), ai_dt, String::new()),
        )
    } else {
        tokio::join!(
            async {
                if rf_cfg {
                    probe_res(
                        rf.check_connection_with_http_options(
                            ca_bundle.as_deref(),
                            https_proxy.as_deref(),
                        )
                        .await,
                    )
                } else {
                    (
                        false,
                        "unconfigured",
                        "No RF token configured".into(),
                        String::new(),
                    )
                }
            },
            async {
                if sp_cfg {
                    probe_res(
                        splunk
                            .check_connection_with_http_options(https_proxy.as_deref())
                            .await,
                    )
                } else {
                    (
                        false,
                        "unconfigured",
                        "Splunk host/token unset".into(),
                        String::new(),
                    )
                }
            },
            async {
                if sp_cfg {
                    probe_res(
                        splunk
                            .check_es_access_with_http_options(https_proxy.as_deref())
                            .await,
                    )
                } else {
                    (
                        false,
                        "unconfigured",
                        "Splunk ES host/token unset".into(),
                        String::new(),
                    )
                }
            },
            async {
                if s1_cfg {
                    probe_res(
                        s1.check_connection_with_http_options(
                            ca_bundle.as_deref(),
                            https_proxy.as_deref(),
                        )
                        .await,
                    )
                } else {
                    (
                        false,
                        "unconfigured",
                        "S1 URL/token unset".into(),
                        String::new(),
                    )
                }
            },
            async {
                if !ai_cfg {
                    return (
                        false,
                        "unconfigured",
                        "No LLM provider configured".into(),
                        String::new(),
                    );
                }
                let cat =
                    discover_ai_models(&settings, &secrets, Some(&llm_prov), None, true).await;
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
                    if ok {
                        let lbl = if settings.llm_model.trim().is_empty() {
                            format!("{llm_prov} ({cnt} models)")
                        } else {
                            format!("{llm_prov}/{} ({cnt} models)", settings.llm_model)
                        };
                        (true, "healthy", lbl, String::new())
                    } else {
                        (false, "error", err.clone(), err)
                    }
                } else {
                    (true, "configured", llm_prov.clone(), String::new())
                }
            }
        )
    };

    let mut cards = vec![
        health_card(
            "recorded_future",
            "Recorded Future",
            rf_cfg,
            rf_st.0,
            rf_st.1,
            rf_st.2,
            rf_st.3,
            src_of("rf_api_token"),
        ),
        health_card(
            "splunk",
            "Splunk Core",
            sp_cfg,
            sp_st.0,
            sp_st.1,
            sp_st.2,
            sp_st.3,
            src_of("splunk_token"),
        ),
        health_card(
            "splunk_es",
            "Splunk ES",
            sp_cfg,
            es_st.0,
            es_st.1,
            es_st.2,
            es_st.3,
            src_of("splunk_token"),
        ),
        health_card(
            "sentinelone",
            "SentinelOne",
            s1_cfg,
            s1_st.0,
            s1_st.1,
            s1_st.2,
            s1_st.3,
            src_of("s1_api_token"),
        ),
        health_card(
            "database",
            "Database",
            true,
            db_ok,
            if db_ok { "healthy" } else { "error" },
            format!("{db_dialect} active pool ({db_ctrl_count} DB-controlled keys)"),
            db_err,
            db_dialect.into(),
        ),
        health_card(
            "ai",
            "LLM Provider",
            ai_cfg,
            ai_st.0,
            ai_st.1,
            ai_st.2,
            ai_st.3,
            ai_src,
        ),
    ];
    append_extended_health_cards(
        &state.storage.pool,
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
) -> Result<Vec<DiscoveredTenant>, String> {
    knowledge_repo::list_discovered_tenants(&state.storage.pool)
        .await
        .map_err(|e| e.to_string())
}

pub(crate) async fn record_discovery(
    pool: &DbPool,
    source: &str,
    tenant_field: &str,
    scan_src: &str,
    res: Result<Vec<AlertQueueItem>, ConnectorError>,
    tenants_discovered: &mut usize,
    sources: &mut Vec<ConnectorSyncSourceResult>,
) {
    match res {
        Ok(items) => {
            let mut cnt = 0usize;
            for item in items {
                if !item.tenant_id.trim().is_empty()
                    && !item.tenant_id.eq_ignore_ascii_case("global")
                    && knowledge_repo::upsert_discovered_tenant(
                        pool,
                        &item.tenant_id,
                        tenant_field,
                        scan_src,
                    )
                    .await
                    .is_ok()
                {
                    cnt += 1;
                }
            }
            *tenants_discovered += cnt;
            sources.push(ConnectorSyncSourceResult {
                source: source.into(),
                ok: true,
                synced: cnt,
                error: None,
            });
        }
        Err(e) => sources.push(ConnectorSyncSourceResult {
            source: source.into(),
            ok: false,
            synced: 0,
            error: Some(redact_secrets(&e.to_string())),
        }),
    }
}

pub async fn run_knowledge_discovery_inner(
    state: &AppState,
) -> Result<KnowledgeDiscoveryReport, String> {
    let settings = state.settings.lock().map_err(|e| e.to_string())?.clone();
    let secrets = state.effective_secrets_snapshot()?;
    let policy = state.policy.lock().map_err(|e| e.to_string())?.clone();
    let tenant_fields = collect_tenant_fields(&settings, &policy.env_tenant_fields);
    let primary_field = tenant_fields
        .first()
        .cloned()
        .unwrap_or_else(|| "tenant".into());

    let mut tenants_discovered = 0usize;
    let mut learnings_staged = 0usize;
    let mut sources = Vec::new();
    let pool = &state.storage.pool;

    if let Ok(items) = queue_repo::list_queue_items(pool, "ws_default").await {
        for item in items {
            if !item.tenant_id.trim().is_empty()
                && !item.tenant_id.eq_ignore_ascii_case("global")
                && knowledge_repo::upsert_discovered_tenant(
                    pool,
                    &item.tenant_id,
                    &primary_field,
                    "passive_queue",
                )
                .await
                .is_ok()
            {
                tenants_discovered += 1;
            }
        }
    }

    let (ca_bundle, https_proxy) = resolve_connector_http_options(&settings);
    if can_run_background_env_scan("sentinelone", &policy) {
        let s1 = build_s1_connector(&settings, &secrets);
        if !s1.base_url.trim().is_empty() && !s1.api_token.trim().is_empty() {
            match s1
                .fetch_sites_with_http_options(100, ca_bundle.as_deref(), https_proxy.as_deref())
                .await
            {
                Ok(sites) => {
                    let mut cnt = 0usize;
                    for s in sites {
                        let tid = if !s.tenant_id.trim().is_empty() {
                            s.tenant_id
                        } else {
                            s.site_name
                        };
                        if !tid.trim().is_empty()
                            && knowledge_repo::upsert_discovered_tenant(
                                pool,
                                &tid,
                                "s1_site",
                                "sentinelone_scan",
                            )
                            .await
                            .is_ok()
                        {
                            cnt += 1;
                        }
                    }
                    tenants_discovered += cnt;
                    sources.push(ConnectorSyncSourceResult {
                        source: "sentinelone".into(),
                        ok: true,
                        synced: cnt,
                        error: None,
                    });
                }
                Err(e) => sources.push(ConnectorSyncSourceResult {
                    source: "sentinelone".into(),
                    ok: false,
                    synced: 0,
                    error: Some(redact_secrets(&e.to_string())),
                }),
            }
        }
    }
    if can_run_background_env_scan("splunk", &policy) {
        let sp = build_splunk_connector(&settings, &secrets);
        if !sp.base_url.trim().is_empty() && sp.has_auth() {
            let res = sp
                .fetch_es_notables_with_http_options(
                    "ws_default",
                    25,
                    &tenant_fields,
                    https_proxy.as_deref(),
                )
                .await;
            record_discovery(
                pool,
                "splunk",
                &primary_field,
                "splunk_scan",
                res,
                &mut tenants_discovered,
                &mut sources,
            )
            .await;
        }
    }
    if can_run_background_env_scan("checkpoint_harmony_email", &policy) {
        let cp = build_checkpoint_email_connector(&settings, &secrets);
        if cp.config.has_credentials()
            && connector_not_disabled(&settings, "checkpoint_email_enabled")
        {
            let res = cp.fetch_events("ws_default", 25).await;
            record_discovery(
                pool,
                "checkpoint_harmony_email",
                "checkpoint_tenant",
                "checkpoint_email_scan",
                res,
                &mut tenants_discovered,
                &mut sources,
            )
            .await;
        }
    }
    if can_run_background_env_scan("knowbe4_phisher", &policy) {
        let kb4 = build_knowbe4_connector(&settings, &secrets);
        if kb4.config.has_phisher() && connector_not_disabled(&settings, "knowbe4_enabled") {
            let res = kb4.fetch_phisher_messages("ws_default", 25).await;
            record_discovery(
                pool,
                "knowbe4_phisher",
                "knowbe4_tenant",
                "knowbe4_scan",
                res,
                &mut tenants_discovered,
                &mut sources,
            )
            .await;
        }
    }
    crate::commands::connectors_top25::run_top25_knowledge_discovery(
        pool,
        &settings,
        &secrets,
        &policy,
        &mut tenants_discovered,
        &mut sources,
    )
    .await;
    crate::commands::grafana_sync::run_grafana_knowledge_discovery(
        pool,
        &settings,
        &secrets,
        &policy,
        &tenant_fields,
        &mut tenants_discovered,
        &mut learnings_staged,
        &mut sources,
    )
    .await;

    state
        .storage
        .emit_sync("knowledge_updated", "knowledge", "ws_default", "default");
    Ok(KnowledgeDiscoveryReport {
        tenants_discovered,
        learnings_staged,
        sources,
    })
}

#[tauri::command]
pub async fn run_knowledge_discovery(
    state: State<'_, AppState>,
) -> Result<KnowledgeDiscoveryReport, String> {
    run_knowledge_discovery_inner(&state).await
}
