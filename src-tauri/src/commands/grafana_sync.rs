//! Grafana connector health cards, multi-instance alert sync, and background
//! tenant/baseline SOC knowledge discovery.

use crate::commands::connectors::{
    connector_not_disabled, health_card, probe_res, record_sync_batch,
};
use crate::commands::connectors_extra::connector_explicitly_enabled;
use chrono::Utc;
use serde_json::{Map, Value};
use soclens_ai::learning::{
    can_run_background_env_scan, discover_grafana_tenant_and_unmapped_labels,
    strip_speculative_recommendations,
};
use soclens_ai::prompt_safety::contains_prompt_injection;
use soclens_connectors::grafana::{
    grafana_instance_password_secret_key, grafana_instance_token_secret_key,
    resolve_grafana_instances, GrafanaClient, GrafanaConfig, DEFAULT_INSTANCE_ID,
};
use soclens_connectors::transport::HttpJsonTransport;
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::redact_url_userinfo;
use soclens_core::{
    AIPolicyConfig, ConnectorSettings, ConnectorSyncSourceResult, SocLearningEntry,
};
use soclens_storage::{knowledge_repo, DbPool};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

pub(crate) async fn append_grafana_health_cards(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    secret_sources: &HashMap<String, String>,
    live: bool,
    cards: &mut Vec<Value>,
) {
    let instances = resolve_grafana_instances(settings, secrets);
    let enabled = connector_not_disabled(settings, "grafana_enabled");
    let explicit = connector_explicitly_enabled(settings, "grafana_enabled");
    if instances.is_empty() && !explicit {
        return;
    }

    let src_for = |id: &str| {
        let tok_k = grafana_instance_token_secret_key(id);
        let pwd_k = grafana_instance_password_secret_key(id);
        secret_sources
            .get(&tok_k)
            .or_else(|| secret_sources.get(&pwd_k))
            .cloned()
            .unwrap_or_else(|| "unset".into())
    };

    if !enabled {
        cards.push(health_card(
            "grafana",
            "Grafana",
            false,
            false,
            "unconfigured",
            "Grafana connector disabled".into(),
            String::new(),
            src_for(DEFAULT_INSTANCE_ID),
        ));
        return;
    }
    if instances.is_empty() {
        cards.push(health_card(
            "grafana",
            "Grafana",
            false,
            false,
            "unconfigured",
            "Grafana base URL / credentials unset".into(),
            String::new(),
            src_for(DEFAULT_INSTANCE_ID),
        ));
        return;
    }

    if !live {
        let ready: Vec<&GrafanaConfig> = instances.iter().filter(|g| g.has_credentials()).collect();
        let cfg_ok = !ready.is_empty();
        let detail = if instances.len() == 1 {
            redact_url_userinfo(&instances[0].base_url)
        } else {
            format!(
                "{} instance(s) configured ({})",
                instances.len(),
                redact_url_userinfo(&instances[0].base_url)
            )
        };
        cards.push(health_card(
            "grafana",
            "Grafana",
            cfg_ok,
            cfg_ok,
            if cfg_ok { "configured" } else { "unconfigured" },
            redact_secrets(&detail),
            String::new(),
            src_for(&instances[0].instance_id),
        ));
        return;
    }

    for cfg in instances {
        let card_id = if cfg.instance_id == DEFAULT_INSTANCE_ID {
            "grafana".to_string()
        } else {
            format!("grafana:{}", cfg.instance_id)
        };
        let label = if cfg.instance_id == DEFAULT_INSTANCE_ID {
            "Grafana".to_string()
        } else {
            format!("Grafana ({})", cfg.name)
        };
        let src = src_for(&cfg.instance_id);
        let has_creds = cfg.has_credentials();
        let (ok, st, dt, er) = if !has_creds {
            (
                false,
                "unconfigured",
                "Grafana credentials unset".into(),
                String::new(),
            )
        } else {
            probe_res(GrafanaClient::new(cfg).check_connection().await)
        };
        cards.push(health_card(
            &card_id, &label, has_creds, ok, st, dt, er, src,
        ));
    }
}

pub(crate) async fn sync_grafana_connectors(
    pool: &DbPool,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    tenant_fields: &[String],
    total_synced: &mut usize,
    discovered_set: &mut HashSet<(String, String, String)>,
    sources: &mut Vec<ConnectorSyncSourceResult>,
) {
    if !connector_not_disabled(settings, "grafana_enabled") {
        return;
    }
    let primary_tf = tenant_fields
        .first()
        .map(String::as_str)
        .unwrap_or("tenant");
    for cfg in resolve_grafana_instances(settings, secrets) {
        if cfg.base_url.trim().is_empty() || !cfg.has_credentials() {
            continue;
        }
        let src_name = if cfg.instance_id == DEFAULT_INSTANCE_ID {
            "grafana".to_string()
        } else {
            format!("grafana:{}", cfg.instance_id)
        };
        let res = GrafanaClient::new(cfg)
            .list_active_alerts("ws_default", tenant_fields, 50)
            .await;
        record_sync_batch(
            pool,
            &src_name,
            Some(primary_tf),
            Some("grafana"),
            res,
            total_synced,
            discovered_set,
            sources,
        )
        .await;
    }
}

const MAX_DISCOVERED_TENANT_LEN: usize = 128;
const MAX_DISCOVERED_FIELD_LEN: usize = 64;

fn sanitize_discovered_tenant_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("global")
        || trimmed.chars().any(char::is_control)
        || contains_prompt_injection(trimmed)
    {
        return None;
    }
    let redacted = redact_secrets(trimmed);
    let clean = redacted.trim();
    if clean.is_empty()
        || clean.eq_ignore_ascii_case("global")
        || clean.chars().any(char::is_control)
        || contains_prompt_injection(clean)
    {
        return None;
    }
    Some(clean.chars().take(MAX_DISCOVERED_TENANT_LEN).collect())
}

fn sanitize_discovered_tenant_field(raw: &str) -> String {
    let cleaned: String = redact_secrets(raw.trim())
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_DISCOVERED_FIELD_LEN)
        .collect();
    if cleaned.trim().is_empty() || contains_prompt_injection(&cleaned) {
        "grafana_label".to_string()
    } else {
        cleaned.trim().to_string()
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_grafana_knowledge_discovery(
    pool: &DbPool,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    policy: &AIPolicyConfig,
    tenant_fields: &[String],
    tenants_discovered: &mut usize,
    learnings_staged: &mut usize,
    sources: &mut Vec<ConnectorSyncSourceResult>,
) {
    run_grafana_knowledge_discovery_with_transport(
        pool,
        settings,
        secrets,
        policy,
        tenant_fields,
        tenants_discovered,
        learnings_staged,
        sources,
        None,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_grafana_knowledge_discovery_with_transport(
    pool: &DbPool,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    policy: &AIPolicyConfig,
    tenant_fields: &[String],
    tenants_discovered: &mut usize,
    learnings_staged: &mut usize,
    sources: &mut Vec<ConnectorSyncSourceResult>,
    tx_opt: Option<&dyn HttpJsonTransport>,
) {
    if !can_run_background_env_scan("grafana", policy)
        || !connector_not_disabled(settings, "grafana_enabled")
    {
        return;
    }
    let status = if policy.learning_mode.trim().eq_ignore_ascii_case("auto") {
        "approved"
    } else {
        "pending"
    };

    for cfg in resolve_grafana_instances(settings, secrets) {
        if cfg.base_url.trim().is_empty() || !cfg.has_credentials() {
            continue;
        }
        let iid = cfg.instance_id.clone();
        let src_name = if iid == DEFAULT_INSTANCE_ID {
            "grafana".to_string()
        } else {
            format!("grafana:{iid}")
        };
        let client = GrafanaClient::new(cfg);
        let org_name = match tx_opt {
            Some(tx) => client.get_org_name_with_transport(tx).await.ok(),
            None => client.get_org_name().await.ok(),
        };
        let alerts_res = match tx_opt {
            Some(tx) => client.list_alerts_raw_with_transport(50, tx).await,
            None => client.list_alerts_raw(50).await,
        };
        let alerts = match alerts_res {
            Ok(a) => a,
            Err(e) => {
                sources.push(ConnectorSyncSourceResult {
                    source: src_name,
                    ok: false,
                    synced: 0,
                    error: Some(redact_secrets(&e.to_string())),
                });
                continue;
            }
        };
        let dashboards = match tx_opt {
            Some(tx) => client
                .search_dashboards_with_transport(None, None, None, 25, tx)
                .await
                .unwrap_or_default(),
            None => client
                .search_dashboards(None, None, None, 25)
                .await
                .unwrap_or_default(),
        };
        let loki_lbls = match tx_opt {
            Some(tx) => client
                .loki_labels_with_transport(None, None, None, None, tx)
                .await
                .unwrap_or_default(),
            None => client
                .loki_labels(None, None, None, None)
                .await
                .unwrap_or_default(),
        };
        let prom_lbls = match tx_opt {
            Some(tx) => client
                .promql_labels_with_transport(None, None, None, None, tx)
                .await
                .unwrap_or_default(),
            None => client
                .promql_labels(None, None, None, None)
                .await
                .unwrap_or_default(),
        };

        let mut seen_tenants: HashSet<(String, String)> = HashSet::new();
        let mut unmapped_keys: HashSet<String> = HashSet::new();
        let mut record_tuple =
            |org: Option<&str>, folder: Option<&str>, labels: &Map<String, Value>| {
                let (tid, tfield, _tscope, unmapped) =
                    discover_grafana_tenant_and_unmapped_labels(org, folder, labels, tenant_fields);
                if let Some(safe_tid) = sanitize_discovered_tenant_id(&tid) {
                    let safe_field = sanitize_discovered_tenant_field(&tfield);
                    seen_tenants.insert((safe_tid, safe_field));
                }
                for k in unmapped {
                    let clean_k = redact_secrets(k.trim());
                    if !clean_k.is_empty()
                        && !clean_k.chars().any(char::is_control)
                        && !contains_prompt_injection(&clean_k)
                    {
                        unmapped_keys.insert(clean_k.chars().take(64).collect());
                    }
                }
            };

        for alert in &alerts {
            let mut map = Map::new();
            for (k, v) in &alert.labels {
                map.insert(k.clone(), Value::String(v.clone()));
            }
            record_tuple(org_name.as_deref(), Some(&alert.folder), &map);
        }
        for dash in &dashboards {
            let map = Map::new();
            record_tuple(org_name.as_deref(), Some(&dash.folder_title), &map);
        }
        if !loki_lbls.is_empty() || !prom_lbls.is_empty() {
            let mut map = Map::new();
            for lbl in loki_lbls.iter().chain(prom_lbls.iter()).take(64) {
                map.insert(lbl.clone(), Value::String(String::new()));
            }
            record_tuple(org_name.as_deref(), None, &map);
        }

        let mut discovered_cnt = 0usize;
        for (tid, tf) in &seen_tenants {
            if knowledge_repo::upsert_discovered_tenant(pool, tid, tf, "grafana_scan")
                .await
                .is_ok()
            {
                discovered_cnt += 1;
            }
        }
        *tenants_discovered += discovered_cnt;

        if !unmapped_keys.is_empty() || !seen_tenants.is_empty() {
            let mut keys_sorted: Vec<String> = unmapped_keys.into_iter().collect();
            keys_sorted.sort();
            let raw_lesson = format!(
                "Grafana instance '{iid}' baseline: discovered {} tenant(s), {} active alert(s), {} dashboard(s). Unmapped tenant-like label keys: {}",
                seen_tenants.len(),
                alerts.len(),
                dashboards.len(),
                if keys_sorted.is_empty() {
                    "none".to_string()
                } else {
                    keys_sorted.join(", ")
                }
            );
            let sanitized = redact_secrets(&strip_speculative_recommendations(&raw_lesson));
            if !sanitized.is_empty() && !contains_prompt_injection(&sanitized) {
                let entry = SocLearningEntry {
                    id: format!("lrn_{}", Uuid::new_v4().simple()),
                    tenant_id: "global".into(),
                    tenant_field: String::new(),
                    tenant_scope: "global".into(),
                    category: "environment_baseline".into(),
                    title: redact_secrets(&format!("Grafana Telemetry Baseline ({iid})")),
                    lesson: sanitized.chars().take(500).collect(),
                    status: status.into(),
                    source: "grafana_scan".into(),
                    tags: vec!["grafana".into(), iid],
                    created_at: Utc::now(),
                };
                if knowledge_repo::upsert_learning(pool, &entry).await.is_ok() {
                    *learnings_staged += 1;
                }
            }
        }

        sources.push(ConnectorSyncSourceResult {
            source: src_name,
            ok: true,
            synced: discovered_cnt,
            error: None,
        });
    }
}
