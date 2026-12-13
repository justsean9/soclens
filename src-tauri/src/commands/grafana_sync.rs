//! Grafana connector health cards, multi-instance alert sync, and background
//! tenant/baseline SOC knowledge discovery.

use crate::commands::connectors::{
    connector_not_disabled, health_card, probe_res, record_sync_batch,
};
use crate::commands::connectors_extra::connector_explicitly_enabled;
use serde_json::Value;
use soclens_connectors::grafana::{
    grafana_instance_password_secret_key, grafana_instance_token_secret_key,
    resolve_grafana_instances, GrafanaClient, GrafanaConfig, DEFAULT_INSTANCE_ID,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::redact_url_userinfo;
use soclens_core::{ConnectorSettings, ConnectorSyncSourceResult};
use soclens_storage::DbPool;
use std::collections::{HashMap, HashSet};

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

    let mut set = tokio::task::JoinSet::new();
    for (idx, cfg) in instances.into_iter().enumerate() {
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
        set.spawn(async move {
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
            (
                idx,
                health_card(&card_id, &label, has_creds, ok, st, dt, er, src),
            )
        });
    }
    let mut results = Vec::with_capacity(set.len());
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            results.push(item);
        }
    }
    results.sort_by_key(|(idx, _)| *idx);
    for (_, card) in results {
        cards.push(card);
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
    let mut set = tokio::task::JoinSet::new();
    for (idx, cfg) in resolve_grafana_instances(settings, secrets)
        .into_iter()
        .enumerate()
    {
        if cfg.base_url.trim().is_empty() || !cfg.has_credentials() {
            continue;
        }
        let src_name = if cfg.instance_id == DEFAULT_INSTANCE_ID {
            "grafana".to_string()
        } else {
            format!("grafana:{}", cfg.instance_id)
        };
        let tf = tenant_fields.to_vec();
        set.spawn(async move {
            let res = GrafanaClient::new(cfg)
                .list_active_alerts("ws_default", &tf, 50)
                .await;
            (idx, src_name, res)
        });
    }
    let mut fetched = Vec::with_capacity(set.len());
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            fetched.push(item);
        }
    }
    fetched.sort_by_key(|(idx, _, _)| *idx);
    for (_, src_name, res) in fetched {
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
