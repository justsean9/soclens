use crate::commands::connectors::{
    build_rf_connector, build_s1_connector, build_splunk_connector, health_card, probe_res,
};
use crate::commands::queue_v2_ops::load_custom_providers;
use crate::commands::queue_v2_validate::{
    resolve_custom_provider_secret, validate_custom_auth_header, validate_custom_poll_url,
};
use soclens_connectors::checkpoint_email::{CheckPointEmailConfig, CheckPointEmailConnector};
use soclens_connectors::generic_ingest::{poll_custom_http_provider, HttpClientConfig};
use soclens_connectors::knowbe4::{KnowBe4Config, KnowBe4Connector};
use soclens_core::redaction::redact_secrets;
use soclens_core::ConnectorSettings;
use soclens_storage::DbPool;
use std::collections::{HashMap, HashSet};

pub(crate) fn cf_str(settings: &ConnectorSettings, key: &str) -> String {
    settings
        .custom_fields
        .get(key)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub(crate) fn sec_str(secrets: &HashMap<String, String>, key: &str) -> String {
    secrets
        .get(key)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn verify_ssl_enabled(settings: &ConnectorSettings, key: &str) -> bool {
    settings
        .custom_fields
        .get(key)
        .map(|v| !v.trim().eq_ignore_ascii_case("false") && v.trim() != "0")
        .unwrap_or(true)
}

pub fn is_connector_enabled(
    integration_id: &str,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> bool {
    soclens_core::integrations::is_integration_enabled(integration_id, settings, Some(secrets))
}

pub fn connector_not_disabled(settings: &ConnectorSettings, key: &str) -> bool {
    if let Some(id) = soclens_core::integrations::integration_id_for_enabled_key(key) {
        return soclens_core::integrations::is_integration_enabled(id, settings, None);
    }
    verify_ssl_enabled(settings, key)
}

pub(crate) fn connector_explicitly_enabled(settings: &ConnectorSettings, key: &str) -> bool {
    settings
        .custom_fields
        .get(key)
        .map(|v| v.trim().eq_ignore_ascii_case("true") || v.trim() == "1")
        .unwrap_or(false)
}

pub fn resolve_connector_http_options(
    settings: &ConnectorSettings,
) -> (Option<String>, Option<String>) {
    let ca_bundle = settings
        .custom_fields
        .get("ca_bundle")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            (!settings.splunk_ca_bundle.trim().is_empty())
                .then(|| settings.splunk_ca_bundle.trim().to_string())
        });
    let https_proxy = settings
        .custom_fields
        .get("https_proxy")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    (ca_bundle, https_proxy)
}

pub fn build_http_client_config(
    settings: &ConnectorSettings,
    timeout_secs: u64,
) -> HttpClientConfig {
    let verify_ssl = verify_ssl_enabled(settings, "verify_ssl");
    let (ca_bundle, _) = resolve_connector_http_options(settings);
    HttpClientConfig {
        verify_ssl,
        ca_bundle,
        timeout_secs,
    }
}

pub fn build_checkpoint_email_connector(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> CheckPointEmailConnector {
    let http_cfg = build_http_client_config(settings, 20);
    let region = cf_str(settings, "checkpoint_email_region");
    CheckPointEmailConnector::new(CheckPointEmailConfig {
        api_url: cf_str(settings, "checkpoint_email_api_url"),
        client_id: cf_str(settings, "checkpoint_email_client_id"),
        client_secret: sec_str(secrets, "checkpoint_email_client_secret"),
        region: if region.is_empty() {
            "us".into()
        } else {
            region
        },
        verify_ssl: http_cfg.verify_ssl,
        ca_bundle: http_cfg.ca_bundle,
        https_proxy: resolve_connector_http_options(settings).1,
    })
}

pub fn build_knowbe4_connector(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> KnowBe4Connector {
    let http_cfg = build_http_client_config(settings, 20);
    KnowBe4Connector::new(KnowBe4Config {
        phisher_api_url: cf_str(settings, "knowbe4_phisher_api_url"),
        phisher_api_token: sec_str(secrets, "knowbe4_phisher_api_token"),
        kmsat_api_url: cf_str(settings, "knowbe4_kmsat_api_url"),
        kmsat_api_token: sec_str(secrets, "knowbe4_kmsat_api_token"),
        verify_ssl: http_cfg.verify_ssl,
        ca_bundle: http_cfg.ca_bundle,
        https_proxy: resolve_connector_http_options(settings).1,
    })
}

pub(crate) fn configured_builtin_provider_ids(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> HashSet<String> {
    let mut configured = HashSet::new();
    let sp = build_splunk_connector(settings, secrets);
    if !sp.base_url.trim().is_empty()
        && sp.has_auth()
        && is_connector_enabled("splunk", settings, secrets)
    {
        configured.insert("splunk_es".to_string());
    }
    let s1 = build_s1_connector(settings, secrets);
    if !s1.base_url.trim().is_empty()
        && !s1.api_token.trim().is_empty()
        && is_connector_enabled("sentinelone", settings, secrets)
    {
        configured.insert("sentinel_one".to_string());
    }
    let rf = build_rf_connector(settings, secrets);
    if !rf.api_token.trim().is_empty() && is_connector_enabled("recorded_future", settings, secrets)
    {
        configured.insert("recorded_future".to_string());
    }
    let cp = build_checkpoint_email_connector(settings, secrets);
    if cp.config.has_credentials() && connector_not_disabled(settings, "checkpoint_email_enabled") {
        configured.insert("checkpoint_harmony_email".to_string());
    }
    let kb4 = build_knowbe4_connector(settings, secrets);
    if (kb4.config.has_phisher() || kb4.config.has_kmsat())
        && connector_not_disabled(settings, "knowbe4_enabled")
    {
        configured.insert("knowbe4_phisher".to_string());
    }
    configured.extend(
        crate::commands::connectors_top25::configured_top25_provider_ids(settings, secrets),
    );
    if connector_not_disabled(settings, "grafana_enabled")
        && soclens_connectors::grafana::resolve_grafana_instances(settings, secrets)
            .iter()
            .any(|g| !g.base_url.trim().is_empty() && g.has_credentials())
    {
        configured.insert("grafana".to_string());
    }
    configured
}

pub(crate) async fn append_extended_health_cards(
    pool: &DbPool,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    secret_sources: &HashMap<String, String>,
    live: bool,
    cards: &mut Vec<serde_json::Value>,
) {
    let src_of = |key: &str| {
        secret_sources
            .get(key)
            .cloned()
            .unwrap_or_else(|| "unset".into())
    };
    let cp = build_checkpoint_email_connector(settings, secrets);
    let cp_cfg =
        cp.config.has_credentials() && connector_not_disabled(settings, "checkpoint_email_enabled");
    if cp.config.has_credentials()
        || connector_explicitly_enabled(settings, "checkpoint_email_enabled")
    {
        let (ok, st, dt, er) = if !cp_cfg {
            (
                false,
                "unconfigured",
                "Check Point credentials unset or disabled".into(),
                String::new(),
            )
        } else if !live {
            (
                true,
                "configured",
                cp.config.resolved_base_url(),
                String::new(),
            )
        } else {
            probe_res(cp.check_connection().await)
        };
        cards.push(health_card(
            "checkpoint_harmony_email",
            "Check Point Harmony Email",
            cp_cfg,
            ok,
            st,
            dt,
            er,
            src_of("checkpoint_email_client_secret"),
        ));
    }

    let kb4 = build_knowbe4_connector(settings, secrets);
    let kb4_creds = kb4.config.has_phisher() || kb4.config.has_kmsat();
    let kb4_cfg = kb4_creds && connector_not_disabled(settings, "knowbe4_enabled");
    if kb4_creds || connector_explicitly_enabled(settings, "knowbe4_enabled") {
        let (ok, st, dt, er) = if !kb4_cfg {
            (
                false,
                "unconfigured",
                "KnowBe4 credentials unset or disabled".into(),
                String::new(),
            )
        } else if !live {
            let url = if !kb4.config.phisher_api_url.is_empty() {
                kb4.config.phisher_api_url.clone()
            } else {
                kb4.config.kmsat_api_url.clone()
            };
            (true, "configured", url, String::new())
        } else {
            probe_res(kb4.check_connection().await)
        };
        cards.push(health_card(
            "knowbe4_phisher",
            "KnowBe4 PhishER",
            kb4_cfg,
            ok,
            st,
            dt,
            er,
            src_of("knowbe4_phisher_api_token"),
        ));
    }

    crate::commands::connectors_top25::append_top25_health_cards(
        settings,
        secrets,
        secret_sources,
        live,
        cards,
    )
    .await;
    crate::commands::grafana_sync::append_grafana_health_cards(
        settings,
        secrets,
        secret_sources,
        live,
        cards,
    )
    .await;

    let probe_http = build_http_client_config(settings, 8);
    for cfg in load_custom_providers(pool).await {
        if cfg.poll_url.trim().is_empty() {
            continue;
        }
        let lbl = if cfg.display_name.trim().is_empty() {
            cfg.id.clone()
        } else {
            cfg.display_name.clone()
        };
        let (ok, st, dt, er) = match validate_custom_poll_url(&cfg.poll_url)
            .and_then(|()| validate_custom_auth_header(&cfg.auth_header).map(|_| ()))
            .and_then(|()| resolve_custom_provider_secret(&cfg, secrets))
        {
            Err(r) => (false, "error", r.clone(), r),
            Ok(_) if !live => (true, "configured", cfg.poll_url.clone(), String::new()),
            Ok(sec) => match poll_custom_http_provider(&cfg, sec.as_deref(), &probe_http).await {
                Ok(items) => (
                    true,
                    "healthy",
                    format!("{} ({} alerts reachable)", cfg.poll_url, items.len()),
                    String::new(),
                ),
                Err(e) => {
                    let m = redact_secrets(&e.to_string());
                    (false, "error", m.clone(), m)
                }
            },
        };
        cards.push(health_card(
            &cfg.id,
            &lbl,
            true,
            ok,
            st,
            dt,
            er,
            "custom_provider".into(),
        ));
    }
}
