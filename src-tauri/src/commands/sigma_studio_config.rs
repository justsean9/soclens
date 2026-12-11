//! Target configuration resolution, zeroizing secret snapshots, and transport
//! construction for Sigma Studio live Splunk and Loki validation.

use crate::commands::connectors::{build_splunk_connector, resolve_connector_http_options};
use crate::commands::connectors_extra::{
    cf_str, connector_explicitly_enabled, connector_not_disabled,
};
use crate::commands::rbac::redacted_audit_log;
use crate::state::AppState;
use soclens_connectors::grafana::{resolve_grafana_instances, GrafanaAuthMode};
use soclens_connectors::http_client::is_loopback_host;
use soclens_connectors::sigma_validation::{
    LokiValidationConfig, SplunkValidationConfig, LIVE_VALIDATION_TIMEOUT_SECS,
};
use soclens_connectors::transport::ReqwestTransport;
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::is_allowed_verify_ssl_value;
use soclens_core::ConnectorSettings;
use soclens_storage::audit_repo;
use std::collections::HashMap;
use url::Url;
use zeroize::Zeroize;

pub(crate) struct ZeroizeSecretMap(pub HashMap<String, String>);

impl Drop for ZeroizeSecretMap {
    fn drop(&mut self) {
        for v in self.0.values_mut() {
            v.zeroize();
        }
    }
}

fn env_non_empty_with(
    keys: &[&str],
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    keys.iter().find_map(|k| {
        env_lookup(k)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    })
}

fn same_origin(a: &str, b: &str) -> bool {
    let (Ok(ua), Ok(ub)) = (Url::parse(a.trim()), Url::parse(b.trim())) else {
        return false;
    };
    ua.scheme() == ub.scheme()
        && ua.host_str() == ub.host_str()
        && ua.port_or_known_default() == ub.port_or_known_default()
}

fn env_bool_true_with(keys: &[&str], env_lookup: &dyn Fn(&str) -> Option<String>) -> bool {
    env_non_empty_with(keys, env_lookup).is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
}

fn is_key_ssl_allowed(settings: &ConnectorSettings, key: &str) -> bool {
    !settings
        .custom_fields
        .iter()
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case(key))
        .any(|(_, v)| !is_allowed_verify_ssl_value(v))
}

fn is_loopback_allowed_by_policy(settings: &ConnectorSettings) -> bool {
    !settings
        .custom_fields
        .iter()
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("loki_allow_loopback_http"))
        .any(|(_, v)| {
            let t = v.trim();
            !t.is_empty() && !t.eq_ignore_ascii_case("true") && t != "1"
        })
}

fn resolve_verify_ssl_fail_closed(settings: &ConnectorSettings) -> bool {
    is_key_ssl_allowed(settings, "grafana_verify_ssl") && is_key_ssl_allowed(settings, "verify_ssl")
}

pub(crate) fn resolve_splunk_target_config(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> SplunkValidationConfig {
    resolve_splunk_target_config_with(settings, secrets, &|k| std::env::var(k).ok())
}

pub(crate) fn resolve_splunk_target_config_with(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> SplunkValidationConfig {
    if !connector_not_disabled(settings, "splunk_enabled") {
        return SplunkValidationConfig::default();
    }
    let mut conn = build_splunk_connector(settings, secrets);
    let splunk_ssl_ok = conn.verify_ssl && is_key_ssl_allowed(settings, "verify_ssl");
    if !conn.base_url.trim().is_empty() || conn.has_auth() {
        let cfg = SplunkValidationConfig {
            base_url: conn.base_url.trim().to_string(),
            token: conn.token.trim().to_string(),
            username: conn.username.take(),
            password: conn.password.take(),
            verify_ssl: splunk_ssl_ok,
            ca_bundle: conn.ca_bundle.take(),
        };
        conn.token.zeroize();
        return cfg;
    }
    conn.token.zeroize();
    if let Some(ref mut p) = conn.password {
        p.zeroize();
    }
    let (default_ca, _) = resolve_connector_http_options(settings);
    SplunkValidationConfig {
        base_url: env_non_empty_with(&["SOCLENS_SPLUNK_URL", "SPLUNK_URL"], env_lookup)
            .unwrap_or_default(),
        token: env_non_empty_with(&["SOCLENS_SPLUNK_TOKEN", "SPLUNK_TOKEN"], env_lookup)
            .unwrap_or_default(),
        username: env_non_empty_with(&["SOCLENS_SPLUNK_USERNAME", "SPLUNK_USERNAME"], env_lookup),
        password: env_non_empty_with(&["SOCLENS_SPLUNK_PASSWORD", "SPLUNK_PASSWORD"], env_lookup),
        verify_ssl: splunk_ssl_ok,
        ca_bundle: default_ca.or_else(|| {
            env_non_empty_with(
                &["SOCLENS_SPLUNK_CA_BUNDLE", "SPLUNK_CA_BUNDLE"],
                env_lookup,
            )
        }),
    }
}

pub(crate) fn resolve_loki_target_config(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> LokiValidationConfig {
    resolve_loki_target_config_with(settings, secrets, &|k| std::env::var(k).ok())
}

pub(crate) fn resolve_loki_target_config_with(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> LokiValidationConfig {
    let mut cfg = LokiValidationConfig::default();
    if !connector_not_disabled(settings, "grafana_enabled") {
        return cfg;
    }
    let (default_ca, _) = resolve_connector_http_options(settings);
    let ssl_ok = resolve_verify_ssl_fail_closed(settings);
    cfg.allow_loopback_http = connector_explicitly_enabled(settings, "loki_allow_loopback_http");

    let instances = resolve_grafana_instances(settings, secrets);
    if let Some(inst) = instances
        .iter()
        .find(|i| !i.loki_direct_url.trim().is_empty())
    {
        let direct = inst.loki_direct_url.trim();
        let attach = same_origin(&inst.base_url, direct);
        cfg.base_url = direct.to_string();
        cfg.bearer_token = (attach
            && inst.auth_mode == GrafanaAuthMode::Bearer
            && !inst.api_token.trim().is_empty())
        .then(|| inst.api_token.clone());
        if attach
            && inst.auth_mode == GrafanaAuthMode::Basic
            && !inst.username.trim().is_empty()
            && !inst.password.trim().is_empty()
        {
            cfg.username = Some(inst.username.clone());
            cfg.password = Some(inst.password.clone());
        }
        cfg.org_id = (!inst.org_id.trim().is_empty()).then(|| inst.org_id.clone());
        cfg.verify_ssl = inst.verify_ssl && ssl_ok;
        cfg.ca_bundle = default_ca.or_else(|| inst.ca_bundle.clone());
        return cfg;
    }

    let direct_cf = cf_str(settings, "grafana_loki_direct_url");
    if !direct_cf.is_empty() {
        cfg.base_url = direct_cf;
        cfg.org_id = Some(cf_str(settings, "grafana_org_id")).filter(|s| !s.is_empty());
        cfg.verify_ssl = ssl_ok;
        cfg.ca_bundle = default_ca
            .or_else(|| Some(cf_str(settings, "grafana_ca_bundle")).filter(|s| !s.is_empty()));
        return cfg;
    }

    let loop_allowed = is_loopback_allowed_by_policy(settings);
    let env_loop = env_bool_true_with(
        &[
            "SOCLENS_LOKI_ALLOW_LOOPBACK_HTTP",
            "LOKI_ALLOW_LOOPBACK_HTTP",
        ],
        env_lookup,
    );
    cfg.base_url =
        env_non_empty_with(&["SOCLENS_LOKI_URL", "LOKI_URL"], env_lookup).unwrap_or_default();
    cfg.bearer_token = env_non_empty_with(&["SOCLENS_LOKI_TOKEN", "LOKI_TOKEN"], env_lookup);
    let env_user = env_non_empty_with(&["SOCLENS_LOKI_USERNAME", "LOKI_USERNAME"], env_lookup);
    let mut env_pass = env_non_empty_with(&["SOCLENS_LOKI_PASSWORD", "LOKI_PASSWORD"], env_lookup);
    if let (Some(u), Some(mut p)) = (env_user, env_pass.take()) {
        cfg.username = Some(u);
        cfg.password = Some(std::mem::take(&mut p));
    }
    if let Some(ref mut p) = env_pass {
        p.zeroize();
    }
    cfg.org_id = env_non_empty_with(&["SOCLENS_LOKI_ORG_ID", "LOKI_ORG_ID"], env_lookup);
    cfg.verify_ssl = ssl_ok;
    cfg.ca_bundle = default_ca
        .or_else(|| env_non_empty_with(&["SOCLENS_LOKI_CA_BUNDLE", "LOKI_CA_BUNDLE"], env_lookup));
    cfg.allow_loopback_http |= loop_allowed && env_loop;
    cfg
}

fn build_transport(
    target_url: &str,
    verify_ssl: bool,
    ca_bundle: Option<String>,
    https_proxy: Option<String>,
    allow_loopback_http: bool,
) -> ReqwestTransport {
    let is_loopback = Url::parse(target_url.trim())
        .ok()
        .and_then(|u| u.host_str().map(is_loopback_host))
        .unwrap_or(false);
    ReqwestTransport {
        verify_ssl,
        ca_bundle,
        https_proxy: if is_loopback { None } else { https_proxy },
        timeout_secs: LIVE_VALIDATION_TIMEOUT_SECS,
        allow_loopback_http,
    }
}

pub(crate) fn sp_tx(cfg: &SplunkValidationConfig, https_proxy: Option<String>) -> ReqwestTransport {
    build_transport(
        &cfg.base_url,
        cfg.verify_ssl,
        cfg.ca_bundle.clone(),
        https_proxy,
        false,
    )
}

pub(crate) fn lk_tx(cfg: &LokiValidationConfig, https_proxy: Option<String>) -> ReqwestTransport {
    build_transport(
        &cfg.base_url,
        cfg.verify_ssl,
        cfg.ca_bundle.clone(),
        https_proxy,
        cfg.allow_loopback_http,
    )
}

pub(crate) async fn audit_error(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    raw_err: &str,
) -> String {
    let msg = redact_secrets(raw_err);
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(actor, action, target, "error", &msg),
    )
    .await;
    msg
}

pub(crate) async fn snapshot_settings_and_secrets(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
) -> Result<(ConnectorSettings, ZeroizeSecretMap), String> {
    let res = state
        .settings
        .lock()
        .map(|g| g.clone())
        .map_err(|e| e.to_string())
        .and_then(|s| {
            state
                .effective_secrets_snapshot()
                .map(|sec| (s, ZeroizeSecretMap(sec)))
        });
    match res {
        Ok(pair) => Ok(pair),
        Err(err) => Err(audit_error(state, actor, action, target, &err).await),
    }
}
