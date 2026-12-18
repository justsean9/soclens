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
use soclens_core::redaction::{is_forbidden_invisible_char, redact_secrets};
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

const MAX_HEALTH_BASE_URL_LEN: usize = 2048;
const SENSITIVE_MASK: &str = "********";
const SENSITIVE_PROBE_ERROR: &str =
    "LLM provider probe failed (sensitive endpoint details redacted)";
const CUSTOM_AI_URL_DENIED: &str =
    "Permission denied: administrator role is required to probe custom AI base URLs.";

fn sanitize_health_base_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_HEALTH_BASE_URL_LEN
        || trimmed.contains('\\')
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_forbidden_invisible_char(c))
    {
        return None;
    }
    let mut parsed = url::Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.has_host()
        || parsed.port() == Some(0)
    {
        return None;
    }
    parsed.set_username("").ok()?;
    parsed.set_password(None).ok()?;
    parsed.set_query(None);
    parsed.set_fragment(None);
    let cleaned = parsed.as_str().trim_end_matches('/');
    let redacted = redact_secrets(cleaned);
    (!redacted.is_empty()).then_some(redacted)
}

fn is_llm_base_url_sensitive(llm_prov: &str, sensitive_keys: &HashSet<String>) -> bool {
    if sensitive_keys.is_empty() {
        return false;
    }
    let norm = soclens_ai::providers::normalize_ai_provider_id(llm_prov);
    let dedicated = if norm == "copilot_directline" {
        "ms_copilot_directline_url".to_string()
    } else {
        format!("{norm}_base_url")
    };
    sensitive_keys.contains(&dedicated)
        || sensitive_keys.contains("rf_llm_base_url")
        || sensitive_keys.contains("llm_base_url")
}

fn is_llm_model_sensitive(sensitive_keys: &HashSet<String>) -> bool {
    sensitive_keys.contains("rf_llm_model") || sensitive_keys.contains("llm_model")
}

pub(crate) fn is_llm_provider_sensitive(sensitive_keys: &HashSet<String>) -> bool {
    sensitive_keys.contains("rf_llm_provider") || sensitive_keys.contains("llm_provider")
}

fn display_llm_head(llm_prov: &str, llm_model: &str, sensitive_keys: &HashSet<String>) -> String {
    let mask_provider = is_llm_provider_sensitive(sensitive_keys);
    let prov = if mask_provider && !llm_prov.trim().is_empty() {
        SENSITIVE_MASK
    } else {
        llm_prov
    };
    let model_raw = llm_model.trim();
    let model =
        if (mask_provider || is_llm_model_sensitive(sensitive_keys)) && !model_raw.is_empty() {
            SENSITIVE_MASK
        } else {
            model_raw
        };
    if model.is_empty() {
        prov.to_string()
    } else {
        format!("{prov}/{model}")
    }
}

fn append_sanitized_llm_base_url(
    head: String,
    resolved_base_url: Option<&str>,
    fallback_base_url: &str,
    mask_base_url: bool,
) -> String {
    if mask_base_url {
        return format!("{head} · {SENSITIVE_MASK}");
    }
    let base = resolved_base_url
        .and_then(sanitize_health_base_url)
        .or_else(|| sanitize_health_base_url(fallback_base_url));
    match base {
        Some(url) => format!("{head} · {url}"),
        None => head,
    }
}

pub(crate) fn format_llm_offline_health_detail(
    llm_prov: &str,
    llm_model: &str,
    llm_base_url: &str,
    sensitive_keys: &HashSet<String>,
) -> String {
    let head = display_llm_head(llm_prov, llm_model, sensitive_keys);
    let mask_base_url = is_llm_provider_sensitive(sensitive_keys)
        || is_llm_base_url_sensitive(llm_prov, sensitive_keys);
    append_sanitized_llm_base_url(head, None, llm_base_url, mask_base_url)
}

pub(crate) fn summarize_llm_probe_health(
    llm_prov: &str,
    llm_model: &str,
    llm_base_url: &str,
    cat: &serde_json::Value,
    sensitive_keys: &HashSet<String>,
) -> (bool, &'static str, String, String) {
    let mask_provider = is_llm_provider_sensitive(sensitive_keys);
    let mask_base_url = mask_provider || is_llm_base_url_sensitive(llm_prov, sensitive_keys);
    let mask_meta = mask_base_url || is_llm_model_sensitive(sensitive_keys);
    let Some(e) = cat
        .get("providers")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
    else {
        let head = display_llm_head(llm_prov, "", sensitive_keys);
        return (
            true,
            "configured",
            append_sanitized_llm_base_url(head, None, llm_base_url, mask_base_url),
            String::new(),
        );
    };
    if !e.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let err = if mask_meta {
            SENSITIVE_PROBE_ERROR.to_string()
        } else {
            e.get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        return (false, "error", err.clone(), err);
    }
    let cnt = e
        .get("models")
        .and_then(|v| v.as_array())
        .map(Vec::len)
        .unwrap_or(0);
    let dialect = e
        .get("detected_dialect")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !mask_provider);
    let model_part = format!(
        "{} ({cnt} models)",
        display_llm_head(llm_prov, llm_model, sensitive_keys)
    );
    let head = match dialect {
        Some(d) => format!("{model_part} [{d}]"),
        None => model_part,
    };
    let probed_base = e.get("base_url").and_then(|v| v.as_str());
    (
        true,
        "healthy",
        append_sanitized_llm_base_url(head, probed_base, llm_base_url, mask_base_url),
        String::new(),
    )
}

pub(crate) fn authorize_model_discovery_custom_url(
    provider: Option<&str>,
    custom_url: &str,
    settings: &ConnectorSettings,
    sensitive_keys: &HashSet<String>,
    is_admin: bool,
) -> Result<(), String> {
    if is_admin {
        return Ok(());
    }
    if is_llm_provider_sensitive(sensitive_keys) {
        return Err(CUSTOM_AI_URL_DENIED.to_string());
    }
    let eff_prov = soclens_ai::providers::normalize_ai_provider_id(
        provider
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| {
                let saved = settings.llm_provider.trim();
                if saved.is_empty() {
                    "ollama"
                } else {
                    saved
                }
            }),
    );
    if is_llm_base_url_sensitive(&eff_prov, sensitive_keys)
        || !soclens_ai::providers::can_attach_provider_key(&eff_prov, custom_url, settings)
    {
        return Err(CUSTOM_AI_URL_DENIED.to_string());
    }
    Ok(())
}

pub(crate) fn redact_sensitive_ai_catalog(
    cat: &mut serde_json::Value,
    sensitive_keys: &HashSet<String>,
) {
    if sensitive_keys.is_empty() {
        return;
    }
    let mask_provider = is_llm_provider_sensitive(sensitive_keys);
    let mask_model = is_llm_model_sensitive(sensitive_keys);
    if let Some(root) = cat.as_object_mut() {
        if mask_provider {
            root.insert("default_provider".into(), serde_json::json!(SENSITIVE_MASK));
            root.insert("default_model".into(), serde_json::json!(SENSITIVE_MASK));
        } else if mask_model
            && root
                .get("default_model")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
        {
            root.insert("default_model".into(), serde_json::json!(SENSITIVE_MASK));
        }
        if mask_provider || mask_model {
            if let Some(defaults) = root
                .get_mut("provider_defaults")
                .and_then(|v| v.as_object_mut())
            {
                for val in defaults.values_mut() {
                    *val = serde_json::Value::String(String::new());
                }
            }
        }
    }
    let Some(providers) = cat.get_mut("providers").and_then(|v| v.as_array_mut()) else {
        return;
    };
    for entry in providers {
        let prov = entry
            .get("provider")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mask_url = mask_provider || is_llm_base_url_sensitive(&prov, sensitive_keys);
        let mask_err = mask_url || mask_model;
        if !mask_err {
            continue;
        }
        if let Some(obj) = entry.as_object_mut() {
            let was_ok = obj.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            if mask_provider {
                obj.insert("configured".into(), serde_json::json!(false));
                obj.insert("ok".into(), serde_json::json!(false));
                obj.insert("detected_dialect".into(), serde_json::Value::Null);
                obj.insert("models".into(), serde_json::json!([]));
            } else if mask_model {
                obj.insert("models".into(), serde_json::json!([]));
            }
            if mask_url
                && obj
                    .get("base_url")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.trim().is_empty())
            {
                obj.insert("base_url".into(), serde_json::json!(SENSITIVE_MASK));
            }
            if !was_ok
                && obj
                    .get("error")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.is_empty())
            {
                obj.insert("error".into(), serde_json::json!(SENSITIVE_PROBE_ERROR));
            }
        }
    }
}

pub fn verify_ssl_enabled(settings: &ConnectorSettings, _key: &str) -> bool {
    settings.effective_verify_ssl()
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
    if soclens_core::multi_instance::resolve_integration_instances("splunk", settings, secrets)
        .into_iter()
        .any(|inst| {
            inst.enabled && {
                let sp = build_splunk_connector(&inst.settings, &inst.secrets);
                !sp.base_url.trim().is_empty() && sp.has_auth()
            }
        })
    {
        configured.insert("splunk_es".to_string());
    }
    if soclens_core::multi_instance::resolve_integration_instances("sentinelone", settings, secrets)
        .into_iter()
        .any(|inst| {
            inst.enabled && {
                let s1 = build_s1_connector(&inst.settings, &inst.secrets);
                !s1.base_url.trim().is_empty() && !s1.api_token.trim().is_empty()
            }
        })
    {
        configured.insert("sentinel_one".to_string());
    }
    if soclens_core::multi_instance::resolve_integration_instances(
        "recorded_future",
        settings,
        secrets,
    )
    .into_iter()
    .any(|inst| {
        inst.enabled && {
            let rf = build_rf_connector(&inst.settings, &inst.secrets);
            !rf.api_token.trim().is_empty()
        }
    }) {
        configured.insert("recorded_future".to_string());
    }
    if soclens_core::multi_instance::resolve_integration_instances(
        "checkpoint_email",
        settings,
        secrets,
    )
    .into_iter()
    .any(|inst| {
        inst.enabled
            && build_checkpoint_email_connector(&inst.settings, &inst.secrets)
                .config
                .has_credentials()
    }) {
        configured.insert("checkpoint_harmony_email".to_string());
    }
    if soclens_core::multi_instance::resolve_integration_instances("knowbe4", settings, secrets)
        .into_iter()
        .any(|inst| {
            inst.enabled && {
                let kb4 = build_knowbe4_connector(&inst.settings, &inst.secrets);
                kb4.config.has_phisher() || kb4.config.has_kmsat()
            }
        })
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
    let cp_instances = soclens_core::multi_instance::resolve_integration_instances(
        "checkpoint_email",
        settings,
        secrets,
    );
    if cp_instances.is_empty() && connector_explicitly_enabled(settings, "checkpoint_email_enabled")
    {
        cards.push(health_card(
            "checkpoint_harmony_email",
            "Check Point Harmony Email",
            false,
            false,
            "unconfigured",
            "Check Point credentials unset or disabled".into(),
            String::new(),
            src_of("checkpoint_email_client_secret"),
        ));
    } else {
        for inst in cp_instances {
            let cp = build_checkpoint_email_connector(&inst.settings, &inst.secrets);
            let cp_cfg = cp.config.has_credentials() && inst.enabled;
            let (ok, st, dt, er) = if !cp_cfg {
                (
                    false,
                    if inst.enabled {
                        "unconfigured"
                    } else {
                        "disabled"
                    },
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
            let is_def = inst.instance_id == soclens_core::multi_instance::DEFAULT_INSTANCE_ID;
            let id = if is_def {
                "checkpoint_harmony_email".to_string()
            } else {
                format!("checkpoint_harmony_email:{}", inst.instance_id)
            };
            let label = if is_def {
                "Check Point Harmony Email".to_string()
            } else {
                format!("Check Point Harmony Email · {}", inst.instance_name)
            };
            cards.push(health_card(
                &id,
                &label,
                cp_cfg,
                ok,
                st,
                dt,
                er,
                inst_src_of(
                    "checkpoint_email",
                    &inst.instance_id,
                    "checkpoint_email_client_secret",
                ),
            ));
        }
    }

    let kb4_instances =
        soclens_core::multi_instance::resolve_integration_instances("knowbe4", settings, secrets);
    if kb4_instances.is_empty() && connector_explicitly_enabled(settings, "knowbe4_enabled") {
        cards.push(health_card(
            "knowbe4_phisher",
            "KnowBe4 PhishER",
            false,
            false,
            "unconfigured",
            "KnowBe4 credentials unset or disabled".into(),
            String::new(),
            src_of("knowbe4_phisher_api_token"),
        ));
    } else {
        for inst in kb4_instances {
            let kb4 = build_knowbe4_connector(&inst.settings, &inst.secrets);
            let kb4_creds = kb4.config.has_phisher() || kb4.config.has_kmsat();
            let kb4_cfg = kb4_creds && inst.enabled;
            let (ok, st, dt, er) = if !kb4_cfg {
                (
                    false,
                    if inst.enabled {
                        "unconfigured"
                    } else {
                        "disabled"
                    },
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
            let is_def = inst.instance_id == soclens_core::multi_instance::DEFAULT_INSTANCE_ID;
            let id = if is_def {
                "knowbe4_phisher".to_string()
            } else {
                format!("knowbe4_phisher:{}", inst.instance_id)
            };
            let label = if is_def {
                "KnowBe4 PhishER".to_string()
            } else {
                format!("KnowBe4 PhishER · {}", inst.instance_name)
            };
            cards.push(health_card(
                &id,
                &label,
                kb4_cfg,
                ok,
                st,
                dt,
                er,
                inst_src_of("knowbe4", &inst.instance_id, "knowbe4_phisher_api_token"),
            ));
        }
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
