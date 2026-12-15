//! Secure end-system event deep-link URL construction.
//!
//! Deep-link URLs are ALWAYS constructed strictly from trusted configured connector
//! settings and RFC 3986 encoded / validated identifiers. Untrusted URLs embedded
//! inside `alert.raw_json` are completely ignored.

use crate::http_client::{encode_path_segment, is_loopback_host};
use crate::recorded_future::is_rf_playbook_alert;
use crate::splunk::notes::validate_notable_event_id;
use crate::splunk::validate_splunk_app;
use crate::ConnectorError;
use soclens_core::multi_instance::{
    alert_instance_id, resolve_integration_instances, DEFAULT_INSTANCE_ID,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::{AlertQueueItem, AlertSource, ConnectorSettings, CustomProviderConfig};
use std::collections::HashMap;
use url::{form_urlencoded, Url};

const MAX_EVENT_URL_LEN: usize = 2048;
const MAX_EXTERNAL_ID_LEN: usize = 512;

fn has_control_or_whitespace(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn validate_external_id_general(raw: &str) -> Result<&str, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_EXTERNAL_ID_LEN
        || trimmed.chars().any(|c| c.is_control())
        || trimmed.contains("..")
    {
        return Err(ConnectorError::GuardBlocked(
            "Invalid alert external_id for event deep-link.".into(),
        ));
    }
    Ok(trimmed)
}

/// Fail-closed validation for any browser-facing deep-link URL.
/// Permits ONLY `https://` (or `http://` strictly on loopback hosts), requires a valid host,
/// forbids userinfo (`user:pass@`), control characters, whitespace, and excessive length.
pub fn validate_event_deep_link(raw_url: &str) -> Result<String, ConnectorError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_EVENT_URL_LEN || has_control_or_whitespace(trimmed)
    {
        return Err(ConnectorError::GuardBlocked(
            "Blocked invalid or malformed event deep-link URL.".into(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!("Invalid event URL: {e}")))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::GuardBlocked(
            "Blocked event URL containing embedded credentials.".into(),
        ));
    }
    let host = parsed.host_str().ok_or_else(|| {
        ConnectorError::GuardBlocked("Event URL must include a valid host.".into())
    })?;
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback_host(host) => {}
        "http" => {
            return Err(ConnectorError::GuardBlocked(
                "Plaintext http:// event links are blocked for non-loopback hosts; use https://."
                    .into(),
            ));
        }
        other => {
            return Err(ConnectorError::GuardBlocked(format!(
                "Blocked unsupported event URL scheme '{other}'; only https:// is allowed."
            )));
        }
    }
    Ok(parsed.to_string())
}

fn parse_trusted_origin(raw: &str) -> Result<(String, String, Option<u16>), ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::NotConfigured(
            "Connector base URL is not configured.".into(),
        ));
    }
    if has_control_or_whitespace(trimmed) {
        return Err(ConnectorError::GuardBlocked(
            "Configured connector base URL contains invalid characters.".into(),
        ));
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let validated = validate_event_deep_link(&candidate)?;
    let parsed = Url::parse(&validated).map_err(|e| {
        ConnectorError::GuardBlocked(redact_secrets(&format!("Invalid connector base URL: {e}")))
    })?;
    let host = parsed
        .host_str()
        .ok_or_else(|| ConnectorError::GuardBlocked("Connector base URL missing host.".into()))?;
    Ok((parsed.scheme().to_string(), host.to_string(), parsed.port()))
}

fn format_origin(scheme: &str, host: &str, port: Option<u16>) -> String {
    let is_default_port = matches!((scheme, port), ("https", Some(443)) | ("http", Some(80)));
    match port {
        Some(p) if !is_default_port => format!("{scheme}://{host}:{p}"),
        _ => format!("{scheme}://{host}"),
    }
}

fn non_empty_custom<'a>(settings: &'a ConnectorSettings, key: &str) -> Option<&'a str> {
    settings
        .custom_fields
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn build_splunk_es_url(
    alert: &AlertQueueItem,
    settings: &ConnectorSettings,
) -> Result<String, ConnectorError> {
    let clean_id = validate_notable_event_id(&alert.external_id)?;
    let (scheme, host, port) = if let Some(web_url) = non_empty_custom(settings, "splunk_web_url") {
        parse_trusted_origin(web_url)?
    } else if !settings.splunk_base_url.trim().is_empty() {
        let (s, h, p) = parse_trusted_origin(&settings.splunk_base_url)?;
        // Splunk management REST API defaults to :8089; map to Splunk Web :8000.
        let web_port = match p {
            Some(8089) => Some(8000),
            other => other,
        };
        (s, h, web_port)
    } else {
        return Err(ConnectorError::NotConfigured(
            "Splunk host or Splunk Web URL is not configured.".into(),
        ));
    };

    let app_raw =
        non_empty_custom(settings, "splunk_app").unwrap_or("SplunkEnterpriseSecuritySuite");
    let app = validate_splunk_app(app_raw)?;
    let origin = format_origin(&scheme, &host, port);
    let earliest = alert.occurred_at.timestamp().saturating_sub(3600);
    let latest = alert.occurred_at.timestamp().saturating_add(3600);
    let search_expr = format!("event_id=\"{clean_id}\"");
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("earliest", &earliest.to_string())
        .append_pair("latest", &latest.to_string())
        .append_pair("search", &search_expr)
        .finish();
    let encoded_app = encode_path_segment(app);
    validate_event_deep_link(&format!(
        "{origin}/en-US/app/{encoded_app}/incident_review?{query}"
    ))
}

fn build_sentinelone_url(
    alert: &AlertQueueItem,
    settings: &ConnectorSettings,
) -> Result<String, ConnectorError> {
    let clean_id = validate_external_id_general(&alert.external_id)?;
    if settings.s1_base_url.trim().is_empty() {
        return Err(ConnectorError::NotConfigured(
            "SentinelOne Console URL is not configured.".into(),
        ));
    }
    let (scheme, host, port) = parse_trusted_origin(&settings.s1_base_url)?;
    let origin = format_origin(&scheme, &host, port);
    let encoded_id = encode_path_segment(clean_id);
    validate_event_deep_link(&format!("{origin}/incidents/threats/{encoded_id}/overview"))
}

fn sanitize_rf_playbook_category(raw_json: &serde_json::Value) -> Option<String> {
    let raw = raw_json
        .get("category")
        .or_else(|| raw_json.pointer("/panel_status/category"))
        .and_then(|v| v.as_str())?
        .trim()
        .to_ascii_lowercase();
    if raw.is_empty()
        || raw.len() > 64
        || raw == "playbook"
        || !raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(raw)
}

fn build_recorded_future_url(
    alert: &AlertQueueItem,
    settings: &ConnectorSettings,
) -> Result<String, ConnectorError> {
    let clean_id = validate_external_id_general(&alert.external_id)?;
    let (scheme, host, port) = if let Some(portal) = non_empty_custom(settings, "rf_portal_url") {
        parse_trusted_origin(portal)?
    } else if !settings.rf_base_url.trim().is_empty() {
        let (s, h, p) = parse_trusted_origin(&settings.rf_base_url)?;
        if h.eq_ignore_ascii_case("api.recordedfuture.com") {
            (
                "https".to_string(),
                "app.recordedfuture.com".to_string(),
                None,
            )
        } else {
            (s, h, p)
        }
    } else {
        return Err(ConnectorError::NotConfigured(
            "Recorded Future URL is not configured.".into(),
        ));
    };
    let origin = format_origin(&scheme, &host, port);

    if is_rf_playbook_alert(&alert.id, clean_id, &alert.raw_json) {
        let encoded_id = encode_path_segment(clean_id);
        let url = if let Some(cat) = sanitize_rf_playbook_category(&alert.raw_json) {
            let encoded_cat = encode_path_segment(&cat);
            format!("{origin}/live/sc/playbook-alerts/{encoded_cat}/{encoded_id}")
        } else {
            format!("{origin}/live/sc/playbook-alerts/{encoded_id}")
        };
        validate_event_deep_link(&url)
    } else {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("id", clean_id)
            .finish();
        validate_event_deep_link(&format!("{origin}/live/sc/notification/?{query}"))
    }
}

fn build_checkpoint_email_url(
    alert: &AlertQueueItem,
    settings: &ConnectorSettings,
) -> Result<String, ConnectorError> {
    let clean_id = validate_external_id_general(&alert.external_id)?;
    let (scheme, host, port) =
        if let Some(portal) = non_empty_custom(settings, "checkpoint_email_portal_url") {
            parse_trusted_origin(portal)?
        } else if let Some(api_url) = non_empty_custom(settings, "checkpoint_email_api_url") {
            let (s, h, p) = parse_trusted_origin(api_url)?;
            let mapped = h
                .strip_prefix("cloudinfra-gw.")
                .map(str::to_string)
                .unwrap_or(h);
            (s, mapped, p)
        } else {
            let enabled = non_empty_custom(settings, "checkpoint_email_enabled")
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
            let has_client = non_empty_custom(settings, "checkpoint_email_client_id").is_some();
            if !enabled && !has_client {
                return Err(ConnectorError::NotConfigured(
                    "Check Point Harmony Email URL is not configured.".into(),
                ));
            }
            let region = non_empty_custom(settings, "checkpoint_email_region").unwrap_or("us");
            let portal_host = match region.to_ascii_lowercase().as_str() {
                "eu" => "eu.portal.checkpoint.com",
                "au" | "ap" => "ap.portal.checkpoint.com",
                "ca" => "ca.portal.checkpoint.com",
                "uk" => "uk.portal.checkpoint.com",
                "ae" => "ae.portal.checkpoint.com",
                "in" => "in.portal.checkpoint.com",
                _ => "portal.checkpoint.com",
            };
            ("https".to_string(), portal_host.to_string(), None)
        };

    let origin = format_origin(&scheme, &host, port);
    let encoded_id = encode_path_segment(clean_id);
    validate_event_deep_link(&format!(
        "{origin}/dashboard/harmony-email#/events/{encoded_id}"
    ))
}

fn build_knowbe4_phisher_url(
    alert: &AlertQueueItem,
    settings: &ConnectorSettings,
) -> Result<String, ConnectorError> {
    let clean_id = validate_external_id_general(&alert.external_id)?;
    let (scheme, host, port) =
        if let Some(portal) = non_empty_custom(settings, "knowbe4_phisher_portal_url") {
            parse_trusted_origin(portal)?
        } else if let Some(api_url) = non_empty_custom(settings, "knowbe4_phisher_api_url") {
            let (s, h, p) = parse_trusted_origin(api_url)?;
            let lower = h.to_ascii_lowercase();
            let mapped = if lower.contains(".phisher.") {
                h.strip_prefix("api.").map(str::to_string).unwrap_or(h)
            } else {
                h
            };
            (s, mapped, p)
        } else {
            return Err(ConnectorError::NotConfigured(
                "KnowBe4 PhishER URL is not configured.".into(),
            ));
        };

    let origin = format_origin(&scheme, &host, port);
    let encoded_id = encode_path_segment(clean_id);
    validate_event_deep_link(&format!("{origin}/inbox/messages/{encoded_id}"))
}

fn build_custom_provider_url(
    provider_id: &str,
    alert: &AlertQueueItem,
    custom_providers: &[CustomProviderConfig],
) -> Result<String, ConnectorError> {
    let clean_id = validate_external_id_general(&alert.external_id)?;
    let cfg = custom_providers
        .iter()
        .find(|p| p.id.eq_ignore_ascii_case(provider_id))
        .ok_or_else(|| {
            ConnectorError::NotConfigured(format!(
                "Custom provider '{provider_id}' is not configured."
            ))
        })?;
    if cfg.poll_url.trim().is_empty() {
        return Err(ConnectorError::NotConfigured(format!(
            "Custom provider '{}' has no configured URL.",
            cfg.display_name
        )));
    }
    let (scheme, host, port) = parse_trusted_origin(&cfg.poll_url)?;
    let origin = format_origin(&scheme, &host, port);
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("event_id", clean_id)
        .finish();
    validate_event_deep_link(&format!("{origin}/?{query}"))
}

fn build_origin_event_url(
    alert: &AlertQueueItem,
    settings: &ConnectorSettings,
    url_keys: &[&str],
    label: &str,
    path_and_query: impl FnOnce(&str) -> String,
) -> Result<String, ConnectorError> {
    let clean_id = validate_external_id_general(&alert.external_id)?;
    let raw_base = url_keys
        .iter()
        .find_map(|k| non_empty_custom(settings, k))
        .ok_or_else(|| ConnectorError::NotConfigured(format!("{label} URL is not configured.")))?;
    let (scheme, host, port) = parse_trusted_origin(raw_base)?;
    let origin = format_origin(&scheme, &host, port);
    let suffix = path_and_query(clean_id);
    validate_event_deep_link(&format!("{origin}{suffix}"))
}

fn build_servicenow_url(
    alert: &AlertQueueItem,
    settings: &ConnectorSettings,
) -> Result<String, ConnectorError> {
    let clean_id = validate_external_id_general(&alert.external_id)?;
    let fact_table = alert
        .evidence
        .as_ref()
        .and_then(|e| {
            e.facts
                .iter()
                .find(|f| f.label.eq_ignore_ascii_case("Table"))
        })
        .map(|f| f.value.as_str())
        .filter(|t| !t.trim().is_empty())
        .and_then(|t| crate::servicenow::validate_servicenow_table(t).ok());
    let raw_table = alert
        .raw_json
        .get("table")
        .and_then(serde_json::Value::as_str)
        .filter(|t| !t.trim().is_empty())
        .and_then(|t| crate::servicenow::validate_servicenow_table(t).ok());
    let settings_table = non_empty_custom(settings, "servicenow_table")
        .filter(|t| !t.trim().is_empty())
        .and_then(|t| crate::servicenow::validate_servicenow_table(t).ok());
    let table = fact_table
        .or(raw_table)
        .or(settings_table)
        .unwrap_or("incident");
    let raw_base = ["servicenow_web_portal_url", "servicenow_instance_url"]
        .into_iter()
        .find_map(|k| non_empty_custom(settings, k))
        .ok_or_else(|| {
            ConnectorError::NotConfigured("ServiceNow Instance URL is not configured.".into())
        })?;
    let valid_base = crate::servicenow::validate_servicenow_url(raw_base, "ServiceNow Instance")?;
    let uri_target = format!("{table}.do?sys_id={}", encode_path_segment(clean_id));
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("uri", &uri_target)
        .finish();
    validate_event_deep_link(&format!("{valid_base}/nav_to.do?{query}"))
}

fn build_query_event_url(
    alert: &AlertQueueItem,
    settings: &ConnectorSettings,
    url_keys: &[&str],
    label: &str,
    path: &str,
    param: &str,
) -> Result<String, ConnectorError> {
    build_origin_event_url(alert, settings, url_keys, label, |clean_id| {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair(param, clean_id)
            .finish();
        format!("{path}?{query}")
    })
}

fn build_grafana_alert_url(
    alert: &AlertQueueItem,
    settings: &ConnectorSettings,
) -> Result<String, ConnectorError> {
    let clean_id = validate_external_id_general(&alert.external_id)?;
    let instance_id = alert
        .raw_json
        .get("grafana_instance_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let (raw_base, raw_org) = if let Some(ref inst_id) = instance_id {
        if inst_id != "default" {
            let raw_json = non_empty_custom(settings, "grafana_instances_json").unwrap_or("");
            let metas = crate::grafana::validate_grafana_instances_json(raw_json)?;
            let matched = metas
                .into_iter()
                .find(|m| m.enabled && m.id == *inst_id)
                .ok_or_else(|| {
                    ConnectorError::NotConfigured(format!(
                        "Grafana instance '{inst_id}' is not configured."
                    ))
                })?;
            (matched.base_url, matched.org_id)
        } else {
            let base = non_empty_custom(settings, "grafana_base_url")
                .ok_or_else(|| {
                    ConnectorError::NotConfigured("Grafana base URL is not configured.".into())
                })?
                .to_string();
            let org = non_empty_custom(settings, "grafana_org_id")
                .unwrap_or("")
                .to_string();
            (base, org)
        }
    } else if let Some(base) = non_empty_custom(settings, "grafana_base_url") {
        let org = non_empty_custom(settings, "grafana_org_id")
            .unwrap_or("")
            .to_string();
        (base.to_string(), org)
    } else if let Some(raw_json) = non_empty_custom(settings, "grafana_instances_json") {
        let metas = crate::grafana::validate_grafana_instances_json(raw_json)?;
        let first = metas.into_iter().find(|m| m.enabled).ok_or_else(|| {
            ConnectorError::NotConfigured("Grafana base URL is not configured.".into())
        })?;
        (first.base_url, first.org_id)
    } else {
        return Err(ConnectorError::NotConfigured(
            "Grafana base URL is not configured.".into(),
        ));
    };

    let (scheme, host, port) = parse_trusted_origin(&raw_base)?;
    let origin = format_origin(&scheme, &host, port);
    let org_id = crate::grafana::validate_org_id(&raw_org).ok().flatten();

    let safe_rule_uid = alert
        .raw_json
        .get("rule_uid")
        .or_else(|| alert.raw_json.pointer("/labels/__alert_rule_uid__"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });

    let url = if let Some(rule_uid) = safe_rule_uid {
        let encoded_uid = encode_path_segment(rule_uid);
        if let Some(org) = org_id {
            let q = form_urlencoded::Serializer::new(String::new())
                .append_pair("orgId", &org)
                .finish();
            format!("{origin}/alerting/grafana/{encoded_uid}/view?{q}")
        } else {
            format!("{origin}/alerting/grafana/{encoded_uid}/view")
        }
    } else {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        ser.append_pair("search", clean_id);
        if let Some(org) = org_id {
            ser.append_pair("orgId", &org);
        }
        format!("{origin}/alerting/list?{}", ser.finish())
    };
    validate_event_deep_link(&url)
}

fn resolve_settings_for_alert_instance(
    integ_id: &str,
    alert: &AlertQueueItem,
    settings: &ConnectorSettings,
) -> Result<ConnectorSettings, ConnectorError> {
    let empty = HashMap::new();
    let instances = resolve_integration_instances(integ_id, settings, &empty);
    if let Some(wanted_id) = alert_instance_id(alert) {
        if let Some(found) = instances
            .into_iter()
            .find(|i| i.instance_id.eq_ignore_ascii_case(&wanted_id))
        {
            if found.enabled {
                return Ok(found.settings);
            }
        }
        return Err(ConnectorError::NotConfigured(format!(
            "{integ_id} instance '{wanted_id}' is not configured or disabled (refusing cross-instance deep-link)."
        )));
    }
    let enabled: Vec<_> = instances.into_iter().filter(|i| i.enabled).collect();
    if let Some(primary) = enabled
        .iter()
        .find(|i| i.instance_id == DEFAULT_INSTANCE_ID)
    {
        return Ok(primary.settings.clone());
    }
    if enabled.len() == 1 {
        return Ok(enabled.into_iter().next().unwrap().settings);
    }
    if enabled.len() > 1 {
        return Err(ConnectorError::NotConfigured(format!(
            "{integ_id} has multiple enabled instances and alert has no instance_id."
        )));
    }
    Ok(settings.clone())
}

/// Construct a verified, canonical end-system deep-link URL for a queue alert strictly
/// from trusted configured connector settings.
pub fn build_alert_event_url(
    alert: &AlertQueueItem,
    settings: &ConnectorSettings,
    custom_providers: &[CustomProviderConfig],
) -> Result<String, ConnectorError> {
    let inst_integ = match &alert.source {
        AlertSource::SplunkEs => Some("splunk"),
        AlertSource::SentinelOne => Some("sentinelone"),
        AlertSource::RecordedFuture => Some("recorded_future"),
        AlertSource::CheckpointHarmonyEmail => Some("checkpoint_email"),
        AlertSource::KnowBe4Phisher => Some("knowbe4"),
        AlertSource::ServiceNow => Some("servicenow"),
        AlertSource::XMatters => Some("xmatters"),
        AlertSource::Wazuh => Some("wazuh"),
        AlertSource::ElasticSecurity => Some("elastic_security"),
        AlertSource::OpenSearchSiem => Some("opensearch_siem"),
        AlertSource::Misp => Some("misp"),
        AlertSource::OpenCti => Some("opencti"),
        AlertSource::DfirIris => Some("dfir_iris"),
        AlertSource::JiraCloud => Some("jira_cloud"),
        AlertSource::Okta => Some("okta"),
        AlertSource::TenableVm => Some("tenable_vm"),
        _ => None,
    };
    let eff_owned;
    let settings = if let Some(integ_id) = inst_integ {
        eff_owned = resolve_settings_for_alert_instance(integ_id, alert, settings)?;
        &eff_owned
    } else {
        settings
    };
    match &alert.source {
        AlertSource::SplunkEs => build_splunk_es_url(alert, settings),
        AlertSource::SentinelOne => build_sentinelone_url(alert, settings),
        AlertSource::RecordedFuture => build_recorded_future_url(alert, settings),
        AlertSource::CheckpointHarmonyEmail => build_checkpoint_email_url(alert, settings),
        AlertSource::KnowBe4Phisher => build_knowbe4_phisher_url(alert, settings),
        AlertSource::ServiceNow => build_servicenow_url(alert, settings),
        AlertSource::XMatters => build_query_event_url(
            alert,
            settings,
            &["xmatters_base_url"],
            "xMatters",
            "/",
            "event_id",
        ),
        AlertSource::Wazuh => build_query_event_url(
            alert,
            settings,
            &["wazuh_indexer_url", "wazuh_manager_url"],
            "Wazuh",
            "/",
            "event_id",
        ),
        AlertSource::ElasticSecurity => build_query_event_url(
            alert,
            settings,
            &["elastic_kibana_url"],
            "Elastic Kibana",
            "/app/security/alerts",
            "event_id",
        ),
        AlertSource::OpenSearchSiem => build_query_event_url(
            alert,
            settings,
            &["opensearch_url"],
            "OpenSearch",
            "/",
            "event_id",
        ),
        AlertSource::Misp => {
            build_origin_event_url(alert, settings, &["misp_base_url"], "MISP", |clean_id| {
                format!("/events/view/{}", encode_path_segment(clean_id))
            })
        }
        AlertSource::OpenCti => build_origin_event_url(
            alert,
            settings,
            &["opencti_base_url"],
            "OpenCTI",
            |clean_id| {
                format!(
                    "/dashboard/cases/incidents/{}",
                    encode_path_segment(clean_id)
                )
            },
        ),
        AlertSource::DfirIris => build_query_event_url(
            alert,
            settings,
            &["dfir_iris_base_url"],
            "DFIR-IRIS",
            "/alerts",
            "alert_id",
        ),
        AlertSource::JiraCloud => build_origin_event_url(
            alert,
            settings,
            &["jira_base_url"],
            "Jira Cloud",
            |clean_id| format!("/browse/{}", encode_path_segment(clean_id)),
        ),
        AlertSource::Okta => build_query_event_url(
            alert,
            settings,
            &["okta_domain_url"],
            "Okta",
            "/admin/reports/system-log",
            "event_id",
        ),
        AlertSource::TenableVm => build_query_event_url(
            alert,
            settings,
            &["tenable_base_url"],
            "Tenable VM",
            "/",
            "event_id",
        ),
        AlertSource::Grafana => build_grafana_alert_url(alert, settings),
        AlertSource::Slack
        | AlertSource::Cloudflare
        | AlertSource::GitHubSecurity
        | AlertSource::CrowdStrike
        | AlertSource::MicrosoftDefenderXdr
        | AlertSource::MicrosoftSentinel
        | AlertSource::CortexXdr
        | AlertSource::Wiz
        | AlertSource::ProofpointTap => Err(ConnectorError::NotConfigured(format!(
            "{} web portal deep-link URL is not configured.",
            alert.source.default_display_label()
        ))),
        AlertSource::Custom(provider_id) => {
            build_custom_provider_url(provider_id, alert, custom_providers)
        }
        AlertSource::Demo => Err(ConnectorError::NotConfigured(
            "Demo alerts do not have an external system URL.".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use serde_json::json;

    fn base_settings() -> ConnectorSettings {
        let mut s = ConnectorSettings {
            splunk_base_url: "https://splunk.example.com:8089".into(),
            s1_base_url: "https://s1.example.com".into(),
            rf_base_url: "https://rf.example.com".into(),
            ..ConnectorSettings::default()
        };
        s.custom_fields.insert(
            "checkpoint_email_api_url".into(),
            "https://cloudinfra-gw.portal.example.com".into(),
        );
        s.custom_fields.insert(
            "knowbe4_phisher_api_url".into(),
            "https://api.us.phisher.example.com/graphql".into(),
        );
        s
    }

    #[test]
    fn builds_canonical_urls_for_all_supported_sources() {
        let settings = base_settings();
        let ts = Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap();

        let es = AlertQueueItem {
            id: "es_1".into(),
            source: AlertSource::SplunkEs,
            external_id: "abc-123@@notable@@time1796558400".into(),
            occurred_at: ts,
            ..AlertQueueItem::default()
        };
        let es_url = build_alert_event_url(&es, &settings, &[]).unwrap();
        assert!(es_url.starts_with(
            "https://splunk.example.com:8000/en-US/app/SplunkEnterpriseSecuritySuite/incident_review?"
        ));
        assert!(es_url.contains("earliest=1796554800"));
        assert!(es_url.contains("latest=1796562000"));
        assert!(es_url.contains("search=event_id%3D%22abc-123%40%40notable%40%40time1796558400%22"));

        let s1 = AlertQueueItem {
            id: "s1_1".into(),
            source: AlertSource::SentinelOne,
            external_id: "1849201948201948".into(),
            ..AlertQueueItem::default()
        };
        assert_eq!(
            build_alert_event_url(&s1, &settings, &[]).unwrap(),
            "https://s1.example.com/incidents/threats/1849201948201948/overview"
        );

        let rf_classic = AlertQueueItem {
            id: "rf_c1".into(),
            source: AlertSource::RecordedFuture,
            external_id: "alert-abc_123".into(),
            ..AlertQueueItem::default()
        };
        assert_eq!(
            build_alert_event_url(&rf_classic, &settings, &[]).unwrap(),
            "https://rf.example.com/live/sc/notification/?id=alert-abc_123"
        );

        // Default RF API host maps to web portal app subdomain
        let mut rf_prod_settings = base_settings();
        rf_prod_settings.rf_base_url = "https://api.recordedfuture.com".into();
        let rf_prod_url = build_alert_event_url(&rf_classic, &rf_prod_settings, &[]).unwrap();
        assert!(rf_prod_url.starts_with("https://app."));
        assert!(rf_prod_url.ends_with("/live/sc/notification/?id=alert-abc_123"));

        let rf_pb = AlertQueueItem {
            id: "rf_pb_task:550e8400".into(),
            source: AlertSource::RecordedFuture,
            external_id: "task:550e8400".into(),
            raw_json: json!({"playbook_alert_id": "task:550e8400", "category": "domain_abuse"}),
            ..AlertQueueItem::default()
        };
        assert_eq!(
            build_alert_event_url(&rf_pb, &settings, &[]).unwrap(),
            "https://rf.example.com/live/sc/playbook-alerts/domain_abuse/task%3A550e8400"
        );

        let cp = AlertQueueItem {
            id: "cp_1".into(),
            source: AlertSource::CheckpointHarmonyEmail,
            external_id: "CP-EVT-88412".into(),
            ..AlertQueueItem::default()
        };
        assert_eq!(
            build_alert_event_url(&cp, &settings, &[]).unwrap(),
            "https://portal.example.com/dashboard/harmony-email#/events/CP-EVT-88412"
        );

        let kb4 = AlertQueueItem {
            id: "kb4_1".into(),
            source: AlertSource::KnowBe4Phisher,
            external_id: "KB4-MSG-99204".into(),
            ..AlertQueueItem::default()
        };
        assert_eq!(
            build_alert_event_url(&kb4, &settings, &[]).unwrap(),
            "https://us.phisher.example.com/inbox/messages/KB4-MSG-99204"
        );

        let custom_cfg = CustomProviderConfig {
            id: "acme_gw".into(),
            display_name: "Acme Mail GW".into(),
            poll_url: "https://gw.example.com/api/v2/alerts".into(),
            ..CustomProviderConfig::default()
        };
        let custom = AlertQueueItem {
            id: "cust_1".into(),
            source: AlertSource::Custom("acme_gw".into()),
            external_id: "GW/2026#1".into(),
            ..AlertQueueItem::default()
        };
        assert_eq!(
            build_alert_event_url(&custom, &settings, &[custom_cfg]).unwrap(),
            "https://gw.example.com/?event_id=GW%2F2026%231"
        );
    }

    #[test]
    fn honors_splunk_web_url_override_including_loopback_http() {
        let mut settings = base_settings();
        settings
            .custom_fields
            .insert("splunk_web_url".into(), "http://127.0.0.1:18080".into());
        let es = AlertQueueItem {
            id: "es_local".into(),
            source: AlertSource::SplunkEs,
            external_id: "ES-NOTABLE-4821".into(),
            ..AlertQueueItem::default()
        };
        let url = build_alert_event_url(&es, &settings, &[]).unwrap();
        assert!(url.starts_with(
            "http://127.0.0.1:18080/en-US/app/SplunkEnterpriseSecuritySuite/incident_review?"
        ));

        // IPv6 loopback http override also works cleanly
        settings
            .custom_fields
            .insert("splunk_web_url".into(), "http://[::1]:18080".into());
        let v6_url = build_alert_event_url(&es, &settings, &[]).unwrap();
        assert!(v6_url.starts_with(
            "http://[::1]:18080/en-US/app/SplunkEnterpriseSecuritySuite/incident_review?"
        ));
    }

    #[test]
    fn security_ignores_attacker_controlled_raw_json_urls() {
        let settings = base_settings();
        for evil in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "smb://evil.example/share/payload.exe",
            "https://evil.example/phish",
        ] {
            let rf = AlertQueueItem {
                id: "rf_evil".into(),
                source: AlertSource::RecordedFuture,
                external_id: "alert-legit-99".into(),
                raw_json: json!({
                    "portal_url": evil,
                    "portalUrl": evil,
                    "url": { "portal": evil, "api": evil },
                    "link": evil,
                    "href": evil,
                }),
                ..AlertQueueItem::default()
            };
            let url = build_alert_event_url(&rf, &settings, &[]).unwrap();
            assert_eq!(
                url,
                "https://rf.example.com/live/sc/notification/?id=alert-legit-99"
            );
            assert!(!url.contains("evil.example"));
            assert!(!url.contains("javascript:"));
            assert!(!url.contains("file:"));
            assert!(!url.contains("smb:"));
        }
    }

    #[test]
    fn security_blocks_bad_schemes_userinfo_traversal_and_crlf() {
        for bad_url in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "smb://files.example.com/share",
            "http://splunk.example.com:8000/en-US/app/search",
            "https://user:pass@splunk.example.com:8000/en-US/app/search",
            "https://splunk.example.com:8000/a\r\nb",
        ] {
            assert!(
                validate_event_deep_link(bad_url).is_err(),
                "expected deep-link validation to reject: {bad_url}"
            );
        }

        let settings = base_settings();
        // Path traversal / CRLF / SPL injection in external_id must be rejected or safely encoded
        for bad_id in [
            "../admin",
            "id\r\nLocation: https://evil.example",
            "id\" | delete",
            "id`evil`",
        ] {
            let es = AlertQueueItem {
                id: "es_bad".into(),
                source: AlertSource::SplunkEs,
                external_id: bad_id.into(),
                ..AlertQueueItem::default()
            };
            assert!(
                build_alert_event_url(&es, &settings, &[]).is_err(),
                "expected Splunk ES deep-link to block bad external_id: {bad_id}"
            );
        }

        let s1_traversal = AlertQueueItem {
            id: "s1_bad".into(),
            source: AlertSource::SentinelOne,
            external_id: "../../settings/tokens".into(),
            ..AlertQueueItem::default()
        };
        assert!(build_alert_event_url(&s1_traversal, &settings, &[]).is_err());

        // Slash inside non-traversal ID is percent-encoded cleanly without path breakout
        let s1_slash = AlertQueueItem {
            id: "s1_slash".into(),
            source: AlertSource::SentinelOne,
            external_id: "threat/123?evil=1#frag".into(),
            ..AlertQueueItem::default()
        };
        let encoded_s1 = build_alert_event_url(&s1_slash, &settings, &[]).unwrap();
        assert_eq!(
            encoded_s1,
            "https://s1.example.com/incidents/threats/threat%2F123%3Fevil%3D1%23frag/overview"
        );

        // Attacker-controlled RF playbook category with traversal/injection is ignored cleanly
        let rf_pb_bad_cat = AlertQueueItem {
            id: "rf_pb_1".into(),
            source: AlertSource::RecordedFuture,
            external_id: "task:abc".into(),
            raw_json: json!({"playbook_alert_id": "task:abc", "category": "../../evil?x=1"}),
            ..AlertQueueItem::default()
        };
        assert_eq!(
            build_alert_event_url(&rf_pb_bad_cat, &settings, &[]).unwrap(),
            "https://rf.example.com/live/sc/playbook-alerts/task%3Aabc"
        );
    }

    #[test]
    fn security_grafana_deep_link_ignores_untrusted_generator_and_panel_urls() {
        let mut settings = base_settings();
        settings.custom_fields.insert(
            "grafana_base_url".into(),
            "https://grafana.sim-corp.test".into(),
        );
        settings
            .custom_fields
            .insert("grafana_org_id".into(), "2".into());
        settings.custom_fields.insert(
            "grafana_instances_json".into(),
            json!([{
                "id": "prod_eu",
                "name": "Grafana EU",
                "base_url": "https://eu-grafana.sim-corp.test",
                "org_id": "9",
                "enabled": true
            }])
            .to_string(),
        );

        let alert = AlertQueueItem {
            id: "grafana_default_fp1".into(),
            source: AlertSource::Grafana,
            external_id: "fp-acme-001".into(),
            raw_json: json!({
                "grafana_instance_id": "default",
                "rule_uid": "rule-auth-01",
                "generatorURL": "https://evil.example/phish",
                "panelURL": "javascript:alert(1)",
                "silenceURL": "file:///etc/passwd"
            }),
            ..AlertQueueItem::default()
        };
        let url = build_alert_event_url(&alert, &settings, &[]).unwrap();
        assert_eq!(
            url,
            "https://grafana.sim-corp.test/alerting/grafana/rule-auth-01/view?orgId=2"
        );
        assert!(!url.contains("evil.example"));
        assert!(!url.contains("javascript:"));

        // Multi-instance routing selects configured origin only
        let eu_alert = AlertQueueItem {
            id: "grafana_prod_eu_fp2".into(),
            source: AlertSource::Grafana,
            external_id: "fp-eu-002".into(),
            raw_json: json!({
                "grafana_instance_id": "prod_eu",
                "rule_uid": "../../evil?redirect=1",
                "generatorURL": "https://evil.example/steal"
            }),
            ..AlertQueueItem::default()
        };
        let eu_url = build_alert_event_url(&eu_alert, &settings, &[]).unwrap();
        assert_eq!(
            eu_url,
            "https://eu-grafana.sim-corp.test/alerting/list?search=fp-eu-002&orgId=9"
        );
        assert!(!eu_url.contains("evil"));
    }

    #[test]
    fn multi_instance_event_links_target_instance_and_refuse_fallback() {
        let mut s_mssp = base_settings();
        s_mssp.custom_fields.insert(
            "sentinelone_instances_json".into(),
            r#"[{"id":"mssp","name":"MSSP","enabled":true,"settings":{"s1_console_url":"https://s1-mssp.example.com"}},{"id":"off","name":"Off","enabled":false,"settings":{"s1_console_url":"https://s1-off.example.com"}}]"#.into(),
        );
        let ts = Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap();
        let mssp_alert = AlertQueueItem {
            id: "s1_mssp_99".into(),
            source: AlertSource::SentinelOne,
            external_id: "99".into(),
            instance_id: "mssp".into(),
            occurred_at: ts,
            ..AlertQueueItem::default()
        };
        assert_eq!(
            build_alert_event_url(&mssp_alert, &s_mssp, &[]).unwrap(),
            "https://s1-mssp.example.com/incidents/threats/99/overview"
        );
        let disabled_alert = AlertQueueItem {
            instance_id: "off".into(),
            ..mssp_alert.clone()
        };
        assert!(build_alert_event_url(&disabled_alert, &s_mssp, &[]).is_err());
        let missing_alert = AlertQueueItem {
            instance_id: "nonexistent".into(),
            ..mssp_alert
        };
        assert!(build_alert_event_url(&missing_alert, &s_mssp, &[]).is_err());
    }
}
