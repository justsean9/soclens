//! Canonical integration registry and fail-closed enablement checks.
//!
//! Provides a single source of truth across settings visibility, connector sync,
//! health probes, and AI tool access control.

use crate::models::{AIPolicyConfig, ConnectorSettings};
use crate::settings_specs::{is_verify_ssl_setting_key, SETTING_SPECS};
use crate::tools::tool_integration;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntegrationMeta {
    pub id: &'static str,
    pub label: &'static str,
    pub enabled_key: &'static str,
}

/// Canonical list of all 30 configurable SOCLens integrations.
pub const INTEGRATION_REGISTRY: &[IntegrationMeta] = &[
    IntegrationMeta {
        id: "splunk",
        label: "Splunk & Splunk ES",
        enabled_key: "splunk_enabled",
    },
    IntegrationMeta {
        id: "sentinelone",
        label: "SentinelOne EDR",
        enabled_key: "sentinelone_enabled",
    },
    IntegrationMeta {
        id: "recorded_future",
        label: "Recorded Future API",
        enabled_key: "recorded_future_enabled",
    },
    IntegrationMeta {
        id: "osint",
        label: "OSINT Enrichment APIs",
        enabled_key: "osint_enabled",
    },
    IntegrationMeta {
        id: "checkpoint_email",
        label: "Check Point Harmony Email",
        enabled_key: "checkpoint_email_enabled",
    },
    IntegrationMeta {
        id: "knowbe4",
        label: "KnowBe4 PhishER / KMSAT",
        enabled_key: "knowbe4_enabled",
    },
    IntegrationMeta {
        id: "servicenow",
        label: "ServiceNow ITSM / SecOps SIR",
        enabled_key: "servicenow_enabled",
    },
    IntegrationMeta {
        id: "salesforce",
        label: "Salesforce Service Cloud",
        enabled_key: "salesforce_enabled",
    },
    IntegrationMeta {
        id: "xmatters",
        label: "Everbridge xMatters",
        enabled_key: "xmatters_enabled",
    },
    IntegrationMeta {
        id: "webhooks",
        label: "Outbound Webhooks & Notifications",
        enabled_key: "webhooks_enabled",
    },
    IntegrationMeta {
        id: "slack",
        label: "Slack (Webhooks & Bot API)",
        enabled_key: "slack_enabled",
    },
    IntegrationMeta {
        id: "teams",
        label: "Microsoft Teams (Outbound Notifications)",
        enabled_key: "teams_enabled",
    },
    IntegrationMeta {
        id: "wazuh",
        label: "Wazuh SIEM / XDR",
        enabled_key: "wazuh_enabled",
    },
    IntegrationMeta {
        id: "elastic_security",
        label: "Elastic Security",
        enabled_key: "elastic_enabled",
    },
    IntegrationMeta {
        id: "opensearch_siem",
        label: "OpenSearch Security Analytics",
        enabled_key: "opensearch_enabled",
    },
    IntegrationMeta {
        id: "misp",
        label: "MISP Threat Sharing",
        enabled_key: "misp_enabled",
    },
    IntegrationMeta {
        id: "opencti",
        label: "OpenCTI Threat Intelligence",
        enabled_key: "opencti_enabled",
    },
    IntegrationMeta {
        id: "dfir_iris",
        label: "DFIR-IRIS Incident Response",
        enabled_key: "dfir_iris_enabled",
    },
    IntegrationMeta {
        id: "jira_cloud",
        label: "Jira Cloud",
        enabled_key: "jira_enabled",
    },
    IntegrationMeta {
        id: "okta",
        label: "Okta Identity",
        enabled_key: "okta_enabled",
    },
    IntegrationMeta {
        id: "cloudflare",
        label: "Cloudflare WAF / Edge",
        enabled_key: "cloudflare_enabled",
    },
    IntegrationMeta {
        id: "github_security",
        label: "GitHub Security (GHAS)",
        enabled_key: "github_enabled",
    },
    IntegrationMeta {
        id: "grafana",
        label: "Grafana (Alerting, Loki & Prometheus)",
        enabled_key: "grafana_enabled",
    },
    IntegrationMeta {
        id: "crowdstrike",
        label: "CrowdStrike Falcon",
        enabled_key: "crowdstrike_enabled",
    },
    IntegrationMeta {
        id: "ms_defender_xdr",
        label: "Microsoft Defender XDR",
        enabled_key: "ms_defender_enabled",
    },
    IntegrationMeta {
        id: "ms_sentinel",
        label: "Microsoft Sentinel",
        enabled_key: "ms_sentinel_enabled",
    },
    IntegrationMeta {
        id: "cortex_xdr",
        label: "Palo Alto Cortex XDR",
        enabled_key: "cortex_xdr_enabled",
    },
    IntegrationMeta {
        id: "wiz",
        label: "Wiz CNAPP",
        enabled_key: "wiz_enabled",
    },
    IntegrationMeta {
        id: "tenable_vm",
        label: "Tenable Vulnerability Management",
        enabled_key: "tenable_enabled",
    },
    IntegrationMeta {
        id: "proofpoint_tap",
        label: "Proofpoint TAP",
        enabled_key: "proofpoint_tap_enabled",
    },
];

pub fn integration_meta(id: &str) -> Option<&'static IntegrationMeta> {
    let trimmed = id.trim();
    INTEGRATION_REGISTRY
        .iter()
        .find(|m| m.id.eq_ignore_ascii_case(trimmed))
}

pub fn integration_enabled_key(id: &str) -> Option<&'static str> {
    integration_meta(id).map(|m| m.enabled_key)
}

pub fn integration_id_for_enabled_key(key: &str) -> Option<&'static str> {
    let trimmed = key.trim();
    INTEGRATION_REGISTRY
        .iter()
        .find(|m| m.enabled_key.eq_ignore_ascii_case(trimmed))
        .map(|m| m.id)
}

pub fn is_integration_enabled_key(key: &str) -> bool {
    integration_id_for_enabled_key(key).is_some()
}

pub fn is_integration_category(category: &str) -> bool {
    integration_meta(category).is_some()
}

pub fn parse_bool_flag(raw: &str) -> Option<bool> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn lookup_ci<'a>(map: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    if let Some(v) = map.get(key) {
        return Some(v.as_str());
    }
    map.iter()
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn has_non_empty_secret(secrets: Option<&HashMap<String, String>>, key: &str) -> bool {
    secrets
        .and_then(|m| lookup_ci(m, key))
        .is_some_and(|v| !v.trim().is_empty())
}

fn has_prefix_secret(secrets: Option<&HashMap<String, String>>, prefix: &str) -> bool {
    secrets.is_some_and(|m| {
        m.iter()
            .any(|(k, v)| k.trim().to_ascii_lowercase().starts_with(prefix) && !v.trim().is_empty())
    })
}

/// Returns `true` when an integration has at least one non-default connection or credential
/// configured in `ConnectorSettings` or `secrets` (ignoring `*_enabled`, `*_verify_ssl`, and
/// `choice`/default values). Used to auto-enable configured workspaces when the
/// explicit `*_enabled` flag is absent.
pub fn has_configured_integration_connection(
    id: &str,
    settings: &ConnectorSettings,
    secrets: Option<&HashMap<String, String>>,
) -> bool {
    let Some(meta) = integration_meta(id) else {
        return false;
    };

    // Dedicated ConnectorSettings fields and known secret aliases.
    match meta.id {
        "splunk" => {
            if !settings.splunk_base_url.trim().is_empty()
                || has_non_empty_secret(secrets, "splunk_token")
                || has_non_empty_secret(secrets, "splunk_password")
            {
                return true;
            }
        }
        "sentinelone" => {
            if !settings.s1_base_url.trim().is_empty()
                || has_non_empty_secret(secrets, "s1_token")
                || has_non_empty_secret(secrets, "s1_api_token")
            {
                return true;
            }
        }
        "recorded_future" => {
            let rf_url = settings.rf_base_url.trim();
            if (!rf_url.is_empty()
                && !rf_url.eq_ignore_ascii_case("https://api.recordedfuture.com"))
                || has_non_empty_secret(secrets, "rf_token")
                || has_non_empty_secret(secrets, "rf_api_token")
            {
                return true;
            }
        }
        "grafana" => {
            if has_prefix_secret(secrets, "grafana_instance_") {
                return true;
            }
        }
        "salesforce" => {
            if has_prefix_secret(secrets, "salesforce_instance_") {
                return true;
            }
        }
        "webhooks" => {
            if has_prefix_secret(secrets, "webhook_target_") {
                return true;
            }
        }
        "slack" => {
            if has_prefix_secret(secrets, "slack_target_") {
                return true;
            }
        }
        "teams" => {
            if has_prefix_secret(secrets, "teams_target_") {
                return true;
            }
        }
        "osint" => {
            for k in [
                "nvd_api_key",
                "threatfox_api_key",
                "malwarebazaar_api_key",
                "urlhaus_api_key",
                "feodo_tracker_api_key",
            ] {
                if has_non_empty_secret(secrets, k) {
                    return true;
                }
            }
        }
        _ => {}
    }

    let instances_key = crate::multi_instance::instances_json_setting_key(meta.id);
    if let Some(ref inst_key) = instances_key {
        if let Some(raw) = lookup_ci(&settings.custom_fields, inst_key) {
            if let Ok(metas) =
                crate::multi_instance::validate_integration_instances_json(meta.id, raw)
            {
                if metas.iter().any(|m| m.enabled) {
                    return true;
                }
            }
        }
    }

    for spec in SETTING_SPECS.iter().filter(|s| s.category == meta.id) {
        if spec.key == meta.enabled_key
            || is_verify_ssl_setting_key(spec.key)
            || spec.value_type == "choice"
            || instances_key.as_deref() == Some(spec.key)
        {
            continue;
        }
        if spec.secret && has_non_empty_secret(secrets, spec.key) {
            return true;
        }
        if let Some(raw) = lookup_ci(&settings.custom_fields, spec.key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && trimmed != spec.default_val {
                return true;
            }
        }
    }

    false
}

/// Fail-closed check determining whether an integration is enabled.
///
/// - Unknown integration IDs always return `false`.
/// - Explicit `*_enabled = false` / `"0"` ALWAYS disables the integration even if URLs/secrets exist.
/// - Explicit `*_enabled = true` / `"1"` ALWAYS enables the integration.
/// - When the flag is absent or empty, falls back to `has_configured_integration_connection`
///   (`false` on fresh/unconfigured workspaces, `true` for configured integrations).
pub fn is_integration_enabled(
    id: &str,
    settings: &ConnectorSettings,
    secrets: Option<&HashMap<String, String>>,
) -> bool {
    let Some(meta) = integration_meta(id) else {
        return false;
    };
    let mut matched: Vec<(&str, &str)> = settings
        .custom_fields
        .iter()
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case(meta.enabled_key))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    if !matched.is_empty() {
        matched.sort_by_key(|(a, _)| *a);
        let mut saw_true = false;
        let mut saw_non_empty = false;
        for (_, raw) in matched {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            saw_non_empty = true;
            match parse_bool_flag(trimmed) {
                Some(false) | None => return false,
                Some(true) => saw_true = true,
            }
        }
        if saw_non_empty {
            return saw_true;
        }
    }
    has_configured_integration_connection(meta.id, settings, secrets)
}

/// Same as `is_integration_enabled`, plus `AIPolicyConfig.grafana_enabled` policy gate.
pub fn is_integration_enabled_for_ai(
    id: &str,
    settings: &ConnectorSettings,
    secrets: Option<&HashMap<String, String>>,
    policy: &AIPolicyConfig,
) -> bool {
    if id.trim().eq_ignore_ascii_case("grafana") && !policy.grafana_enabled {
        return false;
    }
    is_integration_enabled(id, settings, secrets)
}

/// List all enabled integration IDs in canonical registry order.
pub fn list_enabled_integration_ids(
    settings: &ConnectorSettings,
    secrets: Option<&HashMap<String, String>>,
) -> Vec<&'static str> {
    INTEGRATION_REGISTRY
        .iter()
        .filter(|m| is_integration_enabled(m.id, settings, secrets))
        .map(|m| m.id)
        .collect()
}

/// Fail-closed check verifying that the integration owning `tool_name` (if any) is enabled for AI.
/// Core built-in workspace tools (`integration: None`) always return `Ok(())`.
pub fn is_tool_integration_enabled(
    tool_name: &str,
    settings: &ConnectorSettings,
    secrets: Option<&HashMap<String, String>>,
    policy: &AIPolicyConfig,
) -> Result<(), String> {
    let Some(integration_id) = tool_integration(tool_name) else {
        return Ok(());
    };
    if is_integration_enabled_for_ai(integration_id, settings, secrets, policy) {
        return Ok(());
    }
    let label = integration_meta(integration_id)
        .map(|m| m.label)
        .unwrap_or(integration_id);
    Err(format!(
        "Integration `{label}` ({integration_id}) is disabled: tool `{tool_name}` is disabled and unavailable."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings_specs::{
        is_privileged_setting_key, is_secret_setting_key, SETTING_CATEGORIES,
    };
    use crate::tools::READONLY_TOOL_CATALOG;
    use std::collections::HashSet;

    #[test]
    fn registry_covers_all_30_integrations_and_all_tool_integrations() {
        assert_eq!(INTEGRATION_REGISTRY.len(), 30);
        let ids: HashSet<&str> = INTEGRATION_REGISTRY.iter().map(|m| m.id).collect();
        let keys: HashSet<&str> = INTEGRATION_REGISTRY.iter().map(|m| m.enabled_key).collect();
        assert_eq!(ids.len(), 30);
        assert_eq!(keys.len(), 30);

        let non_integration: HashSet<&str> =
            ["ai", "secret_manager", "database", "network", "workspace"]
                .into_iter()
                .collect();
        for (cat_id, _) in SETTING_CATEGORIES {
            if !non_integration.contains(cat_id) {
                assert!(
                    ids.contains(cat_id),
                    "Category `{cat_id}` missing from INTEGRATION_REGISTRY"
                );
            }
        }

        for tool in READONLY_TOOL_CATALOG {
            if let Some(integ) = tool.integration {
                assert!(
                    ids.contains(integ),
                    "Tool `{}` references unknown integration `{integ}`",
                    tool.name
                );
            }
        }

        for meta in INTEGRATION_REGISTRY {
            let spec = SETTING_SPECS
                .iter()
                .find(|s| s.key == meta.enabled_key)
                .unwrap_or_else(|| panic!("Missing SettingSpec for `{}`", meta.enabled_key));
            assert_eq!(spec.category, meta.id);
            assert_eq!(spec.default_val, "false");
            assert!(
                is_privileged_setting_key(meta.enabled_key),
                "Enabled key `{}` must be privileged (admin-only)",
                meta.enabled_key
            );
            assert!(
                !is_secret_setting_key(meta.enabled_key),
                "Enabled key `{}` must not be classified as secret",
                meta.enabled_key
            );
        }
    }

    #[test]
    fn empty_settings_disable_all_integrations_and_fail_closed() {
        let settings = ConnectorSettings::default();
        let secrets = HashMap::new();
        let policy = AIPolicyConfig::default();

        assert!(list_enabled_integration_ids(&settings, Some(&secrets)).is_empty());
        assert!(!is_integration_enabled(
            "unknown_integ",
            &settings,
            Some(&secrets)
        ));

        // Core tools remain allowed
        assert!(is_tool_integration_enabled(
            "sigma_convert_rule",
            &settings,
            Some(&secrets),
            &policy
        )
        .is_ok());
        assert!(is_tool_integration_enabled(
            "local_search_soc_knowledge",
            &settings,
            Some(&secrets),
            &policy
        )
        .is_ok());
        assert!(is_tool_integration_enabled(
            "unified_research_target",
            &settings,
            Some(&secrets),
            &policy
        )
        .is_ok());

        // Integration tools fail closed
        for tool in READONLY_TOOL_CATALOG
            .iter()
            .filter(|t| t.integration.is_some())
        {
            assert!(
                is_tool_integration_enabled(tool.name, &settings, Some(&secrets), &policy).is_err(),
                "Tool `{}` must be disabled when settings are empty",
                tool.name
            );
        }
    }

    #[test]
    fn explicit_false_overrides_configured_credentials_and_case_variants() {
        let mut settings = ConnectorSettings {
            splunk_base_url: "https://splunk.example.com:8089".into(),
            ..Default::default()
        };
        let mut secrets = HashMap::new();
        secrets.insert("splunk_token".into(), "tok-123".into());
        let policy = AIPolicyConfig::default();

        // Configured URL auto-enables when flag is absent.
        assert!(is_integration_enabled("splunk", &settings, Some(&secrets)));
        assert!(
            is_tool_integration_enabled("splunk_search", &settings, Some(&secrets), &policy)
                .is_ok()
        );

        // Explicit false (including case-variant key / "0") disables even with URL + token present.
        settings
            .custom_fields
            .insert("SPLUNK_ENABLED".into(), "FALSE".into());
        assert!(!is_integration_enabled("splunk", &settings, Some(&secrets)));
        assert!(
            is_tool_integration_enabled("splunk_search", &settings, Some(&secrets), &policy)
                .is_err()
        );

        settings.custom_fields.clear();
        settings
            .custom_fields
            .insert("splunk_enabled".into(), "0".into());
        assert!(!is_integration_enabled("splunk", &settings, Some(&secrets)));

        // Explicit true enables even without URL/secret yet.
        let mut bare_settings = ConnectorSettings::default();
        bare_settings
            .custom_fields
            .insert("osint_enabled".into(), "true".into());
        assert!(is_integration_enabled("osint", &bare_settings, None));
        assert!(
            is_tool_integration_enabled("osint_lookup_ioc", &bare_settings, None, &policy).is_ok()
        );

        // Conflicting case-variant keys fail closed to false even with URL + token.
        settings.custom_fields.clear();
        settings
            .custom_fields
            .insert("SPLUNK_ENABLED".into(), "true".into());
        settings
            .custom_fields
            .insert("splunk_enabled".into(), "false".into());
        assert!(!is_integration_enabled("splunk", &settings, Some(&secrets)));

        // Non-empty unrecognized flag value fails closed instead of auto-enabling.
        settings.custom_fields.clear();
        settings
            .custom_fields
            .insert("splunk_enabled".into(), "disabled".into());
        assert!(!is_integration_enabled("splunk", &settings, Some(&secrets)));
    }
}
