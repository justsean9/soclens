//! Pre-launch ephemeral connection test probes for onboarding (`test_onboarding_integration_connection`
//! and `test_onboarding_ai_connection`), gated to `OnboardingRequired | Unlocked` (T-04 / T-05).

use crate::auth_state::AuthPhase;
use crate::commands::connectors::{build_rf_connector, build_s1_connector, build_splunk_connector};
use crate::commands::connectors_extra::{
    build_checkpoint_email_connector, build_knowbe4_connector, resolve_connector_http_options,
};
use crate::commands::connectors_top25::{
    build_cloudflare_connector, build_cortex_xdr_connector, build_crowdstrike_connector,
    build_dfir_iris_connector, build_elastic_security_connector, build_github_security_connector,
    build_jira_cloud_connector, build_misp_connector, build_ms_defender_xdr_connector,
    build_ms_sentinel_connector, build_okta_connector, build_opencti_connector,
    build_opensearch_siem_connector, build_proofpoint_tap_connector, build_servicenow_connector,
    build_slack_connector, build_tenable_connector, build_wazuh_connector, build_wiz_connector,
    build_xmatters_connector,
};
use crate::commands::rbac::is_secret_store_key;
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use soclens_ai::providers::{
    can_attach_provider_key, normalize_ai_provider_id, validate_provider_gateway_base_url,
};
use soclens_connectors::http_client::{
    is_loopback_host, validate_ollama_base_url, validate_outbound_url,
};
use soclens_core::integrations::{integration_meta, parse_bool_flag};
use soclens_core::redaction::redact_secrets;
use soclens_core::settings_specs::{validate_verify_ssl_setting_value, SETTING_SPECS};
use soclens_core::ConnectorSettings;
use std::collections::HashMap;
use std::time::Instant;
use zeroize::Zeroize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OnboardingNetworkConfig {
    pub ca_bundle: Option<String>,
    pub https_proxy: Option<String>,
    pub verify_ssl: Option<bool>,
    pub allow_insecure_certs: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestOnboardingIntegrationPayload {
    pub integration_id: String,
    #[serde(default)]
    pub instance_id: String,
    #[serde(default)]
    pub settings: HashMap<String, String>,
    #[serde(default)]
    pub secrets: HashMap<String, String>,
    #[serde(default)]
    pub network: Option<OnboardingNetworkConfig>,
}

impl Drop for TestOnboardingIntegrationPayload {
    fn drop(&mut self) {
        for v in self.secrets.values_mut() {
            v.zeroize();
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestOnboardingAiPayload {
    pub provider: String,
    pub model: Option<String>,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub copilot_auth_mode: Option<String>,
    pub copilot_tenant_id: Option<String>,
    pub copilot_client_id: Option<String>,
    pub copilot_client_secret: Option<String>,
    #[serde(default)]
    pub network: Option<OnboardingNetworkConfig>,
}

impl Drop for TestOnboardingAiPayload {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.api_key {
            k.zeroize();
        }
        if let Some(ref mut s) = self.copilot_client_secret {
            s.zeroize();
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct OnboardingConnectionTestResult {
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub detail: String,
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub models: Option<Vec<String>>,
}

pub(crate) fn ensure_onboarding_or_unlocked_phase(state: &AppState) -> Result<(), String> {
    let phase = state
        .auth
        .lock()
        .map_err(|_| "Auth state unavailable.".to_string())?
        .phase;
    if !matches!(phase, AuthPhase::OnboardingRequired | AuthPhase::Unlocked) {
        return Err("Permission denied: workspace must be unlocked or in onboarding.".to_string());
    }
    Ok(())
}

pub(crate) fn apply_network_to_settings(
    network: Option<&OnboardingNetworkConfig>,
    settings: &mut ConnectorSettings,
) -> Result<(), String> {
    let Some(net) = network else {
        return Ok(());
    };
    if net.allow_insecure_certs == Some(true) || net.verify_ssl == Some(false) {
        settings.allow_insecure_certs = true;
        settings
            .custom_fields
            .insert("allow_insecure_certs".to_string(), "true".to_string());
    }
    if let Some(ca) = net
        .ca_bundle
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        settings
            .custom_fields
            .insert("ca_bundle".to_string(), ca.to_string());
        settings.splunk_ca_bundle = ca.to_string();
    }
    if let Some(proxy) = net
        .https_proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        soclens_connectors::http_client::validate_https_proxy_url(proxy)
            .map_err(|e| format!("Invalid HTTPS proxy URL: {e}"))?;
        settings
            .custom_fields
            .insert("https_proxy".to_string(), proxy.to_string());
    }
    Ok(())
}

pub(crate) fn apply_instance_settings_to_connector(
    integ_id: &str,
    raw_settings: &HashMap<String, String>,
    out: &mut ConnectorSettings,
) -> Result<(), String> {
    for (k, v) in raw_settings {
        let k_lc = k.trim().to_ascii_lowercase();
        if k_lc.is_empty() {
            continue;
        }
        let val = v.trim();
        if is_secret_store_key(&k_lc) && !val.is_empty() {
            return Err(format!(
                "Validation error: secret key `{k_lc}` must be provided via secrets, not settings."
            ));
        }
        validate_verify_ssl_setting_value(&k_lc, val)?;
        if SETTING_SPECS
            .iter()
            .any(|s| s.key == k_lc && s.value_type == "url")
            && !val.is_empty()
        {
            validate_outbound_url(val).map_err(|e| format!("Invalid URL for `{k_lc}`: {e}"))?;
        }
        out.custom_fields.insert(k_lc.clone(), val.to_string());
        match k_lc.as_str() {
            "splunk_host" | "splunk_base_url" => out.splunk_base_url = val.to_string(),
            "splunk_verify_ssl" => out.splunk_verify_ssl = parse_bool_flag(val).unwrap_or(true),
            "s1_console_url" | "s1_base_url" => out.s1_base_url = val.to_string(),
            "s1_verify_ssl" => out.s1_verify_ssl = parse_bool_flag(val).unwrap_or(true),
            "rf_base_url" => out.rf_base_url = val.to_string(),
            _ => {}
        }
    }
    if let Some(meta) = integration_meta(integ_id) {
        out.custom_fields
            .insert(meta.enabled_key.to_string(), "true".to_string());
    }
    Ok(())
}

fn finish_probe(started: Instant, res: Result<String, String>) -> OnboardingConnectionTestResult {
    let latency_ms = Some(started.elapsed().as_millis() as u64);
    match res {
        Ok(detail) => OnboardingConnectionTestResult {
            ok: true,
            latency_ms,
            detail: redact_secrets(&detail),
            error: None,
            models: None,
        },
        Err(err) => {
            let clean = redact_secrets(&err);
            OnboardingConnectionTestResult {
                ok: false,
                latency_ms,
                detail: clean.clone(),
                error: Some(clean),
                models: None,
            }
        }
    }
}

pub async fn test_onboarding_integration_connection_inner(
    state: &AppState,
    payload: TestOnboardingIntegrationPayload,
) -> Result<OnboardingConnectionTestResult, String> {
    ensure_onboarding_or_unlocked_phase(state)?;
    let phase = state
        .auth
        .lock()
        .map_err(|_| "Auth state unavailable.".to_string())?
        .phase;
    if phase == AuthPhase::Unlocked
        && payload.network.is_some()
        && !crate::commands::rbac::is_caller_admin(state)?
    {
        return Err(
            "Permission denied: administrator role is required to override network, CA bundle, proxy, or TLS settings."
                .to_string(),
        );
    }
    let integ_id = payload.integration_id.trim().to_ascii_lowercase();
    let Some(meta) = integration_meta(&integ_id) else {
        return Err(format!("Unknown integration `{}`.", payload.integration_id));
    };

    let mut s = ConnectorSettings::default();
    apply_network_to_settings(payload.network.as_ref(), &mut s)?;
    apply_instance_settings_to_connector(&integ_id, &payload.settings, &mut s)?;

    let mut sec: HashMap<String, String> = HashMap::new();
    for (k, v) in &payload.secrets {
        let k_lc = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if !k_lc.is_empty() && !val.is_empty() {
            sec.insert(k_lc, val.to_string());
        }
    }

    let (ca_bundle, https_proxy) = resolve_connector_http_options(&s);
    let started = Instant::now();

    let probe_result: Result<String, String> = match meta.id {
        "splunk" => {
            let c = build_splunk_connector(&s, &sec);
            if c.base_url.trim().is_empty() || !c.has_auth() {
                Err("Splunk host URL and token/password are required.".to_string())
            } else {
                c.check_connection_with_http_options(https_proxy.as_deref())
                    .await
                    .map_err(|e| e.to_string())
            }
        }
        "sentinelone" => {
            let c = build_s1_connector(&s, &sec);
            if c.base_url.trim().is_empty() || c.api_token.trim().is_empty() {
                Err("SentinelOne console URL and API token are required.".to_string())
            } else {
                c.check_connection_with_http_options(ca_bundle.as_deref(), https_proxy.as_deref())
                    .await
                    .map_err(|e| e.to_string())
            }
        }
        "recorded_future" => {
            let c = build_rf_connector(&s, &sec);
            if c.api_token.trim().is_empty() {
                Err("Recorded Future API token is required.".to_string())
            } else {
                c.check_connection_with_http_options(ca_bundle.as_deref(), https_proxy.as_deref())
                    .await
                    .map_err(|e| e.to_string())
            }
        }
        "checkpoint_email" => build_checkpoint_email_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "knowbe4" => build_knowbe4_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "servicenow" => build_servicenow_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "xmatters" => build_xmatters_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "slack" => build_slack_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "wazuh" => build_wazuh_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "elastic_security" => build_elastic_security_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "opensearch_siem" => build_opensearch_siem_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "misp" => build_misp_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "opencti" => build_opencti_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "dfir_iris" => build_dfir_iris_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "jira_cloud" => build_jira_cloud_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "okta" => build_okta_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "cloudflare" => build_cloudflare_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "github_security" => build_github_security_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "crowdstrike" => build_crowdstrike_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "ms_defender_xdr" => build_ms_defender_xdr_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "ms_sentinel" => build_ms_sentinel_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "cortex_xdr" => build_cortex_xdr_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "wiz" => build_wiz_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "tenable_vm" => build_tenable_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "proofpoint_tap" => build_proofpoint_tap_connector(&s, &sec)
            .check_connection()
            .await
            .map_err(|e| e.to_string()),
        "osint" => {
            if sec.is_empty() {
                Err("Provide at least one OSINT API key to validate.".to_string())
            } else {
                Ok(format!("{} OSINT feed key(s) configured.", sec.len()))
            }
        }
        _ => Ok(format!("{} settings validated.", meta.label)),
    };

    for v in sec.values_mut() {
        v.zeroize();
    }
    Ok(finish_probe(started, probe_result))
}

pub async fn test_onboarding_ai_connection_inner(
    state: &AppState,
    payload: TestOnboardingAiPayload,
) -> Result<OnboardingConnectionTestResult, String> {
    ensure_onboarding_or_unlocked_phase(state)?;
    let phase = state
        .auth
        .lock()
        .map_err(|_| "Auth state unavailable.".to_string())?
        .phase;
    if phase == AuthPhase::Unlocked
        && payload.network.is_some()
        && !crate::commands::rbac::is_caller_admin(state)?
    {
        return Err(
            "Permission denied: administrator role is required to override network, CA bundle, proxy, or TLS settings."
                .to_string(),
        );
    }
    let provider = normalize_ai_provider_id(&payload.provider);
    if provider.is_empty() {
        return Err("AI provider is required.".to_string());
    }

    let mut s = ConnectorSettings::default();
    apply_network_to_settings(payload.network.as_ref(), &mut s)?;
    s.llm_provider = provider.clone();
    if let Some(m) = payload
        .model
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
    {
        s.llm_model = m.to_string();
    }
    let custom_base = payload
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string);
    if let Some(ref base) = custom_base {
        let phase = state
            .auth
            .lock()
            .map_err(|_| "Auth state unavailable.".to_string())?
            .phase;
        if phase == AuthPhase::Unlocked {
            let host_is_loopback = url::Url::parse(base)
                .ok()
                .and_then(|u| u.host_str().map(is_loopback_host))
                .unwrap_or(false);
            let matches_saved = state
                .snapshot()
                .ok()
                .is_some_and(|snap| can_attach_provider_key(&provider, base, &snap.settings));
            if !host_is_loopback
                && !matches_saved
                && !crate::commands::rbac::is_caller_admin(state)?
            {
                return Err(
                    "Permission denied: administrator role is required to probe custom AI endpoints."
                        .to_string(),
                );
            }
        }
        if provider == "ollama" {
            validate_ollama_base_url(base).map_err(|e| format!("Invalid AI base URL: {e}"))?;
            s.custom_fields
                .insert("ollama_base_url".to_string(), base.clone());
            s.llm_base_url = base.clone();
        } else if provider == "copilot_directline" {
            let normalized = soclens_ai::providers::validate_directline_base_url(base)
                .map_err(|e| format!("Invalid Direct Line URL: {e}"))?;
            s.custom_fields
                .insert("ms_copilot_directline_url".to_string(), normalized);
        } else if matches!(provider.as_str(), "openai" | "anthropic" | "gemini") {
            validate_provider_gateway_base_url(base)
                .map_err(|e| format!("Invalid AI base URL: {e}"))?;
            s.custom_fields
                .insert(format!("{provider}_base_url"), base.clone());
            s.llm_base_url = base.clone();
        } else {
            validate_outbound_url(base).map_err(|e| format!("Invalid AI base URL: {e}"))?;
            s.llm_base_url = base.clone();
        }
    }
    if let Some(mode) = payload
        .copilot_auth_mode
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        s.copilot_transport = mode.to_string();
    }
    if let Some(tid) = payload
        .copilot_tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        s.copilot_tenant_id = tid.to_string();
    }
    if let Some(cid) = payload
        .copilot_client_id
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        s.copilot_client_id = cid.to_string();
    }

    let mut sec = HashMap::new();
    if let Some(key) = payload
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        let secret_key = match provider.as_str() {
            "ollama" => "ollama_api_key",
            "openai" => "openai_api_key",
            "gemini" => "gemini_api_key",
            "anthropic" => "anthropic_api_key",
            "copilot_directline" => "ms_copilot_directline_secret",
            "m365_copilot" | "copilot_studio" | "security_copilot" => "ms_copilot_bearer_token",
            _ => "rf_llm_api_key",
        };
        sec.insert(secret_key.to_string(), key.to_string());
    }
    if let Some(cs) = payload
        .copilot_client_secret
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        sec.insert("ms_copilot_client_secret".to_string(), cs.to_string());
    }

    let started = Instant::now();
    let discovered = soclens_ai::providers::discover_ai_models_with_options(
        &s,
        &sec,
        Some(&provider),
        custom_base.as_deref(),
        true,
        false,
    )
    .await;
    for v in sec.values_mut() {
        v.zeroize();
    }

    let latency_ms = Some(started.elapsed().as_millis() as u64);
    let entry = discovered
        .get("providers")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .cloned()
        .unwrap_or_default();

    let status = entry
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("error");
    let ok = entry
        .get("ok")
        .and_then(|v| v.as_bool())
        .unwrap_or(status == "ok");
    let models: Vec<String> = entry
        .get("models")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| m.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let detected_dialect = entry
        .get("detected_dialect")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let detail_owned = entry
        .get("detail")
        .or_else(|| entry.get("message"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if ok {
                if let Some(dialect) = detected_dialect {
                    format!(
                        "Connected via {dialect} ({} model(s) discovered)",
                        models.len()
                    )
                } else {
                    format!(
                        "AI provider connection succeeded ({} model(s))",
                        models.len()
                    )
                }
            } else {
                "AI provider connection failed".to_string()
            }
        });
    let detail_raw = detail_owned.as_str();
    let err_raw = entry
        .get("error")
        .and_then(|v| v.as_str())
        .map(redact_secrets)
        .filter(|e| !e.is_empty());

    Ok(OnboardingConnectionTestResult {
        ok,
        latency_ms,
        detail: redact_secrets(detail_raw),
        error: if ok {
            None
        } else {
            err_raw.or_else(|| Some(redact_secrets(detail_raw)))
        },
        models: (!models.is_empty()).then_some(models),
    })
}
