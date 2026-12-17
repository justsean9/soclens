use crate::providers::routing::supports_native_tools;
use crate::providers::{
    discover_ai_models, is_embedding_model_id, is_non_chat_modality_model_id,
    resolve_dedicated_llm_api_key, resolve_llm_api_key, resolve_provider_base_url,
};
use sha2::{Digest, Sha256};
use soclens_connectors::http_client::is_loopback_host;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AccessibleSwarmModel, AccessibleSwarmModelsReport, AiTaskRoutingConfig, ConnectorSettings,
    SwarmRole, SwarmWorkerAssignment,
};
use std::collections::{HashMap, HashSet};
use tokio::task::JoinSet;

/// Streaming LLM providers supported by autonomous Swarm workers.
pub const SWARM_STREAMING_PROVIDERS: &[&str] = &["openai", "anthropic", "gemini", "ollama"];

const COPILOT_PROVIDERS: &[&str] = &[
    "m365_copilot",
    "copilot_studio",
    "copilot_directline",
    "security_copilot",
];

/// Resolve the API key for a Swarm provider without leaking a custom-endpoint key
/// from `rf_llm_api_key`/`llm_api_key` to unrelated external vendors.
pub fn resolve_swarm_provider_api_key(
    provider: &str,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> String {
    let saved_provider = settings.llm_provider.trim();
    if !saved_provider.is_empty() && provider.trim().eq_ignore_ascii_case(saved_provider) {
        resolve_llm_api_key(provider, secrets)
    } else {
        resolve_dedicated_llm_api_key(provider, secrets)
    }
}

/// Resolve an optional custom CA bundle path from settings (`ca_bundle` or `splunk_ca_bundle`).
pub fn resolve_swarm_ca_bundle(settings: &ConnectorSettings) -> Option<String> {
    settings
        .custom_fields
        .get("ca_bundle")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            let trimmed = settings.splunk_ca_bundle.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        })
}

/// Compute a non-secret SHA-256 fingerprint of LLM settings, routing, and secret slots
/// for invalidating cached accessible Swarm model reports when credentials or endpoints change.
pub fn swarm_models_cache_fingerprint(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    routing: &AiTaskRoutingConfig,
) -> String {
    let mut hasher = Sha256::new();
    let mut feed = |k: &str, v: &str| {
        hasher.update(k.as_bytes());
        hasher.update([0]);
        hasher.update(v.as_bytes());
        hasher.update([0]);
    };

    feed("llm_provider", settings.llm_provider.trim());
    feed("llm_base_url", settings.llm_base_url.trim());
    feed("llm_model", settings.llm_model.trim());
    feed(
        "llm_bypass_proxy",
        if routing.llm_bypass_proxy { "1" } else { "0" },
    );
    for prov in SWARM_STREAMING_PROVIDERS {
        let cf_key = format!("{prov}_base_url");
        if let Some(val) = settings.custom_fields.get(&cf_key) {
            feed(&cf_key, val.trim());
        }
    }
    feed(
        "effective_verify_ssl",
        if settings.effective_verify_ssl() {
            "1"
        } else {
            "0"
        },
    );
    for key in [
        "swarm_allowed_models",
        "allow_insecure_certs",
        "rf_llm_verify_ssl",
        "verify_ssl",
        "ca_bundle",
        "https_proxy",
    ] {
        if let Some(val) = settings.custom_fields.get(key) {
            feed(key, val.trim());
        }
    }
    feed("splunk_ca_bundle", settings.splunk_ca_bundle.trim());
    if let Ok(routing_json) = serde_json::to_string(routing) {
        feed("routing", &routing_json);
    }

    for secret_key in [
        "ollama_api_key",
        "openai_api_key",
        "anthropic_api_key",
        "gemini_api_key",
        "rf_llm_api_key",
        "llm_api_key",
        "ms_copilot_bearer_token",
        "ms_copilot_client_secret",
        "ms_copilot_directline_secret",
    ] {
        let present_hash = secrets
            .get(secret_key)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .map(|v| hex::encode(Sha256::digest(v.as_bytes())))
            .unwrap_or_default();
        feed(secret_key, &present_hash);
    }

    hex::encode(hasher.finalize())
}

fn is_loopback_base_url(raw: &str) -> bool {
    reqwest::Url::parse(raw.trim())
        .ok()
        .and_then(|u| u.host_str().map(is_loopback_host))
        .unwrap_or(false)
}

/// Returns `true` only when `provider` is a Swarm-capable streaming provider and has
/// explicit credentials or an explicit local endpoint configured.
pub fn is_swarm_provider_configured(
    provider: &str,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> bool {
    let prov = crate::providers::normalize_ai_provider_id(provider);
    if !SWARM_STREAMING_PROVIDERS.contains(&prov.as_str()) {
        return false;
    }
    let default_prov = crate::providers::normalize_ai_provider_id(&settings.llm_provider);
    let api_key = resolve_swarm_provider_api_key(&prov, settings, secrets);
    match prov.as_str() {
        "ollama" => {
            default_prov == "ollama"
                || !api_key.is_empty()
                || settings
                    .custom_fields
                    .get("ollama_base_url")
                    .is_some_and(|s| !s.trim().is_empty())
        }
        "openai" => {
            if !api_key.is_empty() {
                return true;
            }
            let resolved = crate::providers::resolve_provider_base_url("openai", settings);
            !resolved.is_empty() && is_loopback_base_url(&resolved)
        }
        _ => !api_key.is_empty(),
    }
}

fn ordered_configured_swarm_providers(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> Vec<String> {
    let default_prov = crate::providers::normalize_ai_provider_id(&settings.llm_provider);
    let mut out = Vec::new();
    if SWARM_STREAMING_PROVIDERS.contains(&default_prov.as_str())
        && is_swarm_provider_configured(&default_prov, settings, secrets)
    {
        out.push(default_prov.clone());
    }
    for prov in SWARM_STREAMING_PROVIDERS {
        let p = (*prov).to_string();
        if p != default_prov && is_swarm_provider_configured(&p, settings, secrets) {
            out.push(p);
        }
    }
    out
}

fn parse_allowed_models_filter(settings: &ConnectorSettings) -> Vec<String> {
    settings
        .custom_fields
        .get("swarm_allowed_models")
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn is_allowlisted_model(provider: &str, model_id: &str, allowlist: &[String]) -> bool {
    if allowlist.is_empty() {
        return true;
    }
    let prov = provider.trim().to_ascii_lowercase();
    let mid = model_id.trim().to_ascii_lowercase();
    let qualified = format!("{prov}::{mid}");
    allowlist
        .iter()
        .any(|entry| entry == &mid || entry == &qualified)
}

fn is_preview_or_experimental_model(model_id: &str) -> bool {
    let low = model_id.trim().to_ascii_lowercase();
    low.contains("preview") || low.contains("-exp") || low.contains("experimental")
}

fn append_model_unique_with_tools(
    out: &mut Vec<AccessibleSwarmModel>,
    seen: &mut HashSet<(String, String)>,
    provider: &str,
    model_id: &str,
    source: &str,
    routing: &AiTaskRoutingConfig,
    local_openai_compat: bool,
) {
    let prov = crate::providers::normalize_ai_provider_id(provider);
    let mid = model_id.trim().to_string();
    if prov.is_empty() || mid.is_empty() || is_non_chat_modality_model_id(&mid) {
        return;
    }
    if !seen.insert((prov.clone(), mid.clone())) {
        return;
    }
    let provider_tool_capable =
        matches!(prov.as_str(), "openai" | "gemini") || (prov == "ollama" && local_openai_compat);
    let supports_tools = provider_tool_capable && supports_native_tools(&mid, routing);
    out.push(AccessibleSwarmModel {
        label: format!("{prov} / {mid}"),
        provider: prov,
        model_id: mid,
        source: source.to_string(),
        supports_tools,
    });
}

/// Discover ONLY the Swarm-capable chat/reasoning models the user actually has access to
/// (configured providers, live-probed when `probe == true`, excluding embeddings and
/// honoring any optional `swarm_allowed_models` admin allowlist).
pub async fn discover_accessible_swarm_models(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    routing: &AiTaskRoutingConfig,
    probe: bool,
) -> AccessibleSwarmModelsReport {
    let configured_providers = ordered_configured_swarm_providers(settings, secrets);
    let default_provider =
        if configured_providers.contains(&settings.llm_provider.trim().to_ascii_lowercase()) {
            settings.llm_provider.trim().to_ascii_lowercase()
        } else {
            configured_providers.first().cloned().unwrap_or_default()
        };
    let mut warnings = Vec::new();

    let copilot_active = COPILOT_PROVIDERS
        .iter()
        .any(|p| p.eq_ignore_ascii_case(settings.llm_provider.trim()))
        || COPILOT_PROVIDERS
            .iter()
            .any(|p| !resolve_dedicated_llm_api_key(p, secrets).is_empty());
    if copilot_active {
        warnings.push(
            "Microsoft Copilot is configured for single-turn chat; autonomous Swarm workers require a streaming LLM provider (OpenAI-compatible, Anthropic, Gemini, or Ollama)."
                .to_string(),
        );
    }

    let mut models = Vec::new();
    let mut seen = HashSet::new();

    if probe {
        let mut join_set = JoinSet::new();
        for (idx, prov) in configured_providers.iter().enumerate() {
            let prov_c = prov.clone();
            let settings_c = settings.clone();
            let secrets_c = secrets.clone();
            let base_override = if !prov_c.eq_ignore_ascii_case(settings_c.llm_provider.trim()) {
                let resolved = resolve_provider_base_url(&prov_c, &settings_c);
                (!resolved.is_empty()).then_some(resolved)
            } else {
                None
            };
            join_set.spawn(async move {
                let val = discover_ai_models(
                    &settings_c,
                    &secrets_c,
                    Some(&prov_c),
                    base_override.as_deref(),
                    true,
                )
                .await;
                (idx, prov_c, val)
            });
        }

        let mut results = Vec::new();
        while let Some(res) = join_set.join_next().await {
            if let Ok(item) = res {
                results.push(item);
            }
        }
        results.sort_by_key(|(idx, _, _)| *idx);

        for (_, prov, val) in results {
            let entry = val
                .get("providers")
                .and_then(|p| p.as_array())
                .and_then(|arr| arr.first());
            let ok = entry
                .and_then(|e| e.get("ok"))
                .and_then(|b| b.as_bool())
                .unwrap_or(false);
            if ok {
                let local_compat = prov == "ollama"
                    && (entry
                        .and_then(|e| e.get("detected_dialect"))
                        .and_then(|d| d.as_str())
                        == Some("openai_compat")
                        || crate::providers::is_local_openai_compat_target(
                            &crate::providers::resolve_provider_base_url(&prov, settings),
                        ));
                if let Some(arr) = entry
                    .and_then(|e| e.get("models"))
                    .and_then(|m| m.as_array())
                {
                    for m in arr.iter().filter_map(|x| x.as_str()) {
                        append_model_unique_with_tools(
                            &mut models,
                            &mut seen,
                            &prov,
                            m,
                            "live_probe",
                            routing,
                            local_compat,
                        );
                    }
                }
            } else {
                let err_detail = entry
                    .and_then(|e| e.get("error"))
                    .and_then(|e| e.as_str())
                    .unwrap_or("model discovery failed");
                warnings.push(redact_secrets(&format!("{prov}: {err_detail}")));
            }
        }
    } else {
        let local_compat = default_provider == "ollama"
            && crate::providers::is_local_openai_compat_target(
                &crate::providers::resolve_provider_base_url(&default_provider, settings),
            );
        if !default_provider.is_empty() && !settings.llm_model.trim().is_empty() {
            append_model_unique_with_tools(
                &mut models,
                &mut seen,
                &default_provider,
                settings.llm_model.trim(),
                "configured_default",
                routing,
                local_compat,
            );
        }
        if !default_provider.is_empty() {
            for slot_model in [
                routing.reasoning_lead_model.trim(),
                routing.chat_tool_model.trim(),
                routing.verifier_report_model.trim(),
                routing.triage_fast_model.trim(),
            ] {
                if !slot_model.is_empty() {
                    append_model_unique_with_tools(
                        &mut models,
                        &mut seen,
                        &default_provider,
                        slot_model,
                        "configured_default",
                        routing,
                        local_compat,
                    );
                }
            }
        }
    }

    let allowlist = parse_allowed_models_filter(settings);
    if !allowlist.is_empty() {
        let before = models.len();
        models.retain(|m| is_allowlisted_model(&m.provider, &m.model_id, &allowlist));
        if models.len() < before {
            warnings.push(format!(
                "Filtered {} model(s) excluded by admin swarm_allowed_models policy.",
                before - models.len()
            ));
        }
    }

    let default_model = if !settings.llm_model.trim().is_empty()
        && models
            .iter()
            .any(|m| m.provider == default_provider && m.model_id == settings.llm_model.trim())
    {
        settings.llm_model.trim().to_string()
    } else {
        models
            .iter()
            .find(|m| {
                m.provider == default_provider && !is_preview_or_experimental_model(&m.model_id)
            })
            .or_else(|| models.iter().find(|m| m.provider == default_provider))
            .or_else(|| {
                models
                    .iter()
                    .find(|m| !is_preview_or_experimental_model(&m.model_id))
            })
            .or_else(|| models.first())
            .map(|m| m.model_id.clone())
            .unwrap_or_default()
    };

    AccessibleSwarmModelsReport {
        models,
        configured_providers,
        probed: probe,
        default_provider,
        default_model,
        warnings,
    }
}

/// Fail-closed validation of `SwarmWorkerAssignment` overrides against configured providers,
/// live-accessible models, and embedding exclusions.
pub fn validate_swarm_assignments(
    assignments: &[SwarmWorkerAssignment],
    accessible: &AccessibleSwarmModelsReport,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
) -> Result<(), String> {
    let default_prov = crate::providers::normalize_ai_provider_id(&settings.llm_provider);
    let allowlist = parse_allowed_models_filter(settings);
    for assignment in assignments.iter().filter(|a| a.enabled) {
        if let Some(mid) = assignment
            .model_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if is_embedding_model_id(mid) {
                return Err(format!(
                    "Model '{mid}' is an embedding model and cannot execute Swarm worker tasks."
                ));
            }
            if is_non_chat_modality_model_id(mid) {
                return Err(format!(
                    "Model '{mid}' is a non-chat modality model and cannot execute Swarm worker tasks."
                ));
            }
        }
        if let Some(prov_raw) = assignment
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let prov = crate::providers::normalize_ai_provider_id(prov_raw);
            if !SWARM_STREAMING_PROVIDERS.contains(&prov.as_str()) {
                return Err(format!(
                    "Provider '{prov}' is not supported for autonomous Swarm workers."
                ));
            }
            if !is_swarm_provider_configured(&prov, settings, secrets) {
                return Err(format!(
                    "Provider '{prov}' is not configured or authenticated in AI Settings."
                ));
            }
        }

        let eff_prov = assignment
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(crate::providers::normalize_ai_provider_id)
            .unwrap_or_else(|| default_prov.clone());

        if !eff_prov.is_empty() {
            if !SWARM_STREAMING_PROVIDERS.contains(&eff_prov.as_str()) {
                return Err(format!(
                    "Provider '{eff_prov}' is not supported for autonomous Swarm workers."
                ));
            }
            if !is_swarm_provider_configured(&eff_prov, settings, secrets) {
                return Err(format!(
                    "Provider '{eff_prov}' is not configured or authenticated in AI Settings."
                ));
            }
            if accessible.probed {
                if accessible.models.is_empty() {
                    return Err(
                        "No accessible Swarm models are available for your configured providers."
                            .to_string(),
                    );
                }
                if let Some(mid) = assignment
                    .model_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let allowed = accessible
                        .models
                        .iter()
                        .any(|m| m.provider.eq_ignore_ascii_case(&eff_prov) && m.model_id == mid);
                    if !allowed {
                        return Err(format!(
                            "Model '{eff_prov}/{mid}' is not accessible with your current credentials or policy."
                        ));
                    }
                }
            } else if let Some(mid) = assignment
                .model_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !allowlist.is_empty() && !is_allowlisted_model(&eff_prov, mid, &allowlist) {
                    return Err(format!(
                        "Model '{eff_prov}/{mid}' is not permitted by swarm_allowed_models policy."
                    ));
                }
            }
        } else if let Some(mid) = assignment
            .model_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !allowlist.is_empty() && !is_allowlisted_model("", mid, &allowlist) {
                return Err(format!(
                    "Model '{mid}' is not permitted by swarm_allowed_models policy."
                ));
            }
        }
    }
    Ok(())
}

/// Pick the best accessible `(provider, model_id)` for `role`, preferring tool-capable models
/// for tool-using roles and `verifier_report_model` / `reasoning_lead_model` when accessible.
pub fn pick_accessible_model_for_role(
    role: SwarmRole,
    accessible: &AccessibleSwarmModelsReport,
    routing: &AiTaskRoutingConfig,
) -> Option<(String, String)> {
    if accessible.models.is_empty() {
        return None;
    }
    let preferred_id = match role {
        SwarmRole::Coordinator => routing.reasoning_lead_model.trim(),
        SwarmRole::SkepticVerifier => routing.verifier_report_model.trim(),
        _ => routing.chat_tool_model.trim(),
    };
    if !preferred_id.is_empty() {
        if let Some(m) = accessible
            .models
            .iter()
            .find(|m| m.model_id == preferred_id)
        {
            return Some((m.provider.clone(), m.model_id.clone()));
        }
    }
    let needs_tools = !matches!(role, SwarmRole::Coordinator | SwarmRole::SkepticVerifier);
    if needs_tools {
        if let Some(m) = accessible
            .models
            .iter()
            .find(|m| m.supports_tools && !is_preview_or_experimental_model(&m.model_id))
            .or_else(|| accessible.models.iter().find(|m| m.supports_tools))
        {
            return Some((m.provider.clone(), m.model_id.clone()));
        }
    }
    if !accessible.default_model.is_empty() {
        if let Some(m) = accessible.models.iter().find(|m| {
            m.provider == accessible.default_provider && m.model_id == accessible.default_model
        }) {
            return Some((m.provider.clone(), m.model_id.clone()));
        }
    }
    accessible
        .models
        .first()
        .map(|m| (m.provider.clone(), m.model_id.clone()))
}

/// Clamp LLM-suggested or draft worker assignments strictly to `accessible.models`.
pub fn clamp_worker_assignments_to_accessible(
    workers: Vec<SwarmWorkerAssignment>,
    accessible: &AccessibleSwarmModelsReport,
    routing: &AiTaskRoutingConfig,
) -> Vec<SwarmWorkerAssignment> {
    workers
        .into_iter()
        .map(|mut w| {
            let is_valid = match (&w.provider, &w.model_id) {
                (Some(p), Some(m)) if !p.trim().is_empty() && !m.trim().is_empty() => {
                    accessible.models.iter().any(|am| {
                        am.provider.eq_ignore_ascii_case(p.trim()) && am.model_id == m.trim()
                    })
                }
                _ => false,
            };
            if !is_valid {
                if let Some((prov, mid)) =
                    pick_accessible_model_for_role(w.role, accessible, routing)
                {
                    w.provider = Some(prov);
                    w.model_id = Some(mid);
                } else if accessible.probed {
                    w.provider = None;
                    w.model_id = None;
                }
            }
            w
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swarm_models_cache_fingerprint_changes_when_allow_insecure_certs_toggles() {
        let mut settings = ConnectorSettings::default();
        let secrets = HashMap::new();
        let routing = AiTaskRoutingConfig::default();
        let fp_secure = swarm_models_cache_fingerprint(&settings, &secrets, &routing);
        settings.allow_insecure_certs = true;
        let fp_insecure = swarm_models_cache_fingerprint(&settings, &secrets, &routing);
        assert_ne!(fp_secure, fp_insecure);
    }
}
