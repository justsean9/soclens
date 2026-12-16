use super::routing::resolve_routing_config;
use super::{normalize_openai_compat_base_url, resolve_dedicated_llm_api_key, resolve_llm_api_key};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use soclens_connectors::http_client::{
    build_http_client_with_bypass_proxy, is_loopback_host, read_bounded_json,
    validate_ollama_base_url, HttpClientOptions,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::ConnectorSettings;
use std::collections::HashMap;

const MAX_DISCOVERY_RESPONSE_BYTES: usize = 512 * 1024;

/// Partitioned model catalog separating chat/reasoning models from embedding models.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AiModelsCatalog {
    pub chat_models: Vec<String>,
    pub embedding_models: Vec<String>,
}

/// Returns `true` for embedding model IDs (`*embed*`, `nomic-embed*`, `text-embedding*`).
pub fn is_embedding_model_id(model_id: &str) -> bool {
    let low = model_id.trim().to_ascii_lowercase();
    low.contains("embed")
}

/// Returns `true` for non-chat model modalities (embeddings, TTS, image/video/audio generation,
/// moderation, robotics, AQA) that cannot execute text/tool-calling chat completions.
pub fn is_non_chat_modality_model_id(model_id: &str) -> bool {
    if is_embedding_model_id(model_id) {
        return true;
    }
    let low = model_id.trim().to_ascii_lowercase();
    const NON_CHAT_MARKERS: &[&str] = &[
        "imagen",
        "veo",
        "lyria",
        "aqa",
        "robotics",
        "-tts",
        "tts-",
        "whisper",
        "dall-e",
        "sora",
        "moderation",
        "-image",
        "image-generation",
        "-audio",
        "native-audio",
        "transcribe",
        "realtime",
        "babbage",
        "davinci",
    ];
    NON_CHAT_MARKERS.iter().any(|marker| low.contains(marker))
}

/// Partition discovered model IDs into `chat_models` (excluding embeddings & non-chat modalities)
/// and `embedding_models`.
pub fn partition_chat_and_embedding_models(models: Vec<String>) -> AiModelsCatalog {
    let mut chat_models = Vec::new();
    let mut embedding_models = Vec::new();
    for m in models {
        let trimmed = m.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        if is_embedding_model_id(&trimmed) {
            if !embedding_models.contains(&trimmed) {
                embedding_models.push(trimmed);
            }
        } else if !is_non_chat_modality_model_id(&trimmed) && !chat_models.contains(&trimmed) {
            chat_models.push(trimmed);
        }
    }
    AiModelsCatalog {
        chat_models,
        embedding_models,
    }
}

pub fn curated_models_for_provider(provider: &str) -> Vec<&'static str> {
    match provider {
        "ollama" => vec![
            "llama3.2",
            "llama3.1",
            "qwen2.5-coder",
            "mistral",
            "deepseek-r1",
        ],
        "openai" => vec![
            "gpt-4o-mini",
            "gpt-4o",
            "o3-mini",
            "o4-mini",
            "gpt-4.1-mini",
        ],
        "anthropic" => vec![
            "claude-sonnet-4-20250514",
            "claude-3-7-sonnet-latest",
            "claude-3-5-haiku-latest",
        ],
        "gemini" => vec!["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"],
        "m365_copilot" => vec!["m365-copilot-chat"],
        "copilot_studio" => vec!["copilot-studio-d2e"],
        "copilot_directline" => vec!["copilot-directline-agent"],
        "security_copilot" => vec!["security-copilot-default"],
        _ => vec![],
    }
}

/// Curated fallback embedding model IDs for providers that support embeddings.
pub fn curated_embedding_models_for_provider(provider: &str) -> Vec<&'static str> {
    match provider {
        "ollama" => vec!["nomic-embed-text", "mxbai-embed-large"],
        "openai" => vec!["text-embedding-3-small", "text-embedding-3-large"],
        "gemini" => vec!["text-embedding-004", "gemini-embedding-001"],
        _ => vec![],
    }
}

fn default_base_url_for_provider(provider: &str) -> &'static str {
    match provider {
        "ollama" => "http://127.0.0.1:11434",
        "openai" => "https://api.openai.com/v1",
        "anthropic" => "https://api.anthropic.com/v1",
        "gemini" => "https://generativelanguage.googleapis.com/v1beta",
        "m365_copilot" => "https://graph.microsoft.com/beta",
        "copilot_directline" => "https://directline.botframework.com/v3/directline",
        _ => "",
    }
}

/// Resolve the effective base URL for `provider`, preferring `settings.llm_base_url`
/// when `provider` matches `settings.llm_provider`, then any `{provider}_base_url`
/// entry in `settings.custom_fields`, and finally the built-in default endpoint.
pub fn resolve_provider_base_url(provider: &str, settings: &ConnectorSettings) -> String {
    let prov = provider.trim().to_ascii_lowercase();
    if prov == "copilot_directline" {
        if let Some(dl_url) = settings
            .custom_fields
            .get("ms_copilot_directline_url")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return dl_url.to_string();
        }
    }
    if !prov.is_empty()
        && prov.eq_ignore_ascii_case(settings.llm_provider.trim())
        && !settings.llm_base_url.trim().is_empty()
    {
        return settings.llm_base_url.trim().to_string();
    }
    if !prov.is_empty() {
        let cf_key = format!("{prov}_base_url");
        if let Some(custom) = settings
            .custom_fields
            .get(&cf_key)
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return custom.to_string();
        }
    }
    default_base_url_for_provider(&prov).to_string()
}

fn normalized_origin(raw_url: &str) -> Option<(String, String, u16)> {
    if raw_url.contains('\\') || raw_url.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw_url.trim();
    let parsed = Url::parse(trimmed).ok()?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let scheme = parsed.scheme().to_ascii_lowercase();
    let port = parsed.port_or_known_default()?;
    Some((scheme, host, port))
}

/// Verify that `target_base_url` matches the explicitly saved `settings.llm_base_url`
/// origin when a custom base URL is configured for `provider`, or the built-in official
/// HTTPS origin for `provider` when no custom `llm_base_url` is configured for it.
/// Never attach stored API keys to an arbitrary caller-supplied `base_url` or leak a
/// custom-endpoint bearer token to the official vendor origin.
pub fn can_attach_provider_key(
    provider: &str,
    target_base_url: &str,
    settings: &ConnectorSettings,
) -> bool {
    let Some(target_origin) = normalized_origin(target_base_url) else {
        return false;
    };
    let (ref scheme, ref host, _) = target_origin;
    let is_ollama = provider.trim().eq_ignore_ascii_case("ollama");
    if is_ollama {
        if validate_ollama_base_url(target_base_url).is_err() {
            return false;
        }
    } else if scheme != "https" && !(scheme == "http" && is_loopback_host(host)) {
        return false;
    }

    let saved_provider = if settings.llm_provider.trim().is_empty() {
        "ollama"
    } else {
        settings.llm_provider.trim()
    };
    let saved_base = settings.llm_base_url.trim();
    if !saved_base.is_empty() && saved_provider.eq_ignore_ascii_case(provider) {
        return normalized_origin(saved_base).is_some_and(|s| target_origin == s);
    }

    let prov_lc = provider.trim().to_ascii_lowercase();
    if prov_lc == "copilot_directline" {
        if let Some(dl_url) = settings
            .custom_fields
            .get("ms_copilot_directline_url")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return normalized_origin(dl_url).is_some_and(|s| target_origin == s);
        }
    }

    let prov_cf_key = format!("{prov_lc}_base_url");
    if let Some(custom_base) = settings
        .custom_fields
        .get(&prov_cf_key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return normalized_origin(custom_base).is_some_and(|s| target_origin == s);
    }

    let official = default_base_url_for_provider(provider);
    if !official.is_empty() {
        if let Some(official_origin) = normalized_origin(official) {
            if official_origin.0 == "https" && target_origin == official_origin {
                return true;
            }
        }
    }

    false
}

struct ProviderProbeInput {
    idx: usize,
    prov: &'static str,
    eff_base: String,
    api_key: String,
    configured: bool,
    is_loopback_origin: bool,
    allowed_origin: bool,
    curated: Vec<String>,
    token_endpoint: Option<String>,
}

struct ProviderProbeOutput {
    idx: usize,
    prov: &'static str,
    configured: bool,
    ok: bool,
    live_verified: bool,
    models: Vec<String>,
    embedding_models: Vec<String>,
    eff_base: String,
    error: serde_json::Value,
}

async fn probe_single_provider(
    http: Option<reqwest::Client>,
    input: ProviderProbeInput,
) -> ProviderProbeOutput {
    let ProviderProbeInput {
        idx,
        prov,
        eff_base,
        api_key,
        configured,
        is_loopback_origin,
        allowed_origin,
        curated,
        token_endpoint,
    } = input;

    let mut ok = false;
    let mut live_verified = false;
    let mut error = serde_json::Value::Null;
    let mut models = Vec::new();
    let mut embedding_models = Vec::new();

    if let Some(http) = http {
        match prov {
            "ollama" => {
                if !configured {
                    error = serde_json::json!("Ollama is not configured");
                } else if !(is_loopback_origin || allowed_origin) {
                    error = serde_json::json!(
                        "Refused to probe untrusted Ollama base_url origin; use loopback or save the HTTP/HTTPS endpoint in Settings first."
                    );
                } else if let Err(e) = validate_ollama_base_url(&eff_base) {
                    error = serde_json::json!(redact_secrets(&e.to_string()));
                } else {
                    match http.get(format!("{eff_base}/api/tags")).send().await {
                        Ok(resp) if resp.status().is_success() => {
                            if let Ok(json) =
                                read_bounded_json(resp, MAX_DISCOVERY_RESPONSE_BYTES).await
                            {
                                let discovered: Vec<String> = json
                                    .get("models")
                                    .and_then(|v| v.as_array())
                                    .map(|arr| {
                                        arr.iter()
                                            .filter_map(|m| m.get("name").and_then(|n| n.as_str()))
                                            .map(str::to_string)
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                ok = true;
                                live_verified = true;
                                if !discovered.is_empty() {
                                    let catalog = partition_chat_and_embedding_models(discovered);
                                    models = catalog.chat_models;
                                    embedding_models = catalog.embedding_models;
                                }
                            }
                        }
                        Ok(resp) => {
                            error = serde_json::json!(format!("HTTP {}", resp.status()));
                        }
                        Err(e) => {
                            error = serde_json::json!(redact_secrets(&e.to_string()));
                        }
                    }
                }
            }
            "openai" | "anthropic" | "gemini" if configured => {
                if !allowed_origin {
                    error = serde_json::json!(
                        "Refused to attach stored API key to untrusted base_url origin; save the provider endpoint in Settings first."
                    );
                } else {
                    let req_builder = match prov {
                        "openai" => {
                            let b = http.get(format!("{eff_base}/models"));
                            if api_key.is_empty() {
                                b
                            } else {
                                b.bearer_auth(&api_key)
                            }
                        }
                        "anthropic" => http
                            .get(format!("{eff_base}/models"))
                            .header("x-api-key", &api_key)
                            .header("anthropic-version", "2023-06-01"),
                        _ => http
                            .get(format!("{eff_base}/models"))
                            .header("x-goog-api-key", &api_key),
                    };
                    match req_builder.send().await {
                        Ok(resp) if resp.status().is_success() => {
                            if let Ok(json) =
                                read_bounded_json(resp, MAX_DISCOVERY_RESPONSE_BYTES).await
                            {
                                let discovered: Vec<String> = if prov == "gemini" {
                                    json.get("models")
                                        .and_then(|v| v.as_array())
                                        .map(|arr| {
                                            arr.iter()
                                                .filter(|m| {
                                                    match m
                                                        .get("supportedGenerationMethods")
                                                        .and_then(|v| v.as_array())
                                                    {
                                                        Some(methods) => methods.iter().any(|x| {
                                                            matches!(
                                                                x.as_str(),
                                                                Some("generateContent")
                                                                    | Some("embedContent")
                                                            )
                                                        }),
                                                        None => true,
                                                    }
                                                })
                                                .filter_map(|m| {
                                                    m.get("name").and_then(|n| n.as_str())
                                                })
                                                .map(|s| {
                                                    s.strip_prefix("models/")
                                                        .unwrap_or(s)
                                                        .to_string()
                                                })
                                                .take(200)
                                                .collect()
                                        })
                                        .unwrap_or_default()
                                } else {
                                    json.get("data")
                                        .and_then(|v| v.as_array())
                                        .map(|arr| {
                                            arr.iter()
                                                .filter_map(|m| {
                                                    m.get("id").and_then(|n| n.as_str())
                                                })
                                                .take(200)
                                                .map(str::to_string)
                                                .collect()
                                        })
                                        .unwrap_or_default()
                                };
                                ok = true;
                                live_verified = true;
                                if !discovered.is_empty() {
                                    let catalog = partition_chat_and_embedding_models(discovered);
                                    models = catalog.chat_models;
                                    embedding_models = catalog.embedding_models;
                                }
                            }
                        }
                        Ok(resp) => {
                            error = serde_json::json!(format!("HTTP {}", resp.status()));
                        }
                        Err(e) => {
                            error = serde_json::json!(redact_secrets(&e.to_string()));
                        }
                    }
                }
            }
            "openai" | "anthropic" | "gemini" => {
                error = serde_json::json!("API key not configured");
            }
            "copilot_directline" => {
                if !configured {
                    error = serde_json::json!(
                        "Copilot Studio Direct Line secret or token endpoint is not configured"
                    );
                } else if !api_key.is_empty() && !allowed_origin {
                    error = serde_json::json!(
                        "Refused to probe untrusted Direct Line base URL origin; save the HTTPS endpoint in Settings first."
                    );
                } else if let Err(e) = super::directline::validate_directline_base_url(&eff_base) {
                    error = serde_json::json!(redact_secrets(&e.to_string()));
                } else {
                    match super::directline::probe_directline(
                        &http,
                        &eff_base,
                        &api_key,
                        token_endpoint.as_deref(),
                    )
                    .await
                    {
                        Ok(()) => {
                            ok = true;
                            live_verified = true;
                            models = curated;
                        }
                        Err(e) => {
                            error = serde_json::json!(redact_secrets(&e.to_string()));
                        }
                    }
                }
            }
            _ => {
                if configured {
                    ok = true;
                    models = curated;
                } else {
                    error = serde_json::json!("Credentials not configured");
                }
            }
        }
    }

    if ok && embedding_models.is_empty() && matches!(prov, "ollama" | "openai" | "gemini") {
        embedding_models = curated_embedding_models_for_provider(prov)
            .into_iter()
            .map(str::to_string)
            .collect();
    }

    ProviderProbeOutput {
        idx,
        prov,
        configured,
        ok,
        live_verified,
        models,
        embedding_models,
        eff_base,
        error,
    }
}

pub async fn discover_ai_models(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    provider: Option<&str>,
    base_url: Option<&str>,
    probe: bool,
) -> serde_json::Value {
    const ALL_PROVIDERS: &[&str] = &[
        "ollama",
        "openai",
        "anthropic",
        "gemini",
        "m365_copilot",
        "copilot_studio",
        "copilot_directline",
        "security_copilot",
    ];

    let selected = provider
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);
    let custom_base = base_url.map(str::trim).filter(|s| !s.is_empty());

    let default_provider = if settings.llm_provider.trim().is_empty() {
        "ollama".to_string()
    } else {
        settings.llm_provider.trim().to_lowercase()
    };
    let default_model = if settings.llm_model.trim().is_empty() {
        if default_provider == "gemini" {
            "gemini-2.5-flash".to_string()
        } else {
            String::new()
        }
    } else {
        settings.llm_model.trim().to_string()
    };

    let mut provider_defaults = serde_json::Map::new();
    for prov in ALL_PROVIDERS {
        let def_m = if *prov == default_provider && !default_model.is_empty() {
            default_model.clone()
        } else if *prov == "gemini" {
            "gemini-2.5-flash".to_string()
        } else {
            String::new()
        };
        provider_defaults.insert((*prov).to_string(), serde_json::Value::String(def_m));
    }

    let (targets, unknown_provider): (Vec<&str>, Option<&str>) = match selected.as_deref() {
        Some(sel) if ALL_PROVIDERS.contains(&sel) => (
            vec![ALL_PROVIDERS
                .iter()
                .copied()
                .find(|p| *p == sel)
                .unwrap_or("ollama")],
            None,
        ),
        Some(unknown) => (Vec::new(), Some(unknown)),
        None if custom_base.is_some() => (
            vec![ALL_PROVIDERS
                .iter()
                .copied()
                .find(|p| *p == default_provider.as_str())
                .unwrap_or("ollama")],
            None,
        ),
        None => (ALL_PROVIDERS.to_vec(), None),
    };

    let verify_ssl = settings.effective_verify_ssl();
    let ca_bundle = settings
        .custom_fields
        .get("ca_bundle")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            (!settings.splunk_ca_bundle.trim().is_empty())
                .then_some(settings.splunk_ca_bundle.as_str())
        });
    let routing = resolve_routing_config(settings, None);
    let https_proxy = if routing.llm_bypass_proxy {
        None
    } else {
        settings
            .custom_fields
            .get("https_proxy")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
    };

    let client = if probe && !targets.is_empty() {
        build_http_client_with_bypass_proxy(
            &HttpClientOptions {
                verify_ssl,
                ca_bundle_path: ca_bundle,
                https_proxy,
                timeout_secs: 6,
                connect_timeout_secs: 5,
            },
            routing.llm_bypass_proxy,
        )
        .ok()
    } else {
        None
    };

    let mut providers_out = Vec::new();
    let mut all_embedding_models: Vec<String> = Vec::new();
    if let Some(unknown) = unknown_provider {
        let safe_unknown = redact_secrets(unknown);
        providers_out.push(serde_json::json!({
            "provider": safe_unknown,
            "configured": false,
            "ok": false,
            "live_verified": false,
            "swarm_supported": false,
            "models": Vec::<String>::new(),
            "embedding_models": Vec::<String>::new(),
            "base_url": "",
            "error": format!("Unsupported AI provider: {safe_unknown}"),
        }));
    }
    let mut probe_results: Vec<ProviderProbeOutput> = Vec::with_capacity(targets.len());
    let mut join_set = tokio::task::JoinSet::new();

    for (idx, prov) in targets.into_iter().enumerate() {
        let curated: Vec<String> = curated_models_for_provider(prov)
            .into_iter()
            .map(str::to_string)
            .collect();
        let apply_custom_base = custom_base.is_some()
            && (selected.as_deref() == Some(prov)
                || (selected.is_none() && prov == default_provider));
        let raw_base = if apply_custom_base {
            custom_base.unwrap_or_default().trim().to_string()
        } else {
            resolve_provider_base_url(prov, settings)
        };
        let eff_base = if prov == "openai" {
            normalize_openai_compat_base_url(&raw_base)
        } else {
            raw_base.trim_end_matches('/').to_string()
        };
        let api_key = if prov != default_provider {
            resolve_dedicated_llm_api_key(prov, secrets)
        } else {
            resolve_llm_api_key(prov, secrets)
        };
        let is_loopback_origin = normalized_origin(&eff_base).is_some_and(|(scheme, host, _)| {
            (scheme == "http" || scheme == "https") && is_loopback_host(&host)
        });
        let token_endpoint = if prov == "copilot_directline" {
            super::resolve_directline_token_endpoint(secrets)
        } else {
            None
        };
        let configured = match prov {
            "ollama" => {
                prov == default_provider
                    || settings
                        .custom_fields
                        .get("ollama_base_url")
                        .is_some_and(|s| !s.trim().is_empty())
            }
            "openai" => {
                !api_key.is_empty()
                    || (prov == default_provider
                        && !settings.llm_base_url.trim().is_empty()
                        && is_loopback_origin)
            }
            "copilot_directline" => !api_key.is_empty() || token_endpoint.is_some(),
            _ => !api_key.is_empty(),
        };

        if !probe {
            let (models, embedding_models) = if configured || selected.is_some() {
                (
                    curated,
                    curated_embedding_models_for_provider(prov)
                        .into_iter()
                        .map(str::to_string)
                        .collect(),
                )
            } else {
                (Vec::new(), Vec::new())
            };
            probe_results.push(ProviderProbeOutput {
                idx,
                prov,
                configured,
                ok: configured,
                live_verified: false,
                models,
                embedding_models,
                eff_base,
                error: serde_json::Value::Null,
            });
            continue;
        }

        if selected.is_none() && !configured {
            probe_results.push(ProviderProbeOutput {
                idx,
                prov,
                configured: false,
                ok: false,
                live_verified: false,
                models: Vec::new(),
                embedding_models: Vec::new(),
                eff_base,
                error: serde_json::Value::Null,
            });
            continue;
        }

        let allowed_origin = can_attach_provider_key(prov, &eff_base, settings)
            || (prov == "openai" && api_key.is_empty() && is_loopback_origin);
        let http = client.clone();
        join_set.spawn(probe_single_provider(
            http,
            ProviderProbeInput {
                idx,
                prov,
                eff_base,
                api_key,
                configured,
                is_loopback_origin,
                allowed_origin,
                curated,
                token_endpoint,
            },
        ));
    }

    while let Some(res) = join_set.join_next().await {
        if let Ok(out) = res {
            probe_results.push(out);
        }
    }
    probe_results.sort_by_key(|r| r.idx);

    for out in probe_results {
        for em in &out.embedding_models {
            if !all_embedding_models.contains(em) {
                all_embedding_models.push(em.clone());
            }
        }
        providers_out.push(serde_json::json!({
            "provider": out.prov,
            "configured": out.configured,
            "ok": out.ok,
            "live_verified": out.live_verified,
            "swarm_supported": matches!(out.prov, "openai" | "anthropic" | "gemini" | "ollama"),
            "models": out.models,
            "embedding_models": out.embedding_models,
            "base_url": out.eff_base,
            "error": out.error,
        }));
    }

    serde_json::json!({
        "ok": true,
        "probed": probe,
        "default_provider": default_provider,
        "default_model": default_model,
        "provider_defaults": serde_json::Value::Object(provider_defaults),
        "embedding_models": all_embedding_models,
        "providers": providers_out,
    })
}

#[cfg(test)]
mod tests {
    use super::curated_embedding_models_for_provider;

    #[test]
    fn curated_embedding_models_match_supported_providers() {
        assert_eq!(
            curated_embedding_models_for_provider("ollama"),
            vec!["nomic-embed-text", "mxbai-embed-large"]
        );
        assert_eq!(
            curated_embedding_models_for_provider("openai"),
            vec!["text-embedding-3-small", "text-embedding-3-large"]
        );
        assert_eq!(
            curated_embedding_models_for_provider("gemini"),
            vec!["text-embedding-004", "gemini-embedding-001"]
        );
        assert!(curated_embedding_models_for_provider("anthropic").is_empty());
        assert!(curated_embedding_models_for_provider("unknown").is_empty());
    }
}
