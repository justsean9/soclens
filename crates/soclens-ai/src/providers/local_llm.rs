use super::ollama::stream_ollama_with_tools;
use super::openai::stream_openai_compat_with_local_policy;
use super::{LlmStreamRequest, NativeToolExecutor, StreamDeltaTx, ToolLoopPolicy};
use crate::AiError;
use serde::{Deserialize, Serialize};
use soclens_connectors::http_client::{
    read_bounded_json, validate_ollama_base_url, validate_outbound_url,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::AiTaskRoutingConfig;
use std::collections::hash_map::RandomState;
use std::collections::VecDeque;
use std::hash::BuildHasher;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

pub const DEFAULT_LOCAL_LLM_BASE_URL: &str = "http://127.0.0.1:11434";
const MAX_LOCAL_CACHE_ENTRIES: usize = 64;
const LOCAL_DIALECT_TTL: Duration = Duration::from_secs(300);
const MAX_LOCAL_DISCOVERY_BYTES: usize = 512 * 1024;
const MAX_DISCOVERED_MODELS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocalLlmDialect {
    OllamaNative,
    OpenAiCompat,
}

impl LocalLlmDialect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OllamaNative => "ollama",
            Self::OpenAiCompat => "openai_compat",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalProbePlan {
    pub primary_dialect: LocalLlmDialect,
    pub ollama_root: String,
    pub openai_base: String,
}

#[derive(Debug, Clone)]
pub(crate) struct CachedCatalogEntry {
    pub chat_models: Vec<String>,
    pub embedding_models: Vec<String>,
    pub detected_dialect: Option<LocalLlmDialect>,
}

type DialectCacheEntry = (String, (LocalLlmDialect, String, Instant));
type CatalogCacheKey = (String, String, String);
type CatalogCacheEntry = (CatalogCacheKey, CachedCatalogEntry);

static LOCAL_DIALECT_CACHE: LazyLock<Mutex<VecDeque<DialectCacheEntry>>> =
    LazyLock::new(|| Mutex::new(VecDeque::with_capacity(MAX_LOCAL_CACHE_ENTRIES)));

static LIVE_CATALOG_CACHE: LazyLock<Mutex<VecDeque<CatalogCacheEntry>>> =
    LazyLock::new(|| Mutex::new(VecDeque::with_capacity(MAX_LOCAL_CACHE_ENTRIES)));

/// Normalize AI provider identifiers, mapping local LLM aliases (`"local"`, `"local_llm"`)
/// to the canonical `"ollama"` provider ID.
pub fn normalize_ai_provider_id(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "ollama" | "local" | "local_llm" => "ollama".to_string(),
        _ => trimmed,
    }
}

/// Strict fail-closed validation for cloud/enterprise AI gateway base URLs (`openai_base_url`,
/// `anthropic_base_url`, `gemini_base_url`): enforces `https://` for remote hosts (permitting
/// `http://` only on loopback) and rejects backslashes, control characters, userinfo, queries,
/// and URL fragments.
pub fn validate_provider_gateway_base_url(raw: &str) -> Result<reqwest::Url, AiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || raw.contains('\\') || raw.chars().any(char::is_control) {
        return Err(AiError::Provider(
            "AI gateway base URL cannot be empty or contain backslashes/control characters.".into(),
        ));
    }
    let parsed = validate_outbound_url(trimmed)
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(AiError::Provider(
            "AI gateway base URL must not contain userinfo, query parameters, or fragments.".into(),
        ));
    }
    Ok(parsed)
}

fn strip_suffix_ci<'a>(input: &'a str, suffix: &str) -> Option<&'a str> {
    let slen = suffix.len();
    if input.len() >= slen {
        let split = input.len() - slen;
        if input.is_char_boundary(split) && input[split..].eq_ignore_ascii_case(suffix) {
            return Some(&input[..split]);
        }
    }
    None
}

fn dialect_cache_key(plan: &LocalProbePlan) -> String {
    plan.ollama_root.trim_end_matches('/').to_ascii_lowercase()
}

pub(crate) fn cache_local_dialect(
    plan: &LocalProbePlan,
    dialect: LocalLlmDialect,
    resolved_base: &str,
) {
    let key = dialect_cache_key(plan);
    if let Ok(mut guard) = LOCAL_DIALECT_CACHE.lock() {
        guard.retain(|(k, _)| k != &key);
        if guard.len() >= MAX_LOCAL_CACHE_ENTRIES {
            guard.pop_front();
        }
        guard.push_back((key, (dialect, resolved_base.to_string(), Instant::now())));
    }
}

pub(crate) fn invalidate_cached_local_dialect(plan: &LocalProbePlan) {
    let key = dialect_cache_key(plan);
    if let Ok(mut guard) = LOCAL_DIALECT_CACHE.lock() {
        guard.retain(|(k, _)| k != &key);
    }
}

/// Invalidate any cached dialect entry for the given local LLM base URL.
pub fn invalidate_local_dialect_cache_url(raw_base_url: &str) {
    if let Ok(plan) = resolve_local_probe_plan(raw_base_url) {
        invalidate_cached_local_dialect(&plan);
    }
}

pub(crate) fn lookup_cached_local_dialect(
    plan: &LocalProbePlan,
) -> Option<(LocalLlmDialect, String)> {
    let key = dialect_cache_key(plan);
    LOCAL_DIALECT_CACHE.lock().ok().and_then(|g| {
        g.iter()
            .rfind(|(k, _)| k == &key)
            .filter(|(_, (_, _, cached_at))| cached_at.elapsed() <= LOCAL_DIALECT_TTL)
            .map(|(_, (dialect, base, _))| (*dialect, base.clone()))
    })
}

static CACHE_KEY_HASHERS: LazyLock<(RandomState, RandomState)> =
    LazyLock::new(|| (RandomState::new(), RandomState::new()));

/// Ephemeral per-process CSPRNG-keyed 128-bit in-memory cache discriminator (never persisted).
fn key_fingerprint(api_key: &str) -> String {
    let trimmed = api_key.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let (h1, h2) = &*CACHE_KEY_HASHERS;
    format!(
        "{:016x}{:016x}",
        h1.hash_one(trimmed.as_bytes()),
        h2.hash_one(trimmed.as_bytes())
    )
}

pub(crate) fn put_cached_live_catalog(
    provider: &str,
    base_url: &str,
    api_key: &str,
    entry: CachedCatalogEntry,
) {
    let cache_key = (
        normalize_ai_provider_id(provider),
        base_url.trim().trim_end_matches('/').to_ascii_lowercase(),
        key_fingerprint(api_key),
    );
    if let Ok(mut guard) = LIVE_CATALOG_CACHE.lock() {
        guard.retain(|(k, _)| k != &cache_key);
        if guard.len() >= MAX_LOCAL_CACHE_ENTRIES {
            guard.pop_front();
        }
        guard.push_back((cache_key, entry));
    }
}

pub(crate) fn get_cached_live_catalog(
    provider: &str,
    base_url: &str,
    api_key: &str,
) -> Option<CachedCatalogEntry> {
    let cache_key = (
        normalize_ai_provider_id(provider),
        base_url.trim().trim_end_matches('/').to_ascii_lowercase(),
        key_fingerprint(api_key),
    );
    LIVE_CATALOG_CACHE.lock().ok().and_then(|g| {
        g.iter()
            .rfind(|(k, _)| k == &cache_key)
            .map(|(_, v)| v.clone())
    })
}

/// Validate and normalize a local/LAN LLM base URL into an Ollama-native root URL and an
/// OpenAI-compatible base URL, determining which dialect to probe first.
pub fn resolve_local_probe_plan(raw_base_url: &str) -> Result<LocalProbePlan, String> {
    let raw = if raw_base_url.trim().is_empty() {
        DEFAULT_LOCAL_LLM_BASE_URL
    } else {
        raw_base_url.trim()
    };
    let parsed = validate_ollama_base_url(raw).map_err(|e| redact_secrets(&e.to_string()))?;
    let canonical = parsed.as_str().trim_end_matches('/');

    let mut explicit_openai = false;
    let mut explicit_ollama = false;
    let mut base = canonical;
    for (suffix, is_oai, is_oll) in [
        ("/v1/chat/completions", true, false),
        ("/chat/completions", true, false),
        ("/v1/models", true, false),
        ("/models", true, false),
        ("/v1/embeddings", true, false),
        ("/embeddings", true, false),
        ("/api/tags", false, true),
        ("/api/chat", false, true),
        ("/api/embed", false, true),
    ] {
        if let Some(stripped) = strip_suffix_ci(base, suffix) {
            base = stripped.trim_end_matches('/');
            explicit_openai = is_oai;
            explicit_ollama = is_oll;
            break;
        }
    }

    let reparsed = reqwest::Url::parse(base).map_err(|e| redact_secrets(&e.to_string()))?;
    let path = reparsed.path().trim_end_matches('/');
    let has_v1 = strip_suffix_ci(path, "/v1").is_some();
    let has_custom_non_api_path =
        !path.is_empty() && !has_v1 && !path.to_ascii_lowercase().starts_with("/api");

    let primary_dialect =
        if !explicit_ollama && (explicit_openai || has_v1 || has_custom_non_api_path) {
            LocalLlmDialect::OpenAiCompat
        } else {
            LocalLlmDialect::OllamaNative
        };

    let ollama_root = if let Some(root) = strip_suffix_ci(base, "/v1") {
        root.trim_end_matches('/').to_string()
    } else {
        base.to_string()
    };
    let openai_base = if path.is_empty() {
        format!("{}/v1", base.trim_end_matches('/'))
    } else {
        base.to_string()
    };

    Ok(LocalProbePlan {
        primary_dialect,
        ollama_root,
        openai_base,
    })
}

/// Returns `true` when `raw_base_url` is known (via dialect cache or explicit `/v1` / `/models`
/// / `/chat/completions` path) to speak the OpenAI-compatible protocol.
pub fn is_local_openai_compat_target(raw_base_url: &str) -> bool {
    let Ok(plan) = resolve_local_probe_plan(raw_base_url) else {
        return false;
    };
    if let Some((dialect, _)) = lookup_cached_local_dialect(&plan) {
        return dialect == LocalLlmDialect::OpenAiCompat;
    }
    plan.primary_dialect == LocalLlmDialect::OpenAiCompat
}

fn parse_ollama_tags_models(json: &serde_json::Value) -> Option<Vec<String>> {
    let arr = json.get("models")?.as_array()?;
    let models = arr
        .iter()
        .filter_map(|m| {
            m.get("name")
                .or_else(|| m.get("model"))
                .and_then(|v| v.as_str())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(MAX_DISCOVERED_MODELS)
        .map(str::to_string)
        .collect();
    Some(models)
}

fn parse_openai_compat_models(json: &serde_json::Value) -> Option<Vec<String>> {
    let arr = json
        .get("data")
        .or_else(|| json.get("models"))
        .and_then(|v| v.as_array())?;
    let models = arr
        .iter()
        .filter_map(|m| {
            m.get("id")
                .or_else(|| m.get("name"))
                .or_else(|| m.get("model"))
                .and_then(|v| v.as_str())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(MAX_DISCOVERED_MODELS)
        .map(str::to_string)
        .collect();
    Some(models)
}

enum SingleProbeAttempt {
    Success(Vec<String>),
    WrongDialect(String),
    TransportDown(String),
}

async fn try_probe_dialect(
    http: &reqwest::Client,
    dialect: LocalLlmDialect,
    plan: &LocalProbePlan,
    api_key: &str,
) -> SingleProbeAttempt {
    let url = match dialect {
        LocalLlmDialect::OllamaNative => format!("{}/api/tags", plan.ollama_root),
        LocalLlmDialect::OpenAiCompat => format!("{}/models", plan.openai_base),
    };
    let mut req = http.get(&url);
    if !api_key.trim().is_empty() {
        req = req.bearer_auth(api_key.trim());
    }
    match req.send().await {
        Ok(resp) if resp.status().is_success() => {
            match read_bounded_json(resp, MAX_LOCAL_DISCOVERY_BYTES).await {
                Ok(json) => {
                    let parsed = match dialect {
                        LocalLlmDialect::OllamaNative => parse_ollama_tags_models(&json),
                        LocalLlmDialect::OpenAiCompat => parse_openai_compat_models(&json),
                    };
                    match parsed {
                        Some(models) => SingleProbeAttempt::Success(models),
                        None => SingleProbeAttempt::WrongDialect(
                            "Endpoint returned JSON without expected model list.".into(),
                        ),
                    }
                }
                Err(e) => SingleProbeAttempt::WrongDialect(redact_secrets(&e.to_string())),
            }
        }
        Ok(resp) => SingleProbeAttempt::WrongDialect(format!("HTTP {}", resp.status())),
        Err(e) => {
            let clean = redact_secrets(&e.to_string());
            if e.is_connect() || e.is_timeout() {
                SingleProbeAttempt::TransportDown(clean)
            } else {
                SingleProbeAttempt::WrongDialect(clean)
            }
        }
    }
}

/// Auto-probe a local/LAN LLM endpoint for either native Ollama (`/api/tags`) or
/// OpenAI-compatible (`/v1/models`), caching the detected dialect and failing fast
/// when the underlying TCP host/port is offline.
pub async fn probe_local_llm_models(
    http: &reqwest::Client,
    raw_base_url: &str,
    api_key: &str,
) -> Result<(LocalLlmDialect, String, Vec<String>), String> {
    probe_local_llm_models_with_cache(http, raw_base_url, api_key, true).await
}

pub async fn probe_local_llm_models_with_cache(
    http: &reqwest::Client,
    raw_base_url: &str,
    api_key: &str,
    write_cache: bool,
) -> Result<(LocalLlmDialect, String, Vec<String>), String> {
    let plan = resolve_local_probe_plan(raw_base_url)?;
    let primary = plan.primary_dialect;
    let secondary = match primary {
        LocalLlmDialect::OllamaNative => LocalLlmDialect::OpenAiCompat,
        LocalLlmDialect::OpenAiCompat => LocalLlmDialect::OllamaNative,
    };

    match try_probe_dialect(http, primary, &plan, api_key).await {
        SingleProbeAttempt::Success(models) => {
            let eff_base = match primary {
                LocalLlmDialect::OllamaNative => plan.ollama_root.clone(),
                LocalLlmDialect::OpenAiCompat => plan.openai_base.clone(),
            };
            if write_cache {
                cache_local_dialect(&plan, primary, &eff_base);
            }
            Ok((primary, eff_base, models))
        }
        SingleProbeAttempt::TransportDown(err) => Err(err),
        SingleProbeAttempt::WrongDialect(first_err) => {
            match try_probe_dialect(http, secondary, &plan, api_key).await {
                SingleProbeAttempt::Success(models) => {
                    let eff_base = match secondary {
                        LocalLlmDialect::OllamaNative => plan.ollama_root.clone(),
                        LocalLlmDialect::OpenAiCompat => plan.openai_base.clone(),
                    };
                    if write_cache {
                        cache_local_dialect(&plan, secondary, &eff_base);
                    }
                    Ok((secondary, eff_base, models))
                }
                SingleProbeAttempt::TransportDown(err) => Err(err),
                SingleProbeAttempt::WrongDialect(second_err) => Err(format!(
                    "Local LLM probe failed ({first_err}; fallback: {second_err})"
                )),
            }
        }
    }
}

/// Stream a local/LAN LLM completion, routing automatically between native Ollama (`/api/chat`)
/// and OpenAI-compatible (`/v1/chat/completions`, with tool-calling support) and falling back
/// transparently on cold-start `404`/`405` responses.
pub(super) async fn stream_local_llm(
    client: &reqwest::Client,
    req: &LlmStreamRequest,
    routing: &AiTaskRoutingConfig,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
) -> Result<(), AiError> {
    let plan = resolve_local_probe_plan(&req.base_url).map_err(AiError::Provider)?;
    let shared_exec = tool_executor.map(std::sync::Arc::new);
    let clone_exec = || -> Option<NativeToolExecutor> {
        shared_exec.as_ref().map(|arc| {
            let arc = std::sync::Arc::clone(arc);
            Box::new(move |name, args| arc(name, args)) as NativeToolExecutor
        })
    };

    if let Some((cached_dialect, _)) = lookup_cached_local_dialect(&plan) {
        let mut routed_req = req.clone();
        match cached_dialect {
            LocalLlmDialect::OpenAiCompat => {
                routed_req.base_url = plan.openai_base.clone();
                let res = stream_openai_compat_with_local_policy(
                    client,
                    &routed_req,
                    routing,
                    delta_tx.clone(),
                    clone_exec(),
                    loop_policy.clone(),
                    true,
                )
                .await;
                if let Err(ref e) = res {
                    let msg = e.to_string();
                    if msg.contains("HTTP 404") || msg.contains("HTTP 405") {
                        invalidate_cached_local_dialect(&plan);
                        routed_req.base_url = plan.ollama_root;
                        return stream_ollama_with_tools(
                            client,
                            &routed_req,
                            routing,
                            delta_tx,
                            clone_exec(),
                            loop_policy,
                        )
                        .await;
                    }
                }
                return res;
            }
            LocalLlmDialect::OllamaNative => {
                routed_req.base_url = plan.ollama_root.clone();
                let res = stream_ollama_with_tools(
                    client,
                    &routed_req,
                    routing,
                    delta_tx.clone(),
                    clone_exec(),
                    loop_policy.clone(),
                )
                .await;
                if let Err(ref e) = res {
                    let msg = e.to_string();
                    if msg.contains("HTTP 404") || msg.contains("HTTP 405") {
                        invalidate_cached_local_dialect(&plan);
                        routed_req.base_url = plan.openai_base;
                        return stream_openai_compat_with_local_policy(
                            client,
                            &routed_req,
                            routing,
                            delta_tx,
                            clone_exec(),
                            loop_policy,
                            true,
                        )
                        .await;
                    }
                }
                return res;
            }
        }
    }

    if plan.primary_dialect == LocalLlmDialect::OpenAiCompat {
        let mut routed_req = req.clone();
        routed_req.base_url = plan.openai_base.clone();
        let res = stream_openai_compat_with_local_policy(
            client,
            &routed_req,
            routing,
            delta_tx,
            clone_exec(),
            loop_policy,
            true,
        )
        .await;
        if res.is_ok() {
            cache_local_dialect(&plan, LocalLlmDialect::OpenAiCompat, &plan.openai_base);
        }
        return res;
    }

    // Uncached bare root URL: try native Ollama /api/chat (with history & tools) first;
    // on HTTP 404/405 fallback to OpenAI-compatible /v1/chat/completions.
    let mut routed_req = req.clone();
    routed_req.base_url = plan.ollama_root.clone();
    let res = stream_ollama_with_tools(
        client,
        &routed_req,
        routing,
        delta_tx.clone(),
        clone_exec(),
        loop_policy.clone(),
    )
    .await;
    if let Err(ref e) = res {
        let msg = e.to_string();
        if msg.contains("HTTP 404") || msg.contains("HTTP 405") {
            cache_local_dialect(&plan, LocalLlmDialect::OpenAiCompat, &plan.openai_base);
            routed_req.base_url = plan.openai_base;
            return stream_openai_compat_with_local_policy(
                client,
                &routed_req,
                routing,
                delta_tx,
                clone_exec(),
                loop_policy,
                true,
            )
            .await;
        }
        return res;
    }
    cache_local_dialect(&plan, LocalLlmDialect::OllamaNative, &plan.ollama_root);
    Ok(())
}
