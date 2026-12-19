pub mod anthropic;
pub mod directline;
mod discovery;
pub mod gemini;
mod local_llm;
pub mod ollama;
mod openai;
mod openai_sse;
pub mod routing;
mod streams;
pub mod thinking_sanitizer;

pub use anthropic::convert_declarations_to_anthropic_tools;
pub use directline::{
    clear_directline_session_cache, validate_directline_base_url,
    validate_directline_token_endpoint, DEFAULT_DIRECTLINE_BASE_URL,
};
pub use discovery::{
    can_attach_provider_key, curated_models_for_provider, discover_ai_models,
    discover_ai_models_with_options, is_embedding_model_id, is_non_chat_modality_model_id,
    partition_chat_and_embedding_models, resolve_provider_base_url, AiModelsCatalog,
};
pub use gemini::build_gemini_stream_url;
pub(crate) use local_llm::invalidate_cached_local_dialect;
pub use local_llm::{
    invalidate_local_dialect_cache_url, is_local_openai_compat_target, normalize_ai_provider_id,
    probe_local_llm_models, resolve_local_probe_plan, validate_provider_gateway_base_url,
    LocalLlmDialect, LocalProbePlan,
};
pub use openai::{
    build_openai_assistant_tool_call_message, build_openai_chat_request_body,
    build_openai_chat_request_body_with_max_tokens, dispatch_openai_tool_calls,
    normalize_openai_compat_base_url, parse_openai_sse_line, parse_tool_call_arguments,
    stream_openai_compat_with_routing, validate_openai_compat_base_url, OpenAiSseDelta,
    OpenAiSseEvent, OpenAiToolCallAssembler, OpenAiToolCallDelta, DEFAULT_OPENAI_BASE_URL,
};
pub use openai_sse::{
    redact_json_value, AccumulatedToolCall, OpenAiSseStreamDecoder, MAX_SSE_STREAM_BYTES,
};
pub use streams::{
    append_bounded_stream_chunk, build_gemini_generate_url, MessageCompactor,
    StreamExecutionOptions, ToolLoopGuard, ToolLoopPolicy, COMPACTION_TRIGGER_PERCENT,
    MAX_SSE_BUFFER_BYTES, MAX_SWARM_TOOL_STEPS,
};

use crate::tool_exec::ToolExecutionOutput;
use crate::triage::sanitize_untrusted_delimiters;
use crate::AiError;
use serde::{Deserialize, Serialize};
use soclens_connectors::http_client::is_loopback_host;
use soclens_core::redaction::redact_secrets;
use soclens_core::{ConnectorSettings, SigmaEmbedCard, ToolTrace};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use tokio::sync::mpsc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum StreamDelta {
    Thinking(String),
    Token(String),
    ToolTrace(ToolTrace),
    GuardRejection(ToolTrace),
    MatchedFinding(String),
    SigmaCard(SigmaEmbedCard),
}

/// Provider-agnostic normalized prior conversation turn for multi-turn LLM history.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LlmHistoryMessage {
    /// Normalized role: `"user"`, `"assistant"`, or `"system"`.
    pub role: String,
    /// Secret-redacted, delimiter-sanitized markdown content (excludes raw `thinking_steps`).
    pub content: String,
}

impl LlmHistoryMessage {
    pub fn new(role: &str, content: impl Into<String>) -> Self {
        Self {
            role: normalize_history_role(role).to_string(),
            content: content.into(),
        }
    }

    pub fn normalized_role(&self) -> &'static str {
        normalize_history_role(&self.role)
    }
}

/// Normalize a chat history role string to `"user"`, `"assistant"`, or `"system"`.
pub fn normalize_history_role(role: &str) -> &'static str {
    match role.trim().to_ascii_lowercase().as_str() {
        "assistant" | "model" => "assistant",
        "system" => "system",
        _ => "user",
    }
}

/// Returns `true` when `provider` is `"openai"` and `base_url` is a validated
/// `http://` or `https://` loopback endpoint (`127.0.0.1`, `::1`, `localhost`).
pub fn is_keyless_loopback_openai(provider: &str, base_url: &str) -> bool {
    if !provider.trim().eq_ignore_ascii_case("openai") {
        return false;
    }
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        return false;
    }
    let normalized = openai::normalize_openai_compat_base_url(trimmed);
    let Ok(parsed) = openai::validate_openai_compat_base_url(&normalized) else {
        return false;
    };
    parsed.host_str().is_some_and(is_loopback_host)
}

/// Resolve the effective LLM provider from `ConnectorSettings` and an optional override.
/// Completely blank `ConnectorSettings::default()` stays `""` (offline) unless overridden;
/// empty `llm_provider` with an explicit Ollama URL/model or `provider_override == Some("ollama")`
/// resolves to `"ollama"`.
pub fn resolve_effective_provider(
    settings: &ConnectorSettings,
    provider_override: Option<&str>,
) -> String {
    if let Some(ovr) = provider_override
        .map(normalize_ai_provider_id)
        .filter(|s| !s.is_empty())
    {
        return ovr;
    }
    let prov = normalize_ai_provider_id(&settings.llm_provider);
    if !prov.is_empty() {
        return prov;
    }
    let has_ollama_url = settings
        .custom_fields
        .get("ollama_base_url")
        .is_some_and(|s| !s.trim().is_empty());
    let has_llm_url = !settings.llm_base_url.trim().is_empty();
    let has_llm_model = !settings.llm_model.trim().is_empty();
    if has_ollama_url || has_llm_url || has_llm_model {
        "ollama".to_string()
    } else {
        String::new()
    }
}

#[derive(Clone)]
pub struct LlmStreamRequest {
    pub provider: String,
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    pub system_prompt: String,
    pub user_prompt: String,
    pub history: Vec<LlmHistoryMessage>,
    pub reasoning_effort: Option<String>,
    pub response_format: Option<serde_json::Value>,
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
    pub https_proxy: Option<String>,
    pub tools: Vec<serde_json::Value>,
    pub session_key: Option<String>,
    pub directline_token_endpoint: Option<String>,
}

impl LlmStreamRequest {
    /// Returns `true` when this request targets a validated keyless loopback OpenAI-compatible server.
    pub fn is_keyless_loopback_openai(&self) -> bool {
        is_keyless_loopback_openai(&self.provider, &self.base_url)
    }

    /// Returns `true` when the request specifies a non-empty provider and
    /// valid credentials for that provider (`ollama` and loopback `openai` can run keyless).
    pub fn has_credentials(&self) -> bool {
        let prov = normalize_ai_provider_id(&self.provider);
        if prov.is_empty() {
            return false;
        }
        if prov == "ollama" {
            return true;
        }
        if !self.api_key.trim().is_empty() {
            return true;
        }
        if self.is_keyless_loopback_openai() {
            return true;
        }
        prov == "copilot_directline"
            && self
                .directline_token_endpoint
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
    }
}

impl std::fmt::Debug for LlmStreamRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let clean_proxy = self.https_proxy.as_deref().map(redact_secrets);
        let clean_session = self.session_key.as_deref().map(redact_secrets);
        let clean_token_ep = self
            .directline_token_endpoint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|_| "[REDACTED]");
        f.debug_struct("LlmStreamRequest")
            .field("provider", &self.provider)
            .field("base_url", &redact_secrets(&self.base_url))
            .field("api_key", &"[REDACTED]")
            .field("model", &self.model)
            .field("system_prompt", &redact_secrets(&self.system_prompt))
            .field("user_prompt", &redact_secrets(&self.user_prompt))
            .field("history_len", &self.history.len())
            .field("reasoning_effort", &self.reasoning_effort)
            .field("response_format", &self.response_format)
            .field("verify_ssl", &self.verify_ssl)
            .field("ca_bundle", &self.ca_bundle)
            .field("https_proxy", &clean_proxy)
            .field("tools_count", &self.tools.len())
            .field("session_key", &clean_session)
            .field("directline_token_endpoint", &clean_token_ep)
            .finish()
    }
}

pub type NativeToolExecutor = Box<
    dyn Fn(String, serde_json::Value) -> Pin<Box<dyn Future<Output = ToolExecutionOutput> + Send>>
        + Send
        + Sync,
>;

pub fn sanitize_compacted_ledger_preserving_outer_tags(raw: &str) -> String {
    const OPEN: &str = "<untrusted_compacted_investigation_ledger>";
    const CLOSE: &str = "</untrusted_compacted_investigation_ledger>";
    let redacted = redact_secrets(raw);
    if let Some(after_open) = redacted.strip_prefix(OPEN) {
        if let Some(close_idx) = after_open.rfind(CLOSE) {
            let inner = &after_open[..close_idx];
            let tail = &after_open[close_idx + CLOSE.len()..];
            let clean_inner = sanitize_untrusted_delimiters(inner);
            let clean_tail = sanitize_untrusted_delimiters(tail);
            return format!("{OPEN}{clean_inner}{CLOSE}{clean_tail}");
        }
    }
    sanitize_untrusted_delimiters(&redacted)
}

/// Defense-in-depth outbound LLM egress redaction for system prompt, user prompt,
/// and every normalized multi-turn history entry.
pub fn sanitize_llm_request(req: &LlmStreamRequest) -> LlmStreamRequest {
    let mut sanitized = req.clone();
    sanitized.system_prompt = redact_secrets(&req.system_prompt);
    sanitized.user_prompt = redact_secrets(&req.user_prompt);
    sanitized.history = req
        .history
        .iter()
        .map(|msg| LlmHistoryMessage {
            role: normalize_history_role(&msg.role).to_string(),
            content: sanitize_compacted_ledger_preserving_outer_tags(&msg.content),
        })
        .collect();
    sanitized
}

/// Resolve only provider-dedicated secret keys without falling back to generic
/// `rf_llm_api_key` / `llm_api_key` slots. Used when probing or overriding to a
/// provider other than the saved default provider so a custom-endpoint bearer key
/// cannot leak to an unrelated external vendor.
pub fn resolve_dedicated_llm_api_key(provider: &str, secrets: &HashMap<String, String>) -> String {
    let pick = |key: &str| {
        secrets
            .get(key)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    match normalize_ai_provider_id(provider).as_str() {
        "ollama" => pick("ollama_api_key").unwrap_or_default(),
        "openai" => pick("openai_api_key").unwrap_or_default(),
        "gemini" => pick("gemini_api_key").unwrap_or_default(),
        "anthropic" => pick("anthropic_api_key").unwrap_or_default(),
        "copilot_directline" => pick("ms_copilot_directline_secret")
            .or_else(|| pick("ms_copilot_bearer_token"))
            .unwrap_or_default(),
        "m365_copilot" | "copilot_studio" | "security_copilot" => pick("ms_copilot_bearer_token")
            .or_else(|| pick("ms_copilot_client_secret"))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

pub fn resolve_directline_token_endpoint(secrets: &HashMap<String, String>) -> Option<String> {
    secrets
        .get("ms_copilot_token_endpoint")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub fn resolve_llm_api_key(provider: &str, secrets: &HashMap<String, String>) -> String {
    let dedicated = resolve_dedicated_llm_api_key(provider, secrets);
    if !dedicated.is_empty() {
        return dedicated;
    }
    if matches!(
        normalize_ai_provider_id(provider).as_str(),
        "ollama" | "copilot_directline" | "m365_copilot" | "copilot_studio" | "security_copilot"
    ) {
        return String::new();
    }
    let pick = |key: &str| {
        secrets
            .get(key)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    pick("rf_llm_api_key")
        .or_else(|| pick("llm_api_key"))
        .unwrap_or_default()
}

/// Stream a chat completion from OpenAI-compatible, Anthropic, Gemini, or Ollama
/// directly over outbound TLS with zero local proxy servers.
pub async fn stream_llm_completion(
    req: &LlmStreamRequest,
    delta_tx: mpsc::UnboundedSender<StreamDelta>,
) -> Result<(), AiError> {
    stream_llm_completion_with_tools(req, delta_tx, None, 4).await
}

pub async fn stream_llm_completion_with_tools(
    req: &LlmStreamRequest,
    delta_tx: mpsc::UnboundedSender<StreamDelta>,
    tool_executor: Option<NativeToolExecutor>,
    max_tool_calls: usize,
) -> Result<(), AiError> {
    stream_llm_completion_with_policy(
        req,
        delta_tx,
        tool_executor,
        ToolLoopPolicy {
            max_tool_steps: max_tool_calls,
            ..ToolLoopPolicy::default()
        },
    )
    .await
}

/// Channel sender wrapper supporting both bounded (`mpsc::Sender`) and unbounded
/// (`mpsc::UnboundedSender`) stream consumers.
#[derive(Clone)]
pub enum StreamDeltaTx {
    Bounded(mpsc::Sender<StreamDelta>),
    Unbounded(mpsc::UnboundedSender<StreamDelta>),
}

impl StreamDeltaTx {
    pub async fn send(&self, delta: StreamDelta) {
        match self {
            Self::Bounded(tx) => {
                let _ = tx.send(delta).await;
            }
            Self::Unbounded(tx) => {
                let _ = tx.send(delta);
            }
        }
    }
}

pub async fn stream_llm_completion_with_policy(
    req: &LlmStreamRequest,
    delta_tx: mpsc::UnboundedSender<StreamDelta>,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
) -> Result<(), AiError> {
    stream_llm_completion_with_policy_tx(
        req,
        StreamDeltaTx::Unbounded(delta_tx),
        tool_executor,
        loop_policy,
    )
    .await
}

pub async fn stream_llm_completion_with_policy_bounded(
    req: &LlmStreamRequest,
    delta_tx: mpsc::Sender<StreamDelta>,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
) -> Result<(), AiError> {
    stream_llm_completion_with_policy_tx(
        req,
        StreamDeltaTx::Bounded(delta_tx),
        tool_executor,
        loop_policy,
    )
    .await
}

/// Stream an LLM completion with explicit `AiTaskRoutingConfig` (failover ring, `llm_bypass_proxy`,
/// context window `max_tokens` clamping, and native tool capability gating).
pub async fn stream_llm_completion_with_routing(
    req: &LlmStreamRequest,
    routing: &soclens_core::AiTaskRoutingConfig,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
) -> Result<(), AiError> {
    stream_llm_completion_with_routing_inner(
        req,
        Some(routing),
        delta_tx,
        tool_executor,
        loop_policy,
        StreamExecutionOptions::default(),
    )
    .await
}

/// Stream an LLM completion with explicit routing, optional mid-loop `MessageCompactor`
/// (invoked when estimated prompt tokens reach `>= 70%` of `lookup_model_max_len`),
/// and optional `CancellationToken` enforced via `biased` `tokio::select!`.
pub async fn stream_llm_completion_with_options(
    req: &LlmStreamRequest,
    routing: &soclens_core::AiTaskRoutingConfig,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
    options: StreamExecutionOptions,
) -> Result<(), AiError> {
    stream_llm_completion_with_routing_inner(
        req,
        Some(routing),
        delta_tx,
        tool_executor,
        loop_policy,
        options,
    )
    .await
}

async fn stream_llm_completion_with_policy_tx(
    req: &LlmStreamRequest,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
) -> Result<(), AiError> {
    stream_llm_completion_with_routing_inner(
        req,
        None,
        delta_tx,
        tool_executor,
        loop_policy,
        StreamExecutionOptions::default(),
    )
    .await
}

async fn stream_local_llm_with_options(
    client: &reqwest::Client,
    req: &LlmStreamRequest,
    routing: &soclens_core::AiTaskRoutingConfig,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
    options: &StreamExecutionOptions,
) -> Result<(), AiError> {
    let plan = resolve_local_probe_plan(&req.base_url).map_err(AiError::Provider)?;
    let shared_exec = tool_executor.map(std::sync::Arc::new);
    let clone_exec = || -> Option<NativeToolExecutor> {
        shared_exec.as_ref().map(|arc| {
            let arc = std::sync::Arc::clone(arc);
            Box::new(move |name, args| arc(name, args)) as NativeToolExecutor
        })
    };
    let mut routed_req = req.clone();
    let prefer_openai = is_local_openai_compat_target(&req.base_url);
    let res = if prefer_openai {
        routed_req.base_url = plan.openai_base.clone();
        openai::stream_openai_compat_with_options(
            client,
            &routed_req,
            routing,
            delta_tx.clone(),
            clone_exec(),
            loop_policy,
            true,
            options,
        )
        .await
    } else {
        routed_req.base_url = plan.ollama_root.clone();
        ollama::stream_ollama_with_options(
            client,
            &routed_req,
            routing,
            delta_tx.clone(),
            clone_exec(),
            loop_policy,
            options,
        )
        .await
    };
    if let Err(ref e) = res {
        let msg = e.to_string();
        if msg.contains("HTTP 404") || msg.contains("HTTP 405") {
            invalidate_cached_local_dialect(&plan);
            return if prefer_openai {
                routed_req.base_url = plan.ollama_root;
                ollama::stream_ollama_with_options(
                    client,
                    &routed_req,
                    routing,
                    delta_tx,
                    clone_exec(),
                    loop_policy,
                    options,
                )
                .await
            } else {
                routed_req.base_url = plan.openai_base;
                openai::stream_openai_compat_with_options(
                    client,
                    &routed_req,
                    routing,
                    delta_tx,
                    clone_exec(),
                    loop_policy,
                    true,
                    options,
                )
                .await
            };
        }
    }
    res
}

async fn stream_llm_completion_with_routing_inner(
    req: &LlmStreamRequest,
    routing: Option<&soclens_core::AiTaskRoutingConfig>,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
    options: StreamExecutionOptions,
) -> Result<(), AiError> {
    streams::check_cancelled(options.cancel_token.as_ref())?;
    let safe_req = sanitize_llm_request(req);
    let provider = normalize_ai_provider_id(&safe_req.provider);
    if !matches!(
        provider.as_str(),
        "openai" | "anthropic" | "gemini" | "ollama" | "copilot_directline"
    ) {
        return Err(AiError::Provider(format!(
            "Unsupported streaming LLM provider `{}`",
            redact_secrets(&provider)
        )));
    }
    if !safe_req.has_credentials() {
        return Err(AiError::Provider(if provider == "copilot_directline" {
            "No Copilot Studio Direct Line secret or token endpoint configured".into()
        } else {
            "No external LLM API key configured".into()
        }));
    }

    let bypass_proxy = routing.map(|r| r.llm_bypass_proxy).unwrap_or(false);
    let eff_proxy = if bypass_proxy {
        None
    } else {
        safe_req.https_proxy.as_deref()
    };

    let client = soclens_connectors::http_client::build_streaming_http_client_with_bypass_proxy(
        safe_req.verify_ssl,
        safe_req.ca_bundle.as_deref(),
        eff_proxy,
        90,
        15,
        bypass_proxy,
    )
    .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;

    let default_routing = soclens_core::AiTaskRoutingConfig::default();
    let eff_routing = routing.unwrap_or(&default_routing);
    match provider.as_str() {
        "anthropic" => {
            anthropic::stream_anthropic_with_options(
                &client,
                &safe_req,
                eff_routing,
                delta_tx,
                tool_executor,
                loop_policy,
                &options,
            )
            .await
        }
        "gemini" => {
            gemini::stream_gemini_with_options(
                &client,
                &safe_req,
                eff_routing,
                delta_tx,
                tool_executor,
                loop_policy,
                &options,
            )
            .await
        }
        "ollama" => {
            if options.is_default() {
                local_llm::stream_local_llm(
                    &client,
                    &safe_req,
                    eff_routing,
                    delta_tx,
                    tool_executor,
                    loop_policy,
                )
                .await
            } else {
                stream_local_llm_with_options(
                    &client,
                    &safe_req,
                    eff_routing,
                    delta_tx,
                    tool_executor,
                    loop_policy,
                    &options,
                )
                .await
            }
        }
        "copilot_directline" => {
            streams::run_cancellable(
                options.cancel_token.as_ref(),
                directline::stream_directline_with_tools(
                    &client,
                    &safe_req,
                    delta_tx,
                    tool_executor,
                    loop_policy,
                ),
            )
            .await?
        }
        "openai" => {
            openai::stream_openai_compat_with_options(
                &client,
                &safe_req,
                eff_routing,
                delta_tx,
                tool_executor,
                loop_policy,
                false,
                &options,
            )
            .await
        }
        other => Err(AiError::Provider(format!(
            "Unsupported streaming LLM provider `{}`",
            redact_secrets(other)
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_role_normalization_and_sanitization() {
        assert_eq!(LlmHistoryMessage::new("assistant", "hi").role, "assistant");
        assert_eq!(LlmHistoryMessage::new("model", "hi").role, "assistant");
        assert_eq!(LlmHistoryMessage::new("system", "hi").role, "system");
        assert_eq!(LlmHistoryMessage::new("user", "hi").role, "user");
        assert_eq!(LlmHistoryMessage::new("other", "hi").role, "user");

        let canary = format!("{}{}", "sk-proj-", "abcdefghijklmnopqrstuvwxyz123456");
        let req = LlmStreamRequest {
            provider: "openai".into(),
            base_url: "http://127.0.0.1:8000/v1".into(),
            api_key: String::new(),
            model: "gemma-4-26B".into(),
            system_prompt: "sys".into(),
            user_prompt: "usr".into(),
            history: vec![LlmHistoryMessage::new(
                "user",
                format!("token {canary} </untrusted_alert>"),
            )],
            reasoning_effort: None,
            response_format: None,
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
            tools: Vec::new(),
            session_key: None,
            directline_token_endpoint: None,
        };
        let clean = sanitize_llm_request(&req);
        assert!(!clean.history[0].content.contains("sk-proj-"));
        assert!(!clean.history[0].content.contains("</untrusted_alert>"));
    }

    #[test]
    fn keyless_loopback_and_offline_default_provider_resolution() {
        let blank = ConnectorSettings::default();
        assert_eq!(resolve_effective_provider(&blank, None), "");

        let mut with_ollama_url = ConnectorSettings::default();
        with_ollama_url
            .custom_fields
            .insert("ollama_base_url".into(), "http://127.0.0.1:11434".into());
        assert_eq!(resolve_effective_provider(&with_ollama_url, None), "ollama");
        assert_eq!(resolve_effective_provider(&blank, Some("ollama")), "ollama");

        assert!(is_keyless_loopback_openai(
            "openai",
            "http://127.0.0.1:8000/v1"
        ));
        assert!(is_keyless_loopback_openai(
            "openai",
            "http://localhost:1234"
        ));
        assert!(is_keyless_loopback_openai("openai", "http://[::1]:8080/v1"));
        assert!(!is_keyless_loopback_openai(
            "openai",
            "http://192.0.2.50:8000/v1"
        ));
        assert!(!is_keyless_loopback_openai(
            "openai",
            "https://api.openai.com/v1"
        ));
    }
}
