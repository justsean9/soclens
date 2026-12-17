pub mod directline;
mod discovery;
mod local_llm;
mod openai;
mod openai_sse;
pub mod routing;
mod streams;

pub use directline::{
    validate_directline_base_url, validate_directline_token_endpoint, DEFAULT_DIRECTLINE_BASE_URL,
};
pub use discovery::{
    can_attach_provider_key, curated_models_for_provider, discover_ai_models,
    discover_ai_models_with_options, is_embedding_model_id, is_non_chat_modality_model_id,
    partition_chat_and_embedding_models, resolve_provider_base_url, AiModelsCatalog,
};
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
    append_bounded_stream_chunk, build_gemini_generate_url, ToolLoopGuard, ToolLoopPolicy,
    MAX_SSE_BUFFER_BYTES,
};

use crate::tool_exec::ToolExecutionOutput;
use crate::AiError;
use serde::{Deserialize, Serialize};
use soclens_connectors::http_client::build_streaming_http_client;
use soclens_core::redaction::redact_secrets;
use soclens_core::{SigmaEmbedCard, ToolTrace};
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

#[derive(Clone)]
pub struct LlmStreamRequest {
    pub provider: String,
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    pub system_prompt: String,
    pub user_prompt: String,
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
    /// Returns `true` when the request specifies a non-empty provider and
    /// valid credentials for that provider (or `ollama`, which can run keyless).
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

/// Defense-in-depth outbound LLM egress redaction for both system and user prompts.
pub fn sanitize_llm_request(req: &LlmStreamRequest) -> LlmStreamRequest {
    let mut sanitized = req.clone();
    sanitized.system_prompt = redact_secrets(&req.system_prompt);
    sanitized.user_prompt = redact_secrets(&req.user_prompt);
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
    )
    .await
}

async fn stream_llm_completion_with_policy_tx(
    req: &LlmStreamRequest,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
) -> Result<(), AiError> {
    stream_llm_completion_with_routing_inner(req, None, delta_tx, tool_executor, loop_policy).await
}

async fn stream_llm_completion_with_routing_inner(
    req: &LlmStreamRequest,
    routing: Option<&soclens_core::AiTaskRoutingConfig>,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
) -> Result<(), AiError> {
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

    let client = build_streaming_http_client(
        safe_req.verify_ssl,
        safe_req.ca_bundle.as_deref(),
        eff_proxy,
        90,
        15,
    )
    .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;

    match provider.as_str() {
        "anthropic" => streams::stream_anthropic(&client, &safe_req, delta_tx).await,
        "gemini" => {
            streams::stream_gemini_with_tools(
                &client,
                &safe_req,
                delta_tx,
                tool_executor,
                loop_policy,
            )
            .await
        }
        "ollama" => {
            let default_routing = soclens_core::AiTaskRoutingConfig::default();
            local_llm::stream_local_llm(
                &client,
                &safe_req,
                routing.unwrap_or(&default_routing),
                delta_tx,
                tool_executor,
                loop_policy,
            )
            .await
        }
        "copilot_directline" => {
            directline::stream_directline_with_tools(
                &client,
                &safe_req,
                delta_tx,
                tool_executor,
                loop_policy,
            )
            .await
        }
        "openai" => {
            let default_routing = soclens_core::AiTaskRoutingConfig::default();
            openai::stream_openai_compat_with_routing(
                &client,
                &safe_req,
                routing.unwrap_or(&default_routing),
                delta_tx,
                tool_executor,
                loop_policy,
            )
            .await
        }
        other => Err(AiError::Provider(format!(
            "Unsupported streaming LLM provider `{}`",
            redact_secrets(other)
        ))),
    }
}
