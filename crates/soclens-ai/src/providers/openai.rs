use super::openai_sse::{redact_json_value, AccumulatedToolCall, OpenAiSseStreamDecoder};
use super::routing::{
    build_failover_ring, clamp_max_tokens, compact_tool_result_for_llm,
    estimate_json_messages_tokens, is_reasoning_model, is_retryable_failover_error,
    supports_native_tools,
};
use super::streams::{
    check_cancelled, maybe_compact_messages, read_error_body_cancellable, run_cancellable,
    StreamExecutionOptions, TurnRedactor,
};
use super::{
    LlmStreamRequest, NativeToolExecutor, StreamDelta, StreamDeltaTx, ToolLoopGuard, ToolLoopPolicy,
};
use crate::provider_helpers::extract_provider_error;
use crate::tool_exec::convert_declarations_to_openai_tools;
use crate::AiError;
use futures::StreamExt;
use soclens_connectors::http_client::validate_outbound_url;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AiTaskRoutingConfig, ToolTrace};
use std::collections::HashSet;
use std::time::Instant;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub use super::openai_sse::{
    parse_openai_sse_line, OpenAiSseDelta, OpenAiSseEvent, OpenAiToolCallAssembler,
    OpenAiToolCallDelta,
};

pub const DEFAULT_OPENAI_BASE_URL: &str = "https://api.openai.com/v1";
const DEFAULT_OPENAI_MODEL: &str = "gpt-4o-mini";

fn strip_suffix_ascii_ci<'a>(input: &'a str, suffix: &str) -> Option<&'a str> {
    let slen = suffix.len();
    if input.len() >= slen {
        let split = input.len() - slen;
        if input.is_char_boundary(split) && input[split..].eq_ignore_ascii_case(suffix) {
            return Some(&input[..split]);
        }
    }
    None
}

/// Normalize an OpenAI-compatible base URL:
/// - Empty or whitespace defaults to `https://api.openai.com/v1`.
/// - Trims surrounding whitespace and trailing `/`.
/// - Strips redundant pasted `/chat/completions` or `/models` suffixes (case-insensitive).
/// - Appends `/v1` when a valid URL has an empty or `/` path (with no userinfo/query/fragment).
/// - Preserves explicit custom paths (e.g. `https://gateway.example.com/openai`).
/// - Leaves inputs containing backslashes or control characters un-normalized so strict validation rejects them.
pub fn normalize_openai_compat_base_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DEFAULT_OPENAI_BASE_URL.to_string();
    }
    if trimmed.contains('\\') || trimmed.chars().any(char::is_control) {
        return trimmed.to_string();
    }
    let mut base = trimmed.trim_end_matches('/');
    if base.is_empty() {
        return trimmed.to_string();
    }
    if !base.contains('?') && !base.contains('#') {
        if let Some(stripped) = strip_suffix_ascii_ci(base, "/chat/completions")
            .or_else(|| strip_suffix_ascii_ci(base, "/models"))
        {
            let candidate = stripped.trim_end_matches('/');
            if candidate.is_empty() {
                return trimmed.to_string();
            }
            base = candidate;
        }
    }
    if let Ok(parsed) = reqwest::Url::parse(base) {
        if parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none()
            && (parsed.path().is_empty() || parsed.path() == "/")
        {
            return format!("{base}/v1");
        }
    }
    base.to_string()
}

/// Strict fail-closed validation for OpenAI-compatible base URLs: enforces `https://` or loopback
/// `http://` and rejects embedded userinfo, query strings, fragments, backslashes, and control chars.
pub fn validate_openai_compat_base_url(raw: &str) -> Result<reqwest::Url, AiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || raw.contains('\\') || raw.chars().any(char::is_control) {
        return Err(AiError::Provider(
            "OpenAI-compatible base URL cannot be empty or contain backslashes/control characters."
                .into(),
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
            "OpenAI-compatible base URL must not contain userinfo, query parameters, or fragments."
                .into(),
        ));
    }
    Ok(parsed)
}

fn sort_openai_tools_alphabetically(tools: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let mut sorted = tools.to_vec();
    sorted.sort_by(|a, b| {
        let na = a
            .pointer("/function/name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let nb = b
            .pointer("/function/name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        na.cmp(nb)
    });
    sorted
}

/// Build a 100% standard OpenAI Chat Completions JSON request body.
/// - Sorts `tools` alphabetically by `function.name` for byte-stable vLLM prefix caching.
/// - Sets `parallel_tool_calls: true` when `active_tools` is non-empty.
/// - Omits `response_format` when `active_tools` is non-empty OR on reasoning models.
pub fn build_openai_chat_request_body(
    model: &str,
    messages: &[serde_json::Value],
    reasoning_effort: Option<&str>,
    active_tools: &[serde_json::Value],
    response_format: Option<&serde_json::Value>,
) -> serde_json::Value {
    build_openai_chat_request_body_with_max_tokens(
        model,
        messages,
        reasoning_effort,
        active_tools,
        response_format,
        None,
    )
}

/// Build a standard OpenAI Chat Completions JSON request body with optional `max_tokens`.
pub fn build_openai_chat_request_body_with_max_tokens(
    model: &str,
    messages: &[serde_json::Value],
    reasoning_effort: Option<&str>,
    active_tools: &[serde_json::Value],
    response_format: Option<&serde_json::Value>,
    max_tokens: Option<usize>,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "model": model,
        "stream": true,
        "messages": messages,
    });
    if let Some(obj) = body.as_object_mut() {
        if let Some(mt) = max_tokens {
            obj.insert("max_tokens".into(), serde_json::json!(mt));
        }
        if let Some(eff) = reasoning_effort.map(str::trim).filter(|s| !s.is_empty()) {
            obj.insert("reasoning_effort".into(), serde_json::json!(eff));
        }
        if !active_tools.is_empty() {
            let sorted_tools = sort_openai_tools_alphabetically(active_tools);
            obj.insert("tools".into(), serde_json::Value::Array(sorted_tools));
            obj.insert("tool_choice".into(), serde_json::json!("auto"));
            obj.insert("parallel_tool_calls".into(), serde_json::json!(true));
        } else if let Some(rf) = response_format {
            if !is_reasoning_model(model) {
                obj.insert("response_format".into(), rf.clone());
            }
        }
    }
    body
}

/// Safely parse streamed OpenAI tool-call arguments (empty string -> `{}`; non-object or malformed
/// JSON fails closed with an error string without panicking).
pub fn parse_tool_call_arguments(
    tool_name: &str,
    raw_args: &str,
) -> Result<serde_json::Value, String> {
    if raw_args.trim().is_empty() {
        return Ok(serde_json::json!({}));
    }
    match serde_json::from_str::<serde_json::Value>(raw_args) {
        Ok(val) if val.is_object() => Ok(val),
        Ok(_) => Err(format!(
            "Tool `{}` arguments must be a JSON object.",
            redact_secrets(tool_name)
        )),
        Err(e) => Err(format!(
            "Invalid JSON arguments for tool `{}`: {e}",
            redact_secrets(tool_name)
        )),
    }
}

fn redact_json_string(raw: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(val) => redact_json_value(&val).to_string(),
        Err(_) => redact_secrets(raw),
    }
}

/// Build the replayed assistant `tool_calls` message with full secret redaction across
/// `content`, `id`, `function.name`, `function.arguments`, and nested `extra_content`.
pub fn build_openai_assistant_tool_call_message(
    turn_text: &str,
    pending_calls: &[AccumulatedToolCall],
) -> serde_json::Value {
    let assistant_tool_calls: Vec<serde_json::Value> = pending_calls
        .iter()
        .map(|tc| {
            let mut obj = serde_json::json!({
                "id": redact_secrets(&tc.id),
                "type": "function",
                "function": {
                    "name": redact_secrets(&tc.name),
                    "arguments": redact_json_string(&tc.arguments),
                }
            });
            if let Some(ref extra) = tc.extra_content {
                if let Some(map) = obj.as_object_mut() {
                    map.insert("extra_content".into(), redact_json_value(extra));
                }
            }
            obj
        })
        .collect();
    let content = if turn_text.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::Value::String(redact_secrets(turn_text))
    };
    serde_json::json!({
        "role": "assistant",
        "content": content,
        "tool_calls": assistant_tool_calls,
    })
}

async fn push_tool_rejection(
    messages: &mut Vec<serde_json::Value>,
    delta_tx: &StreamDeltaTx,
    tool_call_id: &str,
    tool_name: &str,
    status: &str,
    reason: &str,
    instruction: &str,
) {
    let clean_name = redact_secrets(tool_name);
    let clean_id = redact_secrets(tool_call_id);
    let clean_reason = redact_secrets(reason);
    delta_tx
        .send(StreamDelta::GuardRejection(ToolTrace {
            tool_name: clean_name,
            summary: clean_reason.clone(),
            status: status.to_string(),
            duration_ms: 0,
        }))
        .await;
    let payload = serde_json::json!({ "error": clean_reason, "instruction": instruction });
    messages.push(serde_json::json!({
        "role": "tool",
        "tool_call_id": clean_id,
        "content": redact_secrets(&payload.to_string()),
    }));
}

fn extract_allowed_tool_names(active_tools: &[serde_json::Value]) -> HashSet<String> {
    active_tools
        .iter()
        .filter_map(|t| {
            t.pointer("/function/name")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
        })
        .collect()
}

/// Dispatch one turn's pending OpenAI tool calls with fail-closed active-tool allowlist gating,
/// intra-turn circuit-breaker short-circuiting, and full secret redaction.
/// Returns `true` if any circuit breaker tripped (caller must clear `active_tools`).
pub async fn dispatch_openai_tool_calls(
    pending_calls: Vec<AccumulatedToolCall>,
    turn_text: &str,
    active_tools: &[serde_json::Value],
    messages: &mut Vec<serde_json::Value>,
    delta_tx: &mpsc::UnboundedSender<StreamDelta>,
    exec: &NativeToolExecutor,
    loop_guard: &mut ToolLoopGuard,
) -> bool {
    let tx = StreamDeltaTx::Unbounded(delta_tx.clone());
    dispatch_openai_tool_calls_tx(
        pending_calls,
        turn_text,
        active_tools,
        messages,
        &tx,
        exec,
        loop_guard,
        None,
    )
    .await
    .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_openai_tool_calls_tx(
    pending_calls: Vec<AccumulatedToolCall>,
    turn_text: &str,
    active_tools: &[serde_json::Value],
    messages: &mut Vec<serde_json::Value>,
    delta_tx: &StreamDeltaTx,
    exec: &NativeToolExecutor,
    loop_guard: &mut ToolLoopGuard,
    cancel: Option<&CancellationToken>,
) -> Result<bool, AiError> {
    let allowed_names = extract_allowed_tool_names(active_tools);
    if allowed_names.is_empty() || pending_calls.is_empty() {
        return Ok(false);
    }
    messages.push(build_openai_assistant_tool_call_message(
        turn_text,
        &pending_calls,
    ));

    let mut seen_batch_names = HashSet::new();
    let has_repeated_tool_name = pending_calls.iter().any(|tc| {
        let n = tc.name.trim().to_ascii_lowercase();
        !n.is_empty() && !seen_batch_names.insert(n)
    });

    let mut breaker_tripped = false;
    struct ValidCall {
        idx: usize,
        tc_id: String,
        norm_name: String,
        safe_name: String,
        args: serde_json::Value,
    }
    let mut valid_calls = Vec::new();
    for (idx, tc) in pending_calls.into_iter().enumerate() {
        let safe_name = redact_secrets(&tc.name);
        if breaker_tripped {
            push_tool_rejection(
                messages,
                delta_tx,
                &tc.id,
                if safe_name.trim().is_empty() {
                    "unknown"
                } else {
                    &safe_name
                },
                "blocked",
                "Circuit breaker already tripped for this turn; remaining tool calls halted.",
                "Stop invoking tools and summarize your findings with existing evidence.",
            )
            .await;
            continue;
        }
        if tc.name.trim().is_empty() {
            loop_guard.record_outcome("__empty_tool_name__", "error");
            if loop_guard
                .check_before_call("__empty_tool_name__", &serde_json::json!({}))
                .is_err()
            {
                breaker_tripped = true;
            }
            push_tool_rejection(
                messages,
                delta_tx,
                &tc.id,
                "unknown",
                "error",
                "OpenAI-compatible model emitted a tool call with an empty function name.",
                "Call a valid declared tool or summarize with existing evidence.",
            )
            .await;
            continue;
        }
        let norm_name = tc.name.trim().to_ascii_lowercase();
        if !allowed_names.contains(&norm_name) {
            loop_guard.record_outcome(&norm_name, "blocked");
            if loop_guard
                .check_before_call(&norm_name, &serde_json::json!({ "_undeclared": true }))
                .is_err()
            {
                breaker_tripped = true;
            }
            push_tool_rejection(
                messages,
                delta_tx,
                &tc.id,
                &safe_name,
                "blocked",
                &format!("Tool `{safe_name}` is not in the active declared tool set."),
                "Use ONLY declared read-only tools or summarize with existing evidence.",
            )
            .await;
            continue;
        }

        let args = match parse_tool_call_arguments(&safe_name, &tc.arguments) {
            Ok(v) => redact_json_value(&v),
            Err(err_msg) => {
                loop_guard.record_outcome(&norm_name, "error");
                if loop_guard
                    .check_before_call(&norm_name, &serde_json::json!({ "_invalid_args": true }))
                    .is_err()
                {
                    breaker_tripped = true;
                }
                push_tool_rejection(
                    messages,
                    delta_tx,
                    &tc.id,
                    &safe_name,
                    "error",
                    &err_msg,
                    "Provide valid JSON object arguments or summarize with existing evidence.",
                )
                .await;
                continue;
            }
        };

        if let Err(reason) = loop_guard.check_before_call(&norm_name, &args) {
            breaker_tripped = true;
            delta_tx
                .send(StreamDelta::Thinking(format!(
                    "{}\n",
                    redact_secrets(&reason)
                )))
                .await;
            push_tool_rejection(
                messages,
                delta_tx,
                &tc.id,
                &safe_name,
                "blocked",
                &reason,
                "Stop invoking this tool and summarize your findings with existing evidence.",
            )
            .await;
            continue;
        }

        delta_tx
            .send(StreamDelta::Thinking(format!(
                "Executing tool `{safe_name}`...\n"
            )))
            .await;

        if has_repeated_tool_name {
            let t0 = Instant::now();
            let out = run_cancellable(cancel, exec(norm_name.clone(), args)).await?;
            loop_guard.record_outcome(&norm_name, &out.status);
            delta_tx
                .send(StreamDelta::ToolTrace(ToolTrace {
                    tool_name: safe_name.clone(),
                    summary: redact_secrets(&out.summary),
                    status: out.status.clone(),
                    duration_ms: t0.elapsed().as_millis() as u64,
                }))
                .await;
            for mf in out.matched_findings {
                delta_tx
                    .send(StreamDelta::MatchedFinding(redact_secrets(&mf)))
                    .await;
            }
            if let Some(card) = out.sigma_card {
                delta_tx.send(StreamDelta::SigmaCard(card)).await;
            }
            let raw_tool_json = redact_json_value(&out.result_json).to_string();
            let tool_content = compact_tool_result_for_llm(&safe_name, &raw_tool_json, 12_288);
            messages.push(serde_json::json!({
                "role": "tool",
                "tool_call_id": redact_secrets(&tc.id),
                "content": tool_content,
            }));
        } else {
            valid_calls.push(ValidCall {
                idx,
                tc_id: tc.id,
                norm_name,
                safe_name,
                args,
            });
        }
    }

    if !valid_calls.is_empty() {
        let exec_batch = futures::stream::iter(valid_calls.into_iter().map(|call| async move {
            let t0 = Instant::now();
            let out = exec(call.norm_name.clone(), call.args.clone()).await;
            let elapsed = t0.elapsed().as_millis() as u64;
            (call.idx, call, out, elapsed)
        }))
        .buffer_unordered(6)
        .collect::<Vec<(usize, ValidCall, crate::tool_exec::ToolExecutionOutput, u64)>>();
        let mut executed = run_cancellable(cancel, exec_batch).await?;
        executed.sort_by_key(|(idx, _, _, _)| *idx);

        for (_, call, out, elapsed_ms) in executed {
            loop_guard.record_outcome(&call.norm_name, &out.status);
            delta_tx
                .send(StreamDelta::ToolTrace(ToolTrace {
                    tool_name: call.safe_name.clone(),
                    summary: redact_secrets(&out.summary),
                    status: out.status.clone(),
                    duration_ms: elapsed_ms,
                }))
                .await;
            for mf in out.matched_findings {
                delta_tx
                    .send(StreamDelta::MatchedFinding(redact_secrets(&mf)))
                    .await;
            }
            if let Some(card) = out.sigma_card {
                delta_tx.send(StreamDelta::SigmaCard(card)).await;
            }
            let raw_tool_json = redact_json_value(&out.result_json).to_string();
            let tool_content = compact_tool_result_for_llm(&call.safe_name, &raw_tool_json, 12_288);
            messages.push(serde_json::json!({
                "role": "tool",
                "tool_call_id": redact_secrets(&call.tc_id),
                "content": tool_content,
            }));
        }
    }
    Ok(breaker_tripped)
}

/// Stream an OpenAI-compatible chat completion with client-side failover ring,
/// dynamic `max_tokens` clamping, and native-tool capability gating.
pub async fn stream_openai_compat_with_routing(
    client: &reqwest::Client,
    req: &LlmStreamRequest,
    routing: &AiTaskRoutingConfig,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
) -> Result<(), AiError> {
    stream_openai_compat_with_local_policy(
        client,
        req,
        routing,
        delta_tx,
        tool_executor,
        loop_policy,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn stream_openai_compat_with_local_policy(
    client: &reqwest::Client,
    req: &LlmStreamRequest,
    routing: &AiTaskRoutingConfig,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
    allow_local_http: bool,
) -> Result<(), AiError> {
    let default_options = StreamExecutionOptions::default();
    stream_openai_compat_with_options(
        client,
        req,
        routing,
        delta_tx,
        tool_executor,
        loop_policy,
        allow_local_http,
        &default_options,
    )
    .await
}

/// Stream an OpenAI-compatible chat completion with explicit `StreamExecutionOptions`
/// (optional 70% context `MessageCompactor` and `CancellationToken`).
#[allow(clippy::too_many_arguments)]
pub async fn stream_openai_compat_with_options(
    client: &reqwest::Client,
    req: &LlmStreamRequest,
    routing: &AiTaskRoutingConfig,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
    allow_local_http: bool,
    options: &StreamExecutionOptions,
) -> Result<(), AiError> {
    check_cancelled(options.cancel_token.as_ref())?;
    let base = normalize_openai_compat_base_url(&req.base_url);
    let validated = if allow_local_http {
        soclens_connectors::http_client::validate_ollama_base_url(&base)
            .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?
    } else {
        validate_openai_compat_base_url(&base)?
    };
    let endpoint = format!(
        "{}/chat/completions",
        validated.as_str().trim_end_matches('/')
    );
    let primary_model = if req.model.trim().is_empty() {
        DEFAULT_OPENAI_MODEL
    } else {
        req.model.trim()
    };
    let ring = build_failover_ring(primary_model, routing);
    let mut last_err: Option<AiError> = None;

    for (idx, model) in ring.iter().enumerate() {
        let res = stream_openai_compat_single_model(
            client,
            &endpoint,
            model,
            req,
            routing,
            &delta_tx,
            tool_executor.as_ref(),
            loop_policy,
            options,
        )
        .await;
        match res {
            Ok(()) => return Ok(()),
            Err((err, emitted_any)) => {
                if !emitted_any && idx + 1 < ring.len() && is_retryable_failover_error(&err) {
                    let next_model = &ring[idx + 1];
                    delta_tx
                        .send(StreamDelta::Thinking(format!(
                            "Model `{model}` unavailable ({}); failing over to `{next_model}`...\n",
                            redact_secrets(&err.to_string())
                        )))
                        .await;
                    last_err = Some(err);
                    continue;
                }
                return Err(err);
            }
        }
    }

    Err(last_err
        .unwrap_or_else(|| AiError::Provider("OpenAI-compatible failover ring exhausted.".into())))
}

async fn drain_redacted_openai_deltas(
    raw_rx: &mut mpsc::UnboundedReceiver<StreamDelta>,
    redactor: &mut TurnRedactor,
    delta_tx: &StreamDeltaTx,
    think_buf: &mut String,
    text_buf: &mut String,
    emitted_text: &mut bool,
) {
    while let Ok(delta) = raw_rx.try_recv() {
        match delta {
            StreamDelta::Thinking(t) => redactor.push_thinking(&t, delta_tx, think_buf).await,
            StreamDelta::Token(c) => {
                redactor
                    .push_text(&c, delta_tx, text_buf, emitted_text)
                    .await
            }
            other => delta_tx.send(other).await,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_openai_compat_single_model(
    client: &reqwest::Client,
    endpoint: &str,
    model: &str,
    req: &LlmStreamRequest,
    routing: &AiTaskRoutingConfig,
    delta_tx: &StreamDeltaTx,
    tool_executor: Option<&NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
    options: &StreamExecutionOptions,
) -> Result<(), (AiError, bool)> {
    let mut messages =
        vec![serde_json::json!({"role": "system", "content": redact_secrets(&req.system_prompt)})];
    for h in &req.history {
        let clean = super::sanitize_compacted_ledger_preserving_outer_tags(&h.content);
        if !clean.trim().is_empty() {
            messages.push(serde_json::json!({
                "role": h.normalized_role(),
                "content": clean,
            }));
        }
    }
    messages.push(serde_json::json!({"role": "user", "content": redact_secrets(&req.user_prompt)}));
    let has_configured_tools =
        tool_executor.is_some() && !req.tools.is_empty() && supports_native_tools(model, routing);
    let mut active_tools = if has_configured_tools {
        convert_declarations_to_openai_tools(&req.tools)
    } else {
        Vec::new()
    };
    let effective_response_format = if has_configured_tools || is_reasoning_model(model) {
        None
    } else {
        req.response_format.as_ref()
    };
    let cancel = options.cancel_token.as_ref();
    let mut loop_guard = ToolLoopGuard::new(loop_policy);
    let max_turns = loop_guard.max_tool_steps();
    let mut emitted_text = false;

    for turn_idx in 0..=max_turns {
        check_cancelled(cancel).map_err(|e| (e, emitted_text))?;
        let turn_tools: &[serde_json::Value] = if turn_idx < max_turns {
            &active_tools
        } else {
            &[]
        };
        let est_before = estimate_json_messages_tokens(&messages, turn_tools);
        messages = maybe_compact_messages(messages, model, routing, est_before, options)
            .await
            .map_err(|e| (e, emitted_text))?;
        let est_input = estimate_json_messages_tokens(&messages, turn_tools);
        let max_tokens = clamp_max_tokens(model, routing, 0, est_input);
        let body = build_openai_chat_request_body_with_max_tokens(
            model,
            &messages,
            req.reasoning_effort.as_deref(),
            turn_tools,
            effective_response_format,
            Some(max_tokens),
        );
        let mut req_builder = client.post(endpoint).json(&body);
        if !req.api_key.trim().is_empty() {
            req_builder = req_builder.bearer_auth(req.api_key.trim());
        }
        let resp = run_cancellable(cancel, req_builder.send())
            .await
            .map_err(|e| (e, emitted_text))?
            .map_err(|e| {
                (
                    AiError::Provider(redact_secrets(&e.to_string())),
                    emitted_text,
                )
            })?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = read_error_body_cancellable(resp, 64 * 1024, cancel)
                .await
                .map_err(|e| (e, emitted_text))?;
            return Err((
                AiError::Provider(extract_provider_error(status, &text)),
                emitted_text,
            ));
        }

        let mut stream = resp.bytes_stream();
        let mut decoder = OpenAiSseStreamDecoder::default();
        let (raw_tx, mut raw_rx) = mpsc::unbounded_channel();
        let raw_delta_tx = StreamDeltaTx::Unbounded(raw_tx);
        let mut redactor = TurnRedactor::default();
        let mut think_buf = String::new();
        let mut text_buf = String::new();
        while let Some(chunk) = run_cancellable(cancel, stream.next())
            .await
            .map_err(|e| (e, emitted_text))?
        {
            let bytes = chunk.map_err(|e| {
                (
                    AiError::Provider(redact_secrets(&e.to_string())),
                    emitted_text,
                )
            })?;
            let done = decoder
                .push_chunk_tx(&bytes, &raw_delta_tx)
                .await
                .map_err(|e| (e, emitted_text))?;
            drain_redacted_openai_deltas(
                &mut raw_rx,
                &mut redactor,
                delta_tx,
                &mut think_buf,
                &mut text_buf,
                &mut emitted_text,
            )
            .await;
            if done {
                break;
            }
        }
        decoder
            .finish_tx(&raw_delta_tx)
            .await
            .map_err(|e| (e, emitted_text))?;
        drain_redacted_openai_deltas(
            &mut raw_rx,
            &mut redactor,
            delta_tx,
            &mut think_buf,
            &mut text_buf,
            &mut emitted_text,
        )
        .await;
        redactor
            .flush(delta_tx, &mut think_buf, &mut text_buf, &mut emitted_text)
            .await;
        if decoder.emitted_text {
            emitted_text = true;
        }

        if active_tools.is_empty() || decoder.assembler.is_empty() || turn_idx >= max_turns {
            break;
        }
        let Some(exec) = tool_executor else {
            break;
        };

        let pending_calls = decoder.assembler.into_sorted_calls(turn_idx);
        let breaker_tripped = dispatch_openai_tool_calls_tx(
            pending_calls,
            &decoder.turn_text,
            &active_tools,
            &mut messages,
            delta_tx,
            exec,
            &mut loop_guard,
            cancel,
        )
        .await
        .map_err(|e| (e, emitted_text))?;
        if breaker_tripped {
            active_tools.clear();
        }
    }

    if !emitted_text {
        return Err((
            AiError::Provider("OpenAI-compatible provider returned an empty response.".into()),
            false,
        ));
    }
    Ok(())
}
