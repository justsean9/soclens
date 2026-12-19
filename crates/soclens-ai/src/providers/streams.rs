pub use super::gemini::build_gemini_generate_url;

use super::openai_sse::{redact_json_value, MAX_SSE_STREAM_BYTES};
use super::routing::lookup_model_max_len;
use super::{LlmHistoryMessage, NativeToolExecutor, StreamDelta, StreamDeltaTx};
use crate::AiError;
use futures::StreamExt;
use serde_json::Value;
use soclens_core::redaction::{redact_secrets, StreamingSecretRedactor};
use soclens_core::{AiTaskRoutingConfig, ToolTrace};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;
use tokio_util::sync::CancellationToken;

/// Maximum buffered bytes allowed in a single SSE/NDJSON line buffer before aborting (256 KiB).
pub const MAX_SSE_BUFFER_BYTES: usize = 256 * 1024;
/// Upper clamp for multi-step native tool loops (interactive chat default remains `4`).
pub const MAX_SWARM_TOOL_STEPS: usize = 24;
/// Context-window fill percentage at which an attached `MessageCompactor` is invoked.
pub const COMPACTION_TRIGGER_PERCENT: usize = 70;
pub(super) const MAX_TOOL_RESULT_CHARS: usize = 12_288;

/// Optional async hook invoked before a provider turn when estimated prompt+history+tool tokens
/// reach `>= 70%` of `lookup_model_max_len`. Receives `(messages, est_tokens, model_max_len)`
/// and returns compacted provider-native messages (re-redacted before egress).
pub type MessageCompactor = Arc<
    dyn Fn(Vec<Value>, usize, usize) -> Pin<Box<dyn Future<Output = Vec<Value>> + Send>>
        + Send
        + Sync,
>;

/// Backwards-compatible execution hooks for streaming provider calls without altering
/// existing `LlmStreamRequest` or `ToolLoopPolicy` struct layouts.
#[derive(Clone, Default)]
pub struct StreamExecutionOptions {
    pub compactor: Option<MessageCompactor>,
    pub cancel_token: Option<CancellationToken>,
}

impl StreamExecutionOptions {
    pub fn with_compactor(mut self, compactor: MessageCompactor) -> Self {
        self.compactor = Some(compactor);
        self
    }

    pub fn with_cancel_token(mut self, cancel_token: CancellationToken) -> Self {
        self.cancel_token = Some(cancel_token);
        self
    }

    pub fn is_default(&self) -> bool {
        self.compactor.is_none() && self.cancel_token.is_none()
    }
}

impl std::fmt::Debug for StreamExecutionOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamExecutionOptions")
            .field("has_compactor", &self.compactor.is_some())
            .field("has_cancel_token", &self.cancel_token.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ToolLoopPolicy {
    pub max_tool_steps: usize,
    pub max_identical_tool_calls: usize,
    pub max_same_tool_failures: usize,
}

impl Default for ToolLoopPolicy {
    fn default() -> Self {
        Self {
            max_tool_steps: 4,
            max_identical_tool_calls: 4,
            max_same_tool_failures: 3,
        }
    }
}

/// Circuit breaker enforcing `max_tool_steps`, `max_identical_tool_calls`, and
/// `max_same_tool_failures` across multi-step native tool loops.
#[derive(Debug, Clone)]
pub struct ToolLoopGuard {
    policy: ToolLoopPolicy,
    identical_counts: HashMap<(String, String), usize>,
    failure_counts: HashMap<String, usize>,
}

impl ToolLoopGuard {
    pub fn new(policy: ToolLoopPolicy) -> Self {
        Self {
            policy: ToolLoopPolicy {
                max_tool_steps: policy.max_tool_steps.clamp(1, MAX_SWARM_TOOL_STEPS),
                max_identical_tool_calls: policy.max_identical_tool_calls.max(1),
                max_same_tool_failures: policy.max_same_tool_failures.max(1),
            },
            identical_counts: HashMap::new(),
            failure_counts: HashMap::new(),
        }
    }

    /// Return the clamped `max_tool_steps` ceiling (`1..=MAX_SWARM_TOOL_STEPS`).
    pub fn max_tool_steps(&self) -> usize {
        self.policy.max_tool_steps
    }

    pub fn check_before_call(&mut self, tool_name: &str, args: &Value) -> Result<(), String> {
        let norm_name = tool_name.trim().to_ascii_lowercase();
        let failures = self.failure_counts.get(&norm_name).copied().unwrap_or(0);
        if failures >= self.policy.max_same_tool_failures {
            return Err(format!(
                "Tool failure circuit breaker tripped for `{tool_name}` ({failures} failed attempts)."
            ));
        }
        let canonical_args = serde_json::to_string(args).unwrap_or_default();
        let entry = self
            .identical_counts
            .entry((norm_name, canonical_args))
            .or_insert(0);
        *entry += 1;
        if *entry > self.policy.max_identical_tool_calls {
            return Err(format!(
                "Identical tool-call loop breaker tripped for `{tool_name}` (max {} identical calls).",
                self.policy.max_identical_tool_calls
            ));
        }
        Ok(())
    }

    pub fn record_outcome(&mut self, tool_name: &str, status: &str) {
        if status.eq_ignore_ascii_case("error") || status.eq_ignore_ascii_case("blocked") {
            let norm_name = tool_name.trim().to_ascii_lowercase();
            *self.failure_counts.entry(norm_name).or_insert(0) += 1;
        }
    }
}

/// Append a streamed chunk into `buf` while strictly bounding line buffer memory to prevent OOM DoS.
pub fn append_bounded_stream_chunk(
    buf: &mut String,
    bytes: &[u8],
    max_bytes: usize,
) -> Result<(), AiError> {
    if buf.len().saturating_add(bytes.len()) > max_bytes {
        return Err(AiError::Provider(format!(
            "Streaming response line buffer exceeded maximum limit ({max_bytes} bytes)."
        )));
    }
    let decoded = String::from_utf8_lossy(bytes);
    if buf.len().saturating_add(decoded.len()) > max_bytes {
        return Err(AiError::Provider(format!(
            "Streaming response line buffer exceeded maximum limit ({max_bytes} bytes)."
        )));
    }
    buf.push_str(&decoded);
    Ok(())
}

#[inline]
pub(super) fn check_cancelled(cancel: Option<&CancellationToken>) -> Result<(), AiError> {
    if cancel.is_some_and(CancellationToken::is_cancelled) {
        Err(AiError::Cancelled)
    } else {
        Ok(())
    }
}

pub(super) async fn wait_cancelled(cancel: Option<&CancellationToken>) {
    match cancel {
        Some(tok) => tok.cancelled().await,
        None => std::future::pending().await,
    }
}

pub(super) async fn run_cancellable<T, F: Future<Output = T>>(
    cancel: Option<&CancellationToken>,
    fut: F,
) -> Result<T, AiError> {
    check_cancelled(cancel)?;
    tokio::select! {
        biased;
        _ = wait_cancelled(cancel) => Err(AiError::Cancelled),
        res = fut => Ok(res),
    }
}

pub(super) async fn read_error_body_cancellable(
    resp: reqwest::Response,
    max_bytes: usize,
    cancel: Option<&CancellationToken>,
) -> Result<String, AiError> {
    match read_bounded_body_cancellable(resp, max_bytes, cancel).await {
        Ok(text) => Ok(text),
        Err(AiError::Cancelled) => Err(AiError::Cancelled),
        Err(_) => Ok(String::new()),
    }
}

pub(super) async fn read_bounded_body_cancellable(
    resp: reqwest::Response,
    max_bytes: usize,
    cancel: Option<&CancellationToken>,
) -> Result<String, AiError> {
    let mut stream = resp.bytes_stream();
    let mut out = Vec::new();
    while let Some(chunk) = run_cancellable(cancel, stream.next()).await? {
        let bytes = chunk.map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
        if out.len().saturating_add(bytes.len()) > max_bytes {
            return Err(AiError::Provider(format!(
                "LLM response body exceeded maximum limit ({max_bytes} bytes)."
            )));
        }
        out.extend_from_slice(&bytes);
    }
    Ok(String::from_utf8_lossy(&out).to_string())
}

/// Invoke `options.compactor` when `est_tokens >= 70%` of `lookup_model_max_len`,
/// redacting returned messages and preserving `messages` if the hook returns empty.
pub(super) async fn maybe_compact_messages(
    messages: Vec<Value>,
    model: &str,
    routing: &AiTaskRoutingConfig,
    est_tokens: usize,
    options: &StreamExecutionOptions,
) -> Result<Vec<Value>, AiError> {
    let cancel = options.cancel_token.as_ref();
    check_cancelled(cancel)?;
    let Some(compactor) = &options.compactor else {
        return Ok(messages);
    };
    let model_max_len = lookup_model_max_len(model, routing);
    if model_max_len == 0
        || est_tokens.saturating_mul(100) < model_max_len.saturating_mul(COMPACTION_TRIGGER_PERCENT)
    {
        return Ok(messages);
    }
    let was_empty = messages.is_empty();
    let compacted = run_cancellable(
        cancel,
        compactor(messages.clone(), est_tokens, model_max_len),
    )
    .await?;
    if !compacted.is_empty() || was_empty {
        Ok(compacted
            .into_iter()
            .map(|v| redact_json_value(&v))
            .collect())
    } else {
        Ok(messages)
    }
}

pub(super) fn append_capped_buf(buf: &mut String, chunk: &str, max_bytes: usize) {
    if chunk.is_empty() || buf.len() >= max_bytes {
        return;
    }
    let remaining = max_bytes - buf.len();
    if chunk.len() <= remaining {
        buf.push_str(chunk);
    } else {
        let mut end = remaining;
        while end > 0 && !chunk.is_char_boundary(end) {
            end -= 1;
        }
        buf.push_str(&chunk[..end]);
    }
}

/// Per-turn streaming redactor pair keeping `thinking` and `text` channels isolated so
/// split-chunk secrets never leak across SSE/NDJSON boundaries before emission or storage.
#[derive(Default)]
pub(super) struct TurnRedactor {
    thinking: StreamingSecretRedactor,
    text: StreamingSecretRedactor,
}

impl TurnRedactor {
    pub(super) async fn push_thinking(
        &mut self,
        chunk: &str,
        delta_tx: &StreamDeltaTx,
        out_buf: &mut String,
    ) {
        let clean = self.thinking.push(chunk);
        if !clean.is_empty() {
            append_capped_buf(out_buf, &clean, MAX_SSE_BUFFER_BYTES);
            delta_tx.send(StreamDelta::Thinking(clean)).await;
        }
    }

    pub(super) async fn push_text(
        &mut self,
        chunk: &str,
        delta_tx: &StreamDeltaTx,
        out_buf: &mut String,
        emitted_text: &mut bool,
    ) {
        let clean = self.text.push(chunk);
        if !clean.is_empty() {
            if !clean.trim().is_empty() {
                *emitted_text = true;
            }
            append_capped_buf(out_buf, &clean, MAX_SSE_BUFFER_BYTES);
            delta_tx.send(StreamDelta::Token(clean)).await;
        }
    }

    pub(super) async fn flush(
        &mut self,
        delta_tx: &StreamDeltaTx,
        out_thinking: &mut String,
        out_text: &mut String,
        emitted_text: &mut bool,
    ) {
        let think_tail = self.thinking.finish();
        if !think_tail.is_empty() {
            append_capped_buf(out_thinking, &think_tail, MAX_SSE_BUFFER_BYTES);
            delta_tx.send(StreamDelta::Thinking(think_tail)).await;
        }
        let text_tail = self.text.finish();
        if !text_tail.is_empty() {
            if !text_tail.trim().is_empty() {
                *emitted_text = true;
            }
            append_capped_buf(out_text, &text_tail, MAX_SSE_BUFFER_BYTES);
            delta_tx.send(StreamDelta::Token(text_tail)).await;
        }
    }
}

/// UTF-8-safe, strictly bounded SSE `data:` frame reader shared by Anthropic and Gemini streams.
#[derive(Default)]
pub(super) struct SseLineReader {
    raw_buf: Vec<u8>,
    data_lines: Vec<String>,
    data_bytes: usize,
    total_stream_bytes: usize,
}

impl SseLineReader {
    pub(super) fn push_chunk(&mut self, bytes: &[u8]) -> Result<Vec<String>, AiError> {
        self.total_stream_bytes = self.total_stream_bytes.saturating_add(bytes.len());
        if self.total_stream_bytes > MAX_SSE_STREAM_BYTES {
            return Err(AiError::Provider(format!(
                "Streaming response exceeded maximum total size ({MAX_SSE_STREAM_BYTES} bytes)."
            )));
        }
        let mut out = Vec::new();
        let mut rest = bytes;
        while let Some(pos) = rest.iter().position(|&b| b == b'\n') {
            let segment = &rest[..pos];
            if self.raw_buf.len().saturating_add(segment.len()) > MAX_SSE_BUFFER_BYTES {
                return Err(AiError::Provider(format!(
                    "Streaming response line buffer exceeded maximum limit ({MAX_SSE_BUFFER_BYTES} bytes)."
                )));
            }
            self.raw_buf.extend_from_slice(segment);
            let line = String::from_utf8_lossy(&self.raw_buf).into_owned();
            self.raw_buf.clear();
            rest = &rest[pos + 1..];
            self.ingest_line(&line, &mut out)?;
        }
        if self.raw_buf.len().saturating_add(rest.len()) > MAX_SSE_BUFFER_BYTES {
            return Err(AiError::Provider(format!(
                "Streaming response line buffer exceeded maximum limit ({MAX_SSE_BUFFER_BYTES} bytes)."
            )));
        }
        self.raw_buf.extend_from_slice(rest);
        Ok(out)
    }

    pub(super) fn finish(&mut self) -> Result<Vec<String>, AiError> {
        let mut out = Vec::new();
        if !self.raw_buf.is_empty() {
            let trailing = String::from_utf8_lossy(&std::mem::take(&mut self.raw_buf)).into_owned();
            if !trailing.trim().is_empty() {
                self.ingest_line(&trailing, &mut out)?;
            }
        }
        if !self.data_lines.is_empty() {
            self.data_bytes = 0;
            out.push(std::mem::take(&mut self.data_lines).join("\n"));
        }
        Ok(out)
    }

    fn ingest_line(&mut self, raw_line: &str, out: &mut Vec<String>) -> Result<(), AiError> {
        let trimmed = raw_line.trim_end_matches('\r');
        if trimmed.trim().is_empty() {
            if !self.data_lines.is_empty() {
                self.data_bytes = 0;
                out.push(std::mem::take(&mut self.data_lines).join("\n"));
            }
            return Ok(());
        }
        if trimmed.trim_start().starts_with(':') {
            return Ok(());
        }
        if let Some(rest_data) = trimmed.trim_start().strip_prefix("data:") {
            let part = rest_data.strip_prefix(' ').unwrap_or(rest_data).trim_end();
            if self.data_lines.is_empty() && serde_json::from_str::<Value>(part).is_ok() {
                out.push(part.to_string());
            } else {
                let next_bytes = self.data_bytes.saturating_add(part.len());
                if next_bytes > MAX_SSE_BUFFER_BYTES {
                    return Err(AiError::Provider(format!(
                        "Streaming SSE data frame exceeded maximum limit ({MAX_SSE_BUFFER_BYTES} bytes)."
                    )));
                }
                self.data_bytes = next_bytes;
                self.data_lines.push(part.to_string());
            }
        }
        Ok(())
    }
}

/// Execute a validated, pre-redacted native tool call with `biased` cancellation,
/// update `ToolLoopGuard`, emit redacted `ToolTrace`/`MatchedFinding`/`SigmaCard` deltas,
/// and return `(redacted_result_json, is_error)`.
pub(super) async fn run_tool_and_emit(
    exec: &NativeToolExecutor,
    norm_name: &str,
    safe_name: &str,
    clean_args: Value,
    loop_guard: &mut ToolLoopGuard,
    delta_tx: &StreamDeltaTx,
    cancel: Option<&CancellationToken>,
) -> Result<(Value, bool), AiError> {
    check_cancelled(cancel)?;
    delta_tx
        .send(StreamDelta::Thinking(format!(
            "Executing tool `{safe_name}`...\n"
        )))
        .await;
    let t0 = Instant::now();
    let out = run_cancellable(cancel, exec(norm_name.to_string(), clean_args)).await?;
    let is_error =
        out.status.eq_ignore_ascii_case("error") || out.status.eq_ignore_ascii_case("blocked");
    loop_guard.record_outcome(norm_name, &out.status);
    delta_tx
        .send(StreamDelta::ToolTrace(ToolTrace {
            tool_name: safe_name.to_string(),
            summary: redact_secrets(&out.summary),
            status: out.status,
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
    Ok((redact_json_value(&out.result_json), is_error))
}

#[inline]
pub(super) fn check_max_bytes(len: usize, max: usize, label: &str) -> Result<(), AiError> {
    if len > max {
        Err(AiError::Provider(format!(
            "{label} exceeded maximum limit ({max} bytes)."
        )))
    } else {
        Ok(())
    }
}

pub(super) fn allowed_tool_names(active_tools: &[Value]) -> HashSet<String> {
    active_tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

pub(super) async fn emit_guard_rejection(
    delta_tx: &StreamDeltaTx,
    tool_name: &str,
    status: &str,
    clean_reason: &str,
) {
    delta_tx
        .send(StreamDelta::GuardRejection(ToolTrace {
            tool_name: tool_name.to_string(),
            summary: clean_reason.to_string(),
            status: status.to_string(),
            duration_ms: 0,
        }))
        .await;
}

pub(super) enum ToolDispatchResult {
    Executed {
        result_json: Value,
        is_error: bool,
    },
    Rejected {
        reason: String,
        instruction: &'static str,
    },
}

/// Fail-closed validation, `redact_json_value` scrubbing, `ToolLoopGuard` check, and
/// cancellable execution for a single native tool call (shared by Anthropic and Gemini).
#[allow(clippy::too_many_arguments)]
pub(super) async fn evaluate_and_run_tool(
    raw_name: &str,
    parsed_args: Result<Value, String>,
    allowed_names: &HashSet<String>,
    breaker_tripped: &mut bool,
    exec: &NativeToolExecutor,
    loop_guard: &mut ToolLoopGuard,
    delta_tx: &StreamDeltaTx,
    cancel: Option<&CancellationToken>,
) -> Result<ToolDispatchResult, AiError> {
    let safe_name = redact_secrets(raw_name);
    let display = if safe_name.trim().is_empty() {
        "unknown"
    } else {
        safe_name.as_str()
    };
    if *breaker_tripped {
        let reason = "Circuit breaker already tripped for this turn; remaining tool calls halted.";
        emit_guard_rejection(delta_tx, display, "blocked", reason).await;
        return Ok(ToolDispatchResult::Rejected {
            reason: reason.into(),
            instruction: "Stop invoking tools and summarize your findings with existing evidence.",
        });
    }
    if raw_name.trim().is_empty() {
        loop_guard.record_outcome("__empty_tool_name__", "error");
        *breaker_tripped |= loop_guard
            .check_before_call("__empty_tool_name__", &serde_json::json!({}))
            .is_err();
        let reason = "Model emitted a tool call with an empty tool name.";
        emit_guard_rejection(delta_tx, "unknown", "error", reason).await;
        return Ok(ToolDispatchResult::Rejected {
            reason: reason.into(),
            instruction: "Call a valid declared tool or summarize with existing evidence.",
        });
    }
    let norm_name = raw_name.trim().to_ascii_lowercase();
    if !allowed_names.contains(&norm_name) {
        loop_guard.record_outcome(&norm_name, "blocked");
        *breaker_tripped |= loop_guard
            .check_before_call(&norm_name, &serde_json::json!({ "_undeclared": true }))
            .is_err();
        let reason = format!("Tool `{display}` is not in the active declared tool set.");
        emit_guard_rejection(delta_tx, display, "blocked", &reason).await;
        return Ok(ToolDispatchResult::Rejected {
            reason,
            instruction: "Use ONLY declared read-only tools or summarize with existing evidence.",
        });
    }
    let clean_args = match parsed_args.map(|v| redact_json_value(&v)) {
        Ok(v) if v.is_object() => v,
        Ok(_) => {
            loop_guard.record_outcome(&norm_name, "error");
            *breaker_tripped |= loop_guard
                .check_before_call(&norm_name, &serde_json::json!({ "_invalid_args": true }))
                .is_err();
            let reason = format!("Tool `{display}` arguments must be a JSON object.");
            emit_guard_rejection(delta_tx, display, "error", &reason).await;
            return Ok(ToolDispatchResult::Rejected {
                reason,
                instruction:
                    "Provide valid JSON object arguments or summarize with existing evidence.",
            });
        }
        Err(err_msg) => {
            loop_guard.record_outcome(&norm_name, "error");
            *breaker_tripped |= loop_guard
                .check_before_call(&norm_name, &serde_json::json!({ "_invalid_args": true }))
                .is_err();
            let reason = redact_secrets(&err_msg);
            emit_guard_rejection(delta_tx, display, "error", &reason).await;
            return Ok(ToolDispatchResult::Rejected {
                reason,
                instruction:
                    "Provide valid JSON object arguments or summarize with existing evidence.",
            });
        }
    };
    if let Err(reason) = loop_guard.check_before_call(&norm_name, &clean_args) {
        *breaker_tripped = true;
        let clean_reason = redact_secrets(&reason);
        delta_tx
            .send(StreamDelta::Thinking(format!("{clean_reason}\n")))
            .await;
        emit_guard_rejection(delta_tx, display, "blocked", &clean_reason).await;
        return Ok(ToolDispatchResult::Rejected {
            reason: clean_reason,
            instruction:
                "Stop invoking this tool and summarize your findings with existing evidence.",
        });
    }
    let (result_json, is_error) = run_tool_and_emit(
        exec, &norm_name, display, clean_args, loop_guard, delta_tx, cancel,
    )
    .await?;
    Ok(ToolDispatchResult::Executed {
        result_json,
        is_error,
    })
}

/// Build strictly alternating `(role, content)` message pairs for Anthropic (`"user"`/`"assistant"`)
/// and Gemini (`"user"`/`"model"`), omitting thinking blocks and merging consecutive same-role entries.
pub(super) fn build_alternating_messages(
    history: &[LlmHistoryMessage],
    user_prompt: &str,
    assistant_role: &str,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for h in history {
        let clean = super::sanitize_compacted_ledger_preserving_outer_tags(&h.content);
        if clean.trim().is_empty() {
            continue;
        }
        let role = match h.normalized_role() {
            "assistant" => assistant_role.to_string(),
            _ => "user".to_string(),
        };
        if out.is_empty() && role != "user" {
            continue;
        }
        if let Some((last_role, last_content)) = out.last_mut() {
            if last_role == &role {
                last_content.push_str("\n\n---\n\n");
                last_content.push_str(&clean);
                continue;
            }
        }
        out.push((role, clean));
    }

    let clean_user = redact_secrets(user_prompt);
    if let Some((last_role, last_content)) = out.last_mut() {
        if last_role == "user" {
            if !clean_user.trim().is_empty() {
                last_content.push_str("\n\n---\n\n");
                last_content.push_str(&clean_user);
            }
            return out;
        }
    }
    out.push(("user".to_string(), clean_user));
    out
}
