use super::openai_sse::{redact_json_value, MAX_SSE_STREAM_BYTES};
use super::routing::{
    compact_tool_result_for_llm, is_reasoning_model, lookup_discovered_model_context_len,
    record_discovered_model_context_len, supports_native_tools,
};
use super::streams::read_bounded_body;
use super::thinking_sanitizer::{SanitizedSegment, ThinkingSanitizer};
use super::{
    LlmStreamRequest, NativeToolExecutor, StreamDelta, StreamDeltaTx, ToolLoopGuard,
    ToolLoopPolicy, MAX_SSE_BUFFER_BYTES,
};
use crate::provider_helpers::extract_provider_error;
use crate::tool_exec::convert_declarations_to_openai_tools;
use crate::AiError;
use futures::StreamExt;
use serde_json::Value;
use soclens_connectors::http_client::{read_bounded_json, validate_ollama_base_url};
use soclens_core::redaction::redact_secrets;
use soclens_core::{AiTaskRoutingConfig, ToolTrace};
use std::collections::HashSet;
use std::time::Instant;

const DEFAULT_OLLAMA_MODEL: &str = "llama3.1";
const DEFAULT_OLLAMA_NUM_CTX: usize = 32_768;
const MAX_OLLAMA_SHOW_BYTES: usize = 512 * 1024;
const MAX_OLLAMA_TOOL_CALLS_PER_TURN: usize = 32;

#[derive(Debug, Clone)]
struct OllamaToolCall {
    name: String,
    args: Value,
}

#[derive(Default)]
struct OllamaTurnAccumulator {
    turn_thinking: String,
    turn_text: String,
    emitted_text: bool,
    tool_calls: Vec<OllamaToolCall>,
    sanitizer: ThinkingSanitizer,
}

/// Probe `POST {base}/api/show` for `*.context_length` and cache in `routing`.
async fn discover_ollama_num_ctx(
    client: &reqwest::Client,
    base: &str,
    model: &str,
    api_key: &str,
    routing: &AiTaskRoutingConfig,
) -> usize {
    let trimmed = model.trim();
    if let Some(&explicit) = routing.model_context_limits.get(trimmed) {
        return explicit.clamp(4_096, 262_144);
    }
    let low = trimmed.to_ascii_lowercase();
    for (k, &v) in &routing.model_context_limits {
        if k.trim().eq_ignore_ascii_case(&low) {
            return v.clamp(4_096, 262_144);
        }
    }
    if let Some(cached) = lookup_discovered_model_context_len(trimmed) {
        return cached;
    }

    let url = format!("{base}/api/show");
    let mut show_req = client
        .post(&url)
        .json(&serde_json::json!({ "model": trimmed }));
    if !api_key.trim().is_empty() {
        show_req = show_req.bearer_auth(api_key.trim());
    }
    if let Ok(resp) = show_req.send().await {
        if resp.status().is_success() {
            if let Ok(json) = read_bounded_json(resp, MAX_OLLAMA_SHOW_BYTES).await {
                if let Some(ctx_len) = extract_context_length_from_show(&json) {
                    record_discovered_model_context_len(trimmed, ctx_len);
                    return ctx_len.clamp(4_096, 262_144);
                }
            }
        }
    }

    if (low.contains("gemma-4") || low.contains("gemma4"))
        && !low.contains("e2b")
        && !low.contains("e4b")
    {
        return 262_144;
    }
    if low.contains("inkling") {
        return 262_144;
    }
    DEFAULT_OLLAMA_NUM_CTX
}

fn extract_context_length_from_show(json: &Value) -> Option<usize> {
    let model_info = json.get("model_info")?.as_object()?;
    for (k, v) in model_info {
        if k.ends_with(".context_length") || k == "context_length" {
            if let Some(n) = v.as_u64().and_then(|n| usize::try_from(n).ok()) {
                if n > 0 {
                    return Some(n);
                }
            }
        }
    }
    None
}

fn sort_tools_alphabetically(tools: &[Value]) -> Vec<Value> {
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

fn build_ollama_initial_messages(req: &LlmStreamRequest) -> Vec<Value> {
    let mut messages = vec![serde_json::json!({
        "role": "system",
        "content": redact_secrets(&req.system_prompt)
    })];
    for h in &req.history {
        let clean = super::sanitize_compacted_ledger_preserving_outer_tags(&h.content);
        if !clean.trim().is_empty() {
            messages.push(serde_json::json!({
                "role": h.normalized_role(),
                "content": clean,
            }));
        }
    }
    messages.push(serde_json::json!({
        "role": "user",
        "content": redact_secrets(&req.user_prompt)
    }));
    messages
}

async fn process_ollama_ndjson_line(
    line: &str,
    delta_tx: &StreamDeltaTx,
    acc: &mut OllamaTurnAccumulator,
) -> Result<(), AiError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let Ok(json) = serde_json::from_str::<Value>(trimmed) else {
        return Ok(());
    };
    if let Some(err_msg) = json
        .get("error")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Err(AiError::Provider(redact_secrets(err_msg)));
    }
    if let Some(thinking) = json
        .pointer("/message/thinking")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        acc.turn_thinking.push_str(thinking);
        delta_tx
            .send(StreamDelta::Thinking(thinking.to_string()))
            .await;
    }
    if let Some(tok) = json
        .pointer("/message/content")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        for seg in acc.sanitizer.push_chunk(tok) {
            emit_sanitized_segment(seg, delta_tx, acc).await;
        }
    }
    if let Some(arr) = json
        .pointer("/message/tool_calls")
        .and_then(|v| v.as_array())
    {
        for tc in arr {
            if acc.tool_calls.len() >= MAX_OLLAMA_TOOL_CALLS_PER_TURN {
                break;
            }
            if let Some(name) = tc
                .pointer("/function/name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let args = match tc.pointer("/function/arguments") {
                    Some(Value::Object(map)) => Value::Object(map.clone()),
                    Some(Value::String(s)) if !s.trim().is_empty() => {
                        serde_json::from_str::<Value>(s).unwrap_or_else(|_| serde_json::json!({}))
                    }
                    _ => serde_json::json!({}),
                };
                acc.tool_calls.push(OllamaToolCall {
                    name: name.to_string(),
                    args,
                });
            }
        }
    }
    Ok(())
}

async fn emit_sanitized_segment(
    seg: SanitizedSegment,
    delta_tx: &StreamDeltaTx,
    acc: &mut OllamaTurnAccumulator,
) {
    match seg {
        SanitizedSegment::Thinking(t) => {
            if !t.is_empty() {
                acc.turn_thinking.push_str(&t);
                delta_tx.send(StreamDelta::Thinking(t)).await;
            }
        }
        SanitizedSegment::Content(c) => {
            if !c.is_empty() {
                if !c.trim().is_empty() {
                    acc.emitted_text = true;
                }
                acc.turn_text.push_str(&c);
                delta_tx.send(StreamDelta::Token(c)).await;
            }
        }
    }
}

/// Stream a native Ollama `/api/chat` completion with multi-turn history, `/api/show` `num_ctx`
/// discovery, `message.thinking` extraction, and native tool-calling loop via `ToolLoopGuard`.
pub(super) async fn stream_ollama_with_tools(
    client: &reqwest::Client,
    req: &LlmStreamRequest,
    routing: &AiTaskRoutingConfig,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
) -> Result<(), AiError> {
    let base = if req.base_url.trim().is_empty() {
        "http://127.0.0.1:11434"
    } else {
        req.base_url.trim_end_matches('/')
    };
    validate_ollama_base_url(base)
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    let model = if req.model.trim().is_empty() {
        DEFAULT_OLLAMA_MODEL
    } else {
        req.model.trim()
    };

    let num_ctx = discover_ollama_num_ctx(client, base, model, &req.api_key, routing).await;
    let mut messages = build_ollama_initial_messages(req);

    let has_configured_tools =
        tool_executor.is_some() && !req.tools.is_empty() && supports_native_tools(model, routing);
    let mut active_tools = if has_configured_tools {
        sort_tools_alphabetically(&convert_declarations_to_openai_tools(&req.tools))
    } else {
        Vec::new()
    };
    let mut send_think = is_reasoning_model(model);
    let max_turns = loop_policy.max_tool_steps.clamp(1, 16);
    let mut loop_guard = ToolLoopGuard::new(loop_policy);
    let mut emitted_any_text = false;
    let mut retried_no_tools = false;
    let mut retried_no_think = false;

    for turn_idx in 0..=max_turns {
        let turn_tools: &[Value] = if turn_idx < max_turns {
            &active_tools
        } else {
            &[]
        };
        let mut body = serde_json::json!({
            "model": model,
            "stream": true,
            "messages": messages,
            "options": { "num_ctx": num_ctx }
        });
        if let Some(obj) = body.as_object_mut() {
            if !turn_tools.is_empty() {
                obj.insert("tools".into(), Value::Array(turn_tools.to_vec()));
            }
            if send_think {
                obj.insert("think".into(), Value::Bool(true));
            }
        }

        let mut chat_req = client.post(format!("{base}/api/chat")).json(&body);
        if !req.api_key.trim().is_empty() {
            chat_req = chat_req.bearer_auth(req.api_key.trim());
        }
        let resp = chat_req
            .send()
            .await
            .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = read_bounded_body(resp, 64 * 1024).await.unwrap_or_default();
            let low_err = text.to_ascii_lowercase();
            if status.as_u16() == 400 && !emitted_any_text {
                if !retried_no_tools
                    && !active_tools.is_empty()
                    && low_err.contains("does not support tools")
                {
                    retried_no_tools = true;
                    active_tools.clear();
                    delta_tx
                        .send(StreamDelta::Thinking(
                            "Ollama model does not support native tools; retrying in plain-text mode...\n"
                                .into(),
                        ))
                        .await;
                    continue;
                }
                if !retried_no_think && send_think && low_err.contains("does not support thinking")
                {
                    retried_no_think = true;
                    send_think = false;
                    continue;
                }
            }
            return Err(AiError::Provider(extract_provider_error(status, &text)));
        }

        let mut acc = OllamaTurnAccumulator::default();
        let mut stream = resp.bytes_stream();
        let mut raw_buf: Vec<u8> = Vec::new();
        let mut total_stream_bytes: usize = 0;

        while let Some(chunk) = stream.next().await {
            let bytes = chunk.map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
            total_stream_bytes = total_stream_bytes.saturating_add(bytes.len());
            if total_stream_bytes > MAX_SSE_STREAM_BYTES {
                return Err(AiError::Provider(format!(
                    "Streaming response exceeded maximum total size ({MAX_SSE_STREAM_BYTES} bytes)."
                )));
            }
            let mut rest = &bytes[..];
            while let Some(pos) = rest.iter().position(|&b| b == b'\n') {
                let segment = &rest[..pos];
                if raw_buf.len().saturating_add(segment.len()) > MAX_SSE_BUFFER_BYTES {
                    return Err(AiError::Provider(format!(
                        "Streaming response line buffer exceeded maximum limit ({MAX_SSE_BUFFER_BYTES} bytes)."
                    )));
                }
                raw_buf.extend_from_slice(segment);
                let line = String::from_utf8_lossy(&raw_buf).into_owned();
                raw_buf.clear();
                rest = &rest[pos + 1..];
                process_ollama_ndjson_line(&line, &delta_tx, &mut acc).await?;
            }
            if raw_buf.len().saturating_add(rest.len()) > MAX_SSE_BUFFER_BYTES {
                return Err(AiError::Provider(format!(
                    "Streaming response line buffer exceeded maximum limit ({MAX_SSE_BUFFER_BYTES} bytes)."
                )));
            }
            raw_buf.extend_from_slice(rest);
        }
        if !raw_buf.is_empty() {
            let trailing = String::from_utf8_lossy(&raw_buf);
            process_ollama_ndjson_line(&trailing, &delta_tx, &mut acc).await?;
        }
        let trailing_segs = acc.sanitizer.finish();
        for seg in trailing_segs {
            emit_sanitized_segment(seg, &delta_tx, &mut acc).await;
        }
        if acc.emitted_text {
            emitted_any_text = true;
        }

        if active_tools.is_empty() || acc.tool_calls.is_empty() || turn_idx >= max_turns {
            break;
        }
        let Some(exec) = &tool_executor else {
            break;
        };

        let allowed_names: HashSet<String> = active_tools
            .iter()
            .filter_map(|t| {
                t.pointer("/function/name")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
            })
            .collect();

        let assistant_tool_calls: Vec<Value> = acc
            .tool_calls
            .iter()
            .map(|tc| {
                serde_json::json!({
                    "function": {
                        "name": redact_secrets(&tc.name),
                        "arguments": redact_json_value(&tc.args),
                    }
                })
            })
            .collect();
        let mut assistant_msg = serde_json::json!({
            "role": "assistant",
            "content": redact_secrets(&acc.turn_text),
            "tool_calls": assistant_tool_calls,
        });
        if !acc.turn_thinking.trim().is_empty() {
            if let Some(obj) = assistant_msg.as_object_mut() {
                obj.insert(
                    "thinking".into(),
                    Value::String(redact_secrets(&acc.turn_thinking)),
                );
            }
        }
        messages.push(assistant_msg);

        let mut breaker_tripped = false;
        for tc in acc.tool_calls {
            let safe_name = redact_secrets(&tc.name);
            let norm_name = tc.name.trim().to_ascii_lowercase();
            if breaker_tripped {
                messages.push(serde_json::json!({
                    "role": "tool",
                    "tool_name": safe_name,
                    "content": "Circuit breaker already tripped; summarize with existing evidence.",
                }));
                continue;
            }
            if !allowed_names.contains(&norm_name) {
                if let Err(reason) = loop_guard.check_before_call(&norm_name, &tc.args) {
                    breaker_tripped = true;
                    let clean_reason = redact_secrets(&reason);
                    delta_tx
                        .send(StreamDelta::Thinking(format!("{clean_reason}\n")))
                        .await;
                }
                loop_guard.record_outcome(&norm_name, "blocked");
                let msg = format!("Tool `{safe_name}` is not in the active declared tool set.");
                delta_tx
                    .send(StreamDelta::GuardRejection(ToolTrace {
                        tool_name: safe_name.clone(),
                        summary: msg.clone(),
                        status: "blocked".into(),
                        duration_ms: 0,
                    }))
                    .await;
                messages.push(serde_json::json!({
                    "role": "tool",
                    "tool_name": safe_name,
                    "content": msg,
                }));
                continue;
            }
            if let Err(reason) = loop_guard.check_before_call(&norm_name, &tc.args) {
                breaker_tripped = true;
                let clean_reason = redact_secrets(&reason);
                delta_tx
                    .send(StreamDelta::Thinking(format!("{clean_reason}\n")))
                    .await;
                delta_tx
                    .send(StreamDelta::GuardRejection(ToolTrace {
                        tool_name: safe_name.clone(),
                        summary: clean_reason.clone(),
                        status: "blocked".into(),
                        duration_ms: 0,
                    }))
                    .await;
                messages.push(serde_json::json!({
                    "role": "tool",
                    "tool_name": safe_name,
                    "content": clean_reason,
                }));
                continue;
            }

            delta_tx
                .send(StreamDelta::Thinking(format!(
                    "Executing tool `{safe_name}`...\n"
                )))
                .await;
            let t0 = Instant::now();
            let out = exec(norm_name.clone(), tc.args).await;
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
                "tool_name": safe_name,
                "content": tool_content,
            }));
        }

        if breaker_tripped {
            active_tools.clear();
        }
    }

    if !emitted_any_text {
        return Err(AiError::Provider(
            "Ollama returned an empty response.".into(),
        ));
    }
    Ok(())
}
