use super::openai::parse_tool_call_arguments;
use super::openai_sse::redact_json_value;
use super::routing::{
    clamp_max_tokens, compact_tool_result_for_llm, estimate_turn_tokens, supports_native_tools,
};
use super::streams::{
    allowed_tool_names, append_capped_buf, build_alternating_messages, check_cancelled,
    check_max_bytes, evaluate_and_run_tool, maybe_compact_messages, read_error_body_cancellable,
    run_cancellable, SseLineReader, StreamExecutionOptions, ToolDispatchResult, TurnRedactor,
    MAX_TOOL_RESULT_CHARS,
};
use super::{
    LlmStreamRequest, NativeToolExecutor, StreamDeltaTx, ToolLoopGuard, ToolLoopPolicy,
    MAX_SSE_BUFFER_BYTES,
};
use crate::provider_helpers::extract_provider_error;
use crate::tool_exec::convert_declarations_to_openai_tools;
use crate::AiError;
use futures::StreamExt;
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::AiTaskRoutingConfig;
use std::collections::BTreeMap;

const DEFAULT_ANTHROPIC_BASE_URL: &str = "https://api.anthropic.com/v1";
const DEFAULT_ANTHROPIC_MODEL: &str = "claude-sonnet-4-20250514";
const MAX_TOOL_CALLS_PER_TURN: usize = 32;
const MAX_TOOL_ARGS_BYTES: usize = 128 * 1024;
const MAX_TOOL_ID_BYTES: usize = 256;
const MAX_TOOL_NAME_BYTES: usize = 128;
const MAX_SIGNATURE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
enum AnthropicBlock {
    Text(String),
    Thinking {
        thinking: String,
        signature: String,
    },
    ToolUse {
        id: String,
        name: String,
        input_json: String,
    },
}

#[derive(Default)]
struct AnthropicTurnState {
    blocks: BTreeMap<usize, AnthropicBlock>,
    tool_use_count: usize,
    redactor: TurnRedactor,
    turn_thinking: String,
    turn_text: String,
    emitted_text: bool,
    stopped: bool,
}

/// Convert canonical SOCLens tool declarations into sorted Anthropic Messages `tools`
/// definitions (`{"name", "description", "input_schema"}`) with lowercase JSON Schema types.
pub fn convert_declarations_to_anthropic_tools(decls: &[Value]) -> Vec<Value> {
    let mut out: Vec<Value> = convert_declarations_to_openai_tools(decls)
        .into_iter()
        .filter_map(|item| {
            let f = item.get("function")?;
            let name = f.get("name")?.as_str()?.trim();
            (!name.is_empty()).then(|| {
                json!({
                    "name": name,
                    "description": f.get("description").and_then(Value::as_str).unwrap_or(""),
                    "input_schema": f
                        .get("parameters")
                        .cloned()
                        .unwrap_or_else(|| json!({ "type": "object", "properties": {} })),
                })
            })
        })
        .collect();
    out.sort_by(|a, b| {
        a.get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .cmp(b.get("name").and_then(Value::as_str).unwrap_or(""))
    });
    out
}

async fn handle_block_start(
    index: usize,
    cb: &Value,
    delta_tx: &StreamDeltaTx,
    state: &mut AnthropicTurnState,
) -> Result<(), AiError> {
    match cb.get("type").and_then(Value::as_str).unwrap_or("") {
        "thinking" => {
            let mut thinking = String::new();
            if let Some(t) = cb.get("thinking").and_then(Value::as_str) {
                append_capped_buf(&mut thinking, t, MAX_SSE_BUFFER_BYTES);
                if !t.is_empty() {
                    state
                        .redactor
                        .push_thinking(t, delta_tx, &mut state.turn_thinking)
                        .await;
                }
            }
            let mut signature = String::new();
            if let Some(s) = cb.get("signature").and_then(Value::as_str) {
                append_capped_buf(&mut signature, s, MAX_SIGNATURE_BYTES);
            }
            state.blocks.insert(
                index,
                AnthropicBlock::Thinking {
                    thinking,
                    signature,
                },
            );
        }
        "text" => {
            let mut text = String::new();
            if let Some(t) = cb.get("text").and_then(Value::as_str) {
                append_capped_buf(&mut text, t, MAX_SSE_BUFFER_BYTES);
                if !t.is_empty() {
                    state
                        .redactor
                        .push_text(t, delta_tx, &mut state.turn_text, &mut state.emitted_text)
                        .await;
                }
            }
            state.blocks.insert(index, AnthropicBlock::Text(text));
        }
        "tool_use" => {
            if state.tool_use_count >= MAX_TOOL_CALLS_PER_TURN {
                return Err(AiError::Provider(format!(
                    "Anthropic stream exceeded maximum tool calls per turn ({MAX_TOOL_CALLS_PER_TURN})."
                )));
            }
            let id = cb.get("id").and_then(Value::as_str).unwrap_or("").trim();
            let name = cb.get("name").and_then(Value::as_str).unwrap_or("").trim();
            check_max_bytes(id.len(), MAX_TOOL_ID_BYTES, "Tool call id")?;
            check_max_bytes(name.len(), MAX_TOOL_NAME_BYTES, "Tool call name")?;
            let input_json = match cb.get("input") {
                Some(Value::Object(map)) if !map.is_empty() => {
                    let s = Value::Object(map.clone()).to_string();
                    check_max_bytes(s.len(), MAX_TOOL_ARGS_BYTES, "Tool call arguments")?;
                    s
                }
                _ => String::new(),
            };
            state.tool_use_count += 1;
            state.blocks.insert(
                index,
                AnthropicBlock::ToolUse {
                    id: id.to_string(),
                    name: name.to_string(),
                    input_json,
                },
            );
        }
        _ => {}
    }
    Ok(())
}

async fn process_anthropic_payload(
    payload: &str,
    delta_tx: &StreamDeltaTx,
    state: &mut AnthropicTurnState,
) -> Result<(), AiError> {
    let trimmed = payload.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return Ok(());
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return Ok(());
    };
    let index = val
        .get("index")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);
    match val.get("type").and_then(Value::as_str).unwrap_or("") {
        "error" => {
            let msg = val
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("Anthropic stream error");
            return Err(AiError::Provider(redact_secrets(msg)));
        }
        "message_stop" => state.stopped = true,
        "content_block_start" => {
            if let Some(cb) = val.get("content_block") {
                handle_block_start(index, cb, delta_tx, state).await?;
            }
        }
        "content_block_delta" => {
            if let Some(t) = val
                .pointer("/delta/thinking")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                state
                    .redactor
                    .push_thinking(t, delta_tx, &mut state.turn_thinking)
                    .await;
                if let Some(AnthropicBlock::Thinking { thinking, .. }) =
                    state.blocks.get_mut(&index)
                {
                    append_capped_buf(thinking, t, MAX_SSE_BUFFER_BYTES);
                }
            }
            if let Some(sig) = val.pointer("/delta/signature").and_then(Value::as_str) {
                if let Some(AnthropicBlock::Thinking { signature, .. }) =
                    state.blocks.get_mut(&index)
                {
                    append_capped_buf(signature, sig, MAX_SIGNATURE_BYTES);
                }
            }
            if let Some(tok) = val
                .pointer("/delta/text")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                state
                    .redactor
                    .push_text(tok, delta_tx, &mut state.turn_text, &mut state.emitted_text)
                    .await;
                if let Some(AnthropicBlock::Text(buf)) = state.blocks.get_mut(&index) {
                    append_capped_buf(buf, tok, MAX_SSE_BUFFER_BYTES);
                }
            }
            if let Some(partial) = val.pointer("/delta/partial_json").and_then(Value::as_str) {
                if let Some(AnthropicBlock::ToolUse { input_json, .. }) =
                    state.blocks.get_mut(&index)
                {
                    check_max_bytes(
                        input_json.len().saturating_add(partial.len()),
                        MAX_TOOL_ARGS_BYTES,
                        "Tool call arguments",
                    )?;
                    input_json.push_str(partial);
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn build_replay_and_tool_uses(
    blocks: BTreeMap<usize, AnthropicBlock>,
    turn_idx: usize,
) -> (Vec<Value>, Vec<(String, String, String)>) {
    let mut replay = Vec::new();
    let mut tool_uses = Vec::new();
    for (idx, block) in blocks {
        match block {
            AnthropicBlock::Thinking {
                thinking,
                signature,
            } => {
                let mut obj = json!({ "type": "thinking", "thinking": redact_secrets(&thinking) });
                if !signature.is_empty() {
                    if let Some(map) = obj.as_object_mut() {
                        map.insert(
                            "signature".into(),
                            Value::String(redact_secrets(&signature)),
                        );
                    }
                }
                replay.push(obj);
            }
            AnthropicBlock::Text(t) if !t.trim().is_empty() => {
                replay.push(json!({ "type": "text", "text": redact_secrets(&t) }));
            }
            AnthropicBlock::ToolUse {
                id,
                name,
                input_json,
            } => {
                let eff_id = if id.is_empty() {
                    format!("toolu_{turn_idx}_{idx}")
                } else {
                    id
                };
                let clean_id = redact_secrets(&eff_id);
                let replay_input = serde_json::from_str::<Value>(&input_json)
                    .ok()
                    .filter(Value::is_object)
                    .map(|v| redact_json_value(&v))
                    .unwrap_or_else(|| json!({}));
                replay.push(json!({
                    "type": "tool_use",
                    "id": clean_id,
                    "name": redact_secrets(&name),
                    "input": replay_input,
                }));
                tool_uses.push((clean_id, name, input_json));
            }
            AnthropicBlock::Text(_) => {}
        }
    }
    (replay, tool_uses)
}

async fn decode_anthropic_stream(
    resp: reqwest::Response,
    delta_tx: &StreamDeltaTx,
    cancel: Option<&tokio_util::sync::CancellationToken>,
) -> Result<AnthropicTurnState, AiError> {
    let mut stream = resp.bytes_stream();
    let mut reader = SseLineReader::default();
    let mut turn = AnthropicTurnState::default();
    while let Some(chunk) = run_cancellable(cancel, stream.next()).await? {
        let bytes = chunk.map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
        for payload in reader.push_chunk(&bytes)? {
            process_anthropic_payload(&payload, delta_tx, &mut turn).await?;
            if turn.stopped {
                break;
            }
        }
        if turn.stopped {
            break;
        }
    }
    if !turn.stopped {
        for payload in reader.finish()? {
            process_anthropic_payload(&payload, delta_tx, &mut turn).await?;
        }
    }
    turn.redactor
        .flush(
            delta_tx,
            &mut turn.turn_thinking,
            &mut turn.turn_text,
            &mut turn.emitted_text,
        )
        .await;
    Ok(turn)
}

/// Stream an Anthropic Messages API completion with multi-turn native `tool_use`/`tool_result`
/// loop, `thinking_delta`/`signature_delta`/`input_json_delta` support, split-secret redaction,
/// `ToolLoopGuard`, full-history token accounting, optional 70% compaction, and cancellation.
pub(super) async fn stream_anthropic_with_options(
    client: &reqwest::Client,
    req: &LlmStreamRequest,
    routing: &AiTaskRoutingConfig,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
    options: &StreamExecutionOptions,
) -> Result<(), AiError> {
    let cancel = options.cancel_token.as_ref();
    let base = Some(req.base_url.trim_end_matches('/'))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_ANTHROPIC_BASE_URL);
    super::validate_provider_gateway_base_url(base)?;
    let api_key = req.api_key.trim();
    if api_key.is_empty() {
        return Err(AiError::Provider(
            "No external LLM API key configured".into(),
        ));
    }
    let model = Some(req.model.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_ANTHROPIC_MODEL);

    let sys_prompt = redact_secrets(&req.system_prompt);
    let mut messages: Vec<Value> =
        build_alternating_messages(&req.history, &req.user_prompt, "assistant")
            .into_iter()
            .map(|(role, content)| json!({ "role": role, "content": content }))
            .collect();
    let mut active_tools = if tool_executor.is_some()
        && !req.tools.is_empty()
        && supports_native_tools(model, routing)
    {
        convert_declarations_to_anthropic_tools(&req.tools)
    } else {
        Vec::new()
    };
    let mut loop_guard = ToolLoopGuard::new(loop_policy);
    let max_turns = loop_guard.max_tool_steps();
    let mut emitted_any_text = false;

    for turn_idx in 0..=max_turns {
        check_cancelled(cancel)?;
        let turn_tools: &[Value] = if turn_idx < max_turns {
            &active_tools
        } else {
            &[]
        };
        let est_before = estimate_turn_tokens(&sys_prompt, &messages, turn_tools);
        messages = maybe_compact_messages(messages, model, routing, est_before, options).await?;
        let est_after = estimate_turn_tokens(&sys_prompt, &messages, turn_tools);
        let max_tokens = clamp_max_tokens(model, routing, 0, est_after);

        let mut body = json!({
            "model": model,
            "max_tokens": max_tokens,
            "stream": true,
            "system": sys_prompt,
            "messages": messages,
        });
        if !turn_tools.is_empty() {
            if let Some(obj) = body.as_object_mut() {
                obj.insert("tools".into(), Value::Array(turn_tools.to_vec()));
            }
        }

        let resp = run_cancellable(
            cancel,
            client
                .post(format!("{base}/messages"))
                .header("x-api-key", api_key)
                .header("anthropic-version", "2023-06-01")
                .json(&body)
                .send(),
        )
        .await?
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = read_error_body_cancellable(resp, 64 * 1024, cancel).await?;
            return Err(AiError::Provider(extract_provider_error(status, &text)));
        }

        let turn = decode_anthropic_stream(resp, &delta_tx, cancel).await?;
        emitted_any_text |= turn.emitted_text;

        let (replay_blocks, tool_uses) = build_replay_and_tool_uses(turn.blocks, turn_idx);
        let Some(exec) = &tool_executor else {
            break;
        };
        if tool_uses.is_empty() || turn_tools.is_empty() || turn_idx >= max_turns {
            break;
        }

        let allowed = allowed_tool_names(&active_tools);
        messages.push(json!({ "role": "assistant", "content": replay_blocks }));
        let mut tool_results = Vec::with_capacity(tool_uses.len());
        let mut breaker_tripped = false;
        for (clean_id, raw_name, raw_input) in tool_uses {
            let parsed = parse_tool_call_arguments(&redact_secrets(&raw_name), &raw_input);
            match evaluate_and_run_tool(
                &raw_name,
                parsed,
                &allowed,
                &mut breaker_tripped,
                exec,
                &mut loop_guard,
                &delta_tx,
                cancel,
            )
            .await?
            {
                ToolDispatchResult::Rejected { reason, .. } => tool_results.push(json!({
                    "type": "tool_result",
                    "tool_use_id": clean_id,
                    "content": reason,
                    "is_error": true,
                })),
                ToolDispatchResult::Executed {
                    result_json,
                    is_error,
                } => {
                    let content = compact_tool_result_for_llm(
                        &redact_secrets(&raw_name),
                        &result_json.to_string(),
                        MAX_TOOL_RESULT_CHARS,
                    );
                    let mut block = json!({
                        "type": "tool_result",
                        "tool_use_id": clean_id,
                        "content": content,
                    });
                    if is_error {
                        if let Some(map) = block.as_object_mut() {
                            map.insert("is_error".into(), Value::Bool(true));
                        }
                    }
                    tool_results.push(block);
                }
            }
        }
        if breaker_tripped {
            active_tools.clear();
        }
        messages.push(json!({ "role": "user", "content": tool_results }));
    }

    if !emitted_any_text {
        return Err(AiError::Provider(
            "Anthropic returned an empty response.".into(),
        ));
    }
    Ok(())
}
