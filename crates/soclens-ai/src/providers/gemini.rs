use super::openai_sse::redact_json_value;
use super::routing::{
    clamp_max_tokens, compact_tool_result_for_llm, estimate_turn_tokens, supports_native_tools,
};
use super::streams::{
    allowed_tool_names, build_alternating_messages, check_cancelled, emit_guard_rejection,
    evaluate_and_run_tool, maybe_compact_messages, read_bounded_body_cancellable,
    read_error_body_cancellable, run_cancellable, SseLineReader, StreamExecutionOptions,
    ToolDispatchResult, TurnRedactor, MAX_TOOL_RESULT_CHARS,
};
use super::{
    LlmStreamRequest, NativeToolExecutor, StreamDelta, StreamDeltaTx, ToolLoopGuard, ToolLoopPolicy,
};
use crate::provider_helpers::{extract_provider_error, parse_gemini_response, GeminiFunctionCall};
use crate::AiError;
use futures::StreamExt;
use serde_json::{json, Value};
use soclens_connectors::http_client::validate_and_encode_path_segment;
use soclens_core::redaction::redact_secrets;
use soclens_core::AiTaskRoutingConfig;
use tokio_util::sync::CancellationToken;

const DEFAULT_GEMINI_BASE_URL: &str = "https://generativelanguage.googleapis.com/v1beta";
const DEFAULT_GEMINI_MODEL: &str = "gemini-2.5-flash";
const MAX_GEMINI_TOOL_CALLS_PER_TURN: usize = 32;
const MAX_GEMINI_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

fn build_gemini_endpoint_parts(base_url: &str, model: &str) -> Result<(String, String), AiError> {
    let base = if base_url.trim().is_empty() {
        DEFAULT_GEMINI_BASE_URL
    } else {
        base_url.trim_end_matches('/')
    };
    super::validate_provider_gateway_base_url(base)?;
    let eff_model = if model.trim().is_empty() {
        DEFAULT_GEMINI_MODEL
    } else {
        model.trim()
    };
    let encoded_model = validate_and_encode_path_segment(eff_model)
        .map_err(|e| AiError::Provider(format!("Invalid Gemini model name: {e}")))?;
    Ok((base.to_string(), encoded_model))
}

/// Build the validated Gemini unary `:generateContent` endpoint URL (kept for backwards compatibility).
pub fn build_gemini_generate_url(base_url: &str, model: &str) -> Result<String, AiError> {
    let (base, encoded_model) = build_gemini_endpoint_parts(base_url, model)?;
    Ok(format!("{base}/models/{encoded_model}:generateContent"))
}

/// Build the validated Gemini SSE `:streamGenerateContent?alt=sse` endpoint URL.
pub fn build_gemini_stream_url(base_url: &str, model: &str) -> Result<String, AiError> {
    let (base, encoded_model) = build_gemini_endpoint_parts(base_url, model)?;
    Ok(format!(
        "{base}/models/{encoded_model}:streamGenerateContent?alt=sse"
    ))
}

#[derive(Default)]
struct GeminiSseTurnState {
    redactor: TurnRedactor,
    turn_thinking: String,
    turn_text: String,
    emitted_text: bool,
    function_calls: Vec<GeminiFunctionCall>,
    raw_fc_parts: Vec<Value>,
    finish_reason: String,
    finish_message: Option<String>,
}

struct DecodedGeminiTurn {
    function_calls: Vec<GeminiFunctionCall>,
    raw_model_content: Option<Value>,
    emitted_text: bool,
    malformed_function_call: bool,
}

fn non_empty_str<'a>(val: &'a Value, ptr: &str) -> Option<&'a str> {
    val.pointer(ptr)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

async fn process_gemini_sse_payload(
    payload: &str,
    delta_tx: &StreamDeltaTx,
    state: &mut GeminiSseTurnState,
) -> Result<(), AiError> {
    let trimmed = payload.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return Ok(());
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return Ok(());
    };
    if let Some(err_msg) = non_empty_str(&val, "/error/message") {
        return Err(AiError::Provider(redact_secrets(err_msg)));
    }
    if let Some(block_reason) = non_empty_str(&val, "/promptFeedback/blockReason") {
        let block_msg = non_empty_str(&val, "/promptFeedback/blockReasonMessage")
            .map(|m| format!(": {m}"))
            .unwrap_or_default();
        return Err(AiError::Provider(redact_secrets(&format!(
            "Gemini blocked prompt ({block_reason}{block_msg})"
        ))));
    }
    let Some(cand) = val.pointer("/candidates/0") else {
        return Ok(());
    };
    if let Some(fr) = non_empty_str(cand, "/finishReason") {
        state.finish_reason = fr.to_string();
    }
    if let Some(fm) = non_empty_str(cand, "/finishMessage") {
        state.finish_message = Some(fm.to_string());
    }
    let Some(parts) = cand.pointer("/content/parts").and_then(Value::as_array) else {
        return Ok(());
    };
    for part in parts {
        if let Some(fc) = part.get("functionCall") {
            if let Some(name) = non_empty_str(fc, "/name") {
                if state.function_calls.len() <= MAX_GEMINI_TOOL_CALLS_PER_TURN {
                    let args = fc.get("args").cloned().unwrap_or_else(|| json!({}));
                    state.function_calls.push(GeminiFunctionCall {
                        name: name.to_string(),
                        args,
                    });
                    state.raw_fc_parts.push(redact_json_value(part));
                }
            }
            continue;
        }
        let is_thought = part
            .get("thought")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(t) = part
            .get("text")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if is_thought {
                state
                    .redactor
                    .push_thinking(t, delta_tx, &mut state.turn_thinking)
                    .await;
            } else {
                state
                    .redactor
                    .push_text(t, delta_tx, &mut state.turn_text, &mut state.emitted_text)
                    .await;
            }
        }
    }
    Ok(())
}

async fn decode_unary_gemini_turn(
    resp: reqwest::Response,
    delta_tx: &StreamDeltaTx,
    cancel: Option<&CancellationToken>,
) -> Result<DecodedGeminiTurn, AiError> {
    let raw_body = read_bounded_body_cancellable(resp, MAX_GEMINI_RESPONSE_BYTES, cancel).await?;
    let val: Value = serde_json::from_str(&raw_body).map_err(|e| {
        AiError::Provider(redact_secrets(&format!("Invalid JSON from Gemini: {e}")))
    })?;
    let parsed = match parse_gemini_response(&val) {
        Ok(p) => p,
        Err(AiError::Provider(msg)) if msg.contains("MALFORMED_FUNCTION_CALL") => {
            return Ok(DecodedGeminiTurn {
                function_calls: Vec::new(),
                raw_model_content: None,
                emitted_text: false,
                malformed_function_call: true,
            });
        }
        Err(e) => return Err(e),
    };
    let (mut redactor, mut think_buf, mut text_buf, mut emitted) =
        (TurnRedactor::default(), String::new(), String::new(), false);
    for t in &parsed.thinking {
        let line = if t.ends_with('\n') {
            t.clone()
        } else {
            format!("{t}\n")
        };
        redactor
            .push_thinking(&line, delta_tx, &mut think_buf)
            .await;
    }
    for tok in &parsed.text {
        redactor
            .push_text(tok, delta_tx, &mut text_buf, &mut emitted)
            .await;
    }
    redactor
        .flush(delta_tx, &mut think_buf, &mut text_buf, &mut emitted)
        .await;
    Ok(DecodedGeminiTurn {
        function_calls: parsed.function_calls,
        raw_model_content: parsed.raw_model_content.map(|v| redact_json_value(&v)),
        emitted_text: emitted,
        malformed_function_call: false,
    })
}

async fn decode_sse_gemini_turn(
    resp: reqwest::Response,
    delta_tx: &StreamDeltaTx,
    cancel: Option<&CancellationToken>,
) -> Result<DecodedGeminiTurn, AiError> {
    let mut stream = resp.bytes_stream();
    let mut reader = SseLineReader::default();
    let mut state = GeminiSseTurnState::default();
    while let Some(chunk) = run_cancellable(cancel, stream.next()).await? {
        let bytes = chunk.map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
        for payload in reader.push_chunk(&bytes)? {
            process_gemini_sse_payload(&payload, delta_tx, &mut state).await?;
        }
    }
    for payload in reader.finish()? {
        process_gemini_sse_payload(&payload, delta_tx, &mut state).await?;
    }
    state
        .redactor
        .flush(
            delta_tx,
            &mut state.turn_thinking,
            &mut state.turn_text,
            &mut state.emitted_text,
        )
        .await;

    if state.finish_reason == "MALFORMED_FUNCTION_CALL" {
        return Ok(DecodedGeminiTurn {
            function_calls: Vec::new(),
            raw_model_content: None,
            emitted_text: state.emitted_text,
            malformed_function_call: true,
        });
    }
    let ok_finish = state.finish_reason.is_empty()
        || state.finish_reason == "STOP"
        || (state.finish_reason == "MAX_TOKENS" && !state.turn_text.is_empty());
    if state.function_calls.is_empty() && !ok_finish {
        let extra = state
            .finish_message
            .as_deref()
            .map(|m| format!(" — {m}"))
            .unwrap_or_default();
        return Err(AiError::Provider(redact_secrets(&format!(
            "Gemini finished with {}{extra}",
            state.finish_reason
        ))));
    }
    let mut parts = Vec::new();
    if !state.turn_text.trim().is_empty() {
        parts.push(json!({ "text": state.turn_text }));
    }
    parts.extend(state.raw_fc_parts);
    Ok(DecodedGeminiTurn {
        function_calls: state.function_calls,
        raw_model_content: (!parts.is_empty()).then(|| json!({ "role": "model", "parts": parts })),
        emitted_text: state.emitted_text,
        malformed_function_call: false,
    })
}

async fn post_gemini_json(
    client: &reqwest::Client,
    url: &str,
    api_key: &str,
    body: &Value,
    cancel: Option<&CancellationToken>,
) -> Result<reqwest::Response, AiError> {
    run_cancellable(
        cancel,
        client
            .post(url)
            .header("x-goog-api-key", api_key)
            .json(body)
            .send(),
    )
    .await?
    .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))
}

/// Stream a Gemini completion over SSE (`:streamGenerateContent?alt=sse`, falling back to
/// `:generateContent` on HTTP 404/405 for unary-only endpoints before any text is emitted) with
/// multi-turn `functionCall`/`functionResponse`, `MALFORMED_FUNCTION_CALL` single retry,
/// split-secret redaction, `ToolLoopGuard`, full-history token accounting, and cancellation.
pub(super) async fn stream_gemini_with_options(
    client: &reqwest::Client,
    req: &LlmStreamRequest,
    routing: &AiTaskRoutingConfig,
    delta_tx: StreamDeltaTx,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
    options: &StreamExecutionOptions,
) -> Result<(), AiError> {
    let cancel = options.cancel_token.as_ref();
    let stream_url = build_gemini_stream_url(&req.base_url, &req.model)?;
    let generate_url = build_gemini_generate_url(&req.base_url, &req.model)?;
    let eff_model = if req.model.trim().is_empty() {
        DEFAULT_GEMINI_MODEL
    } else {
        req.model.trim()
    };
    let api_key = req.api_key.trim();

    let mut contents: Vec<Value> =
        build_alternating_messages(&req.history, &req.user_prompt, "model")
            .into_iter()
            .map(|(role, content)| json!({ "role": role, "parts": [{ "text": content }] }))
            .collect();
    let mut active_tools = if tool_executor.is_some()
        && !req.tools.is_empty()
        && supports_native_tools(eff_model, routing)
    {
        req.tools.clone()
    } else {
        Vec::new()
    };
    let mut sys_prompt = redact_secrets(&req.system_prompt);
    let mut loop_guard = ToolLoopGuard::new(loop_policy);
    let max_turns = loop_guard.max_tool_steps();
    let mut emitted_text = false;
    let mut retried_without_tools = false;
    let mut use_unary_generate = false;

    for turn_idx in 0..=max_turns {
        check_cancelled(cancel)?;
        let turn_tools: &[Value] = if turn_idx < max_turns {
            &active_tools
        } else {
            &[]
        };
        let est_before = estimate_turn_tokens(&sys_prompt, &contents, turn_tools);
        contents =
            maybe_compact_messages(contents, eff_model, routing, est_before, options).await?;
        let max_tokens = clamp_max_tokens(
            eff_model,
            routing,
            0,
            estimate_turn_tokens(&sys_prompt, &contents, turn_tools),
        );

        let mut body = json!({
            "system_instruction": { "parts": [{ "text": sys_prompt }] },
            "contents": contents,
            "generationConfig": { "maxOutputTokens": max_tokens },
        });
        if !turn_tools.is_empty() {
            if let Some(obj) = body.as_object_mut() {
                obj.insert(
                    "tools".into(),
                    json!([{ "functionDeclarations": turn_tools }]),
                );
            }
        }

        let target = if use_unary_generate {
            &generate_url
        } else {
            &stream_url
        };
        let mut resp = post_gemini_json(client, target, api_key, &body, cancel).await?;
        if !use_unary_generate && !emitted_text && matches!(resp.status().as_u16(), 404 | 405) {
            use_unary_generate = true;
            resp = post_gemini_json(client, &generate_url, api_key, &body, cancel).await?;
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let text = read_error_body_cancellable(resp, 64 * 1024, cancel).await?;
            return Err(AiError::Provider(extract_provider_error(status, &text)));
        }

        let decoded = if use_unary_generate {
            decode_unary_gemini_turn(resp, &delta_tx, cancel).await?
        } else {
            decode_sse_gemini_turn(resp, &delta_tx, cancel).await?
        };
        emitted_text |= decoded.emitted_text;
        if decoded.malformed_function_call {
            if !retried_without_tools {
                retried_without_tools = true;
                active_tools.clear();
                sys_prompt.push_str(
                    "\n\n[Do not invoke any function calls; answer directly in plain Markdown text.]",
                );
                delta_tx
                    .send(StreamDelta::Thinking(
                        "Gemini returned MALFORMED_FUNCTION_CALL; retrying once in plain-text mode...\n"
                            .into(),
                    ))
                    .await;
                continue;
            }
            return Err(AiError::Provider(
                "Gemini finished with MALFORMED_FUNCTION_CALL".into(),
            ));
        }

        let Some(exec) = &tool_executor else { break };
        if decoded.function_calls.is_empty() || turn_idx >= max_turns || active_tools.is_empty() {
            break;
        }
        let allowed = allowed_tool_names(&active_tools);
        if let Some(model_content) = decoded.raw_model_content {
            contents.push(model_content);
        }

        let mut response_parts = Vec::new();
        let mut breaker_tripped = false;
        for (call_idx, fc) in decoded.function_calls.into_iter().enumerate() {
            let clean_name = redact_secrets(&fc.name);
            if call_idx >= MAX_GEMINI_TOOL_CALLS_PER_TURN {
                breaker_tripped = true;
                let msg = format!(
                    "Exceeded maximum tool calls per turn ({MAX_GEMINI_TOOL_CALLS_PER_TURN})."
                );
                emit_guard_rejection(&delta_tx, &clean_name, "blocked", &msg).await;
                response_parts.push(json!({
                    "functionResponse": { "name": clean_name, "response": { "result": { "error": msg } } }
                }));
                break;
            }
            let result_val = match evaluate_and_run_tool(
                &fc.name,
                Ok(fc.args),
                &allowed,
                &mut breaker_tripped,
                exec,
                &mut loop_guard,
                &delta_tx,
                cancel,
            )
            .await?
            {
                ToolDispatchResult::Rejected {
                    reason,
                    instruction,
                } => {
                    json!({ "error": reason, "instruction": instruction })
                }
                ToolDispatchResult::Executed { result_json, .. } => {
                    let raw_str = result_json.to_string();
                    if raw_str.chars().count() > MAX_TOOL_RESULT_CHARS {
                        Value::String(compact_tool_result_for_llm(
                            &clean_name,
                            &raw_str,
                            MAX_TOOL_RESULT_CHARS,
                        ))
                    } else {
                        result_json
                    }
                }
            };
            response_parts.push(json!({
                "functionResponse": { "name": clean_name, "response": { "result": result_val } }
            }));
        }
        if breaker_tripped {
            active_tools.clear();
        }
        contents.push(json!({ "role": "user", "parts": response_parts }));
    }

    if !emitted_text {
        return Err(AiError::Provider(
            "Gemini returned an empty response (no text candidates).".into(),
        ));
    }
    Ok(())
}
