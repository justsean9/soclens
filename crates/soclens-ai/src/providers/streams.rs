use super::{LlmStreamRequest, NativeToolExecutor, StreamDelta};
use crate::provider_helpers::{extract_provider_error, parse_gemini_response};
use crate::AiError;
use futures::StreamExt;
use soclens_connectors::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use soclens_core::redaction::redact_secrets;
use soclens_core::ToolTrace;
use std::collections::HashMap;
use std::time::Instant;
use tokio::sync::mpsc;

/// Maximum buffered bytes allowed in a single SSE/NDJSON line buffer before aborting (256 KiB).
pub const MAX_SSE_BUFFER_BYTES: usize = 256 * 1024;
const MAX_GEMINI_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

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

/// Circuit breaker enforcing `max_identical_tool_calls` and `max_same_tool_failures`
/// across multi-step native tool loops.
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
                max_tool_steps: policy.max_tool_steps.clamp(1, 8),
                max_identical_tool_calls: policy.max_identical_tool_calls.max(1),
                max_same_tool_failures: policy.max_same_tool_failures.max(1),
            },
            identical_counts: HashMap::new(),
            failure_counts: HashMap::new(),
        }
    }

    pub fn check_before_call(
        &mut self,
        tool_name: &str,
        args: &serde_json::Value,
    ) -> Result<(), String> {
        let failures = self.failure_counts.get(tool_name).copied().unwrap_or(0);
        if failures >= self.policy.max_same_tool_failures {
            return Err(format!(
                "Tool failure circuit breaker tripped for `{tool_name}` ({failures} failed attempts)."
            ));
        }
        let canonical_args = serde_json::to_string(args).unwrap_or_default();
        let entry = self
            .identical_counts
            .entry((tool_name.to_string(), canonical_args))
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
            *self
                .failure_counts
                .entry(tool_name.to_string())
                .or_insert(0) += 1;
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
    buf.push_str(&String::from_utf8_lossy(bytes));
    Ok(())
}

pub fn build_gemini_generate_url(base_url: &str, model: &str) -> Result<String, AiError> {
    let base = if base_url.trim().is_empty() {
        "https://generativelanguage.googleapis.com/v1beta"
    } else {
        base_url.trim_end_matches('/')
    };
    validate_outbound_url(base).map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    let eff_model = if model.trim().is_empty() {
        "gemini-2.5-flash"
    } else {
        model.trim()
    };
    let encoded_model = validate_and_encode_path_segment(eff_model)
        .map_err(|e| AiError::Provider(format!("Invalid Gemini model name: {e}")))?;
    Ok(format!("{base}/models/{encoded_model}:generateContent"))
}

async fn read_bounded_body(resp: reqwest::Response, max_bytes: usize) -> Result<String, AiError> {
    let mut stream = resp.bytes_stream();
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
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

pub(super) async fn stream_openai_compat(
    client: &reqwest::Client,
    req: &LlmStreamRequest,
    delta_tx: mpsc::UnboundedSender<StreamDelta>,
) -> Result<(), AiError> {
    let base = if req.base_url.trim().is_empty() {
        "https://api.openai.com/v1"
    } else {
        req.base_url.trim_end_matches('/')
    };
    validate_outbound_url(base).map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    let model = if req.model.trim().is_empty() {
        "gpt-4o-mini"
    } else {
        req.model.trim()
    };
    let mut body = serde_json::json!({
        "model": model,
        "stream": true,
        "messages": [
            {"role": "system", "content": redact_secrets(&req.system_prompt)},
            {"role": "user", "content": redact_secrets(&req.user_prompt)}
        ]
    });
    if let Some(eff) = req
        .reasoning_effort
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(obj) = body.as_object_mut() {
            obj.insert("reasoning_effort".into(), serde_json::json!(eff));
        }
    }
    let resp = client
        .post(format!("{base}/chat/completions"))
        .bearer_auth(&req.api_key)
        .json(&body)
        .send()
        .await
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = read_bounded_body(resp, 64 * 1024).await.unwrap_or_default();
        return Err(AiError::Provider(extract_provider_error(status, &text)));
    }

    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    let mut emitted_text = false;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
        append_bounded_stream_chunk(&mut buf, &bytes, MAX_SSE_BUFFER_BYTES)?;
        while let Some(pos) = buf.find('\n') {
            let line = buf[..pos].trim().to_string();
            buf = buf[pos + 1..].to_string();
            let Some(data) = line.strip_prefix("data: ") else {
                continue;
            };
            if data == "[DONE]" {
                if !emitted_text {
                    return Err(AiError::Provider(
                        "OpenAI-compatible provider returned an empty response.".into(),
                    ));
                }
                return Ok(());
            }
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(data) {
                if let Some(err_msg) = json
                    .pointer("/error/message")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return Err(AiError::Provider(redact_secrets(err_msg)));
                }
                if let Some(reason) = json
                    .pointer("/choices/0/delta/reasoning_content")
                    .and_then(|v| v.as_str())
                {
                    let _ = delta_tx.send(StreamDelta::Thinking(reason.to_string()));
                }
                if let Some(tok) = json
                    .pointer("/choices/0/delta/content")
                    .and_then(|v| v.as_str())
                {
                    if !tok.is_empty() {
                        emitted_text = true;
                    }
                    let _ = delta_tx.send(StreamDelta::Token(tok.to_string()));
                }
            }
        }
    }
    if !emitted_text {
        return Err(AiError::Provider(
            "OpenAI-compatible provider returned an empty response.".into(),
        ));
    }
    Ok(())
}

pub(super) async fn stream_anthropic(
    client: &reqwest::Client,
    req: &LlmStreamRequest,
    delta_tx: mpsc::UnboundedSender<StreamDelta>,
) -> Result<(), AiError> {
    let base = if req.base_url.trim().is_empty() {
        "https://api.anthropic.com/v1"
    } else {
        req.base_url.trim_end_matches('/')
    };
    validate_outbound_url(base).map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    let model = if req.model.trim().is_empty() {
        "claude-sonnet-4-20250514"
    } else {
        req.model.trim()
    };
    let resp = client
        .post(format!("{base}/messages"))
        .header("x-api-key", &req.api_key)
        .header("anthropic-version", "2023-06-01")
        .json(&serde_json::json!({
            "model": model,
            "max_tokens": 2048,
            "stream": true,
            "system": redact_secrets(&req.system_prompt),
            "messages": [{"role": "user", "content": redact_secrets(&req.user_prompt)}]
        }))
        .send()
        .await
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = read_bounded_body(resp, 64 * 1024).await.unwrap_or_default();
        return Err(AiError::Provider(extract_provider_error(status, &text)));
    }

    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    let mut emitted_text = false;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
        append_bounded_stream_chunk(&mut buf, &bytes, MAX_SSE_BUFFER_BYTES)?;
        while let Some(pos) = buf.find('\n') {
            let line = buf[..pos].trim().to_string();
            buf = buf[pos + 1..].to_string();
            let Some(data) = line.strip_prefix("data: ") else {
                continue;
            };
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(data) {
                if json.get("type").and_then(|v| v.as_str()) == Some("error") {
                    let msg = json
                        .pointer("/error/message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Anthropic stream error");
                    return Err(AiError::Provider(redact_secrets(msg)));
                }
                if let Some(thinking) = json.pointer("/delta/thinking").and_then(|v| v.as_str()) {
                    let _ = delta_tx.send(StreamDelta::Thinking(thinking.to_string()));
                }
                if let Some(tok) = json.pointer("/delta/text").and_then(|v| v.as_str()) {
                    if !tok.is_empty() {
                        emitted_text = true;
                    }
                    let _ = delta_tx.send(StreamDelta::Token(tok.to_string()));
                }
            }
        }
    }
    if !emitted_text {
        return Err(AiError::Provider(
            "Anthropic returned an empty response.".into(),
        ));
    }
    Ok(())
}

async fn call_gemini_generate(
    client: &reqwest::Client,
    url: &str,
    api_key: &str,
    system_prompt: &str,
    contents: &[serde_json::Value],
    tools: &[serde_json::Value],
) -> Result<serde_json::Value, AiError> {
    let mut body = serde_json::json!({
        "system_instruction": {"parts": [{"text": redact_secrets(system_prompt)}]},
        "contents": contents,
    });
    if !tools.is_empty() {
        if let Some(obj) = body.as_object_mut() {
            obj.insert(
                "tools".into(),
                serde_json::json!([{ "functionDeclarations": tools }]),
            );
        }
    }
    let resp = client
        .post(url)
        .header("x-goog-api-key", api_key)
        .json(&body)
        .send()
        .await
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    let status = resp.status();
    let raw_body = read_bounded_body(resp, MAX_GEMINI_RESPONSE_BYTES).await?;
    if !status.is_success() {
        return Err(AiError::Provider(extract_provider_error(status, &raw_body)));
    }
    serde_json::from_str(&raw_body)
        .map_err(|e| AiError::Provider(redact_secrets(&format!("Invalid JSON from Gemini: {e}"))))
}

pub(super) async fn stream_gemini_with_tools(
    client: &reqwest::Client,
    req: &LlmStreamRequest,
    delta_tx: mpsc::UnboundedSender<StreamDelta>,
    tool_executor: Option<NativeToolExecutor>,
    loop_policy: ToolLoopPolicy,
) -> Result<(), AiError> {
    let url = build_gemini_generate_url(&req.base_url, &req.model)?;
    let api_key = req.api_key.trim();

    let mut contents = vec![serde_json::json!({
        "role": "user",
        "parts": [{"text": redact_secrets(&req.user_prompt)}]
    })];
    let mut active_tools = if tool_executor.is_some() {
        req.tools.clone()
    } else {
        Vec::new()
    };
    let mut sys_prompt = redact_secrets(&req.system_prompt);
    let max_turns = loop_policy.max_tool_steps.clamp(1, 8);
    let mut loop_guard = ToolLoopGuard::new(loop_policy);
    let mut emitted_text = false;
    let mut retried_without_tools = false;

    for turn_idx in 0..=max_turns {
        let json =
            call_gemini_generate(client, &url, api_key, &sys_prompt, &contents, &active_tools)
                .await?;

        let parsed = match parse_gemini_response(&json) {
            Ok(p) => p,
            Err(AiError::Provider(msg))
                if msg.contains("MALFORMED_FUNCTION_CALL") && !retried_without_tools =>
            {
                retried_without_tools = true;
                active_tools.clear();
                sys_prompt = format!(
                    "{sys_prompt}\n\n[Do not invoke any function calls; answer directly in plain Markdown text.]"
                );
                let _ = delta_tx.send(StreamDelta::Thinking(
                    "Gemini returned MALFORMED_FUNCTION_CALL; retrying once in plain-text mode...\n"
                        .into(),
                ));
                continue;
            }
            Err(e) => return Err(e),
        };

        for t in &parsed.thinking {
            let line = if t.ends_with('\n') {
                t.clone()
            } else {
                format!("{t}\n")
            };
            let _ = delta_tx.send(StreamDelta::Thinking(line));
        }
        for tok in &parsed.text {
            if !tok.trim().is_empty() {
                emitted_text = true;
            }
            let _ = delta_tx.send(StreamDelta::Token(tok.clone()));
        }

        if parsed.function_calls.is_empty() || turn_idx >= max_turns {
            break;
        }

        let Some(exec) = &tool_executor else {
            break;
        };

        if let Some(raw_model_content) = parsed.raw_model_content {
            contents.push(raw_model_content);
        }

        let mut response_parts = Vec::new();
        let mut breaker_tripped = false;
        for fc in parsed.function_calls {
            if let Err(reason) = loop_guard.check_before_call(&fc.name, &fc.args) {
                breaker_tripped = true;
                let _ = delta_tx.send(StreamDelta::Thinking(format!("{reason}\n")));
                let _ = delta_tx.send(StreamDelta::ToolTrace(ToolTrace {
                    tool_name: fc.name.clone(),
                    summary: reason.clone(),
                    status: "blocked".into(),
                    duration_ms: 0,
                }));
                response_parts.push(serde_json::json!({
                    "functionResponse": {
                        "name": fc.name,
                        "response": {
                            "result": {
                                "error": reason,
                                "instruction": "Stop invoking this tool and summarize your findings with existing evidence."
                            }
                        }
                    }
                }));
                continue;
            }

            let _ = delta_tx.send(StreamDelta::Thinking(format!(
                "Executing tool `{}`...\n",
                fc.name
            )));
            let t0 = Instant::now();
            let out = exec(fc.name.clone(), fc.args.clone()).await;
            loop_guard.record_outcome(&fc.name, &out.status);
            let _ = delta_tx.send(StreamDelta::ToolTrace(ToolTrace {
                tool_name: fc.name.clone(),
                summary: out.summary.clone(),
                status: out.status.clone(),
                duration_ms: t0.elapsed().as_millis() as u64,
            }));
            for mf in out.matched_findings {
                let _ = delta_tx.send(StreamDelta::MatchedFinding(mf));
            }
            if let Some(card) = out.sigma_card {
                let _ = delta_tx.send(StreamDelta::SigmaCard(card));
            }
            response_parts.push(serde_json::json!({
                "functionResponse": {
                    "name": fc.name,
                    "response": { "result": out.result_json }
                }
            }));
        }

        if breaker_tripped {
            active_tools.clear();
        }
        contents.push(serde_json::json!({
            "role": "user",
            "parts": response_parts
        }));
    }

    if !emitted_text {
        return Err(AiError::Provider(
            "Gemini returned an empty response (no text candidates).".into(),
        ));
    }
    Ok(())
}

pub(super) async fn stream_ollama(
    client: &reqwest::Client,
    req: &LlmStreamRequest,
    delta_tx: mpsc::UnboundedSender<StreamDelta>,
) -> Result<(), AiError> {
    let base = if req.base_url.trim().is_empty() {
        "http://127.0.0.1:11434"
    } else {
        req.base_url.trim_end_matches('/')
    };
    validate_outbound_url(base).map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    let model = if req.model.trim().is_empty() {
        "llama3.1"
    } else {
        req.model.trim()
    };
    let resp = client
        .post(format!("{base}/api/chat"))
        .json(&serde_json::json!({
            "model": model,
            "stream": true,
            "messages": [
                {"role": "system", "content": redact_secrets(&req.system_prompt)},
                {"role": "user", "content": redact_secrets(&req.user_prompt)}
            ]
        }))
        .send()
        .await
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = read_bounded_body(resp, 64 * 1024).await.unwrap_or_default();
        return Err(AiError::Provider(extract_provider_error(status, &text)));
    }

    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    let mut emitted_text = false;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
        append_bounded_stream_chunk(&mut buf, &bytes, MAX_SSE_BUFFER_BYTES)?;
        while let Some(pos) = buf.find('\n') {
            let line = buf[..pos].trim().to_string();
            buf = buf[pos + 1..].to_string();
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&line) {
                if let Some(err_msg) = json
                    .get("error")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return Err(AiError::Provider(redact_secrets(err_msg)));
                }
                if let Some(tok) = json.pointer("/message/content").and_then(|v| v.as_str()) {
                    if !tok.is_empty() {
                        emitted_text = true;
                    }
                    let _ = delta_tx.send(StreamDelta::Token(tok.to_string()));
                }
            }
        }
    }
    if !emitted_text {
        return Err(AiError::Provider(
            "Ollama returned an empty response.".into(),
        ));
    }
    Ok(())
}
