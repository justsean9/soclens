use crate::AiError;
use serde_json::Value;
use soclens_core::redaction::redact_secrets;

#[derive(Debug, Clone, PartialEq)]
pub struct GeminiFunctionCall {
    pub name: String,
    pub args: Value,
}

#[derive(Debug, Clone)]
pub struct ParsedGeminiTurn {
    pub thinking: Vec<String>,
    pub text: Vec<String>,
    pub function_calls: Vec<GeminiFunctionCall>,
    pub raw_model_content: Option<Value>,
    pub finish_reason: String,
    pub finish_message: Option<String>,
}

/// Extract a clean, secret-redacted human-readable error message from a non-2xx HTTP response.
pub fn extract_provider_error(status: reqwest::StatusCode, body: &str) -> String {
    let trimmed = body.trim();
    let parsed_detail = serde_json::from_str::<Value>(trimmed).ok().and_then(|v| {
        v.pointer("/error/message")
            .or_else(|| v.pointer("/error/detail"))
            .or_else(|| v.get("message"))
            .or_else(|| v.get("detail"))
            .and_then(|m| m.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|msg| {
                let code_or_status = v
                    .pointer("/error/status")
                    .and_then(|s| s.as_str())
                    .or_else(|| v.pointer("/error/type").and_then(|s| s.as_str()))
                    .unwrap_or("");
                if code_or_status.is_empty() {
                    msg.to_string()
                } else {
                    format!("{code_or_status}: {msg}")
                }
            })
    });

    let detail = match parsed_detail {
        Some(d) => d,
        None if trimmed.is_empty() => "Empty error response body".to_string(),
        None => {
            let mut end = trimmed.len().min(400);
            while end > 0 && !trimmed.is_char_boundary(end) {
                end -= 1;
            }
            trimmed[..end].to_string()
        }
    };

    redact_secrets(&format!("HTTP {}: {}", status.as_u16(), detail))
}

/// Parse a Gemini `generateContent` JSON response, surfacing `promptFeedback` blocks,
/// non-`STOP` `finishReason` failures (such as `MALFORMED_FUNCTION_CALL` or `SAFETY`),
/// thinking parts, text parts, and native `functionCall` parts.
pub fn parse_gemini_response(json: &Value) -> Result<ParsedGeminiTurn, AiError> {
    if let Some(err_msg) = json
        .pointer("/error/message")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Err(AiError::Provider(redact_secrets(err_msg)));
    }

    if let Some(block_reason) = json
        .pointer("/promptFeedback/blockReason")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let block_msg = json
            .pointer("/promptFeedback/blockReasonMessage")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|m| format!(": {m}"))
            .unwrap_or_default();
        return Err(AiError::Provider(redact_secrets(&format!(
            "Gemini blocked prompt ({block_reason}{block_msg})"
        ))));
    }

    let Some(cand) = json.pointer("/candidates/0") else {
        return Err(AiError::Provider(
            "Gemini returned no candidates in response.".into(),
        ));
    };

    let finish_reason = cand
        .get("finishReason")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let finish_message = cand
        .get("finishMessage")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let raw_model_content = cand.get("content").cloned();
    let mut thinking = Vec::new();
    let mut text = Vec::new();
    let mut function_calls = Vec::new();

    if let Some(parts) = cand.pointer("/content/parts").and_then(|v| v.as_array()) {
        for part in parts {
            if let Some(fc) = part.get("functionCall") {
                if let Some(name) = fc
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let args = fc
                        .get("args")
                        .cloned()
                        .unwrap_or_else(|| serde_json::json!({}));
                    function_calls.push(GeminiFunctionCall {
                        name: name.to_string(),
                        args,
                    });
                }
                continue;
            }
            let is_thought = part
                .get("thought")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                if is_thought {
                    if !t.trim().is_empty() {
                        thinking.push(t.to_string());
                    }
                } else if !t.is_empty() {
                    text.push(t.to_string());
                }
            }
        }
    }

    let ok_finish = finish_reason.is_empty()
        || finish_reason == "STOP"
        || (finish_reason == "MAX_TOKENS" && !text.is_empty());

    if function_calls.is_empty() && !ok_finish {
        let extra = finish_message
            .as_deref()
            .map(|m| format!(" — {m}"))
            .unwrap_or_default();
        return Err(AiError::Provider(redact_secrets(&format!(
            "Gemini finished with {finish_reason}{extra}"
        ))));
    }

    Ok(ParsedGeminiTurn {
        thinking,
        text,
        function_calls,
        raw_model_content,
        finish_reason,
        finish_message,
    })
}

/// Hard cap (256 KiB) for internal helper LLM completions (compaction merge, coordinator pivot).
pub(crate) const MAX_INTERNAL_LLM_STREAM_BYTES: usize = 256 * 1024;

struct StreamAbortOnDrop(Option<tokio::task::JoinHandle<Result<(), AiError>>>);

impl Drop for StreamAbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Fail-closed check for kill switch engagement or run cancellation.
#[inline]
pub(crate) fn ensure_not_halted(
    kill_switch: &crate::orchestrator::KillSwitchController,
    cancel_token: &tokio_util::sync::CancellationToken,
) -> Result<(), AiError> {
    if kill_switch.is_engaged() {
        return Err(AiError::KillSwitchEngaged);
    }
    if cancel_token.is_cancelled() {
        return Err(AiError::Cancelled);
    }
    Ok(())
}

/// Collect streamed `StreamDelta::Token` text for an internal, tool-less helper completion
/// (e.g. context compaction or Swarm Wave 2 pivot evaluation).
///
/// Enforces an `AbortOnDrop` task guard, a bounded `mpsc` channel, a `max_bytes` cap,
/// an overall `timeout`, and immediate abort on `cancel_token` or `kill_switch`.
/// Returns `Ok(None)` on timeout, byte-cap overflow, or provider error so callers can
/// fall back deterministically; returns `Err(Cancelled | KillSwitchEngaged)` when halted.
pub(crate) async fn collect_bounded_llm_text(
    req: crate::providers::LlmStreamRequest,
    routing: soclens_core::AiTaskRoutingConfig,
    timeout: std::time::Duration,
    max_bytes: usize,
    cancel_token: &tokio_util::sync::CancellationToken,
    kill_switch: &crate::orchestrator::KillSwitchController,
) -> Result<Option<String>, AiError> {
    use crate::providers::{
        stream_llm_completion_with_routing, StreamDelta, StreamDeltaTx, ToolLoopPolicy,
    };

    ensure_not_halted(kill_switch, cancel_token)?;

    let (tx, mut rx) = tokio::sync::mpsc::channel::<StreamDelta>(128);
    let mut handle_guard = StreamAbortOnDrop(Some(tokio::spawn(async move {
        stream_llm_completion_with_routing(
            &req,
            &routing,
            StreamDeltaTx::Bounded(tx),
            None,
            ToolLoopPolicy::default(),
        )
        .await
    })));

    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    let ks_wait = kill_switch.wait_engaged();
    tokio::pin!(ks_wait);

    let mut raw = String::new();
    let mut aborted_soft = false;

    loop {
        tokio::select! {
            biased;
            _ = &mut ks_wait => {
                if let Some(h) = handle_guard.0.take() {
                    h.abort();
                }
                return Err(AiError::KillSwitchEngaged);
            }
            _ = cancel_token.cancelled() => {
                if let Some(h) = handle_guard.0.take() {
                    h.abort();
                }
                return Err(if kill_switch.is_engaged() {
                    AiError::KillSwitchEngaged
                } else {
                    AiError::Cancelled
                });
            }
            _ = &mut deadline => {
                if let Some(h) = handle_guard.0.take() {
                    h.abort();
                }
                aborted_soft = true;
                break;
            }
            maybe_delta = rx.recv() => {
                let Some(delta) = maybe_delta else {
                    break;
                };
                ensure_not_halted(kill_switch, cancel_token)?;
                if let StreamDelta::Token(tok) = delta {
                    if raw.len().saturating_add(tok.len()) > max_bytes {
                        if let Some(h) = handle_guard.0.take() {
                            h.abort();
                        }
                        aborted_soft = true;
                        break;
                    }
                    raw.push_str(&tok);
                }
            }
        }
    }

    ensure_not_halted(kill_switch, cancel_token)?;
    if aborted_soft {
        return Ok(None);
    }

    let Some(mut handle) = handle_guard.0.take() else {
        return Ok(None);
    };
    let join_res = tokio::select! {
        biased;
        _ = &mut ks_wait => {
            handle.abort();
            return Err(AiError::KillSwitchEngaged);
        }
        _ = cancel_token.cancelled() => {
            handle.abort();
            return Err(if kill_switch.is_engaged() {
                AiError::KillSwitchEngaged
            } else {
                AiError::Cancelled
            });
        }
        _ = &mut deadline => {
            handle.abort();
            return Ok(None);
        }
        res = &mut handle => res,
    };

    ensure_not_halted(kill_switch, cancel_token)?;
    match join_res {
        Ok(Ok(())) => Ok(Some(raw)),
        Ok(Err(AiError::KillSwitchEngaged)) => Err(AiError::KillSwitchEngaged),
        Ok(Err(AiError::Cancelled)) => Err(AiError::Cancelled),
        Ok(Err(_)) | Err(_) => Ok(None),
    }
}
