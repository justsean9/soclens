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
