use super::thinking_sanitizer::{SanitizedSegment, ThinkingSanitizer};
use super::{StreamDelta, StreamDeltaTx, MAX_SSE_BUFFER_BYTES};
use crate::AiError;
use soclens_core::redaction::redact_secrets;
use std::collections::BTreeMap;
use tokio::sync::mpsc;

pub const MAX_SSE_STREAM_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOOL_CALLS_PER_TURN: usize = 32;
const MAX_TOOL_CALL_ARGS_BYTES: usize = 128 * 1024;
const MAX_TOOL_CALL_ID_BYTES: usize = 256;
const MAX_TOOL_CALL_NAME_BYTES: usize = 128;
const MAX_TOOL_CALL_EXTRA_BYTES: usize = 32 * 1024;
const MAX_REDACT_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq)]
pub struct OpenAiToolCallDelta {
    pub index: usize,
    pub id: Option<String>,
    pub name: Option<String>,
    pub arguments: Option<String>,
    pub extra_content: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct OpenAiSseDelta {
    pub reasoning_content: Option<String>,
    pub content: Option<String>,
    pub tool_calls: Vec<OpenAiToolCallDelta>,
    pub finish_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum OpenAiSseEvent {
    Ignore,
    Done,
    Error(String),
    Delta(OpenAiSseDelta),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct AccumulatedToolCall {
    pub index: usize,
    pub id: String,
    pub name: String,
    pub arguments: String,
    pub extra_content: Option<serde_json::Value>,
}

fn is_sensitive_json_key(key: &str) -> bool {
    let norm: String = key
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    matches!(
        norm.as_str(),
        "apikey"
            | "accesstoken"
            | "refreshtoken"
            | "clientsecret"
            | "secretkey"
            | "privatekey"
            | "password"
            | "passwd"
            | "authtoken"
            | "vaulttoken"
            | "bearertoken"
            | "sessiontoken"
            | "authorization"
            | "proxyauthorization"
            | "cookie"
            | "setcookie"
            | "xrftoken"
            | "xgoogapikey"
            | "xapikey"
            | "xapikeys"
            | "xvaulttoken"
            | "authkey"
            | "xauthtoken"
            | "secret"
            | "token"
    ) || norm.ends_with("apikey")
        || norm.ends_with("accesskey")
        || norm.ends_with("authkey")
        || norm.ends_with("passphrase")
        || norm.ends_with("secret")
        || norm.ends_with("password")
        || norm.ends_with("passwd")
        || norm.ends_with("token")
        || norm.ends_with("privatekey")
        || norm.ends_with("secretkey")
}

fn redact_sensitive_value(value: &serde_json::Value, depth: usize) -> serde_json::Value {
    if depth >= MAX_REDACT_DEPTH {
        return serde_json::Value::String("[REDACTED_MAX_DEPTH]".into());
    }
    match value {
        serde_json::Value::String(s) if !s.trim().is_empty() => {
            serde_json::Value::String("[REDACTED]".into())
        }
        serde_json::Value::String(s) => serde_json::Value::String(s.clone()),
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|v| redact_sensitive_value(v, depth + 1))
                .collect(),
        ),
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(redact_secrets(k), redact_sensitive_value(v, depth + 1));
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Recursively redact secrets in all JSON strings, object keys, and sensitive key-value fields
/// with bounded recursion depth.
pub fn redact_json_value(value: &serde_json::Value) -> serde_json::Value {
    redact_json_value_inner(value, 0)
}

fn redact_json_value_inner(value: &serde_json::Value, depth: usize) -> serde_json::Value {
    if depth >= MAX_REDACT_DEPTH {
        return serde_json::Value::String("[REDACTED_MAX_DEPTH]".into());
    }
    match value {
        serde_json::Value::String(s) => serde_json::Value::String(redact_secrets(s)),
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|v| redact_json_value_inner(v, depth + 1))
                .collect(),
        ),
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let clean_k = redact_secrets(k);
                let clean_v = if is_sensitive_json_key(k) {
                    redact_sensitive_value(v, depth + 1)
                } else {
                    redact_json_value_inner(v, depth + 1)
                };
                out.insert(clean_k, clean_v);
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

#[derive(Debug, Default)]
pub struct OpenAiToolCallAssembler {
    calls: BTreeMap<usize, AccumulatedToolCall>,
}

impl OpenAiToolCallAssembler {
    pub fn apply_delta(&mut self, tc: &OpenAiToolCallDelta) -> Result<(), AiError> {
        if !self.calls.contains_key(&tc.index) && self.calls.len() >= MAX_TOOL_CALLS_PER_TURN {
            return Err(AiError::Provider(format!(
                "OpenAI-compatible stream exceeded maximum tool calls per turn ({MAX_TOOL_CALLS_PER_TURN})."
            )));
        }
        if let Some(ref id) = tc.id {
            if id.trim().len() > MAX_TOOL_CALL_ID_BYTES {
                return Err(AiError::Provider(format!(
                    "Tool call id exceeded maximum limit ({MAX_TOOL_CALL_ID_BYTES} bytes)."
                )));
            }
        }
        if let Some(ref name) = tc.name {
            if name.trim().len() > MAX_TOOL_CALL_NAME_BYTES {
                return Err(AiError::Provider(format!(
                    "Tool call name exceeded maximum limit ({MAX_TOOL_CALL_NAME_BYTES} bytes)."
                )));
            }
        }
        if let Some(ref extra) = tc.extra_content {
            let extra_len = serde_json::to_string(extra)
                .map(|s| s.len())
                .unwrap_or(usize::MAX);
            if extra_len > MAX_TOOL_CALL_EXTRA_BYTES {
                return Err(AiError::Provider(format!(
                    "Tool call extra_content exceeded maximum limit ({MAX_TOOL_CALL_EXTRA_BYTES} bytes)."
                )));
            }
        }

        let entry = self
            .calls
            .entry(tc.index)
            .or_insert_with(|| AccumulatedToolCall {
                index: tc.index,
                ..Default::default()
            });
        if let Some(ref id) = tc.id {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                if entry.id.len().saturating_add(trimmed.len()) > MAX_TOOL_CALL_ID_BYTES {
                    return Err(AiError::Provider(format!(
                        "Tool call id exceeded maximum limit ({MAX_TOOL_CALL_ID_BYTES} bytes)."
                    )));
                }
                entry.id.push_str(trimmed);
            }
        }
        if let Some(ref name) = tc.name {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                if entry.name.len().saturating_add(trimmed.len()) > MAX_TOOL_CALL_NAME_BYTES {
                    return Err(AiError::Provider(format!(
                        "Tool call name exceeded maximum limit ({MAX_TOOL_CALL_NAME_BYTES} bytes)."
                    )));
                }
                entry.name.push_str(trimmed);
            }
        }
        if let Some(ref args_chunk) = tc.arguments {
            if entry.arguments.len().saturating_add(args_chunk.len()) > MAX_TOOL_CALL_ARGS_BYTES {
                return Err(AiError::Provider(format!(
                    "Tool call arguments exceeded maximum limit ({MAX_TOOL_CALL_ARGS_BYTES} bytes)."
                )));
            }
            entry.arguments.push_str(args_chunk);
        }
        if let Some(ref extra) = tc.extra_content {
            entry.extra_content = Some(extra.clone());
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }

    pub fn into_sorted_calls(self, turn_idx: usize) -> Vec<AccumulatedToolCall> {
        self.calls
            .into_values()
            .map(|mut tc| {
                if tc.id.is_empty() {
                    tc.id = format!("call_{turn_idx}_{}", tc.index);
                }
                tc
            })
            .collect()
    }
}

/// Stateful incremental OpenAI SSE stream decoder using raw byte buffering so multi-byte
/// UTF-8 sequences split across TCP chunks are preserved and raw per-line buffering is strictly
/// bounded at `MAX_SSE_BUFFER_BYTES`, alongside a strict per-turn `MAX_SSE_STREAM_BYTES` cap.
#[derive(Debug, Default)]
pub struct OpenAiSseStreamDecoder {
    raw_buf: Vec<u8>,
    data_lines: Vec<String>,
    total_stream_bytes: usize,
    saw_done: bool,
    turn_text_truncated: bool,
    sanitizer: ThinkingSanitizer,
    pub assembler: OpenAiToolCallAssembler,
    pub turn_text: String,
    pub emitted_text: bool,
}

impl OpenAiSseStreamDecoder {
    pub fn push_chunk(
        &mut self,
        bytes: &[u8],
        delta_tx: &mpsc::UnboundedSender<StreamDelta>,
    ) -> Result<bool, AiError> {
        let events = self.decode_chunk_events(bytes)?;
        for ev in events {
            if self.apply_event_sync(ev, delta_tx)? {
                return Ok(true);
            }
        }
        Ok(self.saw_done)
    }

    pub async fn push_chunk_tx(
        &mut self,
        bytes: &[u8],
        delta_tx: &StreamDeltaTx,
    ) -> Result<bool, AiError> {
        let events = self.decode_chunk_events(bytes)?;
        for ev in events {
            if self.apply_event_async(ev, delta_tx).await? {
                return Ok(true);
            }
        }
        Ok(self.saw_done)
    }

    pub fn finish(&mut self, delta_tx: &mpsc::UnboundedSender<StreamDelta>) -> Result<(), AiError> {
        let events = self.finish_events()?;
        for ev in events {
            if self.apply_event_sync(ev, delta_tx)? {
                break;
            }
        }
        for seg in self.sanitizer.finish() {
            self.emit_sanitized_sync(seg, delta_tx);
        }
        Ok(())
    }

    pub async fn finish_tx(&mut self, delta_tx: &StreamDeltaTx) -> Result<(), AiError> {
        let events = self.finish_events()?;
        for ev in events {
            if self.apply_event_async(ev, delta_tx).await? {
                break;
            }
        }
        let trailing = self.sanitizer.finish();
        for seg in trailing {
            self.emit_sanitized_async(seg, delta_tx).await;
        }
        Ok(())
    }

    fn record_turn_text(&mut self, tok: &str) {
        if !tok.trim().is_empty() {
            self.emitted_text = true;
        }
        if !self.turn_text_truncated {
            if self.turn_text.len().saturating_add(tok.len()) <= MAX_SSE_BUFFER_BYTES {
                self.turn_text.push_str(tok);
            } else {
                self.turn_text_truncated = true;
            }
        }
    }

    fn emit_sanitized_sync(
        &mut self,
        seg: SanitizedSegment,
        delta_tx: &mpsc::UnboundedSender<StreamDelta>,
    ) {
        match seg {
            SanitizedSegment::Thinking(t) => {
                if !t.is_empty() {
                    let _ = delta_tx.send(StreamDelta::Thinking(t));
                }
            }
            SanitizedSegment::Content(c) => {
                if !c.is_empty() {
                    self.record_turn_text(&c);
                    let _ = delta_tx.send(StreamDelta::Token(c));
                }
            }
        }
    }

    async fn emit_sanitized_async(&mut self, seg: SanitizedSegment, delta_tx: &StreamDeltaTx) {
        match seg {
            SanitizedSegment::Thinking(t) => {
                if !t.is_empty() {
                    delta_tx.send(StreamDelta::Thinking(t)).await;
                }
            }
            SanitizedSegment::Content(c) => {
                if !c.is_empty() {
                    self.record_turn_text(&c);
                    delta_tx.send(StreamDelta::Token(c)).await;
                }
            }
        }
    }

    fn decode_chunk_events(&mut self, bytes: &[u8]) -> Result<Vec<OpenAiSseEvent>, AiError> {
        if self.saw_done {
            return Ok(Vec::new());
        }
        let next_total = self.total_stream_bytes.saturating_add(bytes.len());
        if next_total > MAX_SSE_STREAM_BYTES {
            return Err(AiError::Provider(format!(
                "Streaming response exceeded maximum total size ({MAX_SSE_STREAM_BYTES} bytes)."
            )));
        }
        self.total_stream_bytes = next_total;

        let mut events = Vec::new();
        let mut rest = bytes;
        while let Some(nl_pos) = rest.iter().position(|&b| b == b'\n') {
            let segment = &rest[..nl_pos];
            if self.raw_buf.len().saturating_add(segment.len()) > MAX_SSE_BUFFER_BYTES {
                return Err(AiError::Provider(format!(
                    "Streaming response line buffer exceeded maximum limit ({MAX_SSE_BUFFER_BYTES} bytes)."
                )));
            }
            self.raw_buf.extend_from_slice(segment);
            let line = String::from_utf8_lossy(&self.raw_buf).into_owned();
            self.raw_buf.clear();
            rest = &rest[nl_pos + 1..];
            self.ingest_line(&line, &mut events);
            if self.saw_done {
                return Ok(events);
            }
        }
        if self.raw_buf.len().saturating_add(rest.len()) > MAX_SSE_BUFFER_BYTES {
            return Err(AiError::Provider(format!(
                "Streaming response line buffer exceeded maximum limit ({MAX_SSE_BUFFER_BYTES} bytes)."
            )));
        }
        self.raw_buf.extend_from_slice(rest);
        Ok(events)
    }

    fn finish_events(&mut self) -> Result<Vec<OpenAiSseEvent>, AiError> {
        let mut events = Vec::new();
        if !self.saw_done && !self.raw_buf.is_empty() {
            let trailing_bytes = std::mem::take(&mut self.raw_buf);
            let trailing = String::from_utf8_lossy(&trailing_bytes);
            if !trailing.trim().is_empty() {
                self.ingest_line(&trailing, &mut events);
            }
        }
        if !self.saw_done && !self.data_lines.is_empty() {
            let payload = std::mem::take(&mut self.data_lines).join("\n");
            let ev = parse_openai_sse_data(&payload);
            if matches!(ev, OpenAiSseEvent::Done) {
                self.saw_done = true;
            }
            events.push(ev);
        }
        Ok(events)
    }

    fn ingest_line(&mut self, raw_line: &str, events: &mut Vec<OpenAiSseEvent>) {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            if !self.data_lines.is_empty() {
                let payload = std::mem::take(&mut self.data_lines).join("\n");
                let ev = parse_openai_sse_data(&payload);
                if matches!(ev, OpenAiSseEvent::Done) {
                    self.saw_done = true;
                }
                events.push(ev);
            }
            return;
        }
        if line.trim_start().starts_with(':') {
            return;
        }
        if let Some(rest) = line.trim_start().strip_prefix("data:") {
            let part = rest.strip_prefix(' ').unwrap_or(rest).trim_end();
            if part == "[DONE]" && self.data_lines.is_empty() {
                self.saw_done = true;
                events.push(OpenAiSseEvent::Done);
                return;
            }
            // If a single `data:` line is already complete JSON (standard single-line SSE),
            // dispatch immediately so callers without trailing blank lines still stream live.
            if self.data_lines.is_empty() && serde_json::from_str::<serde_json::Value>(part).is_ok()
            {
                events.push(parse_openai_sse_data(part));
            } else {
                self.data_lines.push(part.to_string());
            }
        }
    }

    fn apply_event_sync(
        &mut self,
        ev: OpenAiSseEvent,
        delta_tx: &mpsc::UnboundedSender<StreamDelta>,
    ) -> Result<bool, AiError> {
        match ev {
            OpenAiSseEvent::Ignore => Ok(false),
            OpenAiSseEvent::Done => Ok(true),
            OpenAiSseEvent::Error(msg) => Err(AiError::Provider(msg)),
            OpenAiSseEvent::Delta(delta) => {
                if let Some(reason) = delta.reasoning_content {
                    let _ = delta_tx.send(StreamDelta::Thinking(reason));
                }
                if let Some(tok) = delta.content {
                    for seg in self.sanitizer.push_chunk(&tok) {
                        self.emit_sanitized_sync(seg, delta_tx);
                    }
                }
                for tc in &delta.tool_calls {
                    self.assembler.apply_delta(tc)?;
                }
                Ok(false)
            }
        }
    }

    async fn apply_event_async(
        &mut self,
        ev: OpenAiSseEvent,
        delta_tx: &StreamDeltaTx,
    ) -> Result<bool, AiError> {
        match ev {
            OpenAiSseEvent::Ignore => Ok(false),
            OpenAiSseEvent::Done => Ok(true),
            OpenAiSseEvent::Error(msg) => Err(AiError::Provider(msg)),
            OpenAiSseEvent::Delta(delta) => {
                if let Some(reason) = delta.reasoning_content {
                    delta_tx.send(StreamDelta::Thinking(reason)).await;
                }
                if let Some(tok) = delta.content {
                    let segments = self.sanitizer.push_chunk(&tok);
                    for seg in segments {
                        self.emit_sanitized_async(seg, delta_tx).await;
                    }
                }
                for tc in &delta.tool_calls {
                    self.assembler.apply_delta(tc)?;
                }
                Ok(false)
            }
        }
    }
}

/// Parse a single SSE line from an OpenAI-compatible `/chat/completions` stream.
pub fn parse_openai_sse_line(raw_line: &str) -> OpenAiSseEvent {
    let line = raw_line.trim();
    if line.is_empty() || line.starts_with(':') {
        return OpenAiSseEvent::Ignore;
    }
    let Some(rest) = line.strip_prefix("data:") else {
        return OpenAiSseEvent::Ignore;
    };
    parse_openai_sse_data(rest.trim())
}

fn parse_openai_sse_data(data_raw: &str) -> OpenAiSseEvent {
    let data = data_raw.trim();
    if data.is_empty() {
        return OpenAiSseEvent::Ignore;
    }
    if data == "[DONE]" {
        return OpenAiSseEvent::Done;
    }
    let Ok(json) = serde_json::from_str::<serde_json::Value>(data) else {
        return OpenAiSseEvent::Ignore;
    };

    if let Some(err_val) = json.get("error").filter(|v| !v.is_null()) {
        let err_msg = err_val
            .get("message")
            .and_then(|v| v.as_str())
            .or_else(|| err_val.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let err_type = err_val
            .get("type")
            .and_then(|v| v.as_str())
            .or_else(|| err_val.get("code").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let combined = match (err_type, err_msg) {
            (Some(t), Some(m)) => format!("{t}: {m}"),
            (None, Some(m)) => m.to_string(),
            (Some(t), None) => t.to_string(),
            (None, None) => "OpenAI-compatible stream error".to_string(),
        };
        return OpenAiSseEvent::Error(redact_secrets(&combined));
    }

    let reasoning_content = json
        .pointer("/choices/0/delta/reasoning_content")
        .or_else(|| json.pointer("/choices/0/delta/reasoning"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let content = json
        .pointer("/choices/0/delta/content")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let finish_reason = json
        .pointer("/choices/0/finish_reason")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut tool_calls = Vec::new();
    if let Some(arr) = json
        .pointer("/choices/0/delta/tool_calls")
        .and_then(|v| v.as_array())
    {
        for tc in arr.iter().take(MAX_TOOL_CALLS_PER_TURN + 1) {
            let index = tc
                .get("index")
                .and_then(|v| v.as_u64())
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0);
            let id = tc
                .get("id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let name = tc
                .pointer("/function/name")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let arguments = tc
                .pointer("/function/arguments")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let extra_content = tc.get("extra_content").filter(|v| !v.is_null()).cloned();
            tool_calls.push(OpenAiToolCallDelta {
                index,
                id,
                name,
                arguments,
                extra_content,
            });
        }
    }

    if reasoning_content.is_none()
        && content.is_none()
        && tool_calls.is_empty()
        && finish_reason.is_none()
    {
        return OpenAiSseEvent::Ignore;
    }

    OpenAiSseEvent::Delta(OpenAiSseDelta {
        reasoning_content,
        content,
        tool_calls,
        finish_reason,
    })
}
