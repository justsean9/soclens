use regex::Regex;
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use std::collections::HashSet;
use std::sync::OnceLock;

const MAX_TOOL_CALL_TAG_DEPTH: usize = 8;
const MAX_TOOL_CALL_BLOCKS_PER_TURN: usize = 32;

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedDirectLineToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExtractedToolCalls {
    pub calls: Vec<ParsedDirectLineToolCall>,
    pub parse_errors: Vec<String>,
    pub clean_content: String,
}

fn open_tool_call_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)<tool_call\b[^>]*>").expect("valid regex"))
}

fn close_tool_call_start_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^</tool_call\b[^>]*>").expect("valid regex"))
}

fn any_tool_call_tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)</?tool_call\b[^>]*>").expect("valid regex"))
}

fn open_fence_start_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^```(?:json)?\s*").expect("valid regex"))
}

fn fenced_tool_json_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)```(?:json)?\s*([\[{].*?[\]}])\s*```").expect("valid regex")
    })
}

fn scan_balanced_json_end(slice: &str) -> Option<usize> {
    let first = slice.chars().next()?;
    if first != '{' && first != '[' {
        return None;
    }
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;
    for (offset, ch) in slice.char_indices() {
        if in_string {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' | '[' => depth += 1,
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(offset + ch.len_utf8());
                }
            }
            _ => {}
        }
    }
    None
}

fn try_decode_tool_call_json_block(content: &str, cursor: usize) -> Option<(Value, usize)> {
    let rest = &content[cursor..];
    let mut p = cursor + (rest.len() - rest.trim_start().len());
    let mut fenced = false;
    if let Some(fm) = open_fence_start_re().find(&content[p..]) {
        fenced = true;
        p += fm.end();
    }
    let json_len = scan_balanced_json_end(&content[p..])?;
    let payload: Value = serde_json::from_str(&content[p..p + json_len]).ok()?;
    let mut after = p + json_len;
    after += content[after..].len() - content[after..].trim_start().len();
    if fenced {
        if !content[after..].starts_with("```") {
            return None;
        }
        after += 3;
        after += content[after..].len() - content[after..].trim_start().len();
    }
    let close_m = close_tool_call_start_re().find(&content[after..])?;
    Some((payload, after + close_m.end()))
}

fn extract_payload_calls(
    payload: Value,
    turn_idx: usize,
    calls: &mut Vec<ParsedDirectLineToolCall>,
    errors: &mut Vec<String>,
) {
    let items = match payload {
        Value::Array(arr) => arr,
        other => vec![other],
    };
    for item in items {
        if calls.len() >= MAX_TOOL_CALL_BLOCKS_PER_TURN {
            errors.push(format!(
                "Exceeded maximum tool calls per turn ({MAX_TOOL_CALL_BLOCKS_PER_TURN})."
            ));
            break;
        }
        let Some(obj) = item.as_object() else {
            errors.push("Expected JSON object inside <tool_call>.".into());
            continue;
        };
        let raw_name = obj
            .get("name")
            .or_else(|| obj.get("tool"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if raw_name.is_empty() {
            errors.push("Missing 'name' field in <tool_call>.".into());
            continue;
        }
        let bounded_name;
        let name = if raw_name.len() > 128 {
            bounded_name = format!(
                "invalid_oversized_tool:{}",
                &raw_name[..raw_name.floor_char_boundary(64)]
            );
            bounded_name.as_str()
        } else {
            raw_name
        };
        let raw_args = obj
            .get("arguments")
            .or_else(|| obj.get("args"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let args = match raw_args {
            Value::Null => json!({}),
            Value::Object(_) => raw_args,
            Value::String(s) if s.trim().is_empty() => json!({}),
            Value::String(s) => match serde_json::from_str::<Value>(s.trim()) {
                Ok(v) if v.is_object() => v,
                Ok(_) => {
                    errors.push(format!(
                        "Arguments in <tool_call> for '{}' must decode to a JSON object.",
                        redact_secrets(name)
                    ));
                    continue;
                }
                Err(e) => {
                    errors.push(format!(
                        "Invalid JSON arguments in <tool_call> for '{}': {e}",
                        redact_secrets(name)
                    ));
                    continue;
                }
            },
            _ => {
                errors.push(format!(
                    "Arguments in <tool_call> for '{}' must be a JSON object.",
                    redact_secrets(name)
                ));
                continue;
            }
        };
        calls.push(ParsedDirectLineToolCall {
            id: format!("dl_tc_{turn_idx}_{}", calls.len() + 1),
            name: name.to_string(),
            arguments: args,
        });
    }
}

fn scan_and_extract_tag_blocks(
    content: &str,
    turn_idx: usize,
    depth: usize,
    calls: &mut Vec<ParsedDirectLineToolCall>,
    errors: &mut Vec<String>,
) -> String {
    if depth > MAX_TOOL_CALL_TAG_DEPTH {
        errors.push(format!(
            "Exceeded maximum nested <tool_call> depth ({MAX_TOOL_CALL_TAG_DEPTH})."
        ));
        return any_tool_call_tag_re()
            .replace_all(content, "")
            .trim()
            .to_string();
    }

    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut pos = 0;
    let n = content.len();

    while pos < n {
        let Some(open_m) = open_tool_call_re().find(&content[pos..]) else {
            break;
        };
        if spans.len() >= MAX_TOOL_CALL_BLOCKS_PER_TURN {
            errors.push(format!(
                "Exceeded maximum <tool_call> blocks per turn ({MAX_TOOL_CALL_BLOCKS_PER_TURN})."
            ));
            spans.push((pos + open_m.start(), n));
            break;
        }
        let block_start = pos + open_m.start();
        let cursor = pos + open_m.end();

        if let Some((payload, block_end)) = try_decode_tool_call_json_block(content, cursor) {
            extract_payload_calls(payload, turn_idx, calls, errors);
            spans.push((block_start, block_end));
            pos = block_end;
            continue;
        }

        let mut tag_depth = 1usize;
        let mut scan_pos = cursor;
        let mut inner_end = n;
        let mut block_end = n;
        let mut nested_tags_seen = 0usize;
        let mut depth_exceeded = false;
        while scan_pos < n && tag_depth > 0 {
            let Some(tag_m) = any_tool_call_tag_re().find(&content[scan_pos..]) else {
                break;
            };
            let abs_start = scan_pos + tag_m.start();
            let abs_end = scan_pos + tag_m.end();
            if tag_m.as_str().starts_with("</") {
                tag_depth -= 1;
                if tag_depth == 0 {
                    inner_end = abs_start;
                    block_end = abs_end;
                    break;
                }
                scan_pos = abs_end;
            } else if let Some((_, inner_block_end)) =
                try_decode_tool_call_json_block(content, abs_end)
            {
                nested_tags_seen += 1;
                if nested_tags_seen > MAX_TOOL_CALL_BLOCKS_PER_TURN {
                    depth_exceeded = true;
                    break;
                }
                scan_pos = inner_block_end;
            } else {
                tag_depth += 1;
                if depth + tag_depth > MAX_TOOL_CALL_TAG_DEPTH + 1 {
                    depth_exceeded = true;
                    break;
                }
                scan_pos = abs_end;
            }
        }

        if depth_exceeded {
            errors.push(format!(
                "Malformed or excessively nested <tool_call> tags (max depth {MAX_TOOL_CALL_TAG_DEPTH})."
            ));
            spans.push((block_start, n));
            break;
        }

        let inner_raw = &content[cursor..inner_end];
        if open_tool_call_re().is_match(inner_raw) {
            let before_calls = calls.len();
            let before_errs = errors.len();
            let _ = scan_and_extract_tag_blocks(inner_raw, turn_idx, depth + 1, calls, errors);
            if calls.len() == before_calls && errors.len() == before_errs {
                errors.push("Empty <tool_call> block.".into());
            }
        } else {
            let mut inner = inner_raw.trim();
            if let Some(fm) = open_fence_start_re().find(inner) {
                if let Some(stripped) = inner[fm.end()..].trim().strip_suffix("```") {
                    inner = stripped.trim();
                }
            }
            if inner.is_empty() {
                errors.push("Empty <tool_call> block.".into());
            } else {
                match serde_json::from_str::<Value>(inner) {
                    Ok(payload) => extract_payload_calls(payload, turn_idx, calls, errors),
                    Err(e) => errors.push(format!("Invalid JSON in <tool_call>: {e}")),
                }
            }
        }

        spans.push((block_start, block_end));
        pos = block_end;
    }

    let stripped = if spans.is_empty() {
        content.to_string()
    } else {
        let mut out = String::new();
        let mut last = 0;
        for (s, e) in spans {
            if s > last {
                out.push_str(&content[last..s]);
            }
            last = e;
        }
        if last < n {
            out.push_str(&content[last..]);
        }
        out
    };
    any_tool_call_tag_re()
        .replace_all(&stripped, "")
        .trim()
        .to_string()
}

fn extract_fenced_tool_calls(
    content: &str,
    turn_idx: usize,
    allowed_lower: &HashSet<String>,
    calls: &mut Vec<ParsedDirectLineToolCall>,
) -> String {
    if content.is_empty() || allowed_lower.is_empty() || !content.contains('{') {
        return content.to_string();
    }
    let mut consumed: Vec<(usize, usize)> = Vec::new();
    for caps in fenced_tool_json_re().captures_iter(content) {
        if calls.len() >= MAX_TOOL_CALL_BLOCKS_PER_TURN {
            break;
        }
        let Some(full) = caps.get(0) else { continue };
        let Some(inner) = caps.get(1) else { continue };
        let Ok(payload) = serde_json::from_str::<Value>(inner.as_str()) else {
            continue;
        };
        let items = match payload {
            Value::Array(arr) => arr,
            other => vec![other],
        };
        if items.is_empty()
            || items.len() > MAX_TOOL_CALL_BLOCKS_PER_TURN
            || !items.iter().all(Value::is_object)
        {
            continue;
        }
        let mut batch = Vec::new();
        let mut valid = true;
        for item in items {
            let Some(obj) = item.as_object() else {
                valid = false;
                break;
            };
            let name = obj
                .get("name")
                .or_else(|| obj.get("tool"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if name.is_empty()
                || name.len() > 128
                || !allowed_lower.contains(&name.to_ascii_lowercase())
            {
                valid = false;
                break;
            }
            let raw_args = obj
                .get("arguments")
                .or_else(|| obj.get("args"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let args = match raw_args {
                Value::Null => json!({}),
                Value::Object(_) => raw_args,
                _ => {
                    valid = false;
                    break;
                }
            };
            batch.push(ParsedDirectLineToolCall {
                id: format!("dl_fenced_{turn_idx}_{}", calls.len() + batch.len() + 1),
                name: name.to_string(),
                arguments: args,
            });
        }
        if valid && !batch.is_empty() {
            calls.extend(batch);
            consumed.push((full.start(), full.end()));
        }
    }
    if consumed.is_empty() {
        return content.to_string();
    }
    let mut out = String::new();
    let mut last = 0;
    for (s, e) in consumed {
        if s > last {
            out.push_str(&content[last..s]);
        }
        last = e;
    }
    if last < content.len() {
        out.push_str(&content[last..]);
    }
    out.trim().to_string()
}

/// Extract Direct Line `event` tool calls, `<tool_call>...</tool_call>` blocks, and allowlisted
/// untagged ```` ```json ```` tool call blocks while returning stripped markdown content.
pub fn extract_directline_tool_calls(
    content: &str,
    event_calls: &[(String, Value)],
    turn_idx: usize,
    allowed_tool_names: &HashSet<String>,
) -> ExtractedToolCalls {
    let mut calls: Vec<ParsedDirectLineToolCall> = event_calls
        .iter()
        .take(MAX_TOOL_CALL_BLOCKS_PER_TURN)
        .enumerate()
        .map(|(idx, (name, args))| ParsedDirectLineToolCall {
            id: format!("dl_ev_{turn_idx}_{}", idx + 1),
            name: name.clone(),
            arguments: args.clone(),
        })
        .collect();
    let mut parse_errors = Vec::new();
    let allowed_lower: HashSet<String> = allowed_tool_names
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();

    let mut clean_content = if content.is_empty() {
        String::new()
    } else {
        scan_and_extract_tag_blocks(content, turn_idx, 0, &mut calls, &mut parse_errors)
    };
    if calls.is_empty() && parse_errors.is_empty() && !allowed_lower.is_empty() {
        clean_content =
            extract_fenced_tool_calls(&clean_content, turn_idx, &allowed_lower, &mut calls);
    }

    ExtractedToolCalls {
        calls,
        parse_errors,
        clean_content,
    }
}
