use regex::Regex;
use serde_json::{json, Value};
use soclens_core::redaction::redact_secrets;
use std::sync::OnceLock;

const MAX_ADAPTIVE_CARD_DEPTH: usize = 32;
const MAX_ADAPTIVE_CARD_PARTS: usize = 128;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActivityStreamMeta {
    pub stream_type: String,
    pub stream_id: String,
    pub sequence: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessToolEvent {
    pub id: String,
    pub name: String,
    pub active: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HarnessEntities {
    pub thoughts: Vec<String>,
    pub tool_events: Vec<HarnessToolEvent>,
    pub is_thought_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanState {
    InProgress,
    Finished,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanTraceInfo {
    pub label: String,
    pub plan_state: Option<PlanState>,
}

fn collect_adaptive_card_text(val: &Value, depth: usize, out: &mut Vec<String>) {
    if depth > MAX_ADAPTIVE_CARD_DEPTH || out.len() >= MAX_ADAPTIVE_CARD_PARTS {
        return;
    }
    match val {
        Value::Object(map) => {
            let node_type = map.get("type").and_then(Value::as_str).unwrap_or("");
            if let Some(t) = map.get("text").and_then(Value::as_str) {
                let trimmed = t.trim();
                if !trimmed.is_empty() && out.len() < MAX_ADAPTIVE_CARD_PARTS {
                    out.push(trimmed.to_string());
                }
            }
            for key in ["title", "subtitle"] {
                if out.len() >= MAX_ADAPTIVE_CARD_PARTS {
                    break;
                }
                if key == "title" && node_type.eq_ignore_ascii_case("Action.OpenUrl") {
                    continue;
                }
                if let Some(s) = map.get(key).and_then(Value::as_str) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_string());
                    }
                }
            }
            if let Some(facts) = map.get("facts").and_then(Value::as_array) {
                for fact in facts {
                    if out.len() >= MAX_ADAPTIVE_CARD_PARTS {
                        break;
                    }
                    let k = fact
                        .get("title")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    let v = fact
                        .get("value")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if !k.is_empty() || !v.is_empty() {
                        out.push(format!("**{k}**: {v}"));
                    }
                }
            }
            for key in ["body", "items", "columns", "actions", "buttons", "content"] {
                if let Some(child) = map.get(key) {
                    collect_adaptive_card_text(child, depth + 1, out);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                if out.len() >= MAX_ADAPTIVE_CARD_PARTS {
                    break;
                }
                collect_adaptive_card_text(item, depth + 1, out);
            }
        }
        _ => {}
    }
}

/// Internal unredacted extraction used strictly for cumulative Direct Line streaming prefix diffing
/// before deltas enter `StreamingSecretRedactor`. Callers emitting text externally must use
/// `extract_activity_markdown` or `StreamingSecretRedactor`.
pub(super) fn extract_activity_markdown_raw(activity: &Value) -> String {
    const MAX_ACTIVITY_CITATIONS: usize = 32;
    let mut parts = Vec::new();
    if let Some(text) = activity.get("text").and_then(Value::as_str) {
        let t = text.trim();
        if !t.is_empty() {
            parts.push(t.to_string());
        }
    }
    if let Some(attachments) = activity.get("attachments").and_then(Value::as_array) {
        for att in attachments {
            let ctype = att
                .get("contentType")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if ctype == "application/vnd.microsoft.card.oauth" {
                continue;
            }
            if let Some(content) = att.get("content") {
                collect_adaptive_card_text(content, 0, &mut parts);
            }
        }
    }
    if let Some(entities) = activity.get("entities").and_then(Value::as_array) {
        let mut citations: Vec<String> = Vec::new();
        let mut seen_citations = std::collections::HashSet::new();
        for ent in entities {
            if citations.len() >= MAX_ACTIVITY_CITATIONS {
                break;
            }
            let url = ent
                .get("url")
                .or_else(|| ent.get("@id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if url.starts_with("http://") || url.starts_with("https://") {
                let label = ent
                    .get("name")
                    .or_else(|| ent.get("title"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(url);
                let line = format!("- [{label}]({url})");
                if seen_citations.insert(line.clone()) {
                    citations.push(line);
                }
            }
        }
        if !citations.is_empty() {
            parts.push(format!("Sources:\n{}", citations.join("\n")));
        }
    }
    parts.join("\n\n")
}

/// Render a Bot Framework / Copilot Studio activity (text + Adaptive Cards + citations) with redaction.
pub fn extract_activity_markdown(activity: &Value) -> String {
    redact_secrets(&extract_activity_markdown_raw(activity))
}

fn parse_seq(val: Option<&Value>) -> Option<i64> {
    let v = val?;
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

/// Extract normalized `(stream_type, stream_id, sequence)` from `channelData` or `streaminfo` entity.
pub fn extract_activity_stream_meta(activity: &Value) -> ActivityStreamMeta {
    let cd = activity.get("channelData");
    let mut stream_type = cd
        .and_then(|c| c.get("streamType"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let mut stream_id = cd
        .and_then(|c| c.get("streamId"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let mut sequence = parse_seq(cd.and_then(|c| c.get("streamSequence")));

    if let Some(entities) = activity.get("entities").and_then(Value::as_array) {
        for ent in entities {
            let etype = ent.get("type").and_then(Value::as_str).unwrap_or("").trim();
            if !etype.eq_ignore_ascii_case("streaminfo") {
                continue;
            }
            if stream_type.is_empty() {
                if let Some(st) = ent.get("streamType").and_then(Value::as_str) {
                    stream_type = st.trim().to_ascii_lowercase();
                }
            }
            if stream_id.is_empty() {
                if let Some(sid) = ent.get("streamId").and_then(Value::as_str) {
                    stream_id = sid.trim().to_string();
                }
            }
            if sequence.is_none() {
                sequence = parse_seq(ent.get("streamSequence"));
            }
        }
    }

    ActivityStreamMeta {
        stream_type,
        stream_id,
        sequence,
    }
}

/// Extract readable thinking label and `DynamicPlan*` state from a `trace` or `event` activity.
pub fn extract_trace_thinking_text(activity: &Value) -> PlanTraceInfo {
    let act_name = activity
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let low_name = act_name.to_ascii_lowercase();
    let plan_state = match low_name.as_str() {
        "dynamicplanreceived" | "dynamicplansteptriggered" | "dynamicplanstepbindupdate" => {
            Some(PlanState::InProgress)
        }
        "dynamicplanstepfinished" | "dynamicplanfinished" => Some(PlanState::Finished),
        _ => None,
    };

    let mut detail = String::new();
    if let Some(val) = activity.get("value").and_then(Value::as_object) {
        let thought = val
            .get("thought")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let task_id = val
            .get("taskDialogId")
            .or_else(|| val.get("stepId"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if !thought.is_empty() {
            detail = thought.to_string();
        } else if !task_id.is_empty() {
            let prefix = if act_name.is_empty() {
                "Step"
            } else {
                act_name
            };
            detail = format!("{prefix}: {task_id}");
        } else if let Some(steps) = val.get("steps").and_then(Value::as_array) {
            let clean_steps: Vec<String> = steps
                .iter()
                .take(5)
                .filter_map(|s| {
                    if let Some(obj) = s.as_object() {
                        obj.get("taskDialogId")
                            .or_else(|| obj.get("name"))
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|v| !v.is_empty())
                            .map(str::to_string)
                    } else {
                        s.as_str()
                            .map(str::trim)
                            .filter(|v| !v.is_empty())
                            .map(str::to_string)
                    }
                })
                .collect();
            if !clean_steps.is_empty() {
                detail = format!("Copilot Plan: {}", clean_steps.join(" -> "));
            }
        }
    }

    let fallback_label = activity
        .get("label")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| (!act_name.is_empty()).then(|| act_name.to_string()))
        .unwrap_or_else(|| extract_activity_markdown(activity));

    let raw_label = if !detail.is_empty() {
        detail
    } else {
        fallback_label
    };

    PlanTraceInfo {
        label: redact_secrets(raw_label.trim()),
        plan_state,
    }
}

/// Extract Copilot Studio / harness `thought` and `toolCall` entities from an activity.
pub fn extract_harness_entities(
    activity: &Value,
    stream_type: &str,
    rendered_text: &str,
) -> HarnessEntities {
    let Some(entities) = activity.get("entities").and_then(Value::as_array) else {
        return HarnessEntities::default();
    };
    let mut thoughts = Vec::new();
    let mut tool_events = Vec::new();

    for ent in entities {
        let Some(obj) = ent.as_object() else {
            continue;
        };
        let etype = obj
            .get("type")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if etype == "thought" {
            let t_val = obj
                .get("text")
                .or_else(|| obj.get("thought"))
                .or_else(|| obj.get("content"))
                .and_then(Value::as_str)
                .or_else(|| {
                    obj.get("properties")
                        .and_then(|p| p.get("thought"))
                        .and_then(Value::as_str)
                })
                .map(str::trim)
                .unwrap_or("");
            if !t_val.is_empty() {
                thoughts.push(redact_secrets(t_val));
            }
        } else if etype == "toolcall" || etype == "tool_call" {
            let tc_name = obj
                .get("name")
                .or_else(|| obj.get("toolName"))
                .or_else(|| obj.get("functionName"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("tool");
            let tc_id = obj
                .get("id")
                .or_else(|| obj.get("callId"))
                .or_else(|| obj.get("toolCallId"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(tc_name);
            let raw_status = obj
                .get("status")
                .or_else(|| obj.get("state"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let has_output = obj.get("result").is_some_and(|v| !v.is_null())
                || obj.get("output").is_some_and(|v| !v.is_null());
            let done = matches!(
                raw_status.as_str(),
                "completed"
                    | "complete"
                    | "finished"
                    | "done"
                    | "succeeded"
                    | "failed"
                    | "error"
                    | "cancelled"
                    | "canceled"
            ) || (raw_status.is_empty() && has_output);
            tool_events.push(HarnessToolEvent {
                id: redact_secrets(tc_id),
                name: redact_secrets(tc_name),
                active: !done,
            });
        }
    }

    let clean_rendered = redact_secrets(rendered_text.trim());
    let is_thought_only = !thoughts.is_empty()
        && !stream_type.eq_ignore_ascii_case("final")
        && (clean_rendered.is_empty() || thoughts.iter().any(|t| t == &clean_rendered));

    HarnessEntities {
        thoughts,
        tool_events,
        is_thought_only,
    }
}

/// Extract an explicit Direct Line `type == "event"` client tool invocation
/// (`soclens.tool_call`, `soclens_tool_call`, or `clientToolCall`).
pub fn extract_event_tool_call(activity: &Value) -> Option<(String, Value)> {
    let act_type = activity.get("type").and_then(Value::as_str)?.trim();
    if !act_type.eq_ignore_ascii_case("event") {
        return None;
    }
    let name = activity.get("name").and_then(Value::as_str)?.trim();
    if !matches!(
        name.to_ascii_lowercase().as_str(),
        "soclens.tool_call" | "soclens_tool_call" | "clienttoolcall"
    ) {
        return None;
    }
    let val = activity.get("value")?.as_object()?;
    let raw_tool_name = val
        .get("name")
        .or_else(|| val.get("tool"))
        .and_then(Value::as_str)?
        .trim();
    if raw_tool_name.is_empty() {
        return None;
    }
    let tool_name = if raw_tool_name.len() > 128 {
        format!(
            "invalid_oversized_tool:{}",
            &raw_tool_name[..raw_tool_name.floor_char_boundary(64)]
        )
    } else {
        raw_tool_name.to_string()
    };
    let raw_args = val
        .get("arguments")
        .or_else(|| val.get("args"))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let args = match raw_args {
        Value::Object(_) => raw_args,
        Value::Null => json!({}),
        Value::String(s) if s.trim().is_empty() => json!({}),
        Value::String(s) => serde_json::from_str::<Value>(&s)
            .ok()
            .filter(Value::is_object)?,
        _ => return None,
    };
    Some((tool_name, args))
}

fn transitional_start_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^\s*(?:now\s+(?:the\s+|for\s+|let(?:'s|\s+me)\s+|i(?:'ll|\s+will)\s+|we(?:'ll|\s+will)\s+|checking\b|searching\b|querying\b|looking\b|pulling\b|fetching\b|running\b|reviewing\b|inspecting\b|extracting\b|to\s+(?:check|search|query|inspect|pull|fetch)\b)|next(?:\s*,|\s+let(?:'s|\s+me)|\s+i(?:'ll|\s+will)|\s+checking|\s+searching|\s+querying|\s+pulling)|moving\s+on\s+to\b|let(?:'s|\s+me)\s+(?:now\s+)?(?:search|query|check|inspect|look\s+up|pull|fetch|verify|corroborate|extract|review)\b|i(?:'ll|'m\s+going\s+to|\s+will)\s+(?:now\s+)?(?:search|query|check|inspect|look\s+up|pull|fetch|extract)\b|(?:searching|querying|checking|fetching|pulling|extracting)\s+(?:the\s+|for\s+)?(?:splunk|notables?|risk\s+events?|sentinelone|s1|recorded\s+future|rf|logs?|alerts?|events?|extraction|iocs?|hosts?|endpoints?)\b)",
        )
        .expect("valid regex")
    })
}

fn sandbox_self_talk_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^\s*(?:(?:write|writing|save|saving|create|creating|put|putting)\s+(?:the\s+|a\s+|an\s+)?(?:python\s+|bash\s+|shell\s+|helper\s+|parser\s+)?(?:script|code|snippet|file)\b|(?:run|running|execute|executing)\s+(?:the\s+|a\s+|an\s+)?(?:python|bash|shell|script|code|command)\b|(?:let(?:'s|\s+me)|i(?:'ll|'m\s+going\s+to|\s+will))\s+(?:write|save|create|run|execute|parse|use\s+python)\b|command\s+failed\b|bash:\s*line\s+\d+|traceback\s*\(most\s+recent\s+call\s+last\):|(?:syntax|indentation|name|type|value|key|file)error:)",
        )
        .expect("valid regex")
    })
}

fn recommendation_hdr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:recommended\s+next\s+steps|next\s+steps\s+for|remediation\s+steps)\b")
            .expect("valid regex")
    })
}

fn structured_final_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?im)(?:^\s*#{1,4}\s+\S|\bVERDICT\s*:)").expect("valid regex"))
}

/// Return `true` when a short Copilot message is mid-step or sandbox narration rather than a finished answer.
pub fn is_transitional_copilot_text(text: &str) -> bool {
    let stripped = text.trim();
    if stripped.is_empty() || stripped.len() > 450 {
        return false;
    }
    let low = stripped.to_ascii_lowercase();
    if low.contains("<tool_call") || low.contains("\"arguments\"") {
        return false;
    }
    if recommendation_hdr_re().is_match(stripped) || structured_final_re().is_match(stripped) {
        return false;
    }
    let lines: Vec<&str> = stripped.lines().map(str::trim).collect();
    let first_line = lines.first().copied().unwrap_or("");
    if transitional_start_re().is_match(first_line) || sandbox_self_talk_re().is_match(first_line) {
        return true;
    }
    let last_line = lines.last().copied().unwrap_or("");
    if last_line != first_line
        && (transitional_start_re().is_match(last_line)
            || sandbox_self_talk_re().is_match(last_line))
    {
        return true;
    }
    stripped.len() <= 200
        && (stripped.ends_with("...") || stripped.ends_with('…') || stripped.ends_with(':'))
}

/// Detect mid-step Copilot search/narration prose emitted before executing remaining searches.
pub fn looks_like_incomplete_copilot_response(content: &str) -> bool {
    if is_transitional_copilot_text(content) {
        return true;
    }
    let stripped = content.trim();
    if stripped.is_empty() || stripped.len() > 1800 {
        return false;
    }
    if recommendation_hdr_re().is_match(stripped) || structured_final_re().is_match(stripped) {
        return false;
    }
    let mut in_fence = false;
    for raw_line in stripped.lines() {
        let line = raw_line.trim();
        if line.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if transitional_start_re().is_match(line) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_adaptive_cards_citations_and_skips_oauth_cards() {
        let act = json!({
            "type": "message",
            "text": "Primary finding for 198.51.100.42.",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.oauth",
                    "content": { "text": "Sign in secret prompt" }
                },
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "type": "AdaptiveCard",
                        "body": [
                            { "type": "TextBlock", "text": "Severity: High" },
                            { "type": "FactSet", "facts": [{ "title": "Verdict", "value": "Malicious" }] }
                        ],
                        "actions": [
                            { "type": "Action.OpenUrl", "title": "Open Portal" }
                        ]
                    }
                }
            ],
            "entities": [
                { "type": " Citation ", "name": "MITRE T1059", "url": "https://kb.example.test/techniques/T1059/" }
            ]
        });
        let md = extract_activity_markdown(&act);
        assert!(md.contains("Primary finding for 198.51.100.42."));
        assert!(md.contains("Severity: High"));
        assert!(md.contains("**Verdict**: Malicious"));
        assert!(!md.contains("Sign in secret prompt"));
        assert!(!md.contains("Open Portal"));
        assert!(md.contains("Sources:\n- [MITRE T1059](https://kb.example.test/techniques/T1059/)"));
    }

    #[test]
    fn extracts_stream_meta_from_channel_data_or_streaminfo_entity() {
        let cd_act = json!({
            "type": "typing",
            "channelData": { "streamType": "Streaming", "streamId": "str-1", "streamSequence": 3 }
        });
        assert_eq!(
            extract_activity_stream_meta(&cd_act),
            ActivityStreamMeta {
                stream_type: "streaming".into(),
                stream_id: "str-1".into(),
                sequence: Some(3),
            }
        );

        let ent_act = json!({
            "type": "message",
            "entities": [
                { "type": "streaminfo", "streamType": "informative", "streamId": "str-2", "streamSequence": "7" }
            ]
        });
        assert_eq!(
            extract_activity_stream_meta(&ent_act),
            ActivityStreamMeta {
                stream_type: "informative".into(),
                stream_id: "str-2".into(),
                sequence: Some(7),
            }
        );
    }

    #[test]
    fn extracts_dynamic_plan_trace_and_harness_entities() {
        let plan_act = json!({
            "type": "event",
            "name": "DynamicPlanReceived",
            "value": {
                "steps": [
                    { "taskDialogId": "CheckLocalQueue" },
                    { "name": "QuerySplunkNotables" }
                ]
            }
        });
        let info = extract_trace_thinking_text(&plan_act);
        assert_eq!(info.plan_state, Some(PlanState::InProgress));
        assert_eq!(
            info.label,
            "Copilot Plan: CheckLocalQueue -> QuerySplunkNotables"
        );

        let fin_act = json!({
            "type": "trace",
            "name": "DynamicPlanFinished",
            "value": { "thought": "Correlated notable events with endpoint telemetry." }
        });
        let fin_info = extract_trace_thinking_text(&fin_act);
        assert_eq!(fin_info.plan_state, Some(PlanState::Finished));
        assert_eq!(
            fin_info.label,
            "Correlated notable events with endpoint telemetry."
        );

        let ent_act = json!({
            "type": "typing",
            "text": "Inspecting host telemetry",
            "entities": [
                { "type": "thought", "text": "Inspecting host telemetry" },
                { "type": "toolCall", "id": "tc-1", "name": "splunk_search", "status": "in_progress" },
                { "type": "tool_call", "callId": "tc-2", "toolName": "osint_lookup_ioc", "status": "completed" }
            ]
        });
        let harness = extract_harness_entities(&ent_act, "streaming", "Inspecting host telemetry");
        assert_eq!(harness.thoughts, vec!["Inspecting host telemetry"]);
        assert!(harness.is_thought_only);
        assert_eq!(harness.tool_events.len(), 2);
        assert!(harness.tool_events[0].active);
        assert!(!harness.tool_events[1].active);
    }

    #[test]
    fn detects_transitional_and_sandbox_narration_vs_final_answers() {
        assert!(is_transitional_copilot_text(
            "Now let me check Splunk notables for 198.51.100.42..."
        ));
        assert!(is_transitional_copilot_text(
            "Writing a Python script to parse the JSON payload."
        ));
        assert!(looks_like_incomplete_copilot_response(
            "Found 2 local sightings.\nNext let me search SentinelOne threats for hostsrv01"
        ));

        assert!(!is_transitional_copilot_text(
            "<tool_call>{\"name\":\"splunk_search\",\"arguments\":{\"spl\":\"index=main\"}}</tool_call>"
        ));
        assert!(!is_transitional_copilot_text(
            "## Verdict & Severity\n**Verdict**: Benign Positive\n### Recommended Next Steps\n- Monitor host."
        ));
    }

    #[test]
    fn extracts_explicit_directline_event_tool_call() {
        let ev = json!({
            "type": "event",
            "name": "soclens.tool_call",
            "value": {
                "name": "local_lookup_ioc_sightings",
                "arguments": { "indicator": "198.51.100.42" }
            }
        });
        let (name, args) = extract_event_tool_call(&ev).expect("should parse event tool call");
        assert_eq!(name, "local_lookup_ioc_sightings");
        assert_eq!(args["indicator"], "198.51.100.42");
    }
}
