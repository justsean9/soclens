//! Persistent `swarm_artifacts` offload/summarization, virtual mission-scoped
//! `read_swarm_artifact` execution with forensic auditing, and 70%-window worker
//! message compaction (`T-01`, `T-02`, `T-04`).

use super::evidence::{
    build_artifact_envelope, extract_evidence_entities, push_unique_bounded as push_uniq,
    sanitize_artifact_text as sanitize, trunc_utf8,
};
use crate::prompt_safety::wrap_untrusted_data;
use crate::providers::redact_json_value;
use crate::providers::routing::estimate_json_messages_tokens;
use crate::tool_exec::ToolExecutionOutput;
use crate::AiError;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde_json::{json, Map, Value};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    normalize_chat_tenant_id, ForensicAuditLog, SwarmArtifactRecord, MAX_SWARM_ARTIFACT_BYTES,
};
use soclens_storage::{audit_repo, swarm_v2_repo, StorageEngine};
use std::collections::HashSet;
use std::sync::LazyLock;
use uuid::Uuid;

pub use super::dag::READ_SWARM_ARTIFACT_TOOL;
pub use super::evidence::{is_valid_swarm_artifact_id, SWARM_ARTIFACT_ID_MAX_LEN};
pub use super::roles::read_swarm_artifact_tool_declaration;

/// Tool outputs strictly larger than `4 KiB` are offloaded to `swarm_artifacts`.
pub const SWARM_ARTIFACT_INLINE_MAX_BYTES: usize = 4 * 1024;
/// Default character page size for `read_swarm_artifact`.
pub const SWARM_ARTIFACT_READ_DEFAULT_MAX_CHARS: usize = 4_096;
/// Maximum character page size for `read_swarm_artifact`.
pub const SWARM_ARTIFACT_READ_MAX_CHARS: usize = 8_192;
/// Maximum allowed byte length for `contains_filter`.
pub const SWARM_ARTIFACT_FILTER_MAX_LEN: usize = 256;
/// Context-window fill percentage triggering worker turn compaction.
pub const SWARM_COMPACTION_TRIGGER_PERCENT: usize = 70;

const MAX_SCOPE: usize = 256;
const RETAIN_RECENT: usize = 4;
const DENIED_MSG: &str = "Artifact not found or access denied.";

static ART_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bart_[A-Za-z0-9_-]{1,124}\b").unwrap());
static RFC3339_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:\d{2})\b")
        .unwrap()
});
static ENTITY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:T\d{4}(?:\.\d{3})?|CVE-\d{4}-\d{4,7}|svc_[A-Za-z0-9_-]{2,40}|WIN-[A-Za-z0-9-]{2,24}|[A-Za-z][A-Za-z0-9-]{1,24}-\d{2,6})\b",
    )
    .unwrap()
});

/// Scope binding artifact persistence and reads strictly to `(mission_id, workspace_id, tenant_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmArtifactContext {
    pub mission_id: String,
    pub workspace_id: String,
    pub tenant_id: String,
    pub worker_id: String,
    pub actor: String,
}

/// Result returned by [`persist_and_summarize_tool_output`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedToolOutput {
    pub prompt_text: String,
    pub artifact_id: Option<String>,
    pub offloaded: bool,
    pub original_bytes: usize,
    pub stored_bytes: usize,
    pub entities: Vec<String>,
}

fn non_empty<'a>(raw: &'a str, fallback: &'a str) -> &'a str {
    let t = raw.trim();
    if t.is_empty() {
        fallback
    } else {
        t
    }
}

fn validate_scope(ctx: &SwarmArtifactContext) -> Result<(&str, &str, String), AiError> {
    let m = ctx.mission_id.trim();
    let w = ctx.workspace_id.trim();
    let t = normalize_chat_tenant_id(&ctx.tenant_id);
    if m.is_empty() || w.is_empty() || [m, w, t.as_str()].iter().any(|s| s.len() > MAX_SCOPE) {
        return Err(AiError::PermissionDenied(
            "Invalid swarm artifact scope.".into(),
        ));
    }
    Ok((m, w, t))
}

/// Keep sanitized, untrusted-wrapped tool outputs `<= 4 KiB` inline; offload larger outputs
/// (capped at `MAX_SWARM_ARTIFACT_BYTES`) to `swarm_artifacts` and return a `< 4 KiB` envelope.
pub async fn persist_and_summarize_tool_output(
    storage: &StorageEngine,
    ctx: &SwarmArtifactContext,
    tool_name: &str,
    raw_output: &str,
    bisection_window: Option<&str>,
) -> Result<PersistedToolOutput, AiError> {
    let (mid, wid, tid) = validate_scope(ctx)?;
    let tool_raw = sanitize(tool_name.trim());
    let tool = non_empty(trunc_utf8(tool_raw.trim(), 128), "unknown_tool");
    let win = bisection_window
        .map(|w| trunc_utf8(sanitize(w.trim()).trim(), 128).to_string())
        .filter(|s| !s.is_empty());
    let orig = raw_output.len();
    let clean = sanitize(raw_output);
    let (mut entities, mut seen) = (Vec::new(), HashSet::new());
    for raw in extract_evidence_entities(&clean) {
        let c = sanitize(&raw);
        push_uniq(&mut entities, &mut seen, c.trim(), 25);
    }
    if orig <= SWARM_ARTIFACT_INLINE_MAX_BYTES && clean.len() <= SWARM_ARTIFACT_INLINE_MAX_BYTES {
        return Ok(PersistedToolOutput {
            prompt_text: wrap_untrusted_data("swarm_tool_output", &clean),
            artifact_id: None,
            offloaded: false,
            original_bytes: orig,
            stored_bytes: 0,
            entities,
        });
    }
    let capped = clean.len() > MAX_SWARM_ARTIFACT_BYTES;
    let resan = sanitize(trunc_utf8(&clean, MAX_SWARM_ARTIFACT_BYTES));
    let payload = trunc_utf8(&resan, MAX_SWARM_ARTIFACT_BYTES).to_string();
    let wn = win
        .as_deref()
        .map(|w| format!(", window {w}"))
        .unwrap_or_default();
    let sum = format!(
        "Offloaded {tool} ({} bytes stored, {orig} raw{wn})",
        payload.len()
    );
    let rec = SwarmArtifactRecord {
        id: format!("art_{}", Uuid::new_v4().simple()),
        mission_id: mid.into(),
        workspace_id: wid.into(),
        tenant_id: tid,
        worker_id: non_empty(&ctx.worker_id, "swarm_worker").into(),
        tool_name: tool.into(),
        summary: trunc_utf8(&sum, 512).into(),
        redacted_payload: payload,
        byte_len: 0,
        entities: entities.clone(),
        bisection_window: win.clone(),
        created_at: Utc::now(),
    };
    let stored = swarm_v2_repo::insert_artifact(&storage.pool, &rec).await?;
    let prompt_text = build_artifact_envelope(
        &stored,
        tool,
        orig,
        capped,
        win.as_deref(),
        &entities,
        SWARM_ARTIFACT_INLINE_MAX_BYTES,
    );
    Ok(PersistedToolOutput {
        prompt_text,
        artifact_id: Some(stored.id),
        offloaded: true,
        original_bytes: orig,
        stored_bytes: stored.byte_len,
        entities: stored.entities,
    })
}

async fn audit_read(
    storage: &StorageEngine,
    ctx: &SwarmArtifactContext,
    art: &str,
    status: &str,
    reason: &str,
    extra: &str,
) {
    let actor = non_empty(&ctx.actor, non_empty(&ctx.worker_id, "swarm_worker"));
    let tid = normalize_chat_tenant_id(&ctx.tenant_id);
    let ap: String = redact_secrets(art).chars().take(64).collect();
    let (w, m, wk) = (
        ctx.workspace_id.trim(),
        ctx.mission_id.trim(),
        ctx.worker_id.trim(),
    );
    let detail = format!("tool={READ_SWARM_ARTIFACT_TOOL} worker={wk} reason={reason} {extra}");
    let log = ForensicAuditLog {
        id: format!("aud_{}", Uuid::new_v4().simple()),
        actor: redact_secrets(actor),
        action: "swarm_artifact_read".into(),
        target: redact_secrets(&format!("{w}:{tid}:{m}:{ap}")),
        status: status.into(),
        detail: redact_secrets(&detail),
        created_at: Utc::now(),
    };
    let _ = audit_repo::append_audit_log(&storage.pool, &log).await;
}

async fn deny(
    st: &StorageEngine,
    ctx: &SwarmArtifactContext,
    art: &str,
    reason: &str,
    msg: &str,
) -> AiError {
    audit_read(st, ctx, art, "denied", reason, "").await;
    AiError::PermissionDenied(msg.into())
}

fn parse_u(obj: &Map<String, Value>, k: &str, def: usize) -> Option<usize> {
    match obj.get(k) {
        None | Some(Value::Null) => Some(def),
        Some(v) => v.as_u64().map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
    }
}

type ParsedReadArgs<'a> = (&'a str, usize, usize, Option<&'a str>);
type ReadArgErr<'a> = (&'a str, &'static str, &'static str);

fn parse_read_args(args: &Value) -> Result<ParsedReadArgs<'_>, ReadArgErr<'_>> {
    let Some(obj) = args.as_object() else {
        return Err(("", "invalid_args", "Arguments must be a JSON object."));
    };
    let id = obj.get("artifact_id").and_then(Value::as_str).unwrap_or("");
    if !is_valid_swarm_artifact_id(id) {
        return Err((id, "invalid_artifact_id", "Invalid artifact_id."));
    }
    let off =
        parse_u(obj, "offset_chars", 0).ok_or((id, "invalid_offset", "Invalid offset_chars."))?;
    let raw_max = parse_u(obj, "max_chars", SWARM_ARTIFACT_READ_DEFAULT_MAX_CHARS).ok_or((
        id,
        "invalid_max_chars",
        "Invalid max_chars.",
    ))?;
    let filt = match obj.get("contains_filter") {
        None | Some(Value::Null) => None,
        Some(Value::String(s))
            if s.len() <= SWARM_ARTIFACT_FILTER_MAX_LEN
                && !s.chars().any(|c| c.is_control() && c != '\t') =>
        {
            (!s.is_empty()).then_some(s.as_str())
        }
        Some(_) => return Err((id, "invalid_filter", "Invalid contains_filter parameter.")),
    };
    let max = raw_max.clamp(1, SWARM_ARTIFACT_READ_MAX_CHARS);
    Ok((id, off, max, filt))
}

/// Execute the virtual read-only `read_swarm_artifact` tool strictly bound to
/// `(mission_id, workspace_id, tenant_id)`, recording a redacted forensic audit row on every call.
pub async fn execute_read_swarm_artifact_tool(
    storage: &StorageEngine,
    ctx: &SwarmArtifactContext,
    args: &Value,
) -> Result<ToolExecutionOutput, AiError> {
    let Ok((mid, wid, tid)) = validate_scope(ctx) else {
        let msg = "Invalid swarm artifact scope.";
        return Err(deny(storage, ctx, "", "invalid_scope", msg).await);
    };
    let (id, off, max, filt) = match parse_read_args(args) {
        Ok(p) => p,
        Err((a, r, m)) => return Err(deny(storage, ctx, a, r, m).await),
    };
    let art = match swarm_v2_repo::get_artifact(&storage.pool, id, wid, &tid).await {
        Ok(Some(row)) => row,
        Ok(None) => return Err(deny(storage, ctx, id, "not_found_or_scope", DENIED_MSG).await),
        Err(e) => {
            audit_read(storage, ctx, id, "error", "storage_error", "").await;
            return Err(AiError::Storage(e));
        }
    };
    if art.mission_id != mid || art.workspace_id != wid || art.tenant_id != tid {
        return Err(deny(storage, ctx, id, "mission_mismatch", DENIED_MSG).await);
    }
    let clean = sanitize(&art.redacted_payload);
    let src = match filt {
        Some(n) => {
            let low = n.to_lowercase();
            clean
                .lines()
                .filter(|l| l.to_lowercase().contains(&low))
                .collect::<Vec<_>>()
                .join("\n")
        }
        None => clean,
    };
    let total = src.chars().count();
    let slice: String = src.chars().skip(off).take(max).collect();
    let ret = slice.chars().count();
    let next = off.saturating_add(ret);
    let more = next < total;
    let wrapped = wrap_untrusted_data("swarm_artifact", &sanitize(&slice));
    let tool = sanitize(&art.tool_name);
    let win = art.bisection_window.as_deref().map(sanitize);
    let ents: Vec<String> = art.entities.iter().map(|e| sanitize(e)).collect();
    let is_filt = filt.is_some();
    let meta = format!(
        "offset={off} max={max} returned={ret} total={total} filtered={is_filt} has_more={more}"
    );
    audit_read(storage, ctx, id, "ok", "allowed", &meta).await;
    Ok(ToolExecutionOutput {
        summary: format!("Read {ret}/{total} chars from {} (offset {off})", art.id),
        result_json: redact_json_value(&json!({
            "artifact_id": art.id, "tool_name": tool, "byte_len": art.byte_len,
            "total_chars": total, "offset_chars": off, "max_chars": max, "returned_chars": ret,
            "has_more": more, "next_offset_chars": more.then_some(next),
            "filtered": is_filt, "bisection_window": win, "entities": ents, "content": wrapped,
        })),
        status: "ok".into(),
        matched_findings: ents,
        sigma_card: None,
        bisection_window: win,
    })
}

fn is_tool_result(msg: &Value) -> bool {
    let has = |k, f: fn(&Value) -> bool| {
        msg.get(k)
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(f))
    };
    matches!(
        msg.get("role").and_then(Value::as_str),
        Some("tool" | "function")
    ) || has("content", |x| {
        x.get("type").and_then(Value::as_str) == Some("tool_result")
    }) || has("parts", |x| x.get("functionResponse").is_some())
}

fn walk_strings(val: &Value, out: &mut Vec<String>, depth: usize) {
    if depth >= 32 {
        return;
    }
    match val {
        Value::String(s) if !s.is_empty() => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|v| walk_strings(v, out, depth + 1)),
        Value::Object(m) => m.values().for_each(|v| walk_strings(v, out, depth + 1)),
        _ => {}
    }
}

fn build_checkpoint(folded: &[Value], now: DateTime<Utc>, gemini: bool, digest_on: bool) -> Value {
    let (mut arts, mut sa, mut tss, mut st) =
        (Vec::new(), HashSet::new(), Vec::new(), HashSet::new());
    let (mut ents, mut se, mut digest) = (Vec::new(), HashSet::new(), Vec::new());
    for msg in folded {
        let red = redact_json_value(msg);
        let role = red.get("role").and_then(Value::as_str).unwrap_or("turn");
        let mut leaves = Vec::new();
        walk_strings(&red, &mut leaves, 0);
        let joined = sanitize(&leaves.join("\n"));
        for m in ART_ID_RE.find_iter(&joined) {
            if is_valid_swarm_artifact_id(m.as_str()) {
                push_uniq(&mut arts, &mut sa, m.as_str(), 256);
            }
        }
        for m in RFC3339_RE.find_iter(&joined) {
            push_uniq(&mut tss, &mut st, m.as_str(), 128);
        }
        for ioc in extract_evidence_entities(&joined) {
            let c = sanitize(&ioc);
            if !c.starts_with("art_") {
                push_uniq(&mut ents, &mut se, c.trim(), 128);
            }
        }
        for tok in ENTITY_RE.find_iter(&joined).map(|m| m.as_str()) {
            if !tok.starts_with("art_") && !st.contains(&tok.to_ascii_lowercase()) {
                push_uniq(&mut ents, &mut se, tok, 128);
            }
        }
        if digest_on && digest.len() < 16 {
            if let Some(line) = joined.lines().map(str::trim).find(|l| !l.is_empty()) {
                let snip: String = line.chars().take(160).collect();
                digest.push(format!("- [{role}] {snip}"));
            }
        }
    }
    let pairs = [
        ("Artifact IDs", &arts),
        ("Timestamps", &tss),
        ("Entities", &ents),
    ];
    let mut secs: Vec<String> = pairs
        .into_iter()
        .filter(|(_, xs)| !xs.is_empty())
        .map(|(lbl, xs)| format!("{lbl}: {}", xs.join(", ")))
        .collect();
    if !digest.is_empty() {
        secs.push(format!("Turn Digest:\n{}", digest.join("\n")));
    }
    if secs.is_empty() {
        secs.push(format!("Folded {} prior messages.", folded.len()));
    }
    let wrapped = wrap_untrusted_data("compacted_turn_checkpoint", &sanitize(&secs.join("\n")));
    let (ts, n) = (now.to_rfc3339(), folded.len());
    let text = format!("<compacted_turn_checkpoint generated_at=\"{ts}\" folded_messages=\"{n}\">\n{wrapped}\n</compacted_turn_checkpoint>");
    if gemini {
        json!({ "role": "user", "parts": [{ "text": text }] })
    } else {
        json!({ "role": "user", "content": text })
    }
}

/// Fold older worker turns into a single redacted `<compacted_turn_checkpoint>` message when
/// `estimate_json_messages_tokens(messages, tools) >= (model_max_tokens * 70) / 100`.
pub fn compact_worker_messages_if_needed(
    messages: &[Value],
    tools: &[Value],
    model_max_tokens: usize,
    now: DateTime<Utc>,
) -> (Vec<Value>, bool) {
    let thresh = model_max_tokens.saturating_mul(SWARM_COMPACTION_TRIGGER_PERCENT) / 100;
    let est0 = estimate_json_messages_tokens(messages, tools);
    if model_max_tokens == 0 || messages.is_empty() || est0 < thresh {
        return (messages.to_vec(), false);
    }
    let role_of = |i: usize| messages[i].get("role").and_then(Value::as_str);
    let mut pre = 0;
    while pre < messages.len() && role_of(pre) == Some("system") {
        pre += 1;
    }
    if pre < messages.len() && role_of(pre) == Some("user") && !is_tool_result(&messages[pre]) {
        pre += 1;
    }
    let redact_all = || (messages.iter().map(redact_json_value).collect(), false);
    if pre >= messages.len() {
        return redact_all();
    }
    let gemini = messages
        .iter()
        .any(|m| m.get("parts").and_then(Value::as_array).is_some());
    let prefix: Vec<Value> = messages[..pre].iter().map(redact_json_value).collect();
    let mut best: Option<(usize, Vec<Value>)> = None;
    for tail in (0..=RETAIN_RECENT).rev() {
        let mut suf = messages.len().saturating_sub(tail).max(pre);
        while suf < messages.len() && is_tool_result(&messages[suf]) {
            suf += 1;
        }
        if suf <= pre {
            continue;
        }
        for digest_on in [true, false] {
            let mut cand = Vec::with_capacity(pre + 1 + messages.len() - suf);
            cand.extend(prefix.iter().cloned());
            cand.push(build_checkpoint(
                &messages[pre..suf],
                now,
                gemini,
                digest_on,
            ));
            cand.extend(messages[suf..].iter().map(redact_json_value));
            let est = estimate_json_messages_tokens(&cand, tools);
            if est < thresh {
                return (cand, true);
            }
            if best.as_ref().is_none_or(|(b, _)| est < *b) {
                best = Some((est, cand));
            }
        }
    }
    best.map_or_else(redact_all, |(_, v)| (v, true))
}
