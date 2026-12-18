use super::{LlmStreamRequest, StreamDelta, StreamDeltaTx};
use crate::AiError;
use reqwest::Client;
use serde_json::Value;
use sha2::{Digest, Sha256};
use soclens_connectors::http_client::{
    ensure_no_redirect_status, read_bounded_json, read_bounded_text,
    validate_and_encode_path_segment, validate_outbound_url, MAX_ERROR_BODY_BYTES,
};
use soclens_core::redaction::redact_secrets;
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const DEFAULT_DIRECTLINE_BASE_URL: &str = "https://directline.botframework.com/v3/directline";
pub const MAX_DIRECTLINE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_DIRECTLINE_SESSIONS: usize = 128;
pub const MAX_SEEN_ACTIVITY_IDS: usize = 512;

#[derive(Debug, Clone, Copy)]
pub struct DirectLinePollConfig {
    pub initial_delay: Duration,
    pub poll_interval: Duration,
    pub follow_up_delay: Duration,
    pub max_wait: Duration,
    pub max_polls: usize,
}

impl Default for DirectLinePollConfig {
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_millis(350),
            poll_interval: Duration::from_millis(1000),
            follow_up_delay: Duration::from_millis(500),
            max_wait: Duration::from_secs(90),
            max_polls: 120,
        }
    }
}

#[derive(Clone)]
struct DirectLineSession {
    encoded_conversation_id: String,
    token: Zeroizing<String>,
    user_id: String,
    watermark: Option<String>,
    expires_at: Instant,
    last_used_at: Instant,
    last_context_hash: Option<String>,
    seen_ids: VecDeque<String>,
    prior_sent_ids: VecDeque<String>,
}

static SESSION_CACHE: OnceLock<Mutex<(u64, HashMap<String, DirectLineSession>)>> = OnceLock::new();

fn session_cache() -> &'static Mutex<(u64, HashMap<String, DirectLineSession>)> {
    SESSION_CACHE.get_or_init(|| Mutex::new((0, HashMap::new())))
}

/// Scrub and evict all cached Direct Line conversation tokens on workspace lock,
/// advancing the cache epoch so in-flight turns cannot re-populate stale tokens.
pub fn clear_directline_session_cache() {
    if let Ok(mut guard) = session_cache().lock() {
        guard.0 = guard.0.wrapping_add(1);
        guard.1.clear();
    }
}

fn current_cache_epoch() -> u64 {
    session_cache().lock().map(|g| g.0).unwrap_or(0)
}

pub fn validate_directline_base_url(raw: &str) -> Result<String, AiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_DIRECTLINE_BASE_URL.to_string());
    }
    if trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_ascii_whitespace())
    {
        return Err(AiError::Provider(
            "Direct Line base URL must not contain query strings, fragments, backslashes, or whitespace.".into(),
        ));
    }
    let parsed = validate_outbound_url(trimmed)
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

pub fn validate_directline_token_endpoint(raw: &str) -> Result<String, AiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AiError::Provider(
            "Copilot Studio Token Endpoint cannot be empty.".into(),
        ));
    }
    if trimmed.contains('\\')
        || trimmed.contains('#')
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_ascii_whitespace())
    {
        return Err(AiError::Provider(
            "Copilot Studio Token Endpoint must not contain backslashes, fragments, control characters, or whitespace.".into(),
        ));
    }
    validate_outbound_url(trimmed)
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    Ok(trimmed.to_string())
}

fn compute_session_cache_key(session_key: &str, base_url: &str, auth_material: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(session_key.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(base_url.trim().trim_end_matches('/').as_bytes());
    hasher.update(b"\0");
    hasher.update(auth_material.trim().as_bytes());
    hex::encode(hasher.finalize())
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn cache_get(cache_key: &str) -> Option<DirectLineSession> {
    let mut guard = session_cache().lock().ok()?;
    let entry = guard.1.get_mut(cache_key)?;
    entry.last_used_at = Instant::now();
    Some(entry.clone())
}

fn cache_put(cache_key: String, mut session: DirectLineSession, expected_epoch: u64) {
    session.last_used_at = Instant::now();
    if let Ok(mut guard) = session_cache().lock() {
        if guard.0 != expected_epoch {
            return;
        }
        if guard.1.len() >= MAX_DIRECTLINE_SESSIONS && !guard.1.contains_key(&cache_key) {
            if let Some(oldest_key) = guard
                .1
                .iter()
                .min_by_key(|(_, v)| v.last_used_at)
                .map(|(k, _)| k.clone())
            {
                guard.1.remove(&oldest_key);
            }
        }
        guard.1.insert(cache_key, session);
    }
}

fn cache_remove(cache_key: &str) {
    if let Ok(mut guard) = session_cache().lock() {
        guard.1.remove(cache_key);
    }
}

fn is_tool_boilerplate_line(line: &str) -> bool {
    let t = line.trim();
    t.starts_with("[Per-Chat Tool Mode:") || t.starts_with("[Active Per-Chat Tools ")
}

fn clean_directline_system_context(system_prompt: &str) -> String {
    system_prompt
        .lines()
        .filter(|line| !is_tool_boilerplate_line(line))
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

pub fn format_directline_activity_text(
    system_prompt: &str,
    user_prompt: &str,
    context_changed: bool,
) -> String {
    let clean_user = redact_secrets(user_prompt.trim());
    let clean_ctx = redact_secrets(&clean_directline_system_context(system_prompt));
    if context_changed && !clean_ctx.is_empty() {
        format!("{clean_ctx}\n\nUser request:\n{clean_user}")
    } else {
        clean_user
    }
}

fn scrub_directline_error(msg: &str, creds: &[&str]) -> String {
    let mut scrubbed = msg.to_string();
    for &c in creds {
        let trimmed = c.trim();
        if !trimmed.is_empty() {
            scrubbed = scrubbed.replace(trimmed, "[REDACTED]");
        }
    }
    redact_secrets(&scrubbed)
}

async fn read_error_detail(resp: reqwest::Response, creds: &[&str]) -> String {
    let status = resp.status();
    let body = read_bounded_text(resp, MAX_ERROR_BODY_BYTES)
        .await
        .unwrap_or_default();
    let redacted = scrub_directline_error(body.trim(), creds);
    if redacted.is_empty() {
        format!("HTTP {status}")
    } else {
        format!("HTTP {status}: {redacted}")
    }
}

async fn fetch_token_from_endpoint(
    client: &Client,
    token_endpoint: &str,
) -> Result<(Zeroizing<String>, u64), AiError> {
    let validated = validate_directline_token_endpoint(token_endpoint)?;
    let creds = [token_endpoint, validated.as_str()];
    let resp = client
        .get(&validated)
        .send()
        .await
        .map_err(|e| AiError::Provider(scrub_directline_error(&e.to_string(), &creds)))?;
    ensure_no_redirect_status(resp.status().as_u16(), "Direct Line")
        .map_err(|e| AiError::Provider(scrub_directline_error(&e.to_string(), &creds)))?;
    if !resp.status().is_success() {
        let detail = read_error_detail(resp, &creds).await;
        return Err(AiError::Provider(format!(
            "Copilot Studio token endpoint error ({detail})"
        )));
    }
    let json = read_bounded_json(resp, MAX_DIRECTLINE_RESPONSE_BYTES)
        .await
        .map_err(|e| AiError::Provider(scrub_directline_error(&e.to_string(), &creds)))?;
    let token = json["token"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AiError::Provider("Copilot Studio token endpoint returned no token.".into())
        })?;
    let expires_in = json["expires_in"].as_u64().unwrap_or(1800).clamp(60, 86400);
    Ok((Zeroizing::new(token.to_string()), expires_in))
}

async fn start_conversation(
    client: &Client,
    base_url: &str,
    secret_or_token: &str,
    token_endpoint: Option<&str>,
) -> Result<DirectLineSession, AiError> {
    let (auth_token, fallback_expires) = if !secret_or_token.trim().is_empty() {
        (Zeroizing::new(secret_or_token.trim().to_string()), 1800_u64)
    } else if let Some(ep) = token_endpoint.map(str::trim).filter(|s| !s.is_empty()) {
        fetch_token_from_endpoint(client, ep).await?
    } else {
        return Err(AiError::Provider(
            "No Copilot Studio Direct Line secret or token endpoint configured.".into(),
        ));
    };

    let url = format!("{base_url}/conversations");
    let resp = client
        .post(&url)
        .bearer_auth(auth_token.as_str())
        .body(Vec::new())
        .send()
        .await
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    ensure_no_redirect_status(resp.status().as_u16(), "Direct Line")
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    if !resp.status().is_success() {
        let detail = read_error_detail(resp, &[auth_token.as_str()]).await;
        return Err(AiError::Provider(format!(
            "Direct Line start conversation failed ({detail})"
        )));
    }
    let json = read_bounded_json(resp, MAX_DIRECTLINE_RESPONSE_BYTES)
        .await
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    let conversation_id = json["conversationId"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AiError::Provider(
                "Direct Line start conversation response missing conversationId.".into(),
            )
        })?
        .to_string();
    let encoded_conversation_id = validate_and_encode_path_segment(&conversation_id)
        .map_err(|e| AiError::Provider(format!("Invalid Direct Line conversationId: {e}")))?;
    let session_token = json["token"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_string()))
        .unwrap_or_else(|| auth_token.clone());
    let expires_in = json["expires_in"]
        .as_u64()
        .unwrap_or(fallback_expires)
        .clamp(60, 86400);

    Ok(DirectLineSession {
        encoded_conversation_id,
        token: session_token,
        user_id: format!("dl_{}", Uuid::new_v4().simple()),
        watermark: None,
        expires_at: Instant::now() + Duration::from_secs(expires_in),
        last_used_at: Instant::now(),
        last_context_hash: None,
        seen_ids: VecDeque::new(),
        prior_sent_ids: VecDeque::new(),
    })
}

async fn refresh_session_token(
    client: &Client,
    base_url: &str,
    session: &mut DirectLineSession,
) -> Result<(), AiError> {
    let url = format!("{base_url}/tokens/refresh");
    let resp = client
        .post(&url)
        .bearer_auth(session.token.as_str())
        .body(Vec::new())
        .send()
        .await
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    ensure_no_redirect_status(resp.status().as_u16(), "Direct Line")
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    if !resp.status().is_success() {
        let detail = read_error_detail(resp, &[session.token.as_str()]).await;
        return Err(AiError::Provider(format!(
            "Direct Line token refresh failed ({detail})"
        )));
    }
    let json = read_bounded_json(resp, MAX_DIRECTLINE_RESPONSE_BYTES)
        .await
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    let new_token = json["token"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AiError::Provider("Direct Line token refresh returned no token.".into()))?;
    let expires_in = json["expires_in"].as_u64().unwrap_or(1800).clamp(60, 86400);
    session.token = Zeroizing::new(new_token.to_string());
    session.expires_at = Instant::now() + Duration::from_secs(expires_in);
    Ok(())
}

async fn post_user_activity(
    client: &Client,
    base_url: &str,
    session: &DirectLineSession,
    text: &str,
) -> Result<(Option<String>, Option<u16>), AiError> {
    let url = format!(
        "{base_url}/conversations/{}/activities",
        session.encoded_conversation_id
    );
    let payload = serde_json::json!({
        "type": "message",
        "from": { "id": session.user_id, "name": "SOCLens Analyst" },
        "text": text,
        "textFormat": "markdown"
    });
    let resp = client
        .post(&url)
        .bearer_auth(session.token.as_str())
        .json(&payload)
        .send()
        .await
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    ensure_no_redirect_status(resp.status().as_u16(), "Direct Line")
        .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
    let status = resp.status();
    if !status.is_success() {
        let code = status.as_u16();
        let detail = read_error_detail(resp, &[session.token.as_str()]).await;
        return Err(AiError::Provider(format!(
            "Direct Line post activity failed ({detail}) [status={code}]"
        )));
    }
    let json = read_bounded_json(resp, MAX_DIRECTLINE_RESPONSE_BYTES)
        .await
        .unwrap_or(Value::Null);
    let sent_id = json["id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok((sent_id, None))
}

const MAX_ADAPTIVE_CARD_DEPTH: usize = 32;
const MAX_ADAPTIVE_CARD_PARTS: usize = 128;

fn collect_adaptive_card_text(val: &Value, depth: usize, out: &mut Vec<String>) {
    if depth > MAX_ADAPTIVE_CARD_DEPTH || out.len() >= MAX_ADAPTIVE_CARD_PARTS {
        return;
    }
    match val {
        Value::Object(map) => {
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

fn extract_activity_markdown(activity: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(text) = activity.get("text").and_then(Value::as_str) {
        let t = text.trim();
        if !t.is_empty() {
            parts.push(t.to_string());
        }
    }
    if let Some(attachments) = activity.get("attachments").and_then(Value::as_array) {
        for att in attachments {
            if let Some(content) = att.get("content") {
                collect_adaptive_card_text(content, 0, &mut parts);
            }
        }
    }
    redact_secrets(&parts.join("\n\n"))
}

fn parse_directline_seq(activity_id: &str) -> Option<(&str, u64)> {
    let (conv, seq_str) = activity_id.trim().rsplit_once('|')?;
    if conv.is_empty() || seq_str.is_empty() || !seq_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    seq_str.parse::<u64>().ok().map(|seq| (conv, seq))
}

fn push_seen_id(seen: &mut VecDeque<String>, id: String) {
    if seen.iter().any(|existing| existing == &id) {
        return;
    }
    if seen.len() >= MAX_SEEN_ACTIVITY_IDS {
        seen.pop_front();
    }
    seen.push_back(id);
}

pub async fn stream_directline(
    client: &Client,
    req: &LlmStreamRequest,
    delta_tx: StreamDeltaTx,
) -> Result<(), AiError> {
    stream_directline_with_config(client, req, delta_tx, DirectLinePollConfig::default()).await
}

pub async fn stream_directline_with_config(
    client: &Client,
    req: &LlmStreamRequest,
    delta_tx: StreamDeltaTx,
    config: DirectLinePollConfig,
) -> Result<(), AiError> {
    let base_url = validate_directline_base_url(&req.base_url)?;
    let secret = req.api_key.trim();
    let token_ep = req
        .directline_token_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let auth_material = if !secret.is_empty() {
        secret
    } else if let Some(ep) = token_ep {
        ep
    } else {
        return Err(AiError::Provider(
            "No Copilot Studio Direct Line secret or token endpoint configured.".into(),
        ));
    };

    let cache_epoch = current_cache_epoch();
    let cache_key = req
        .session_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|sk| compute_session_cache_key(sk, &base_url, auth_material));

    let mut session = if let Some(ref ck) = cache_key {
        match cache_get(ck) {
            Some(mut cached) if Instant::now() < cached.expires_at => {
                if Instant::now() + Duration::from_secs(120) >= cached.expires_at
                    && refresh_session_token(client, &base_url, &mut cached)
                        .await
                        .is_err()
                {
                    cache_remove(ck);
                    start_conversation(client, &base_url, secret, token_ep).await?
                } else {
                    cached
                }
            }
            Some(_) => {
                cache_remove(ck);
                start_conversation(client, &base_url, secret, token_ep).await?
            }
            None => start_conversation(client, &base_url, secret, token_ep).await?,
        }
    } else {
        start_conversation(client, &base_url, secret, token_ep).await?
    };

    let clean_ctx = clean_directline_system_context(&req.system_prompt);
    let ctx_hash = (!clean_ctx.is_empty()).then(|| sha256_hex(&clean_ctx));
    let context_changed = ctx_hash.is_some() && session.last_context_hash != ctx_hash;
    let outbound_text =
        format_directline_activity_text(&req.system_prompt, &req.user_prompt, context_changed);

    let sent_id = match post_user_activity(client, &base_url, &session, &outbound_text).await {
        Ok((id, _)) => id,
        Err(err) if cache_key.is_some() => {
            let msg = err.to_string();
            if msg.contains("[status=401]")
                || msg.contains("[status=403]")
                || msg.contains("[status=404]")
            {
                if let Some(ref ck) = cache_key {
                    cache_remove(ck);
                }
                session = start_conversation(client, &base_url, secret, token_ep).await?;
                let retry_text = format_directline_activity_text(
                    &req.system_prompt,
                    &req.user_prompt,
                    ctx_hash.is_some(),
                );
                post_user_activity(client, &base_url, &session, &retry_text)
                    .await?
                    .0
            } else {
                return Err(err);
            }
        }
        Err(err) => return Err(err),
    };
    session.last_context_hash = ctx_hash;

    if !config.initial_delay.is_zero() {
        tokio::time::sleep(config.initial_delay).await;
    }

    let deadline = Instant::now() + config.max_wait;
    let prior_seen_ids = session.seen_ids.clone();
    let mut current_turn_ids: Vec<String> = Vec::new();
    let mut emitted_any = false;
    let mut ended = false;
    let mut follow_up_done = false;
    let mut saw_sent_echo = sent_id.is_none();

    for poll_idx in 0..config.max_polls.max(1) {
        let activities_url = format!(
            "{base_url}/conversations/{}/activities",
            session.encoded_conversation_id
        );
        let mut req_builder = client
            .get(&activities_url)
            .bearer_auth(session.token.as_str());
        if let Some(ref wm) = session.watermark {
            req_builder = req_builder.query(&[("watermark", wm.as_str())]);
        }
        let resp = req_builder
            .send()
            .await
            .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
        ensure_no_redirect_status(resp.status().as_u16(), "Direct Line")
            .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
        if !resp.status().is_success() {
            let detail = read_error_detail(resp, &[session.token.as_str(), secret]).await;
            if let Some(ref ck) = cache_key {
                cache_remove(ck);
            }
            return Err(AiError::Provider(format!(
                "Direct Line receive activities failed ({detail})"
            )));
        }

        let json = read_bounded_json(resp, MAX_DIRECTLINE_RESPONSE_BYTES)
            .await
            .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
        if let Some(next_wm) = json["watermark"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
        {
            session.watermark = Some(next_wm.to_string());
        }

        let activities = json["activities"].as_array().cloned().unwrap_or_default();
        let mut saw_sent_in_batch = false;

        for act in &activities {
            let act_id = act["id"].as_str().map(str::trim).unwrap_or("");
            if let Some(ref sid) = sent_id {
                if act_id == sid {
                    saw_sent_echo = true;
                    saw_sent_in_batch = true;
                    if !act_id.is_empty() {
                        push_seen_id(&mut session.seen_ids, act_id.to_string());
                    }
                    continue;
                }
            }
            if !act_id.is_empty() && session.seen_ids.iter().any(|id| id == act_id) {
                continue;
            }
            let from_id = act["from"]["id"].as_str().map(str::trim).unwrap_or("");
            if from_id.eq_ignore_ascii_case(&session.user_id) {
                if !act_id.is_empty() {
                    push_seen_id(&mut session.seen_ids, act_id.to_string());
                }
                continue;
            }

            let reply_to = act["replyToId"].as_str().map(str::trim).unwrap_or("");
            let is_direct_reply = sent_id
                .as_ref()
                .is_some_and(|sid| !reply_to.is_empty() && reply_to == sid);
            let seq_cmp_vs_sent = sent_id.as_deref().and_then(|sid| {
                let (s_conv, s_seq) = parse_directline_seq(sid)?;
                let (a_conv, a_seq) = parse_directline_seq(act_id)?;
                (s_conv == a_conv).then(|| a_seq.cmp(&s_seq))
            });
            let is_strictly_before_sent = seq_cmp_vs_sent == Some(std::cmp::Ordering::Less);
            let is_strictly_after_sent = seq_cmp_vs_sent == Some(std::cmp::Ordering::Greater);

            if is_strictly_before_sent
                || (!saw_sent_echo
                    && !saw_sent_in_batch
                    && !is_direct_reply
                    && !is_strictly_after_sent)
            {
                // Skip proactive greetings that preceded the user's message.
                if !act_id.is_empty() {
                    push_seen_id(&mut session.seen_ids, act_id.to_string());
                }
                continue;
            }
            if is_direct_reply {
                saw_sent_echo = true;
            }
            if !act_id.is_empty() {
                push_seen_id(&mut session.seen_ids, act_id.to_string());
            }
            if !reply_to.is_empty() {
                let reply_allowed = match sent_id.as_deref() {
                    None => {
                        !prior_seen_ids.iter().any(|id| id == reply_to)
                            && !session.prior_sent_ids.iter().any(|id| id == reply_to)
                    }
                    Some(sid) => {
                        reply_to == sid
                            || current_turn_ids.iter().any(|id| id == reply_to)
                            || (!prior_seen_ids.iter().any(|id| id == reply_to)
                                && !session.prior_sent_ids.iter().any(|id| id == reply_to)
                                && matches!(
                                    (parse_directline_seq(sid), parse_directline_seq(reply_to)),
                                    (Some((s_conv, s_seq)), Some((r_conv, r_seq)))
                                        if s_conv == r_conv && r_seq >= s_seq
                                ))
                    }
                };
                if !reply_allowed {
                    continue;
                }
            }
            if !act_id.is_empty() {
                current_turn_ids.push(act_id.to_string());
            }
            let act_type = act["type"].as_str().map(str::trim).unwrap_or("");
            if act_type == "endOfConversation" {
                ended = true;
                continue;
            }
            if act_type != "message" {
                continue;
            }

            let markdown = extract_activity_markdown(act);
            if !markdown.trim().is_empty() {
                let chunk = if emitted_any {
                    format!("\n\n{markdown}")
                } else {
                    markdown
                };
                delta_tx.send(StreamDelta::Token(chunk)).await;
                emitted_any = true;
            }
        }

        if emitted_any {
            if ended || follow_up_done {
                break;
            }
            follow_up_done = true;
            if Instant::now() >= deadline {
                break;
            }
            if !config.follow_up_delay.is_zero() {
                tokio::time::sleep(config.follow_up_delay).await;
            }
            continue;
        }

        if ended || Instant::now() >= deadline || poll_idx + 1 >= config.max_polls {
            break;
        }
        let sleep_for = config
            .poll_interval
            .min(deadline.saturating_duration_since(Instant::now()));
        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }

    if let Some(sid) = sent_id {
        push_seen_id(&mut session.prior_sent_ids, sid);
    }
    if let Some(ck) = cache_key {
        if ended {
            cache_remove(&ck);
        } else {
            cache_put(ck, session, cache_epoch);
        }
    }

    if !emitted_any {
        return Err(AiError::Provider(
            "Copilot Studio Direct Line timed out waiting for an agent response.".into(),
        ));
    }
    Ok(())
}

pub async fn probe_directline(
    client: &Client,
    base_url: &str,
    secret_or_token: &str,
    token_endpoint: Option<&str>,
) -> Result<(), AiError> {
    let base = validate_directline_base_url(base_url)?;
    let secret = secret_or_token.trim();
    if !secret.is_empty() {
        let url = format!("{base}/tokens/generate");
        let resp = client
            .post(&url)
            .bearer_auth(secret)
            .body(Vec::new())
            .send()
            .await
            .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
        ensure_no_redirect_status(resp.status().as_u16(), "Direct Line")
            .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let detail = read_error_detail(resp, &[secret]).await;
            if status.as_u16() == 401 || status.as_u16() == 403 {
                return Err(AiError::Provider(format!(
                    "Direct Line authentication rejected ({detail}). Verify your Direct Line secret under Copilot Studio -> Settings -> Security -> Web channel security."
                )));
            }
            return Err(AiError::Provider(format!(
                "Direct Line token probe failed ({detail})"
            )));
        }
        let json = read_bounded_json(resp, MAX_DIRECTLINE_RESPONSE_BYTES)
            .await
            .map_err(|e| AiError::Provider(redact_secrets(&e.to_string())))?;
        let has_token = json["token"].as_str().is_some_and(|s| !s.trim().is_empty());
        let has_conv = json["conversationId"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty());
        if !has_token && !has_conv {
            return Err(AiError::Provider(
                "Direct Line probe succeeded with HTTP 200 but returned neither token nor conversationId.".into(),
            ));
        }
        return Ok(());
    }

    if let Some(ep) = token_endpoint.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = fetch_token_from_endpoint(client, ep).await?;
        return Ok(());
    }

    Err(AiError::Provider(
        "Copilot Studio Direct Line secret or token endpoint is not configured.".into(),
    ))
}
