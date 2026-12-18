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
const MAX_PRIOR_USER_IDS: usize = 128;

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
pub(super) struct DirectLineSession {
    pub encoded_conversation_id: String,
    pub token: Zeroizing<String>,
    pub user_id: String,
    pub watermark: Option<String>,
    pub expires_at: Instant,
    pub last_used_at: Instant,
    pub last_context_hash: Option<String>,
    pub seen_ids: VecDeque<String>,
    pub prior_user_ids: VecDeque<String>,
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

pub(super) fn current_cache_epoch() -> u64 {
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

pub(super) fn compute_session_cache_key(
    session_key: &str,
    base_url: &str,
    auth_material: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(session_key.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(base_url.trim().trim_end_matches('/').as_bytes());
    hasher.update(b"\0");
    hasher.update(auth_material.trim().as_bytes());
    hex::encode(hasher.finalize())
}

pub(super) fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub(super) fn cache_get(cache_key: &str) -> Option<DirectLineSession> {
    let mut guard = session_cache().lock().ok()?;
    let entry = guard.1.get_mut(cache_key)?;
    entry.last_used_at = Instant::now();
    Some(entry.clone())
}

pub(super) fn cache_put(cache_key: String, mut session: DirectLineSession, expected_epoch: u64) {
    session.last_used_at = Instant::now();
    if let Ok(mut guard) = session_cache().lock() {
        if guard.0 != expected_epoch {
            return;
        }
        if let Some(existing) = guard.1.get(&cache_key) {
            if existing.encoded_conversation_id == session.encoded_conversation_id {
                let mut merged_prior = existing.prior_user_ids.clone();
                for id in &session.prior_user_ids {
                    push_prior_user_id(&mut merged_prior, id.clone());
                }
                session.prior_user_ids = merged_prior;

                let mut merged_seen = existing.seen_ids.clone();
                for id in &session.seen_ids {
                    push_seen_id(&mut merged_seen, id.clone());
                }
                session.seen_ids = merged_seen;
                if let (Some(old_wm), Some(new_wm)) =
                    (existing.watermark.as_deref(), session.watermark.as_deref())
                {
                    if let (Ok(old_n), Ok(new_n)) = (old_wm.parse::<u64>(), new_wm.parse::<u64>()) {
                        if old_n > new_n {
                            session.watermark = Some(old_wm.to_string());
                        }
                    }
                } else if session.watermark.is_none() {
                    session.watermark = existing.watermark.clone();
                }
            }
        } else if guard.1.len() >= MAX_DIRECTLINE_SESSIONS {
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

pub(super) fn cache_remove(cache_key: &str) {
    if let Ok(mut guard) = session_cache().lock() {
        guard.1.remove(cache_key);
    }
}

pub(super) fn push_seen_id(seen: &mut VecDeque<String>, id: String) {
    if seen.iter().any(|existing| existing == &id) {
        return;
    }
    if seen.len() >= MAX_SEEN_ACTIVITY_IDS {
        seen.pop_front();
    }
    seen.push_back(id);
}

pub(super) fn push_prior_user_id(prior: &mut VecDeque<String>, id: String) {
    if prior.iter().any(|existing| existing == &id) {
        return;
    }
    if prior.len() >= MAX_PRIOR_USER_IDS {
        prior.pop_front();
    }
    prior.push_back(id);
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

pub(super) async fn read_error_detail(resp: reqwest::Response, creds: &[&str]) -> String {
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

pub(super) async fn start_conversation(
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
        prior_user_ids: VecDeque::new(),
    })
}

pub(super) async fn refresh_session_token(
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

pub(super) async fn post_user_activity(
    client: &Client,
    base_url: &str,
    session: &DirectLineSession,
    text: &str,
) -> Result<Option<String>, AiError> {
    let url = format!(
        "{base_url}/conversations/{}/activities",
        session.encoded_conversation_id
    );
    let payload = serde_json::json!({
        "type": "message",
        "from": { "id": session.user_id, "name": "SOCLens Analyst" },
        "text": redact_secrets(text),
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
    Ok(json["id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string))
}

pub(super) async fn fetch_activities_batch(
    client: &Client,
    base_url: &str,
    session: &mut DirectLineSession,
    secret: &str,
    cache_key: Option<&str>,
) -> Result<Vec<Value>, AiError> {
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
        if let Some(ck) = cache_key {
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
    Ok(json["activities"].as_array().cloned().unwrap_or_default())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_put_retains_newest_prior_user_and_seen_ids_past_capacity() {
        let key = format!("test-cap-{}", Uuid::new_v4().simple());
        let now = Instant::now();
        let mut base = DirectLineSession {
            encoded_conversation_id: "conv-cap".into(),
            token: Zeroizing::new("tok".into()),
            user_id: "u".into(),
            watermark: Some("10".into()),
            expires_at: now + Duration::from_secs(600),
            last_used_at: now,
            last_context_hash: None,
            seen_ids: VecDeque::new(),
            prior_user_ids: VecDeque::new(),
        };
        for i in 1..=MAX_PRIOR_USER_IDS {
            push_prior_user_id(&mut base.prior_user_ids, format!("u{i}"));
        }
        for i in 1..=MAX_SEEN_ACTIVITY_IDS {
            push_seen_id(&mut base.seen_ids, format!("a{i}"));
        }
        let epoch = current_cache_epoch();
        cache_put(key.clone(), base.clone(), epoch);

        let mut next = base;
        push_prior_user_id(&mut next.prior_user_ids, "u129".into());
        push_seen_id(&mut next.seen_ids, "a513".into());
        next.watermark = Some("11".into());
        cache_put(key.clone(), next, epoch);

        let stored = cache_get(&key).expect("cached session");
        cache_remove(&key);
        assert!(
            stored.prior_user_ids.iter().any(|x| x == "u129"),
            "newest prior_user_id u129 must be retained past capacity"
        );
        assert!(
            !stored.prior_user_ids.iter().any(|x| x == "u1"),
            "oldest prior_user_id u1 must be evicted"
        );
        assert!(
            stored.seen_ids.iter().any(|x| x == "a513"),
            "newest seen_id a513 must be retained past capacity"
        );
        assert!(
            !stored.seen_ids.iter().any(|x| x == "a1"),
            "oldest seen_id a1 must be evicted"
        );
        assert_eq!(stored.watermark.as_deref(), Some("11"));
    }
}
