use crate::http::{build_hardened_http_client_async, HardenedHttpConfig};
use crate::pam_akeyless::fetch_akeyless_secrets;
use crate::SecretError;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, OnceLock};
use url::{Host, Url};
use zeroize::{Zeroize, Zeroizing};

const MAX_SECRET_PATH_LEN: usize = 1024;
const MAX_PAM_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// RFC 3986 unreserved characters (`A-Za-z0-9-._~`) are preserved; everything else in a
/// PAM URL path segment is percent-encoded.
const PAM_SEGMENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PamProviderKind {
    HashicorpVault,
    #[serde(alias = "onepassword_connect")]
    OnePasswordConnect,
    Bitwarden,
    #[serde(alias = "secret_server")]
    DelineaSecretServer,
    Akeyless,
}

fn default_verify_ssl() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PamFetchRequest {
    pub provider: PamProviderKind,
    pub base_url: String,
    pub auth_token: String,
    pub secret_path: String,
    #[serde(default = "default_verify_ssl")]
    pub verify_ssl: bool,
}

impl fmt::Debug for PamFetchRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PamFetchRequest")
            .field("provider", &self.provider)
            .field("base_url", &self.base_url)
            .field("auth_token", &"[REDACTED]")
            .field("secret_path", &self.secret_path)
            .field("verify_ssl", &self.verify_ssl)
            .finish()
    }
}

impl Drop for PamFetchRequest {
    fn drop(&mut self) {
        self.auth_token.zeroize();
    }
}

#[derive(Debug, Clone, Default)]
pub struct PamHttpOptions {
    pub ca_bundle: Option<String>,
    pub https_proxy: Option<String>,
}

pub(crate) fn redact_pam_error_multi(raw: &str, secrets: &[&str]) -> String {
    let mut scrubbed = raw.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            scrubbed = scrubbed.replace(secret, "[REDACTED]");
        }
    }
    redact_secrets(&scrubbed)
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

/// Validate a PAM server `base_url`:
/// - Must be a valid URL with a host and no embedded userinfo, query, or fragment.
/// - Remote hosts MUST use `https://`; `http://` is permitted strictly for loopback hosts.
pub fn validate_pam_base_url(base_url: &str) -> Result<Url, SecretError> {
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        return Err(SecretError::Http("PAM base_url cannot be empty".into()));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| SecretError::Http(redact_secrets(&format!("Invalid PAM base_url: {e}"))))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SecretError::Http(
            "PAM base_url must not contain embedded userinfo credentials".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(SecretError::Http(
            "PAM base_url must not contain a query string or fragment".into(),
        ));
    }

    let host = parsed
        .host()
        .ok_or_else(|| SecretError::Http("PAM base_url is missing a valid host".into()))?;

    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" => {
            if is_loopback_host(&host) {
                Ok(parsed)
            } else {
                Err(SecretError::Http(
                    "PAM base_url must use https:// for non-loopback hosts".into(),
                ))
            }
        }
        other => Err(SecretError::Http(format!(
            "Unsupported PAM base_url scheme '{other}' (expected https)"
        ))),
    }
}

pub(crate) fn validate_secret_path_segments(secret_path: &str) -> Result<Vec<&str>, SecretError> {
    if secret_path.is_empty() || secret_path.len() > MAX_SECRET_PATH_LEN {
        return Err(SecretError::Http(
            "PAM secret_path is empty or exceeds length limit".into(),
        ));
    }
    if secret_path.chars().any(char::is_control) {
        return Err(SecretError::Http(
            "PAM secret_path contains forbidden control characters".into(),
        ));
    }
    if secret_path.contains(['?', '#', '\\']) {
        return Err(SecretError::Http(
            "PAM secret_path contains forbidden URL delimiter characters".into(),
        ));
    }
    if secret_path.starts_with("//") {
        return Err(SecretError::Http(
            "PAM secret_path must not start with empty segments".into(),
        ));
    }

    let trimmed = secret_path.strip_prefix('/').unwrap_or(secret_path);
    if trimmed.is_empty() {
        return Err(SecretError::Http(
            "PAM secret_path must contain at least one path segment".into(),
        ));
    }

    let mut segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(SecretError::Http(
                "PAM secret_path contains empty or traversal segment".into(),
            ));
        }
        let decoded = percent_decode_str(seg).decode_utf8().map_err(|_| {
            SecretError::Http("PAM secret_path contains invalid percent-encoding".into())
        })?;
        if decoded == "."
            || decoded == ".."
            || decoded.chars().any(char::is_control)
            || decoded.contains(['/', '\\', '?', '#'])
        {
            return Err(SecretError::Http(
                "PAM secret_path contains forbidden encoded traversal or delimiter".into(),
            ));
        }
        segments.push(seg);
    }

    Ok(segments)
}

/// Validate and RFC 3986 percent-encode every segment of a PAM `secret_path`.
pub fn validate_and_encode_secret_path(secret_path: &str) -> Result<String, SecretError> {
    let segments = validate_secret_path_segments(secret_path)?;
    let encoded: Vec<String> = segments
        .into_iter()
        .map(|seg| utf8_percent_encode(seg, PAM_SEGMENT_ENCODE_SET).to_string())
        .collect();
    Ok(encoded.join("/"))
}

pub(crate) fn build_pam_endpoint_url(
    provider: &PamProviderKind,
    base_url: &str,
    secret_path: &str,
) -> Result<Url, SecretError> {
    let parsed_base = validate_pam_base_url(base_url)?;
    let base_trimmed = parsed_base.as_str().trim_end_matches('/');

    let final_str = match provider {
        PamProviderKind::HashicorpVault | PamProviderKind::OnePasswordConnect => {
            let encoded = validate_and_encode_secret_path(secret_path)?;
            format!("{base_trimmed}/v1/{encoded}")
        }
        PamProviderKind::Bitwarden => {
            let encoded = validate_and_encode_secret_path(secret_path)?;
            format!("{base_trimmed}/object/item/{encoded}")
        }
        PamProviderKind::DelineaSecretServer => {
            let encoded = validate_and_encode_secret_path(secret_path)?;
            format!("{base_trimmed}/api/v1/secrets/{encoded}")
        }
        PamProviderKind::Akeyless => {
            // Akeyless sends secret_path in JSON body; still validate strictly against traversal/control chars.
            let _ = validate_secret_path_segments(secret_path)?;
            format!("{base_trimmed}/get-secret-value")
        }
    };

    let final_url = Url::parse(&final_str)
        .map_err(|e| SecretError::Http(redact_secrets(&format!("Invalid PAM target URL: {e}"))))?;

    if final_url.origin() != parsed_base.origin() {
        return Err(SecretError::Http(
            "Constructed PAM URL origin diverged from validated base_url".into(),
        ));
    }
    if final_url.query().is_some() || final_url.fragment().is_some() {
        return Err(SecretError::Http(
            "Constructed PAM URL unexpectedly contained query or fragment".into(),
        ));
    }
    Ok(final_url)
}

pub(crate) fn check_pam_response_len(len: u64) -> Result<(), SecretError> {
    if len > MAX_PAM_RESPONSE_BYTES as u64 {
        return Err(SecretError::Http(
            "PAM response body exceeds maximum allowed size".into(),
        ));
    }
    Ok(())
}

pub(crate) fn check_pam_http_status(status: reqwest::StatusCode) -> Result<(), SecretError> {
    if !status.is_success() {
        return Err(SecretError::Http(format!(
            "PAM endpoint returned HTTP {}",
            status.as_u16()
        )));
    }
    Ok(())
}

pub(crate) async fn read_bounded_json(
    mut response: reqwest::Response,
    secrets: &[&str],
) -> Result<serde_json::Value, SecretError> {
    if let Some(len) = response.content_length() {
        check_pam_response_len(len)?;
    }
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| SecretError::Http(redact_pam_error_multi(&e.to_string(), secrets)))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_PAM_RESPONSE_BYTES {
            return Err(SecretError::Http(
                "PAM response body exceeds maximum allowed size".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(body.as_slice())
        .map_err(|e| SecretError::Http(redact_pam_error_multi(&e.to_string(), secrets)))
}

pub(crate) async fn send_and_read_json(
    request: reqwest::RequestBuilder,
    secrets: &[&str],
) -> Result<serde_json::Value, SecretError> {
    let res = request
        .send()
        .await
        .map_err(|e| SecretError::Http(redact_pam_error_multi(&e.to_string(), secrets)))?;
    check_pam_http_status(res.status())?;
    read_bounded_json(res, secrets).await
}

pub async fn fetch_pam_secrets(
    req: &PamFetchRequest,
) -> Result<HashMap<String, String>, SecretError> {
    fetch_pam_secrets_with_options(req, &PamHttpOptions::default()).await
}

fn extract_kv_array(
    arr: Option<&Vec<serde_json::Value>>,
    key_field: &str,
    val_field: &str,
    out: &mut HashMap<String, String>,
) {
    if let Some(items) = arr {
        for item in items {
            if let (Some(k), Some(v)) = (
                item.get(key_field).and_then(|x| x.as_str()),
                item.get(val_field).and_then(|x| x.as_str()),
            ) {
                out.insert(k.to_string(), v.to_string());
            }
        }
    }
}

pub fn parse_vault_kv_response(json: &serde_json::Value) -> HashMap<String, String> {
    let data = json
        .get("data")
        .and_then(|d| d.get("data").or(Some(d)))
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    data.into_iter()
        .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
        .collect()
}

pub fn parse_onepassword_response(json: &serde_json::Value) -> HashMap<String, String> {
    let mut out = HashMap::new();
    extract_kv_array(
        json.get("fields").and_then(|v| v.as_array()),
        "label",
        "value",
        &mut out,
    );
    out
}

pub fn parse_bitwarden_response(json: &serde_json::Value) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some(pw) = json
        .get("data")
        .and_then(|d| d.get("login"))
        .and_then(|l| l.get("password"))
        .and_then(|v| v.as_str())
    {
        out.insert("password".into(), pw.to_string());
    }
    extract_kv_array(
        json.get("data")
            .and_then(|d| d.get("fields"))
            .and_then(|v| v.as_array()),
        "name",
        "value",
        &mut out,
    );
    out
}

pub fn parse_delinea_response(json: &serde_json::Value) -> HashMap<String, String> {
    let mut out = HashMap::new();
    extract_kv_array(
        json.get("items").and_then(|v| v.as_array()),
        "slug",
        "itemValue",
        &mut out,
    );
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PamClientPoolKey {
    verify_ssl: bool,
    ca_bundle: Option<String>,
    https_proxy: Option<String>,
}

const MAX_POOLED_PAM_CLIENTS: usize = 16;

fn pam_client_pool() -> &'static Mutex<HashMap<PamClientPoolKey, reqwest::Client>> {
    static POOL: OnceLock<Mutex<HashMap<PamClientPoolKey, reqwest::Client>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn get_or_build_pam_client(
    verify_ssl: bool,
    http_opts: &PamHttpOptions,
) -> Result<reqwest::Client, SecretError> {
    let key = PamClientPoolKey {
        verify_ssl,
        ca_bundle: http_opts.ca_bundle.clone(),
        https_proxy: http_opts.https_proxy.clone(),
    };
    if let Ok(guard) = pam_client_pool().lock() {
        if let Some(cached) = guard.get(&key) {
            return Ok(cached.clone());
        }
    }
    let client = build_hardened_http_client_async(&HardenedHttpConfig {
        verify_ssl,
        ca_bundle: http_opts.ca_bundle.clone(),
        https_proxy: http_opts.https_proxy.clone(),
        ..Default::default()
    })
    .await?;
    if let Ok(mut guard) = pam_client_pool().lock() {
        if guard.len() >= MAX_POOLED_PAM_CLIENTS {
            guard.clear();
        }
        guard.insert(key, client.clone());
    }
    Ok(client)
}

pub async fn fetch_pam_secrets_with_options(
    req: &PamFetchRequest,
    http_opts: &PamHttpOptions,
) -> Result<HashMap<String, String>, SecretError> {
    let endpoint = build_pam_endpoint_url(&req.provider, &req.base_url, &req.secret_path)?;
    let client = get_or_build_pam_client(req.verify_ssl, http_opts).await?;
    let token = Zeroizing::new(req.auth_token.clone());
    let scrub = [token.as_str()];

    match req.provider {
        PamProviderKind::HashicorpVault => {
            let json = send_and_read_json(
                client.get(endpoint).header("X-Vault-Token", token.as_str()),
                &scrub,
            )
            .await?;
            Ok(parse_vault_kv_response(&json))
        }
        PamProviderKind::OnePasswordConnect => {
            let json = send_and_read_json(client.get(endpoint).bearer_auth(token.as_str()), &scrub)
                .await?;
            Ok(parse_onepassword_response(&json))
        }
        PamProviderKind::Bitwarden => {
            let json = send_and_read_json(client.get(endpoint).bearer_auth(token.as_str()), &scrub)
                .await?;
            Ok(parse_bitwarden_response(&json))
        }
        PamProviderKind::DelineaSecretServer => {
            let json = send_and_read_json(client.get(endpoint).bearer_auth(token.as_str()), &scrub)
                .await?;
            Ok(parse_delinea_response(&json))
        }
        PamProviderKind::Akeyless => {
            fetch_akeyless_secrets(&client, &req.base_url, endpoint, &token, &req.secret_path).await
        }
    }
}

pub async fn fetch_pam_secrets_zeroizing(
    req: &PamFetchRequest,
) -> Result<HashMap<String, Zeroizing<String>>, SecretError> {
    fetch_pam_secrets_with_options_zeroizing(req, &PamHttpOptions::default()).await
}

pub async fn fetch_pam_secrets_with_options_zeroizing(
    req: &PamFetchRequest,
    http_opts: &PamHttpOptions,
) -> Result<HashMap<String, Zeroizing<String>>, SecretError> {
    let mut map = fetch_pam_secrets_with_options(req, http_opts).await?;
    Ok(map.drain().map(|(k, v)| (k, Zeroizing::new(v))).collect())
}
