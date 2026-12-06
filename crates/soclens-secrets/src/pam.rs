use crate::http::{build_hardened_http_client, HardenedHttpConfig};
use crate::SecretError;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use soclens_core::redaction::redact_secrets;
use std::collections::HashMap;
use std::fmt;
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

#[derive(Clone, Serialize, Deserialize)]
pub struct PamFetchRequest {
    pub provider: PamProviderKind,
    pub base_url: String,
    pub auth_token: String,
    pub secret_path: String,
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

fn redact_pam_error(raw: &str, auth_token: &str) -> String {
    let scrubbed = if !auth_token.is_empty() {
        raw.replace(auth_token, "[REDACTED]")
    } else {
        raw.to_string()
    };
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

fn validate_secret_path_segments(secret_path: &str) -> Result<Vec<&str>, SecretError> {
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

async fn read_bounded_json(
    mut response: reqwest::Response,
    auth_token: &str,
) -> Result<serde_json::Value, SecretError> {
    if let Some(len) = response.content_length() {
        if len as usize > MAX_PAM_RESPONSE_BYTES {
            return Err(SecretError::Http(
                "PAM response body exceeds maximum allowed size".into(),
            ));
        }
    }
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| SecretError::Http(redact_pam_error(&e.to_string(), auth_token)))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_PAM_RESPONSE_BYTES {
            return Err(SecretError::Http(
                "PAM response body exceeds maximum allowed size".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(body.as_slice())
        .map_err(|e| SecretError::Http(redact_pam_error(&e.to_string(), auth_token)))
}

pub async fn fetch_pam_secrets(
    req: &PamFetchRequest,
) -> Result<HashMap<String, String>, SecretError> {
    fetch_pam_secrets_with_options(req, &PamHttpOptions::default()).await
}

pub async fn fetch_pam_secrets_with_options(
    req: &PamFetchRequest,
    http_opts: &PamHttpOptions,
) -> Result<HashMap<String, String>, SecretError> {
    let endpoint = build_pam_endpoint_url(&req.provider, &req.base_url, &req.secret_path)?;

    let client = build_hardened_http_client(&HardenedHttpConfig {
        verify_ssl: req.verify_ssl,
        ca_bundle: http_opts.ca_bundle.clone(),
        https_proxy: http_opts.https_proxy.clone(),
        ..Default::default()
    })?;

    let token = Zeroizing::new(req.auth_token.clone());

    match req.provider {
        PamProviderKind::HashicorpVault => {
            let res = client
                .get(endpoint)
                .header("X-Vault-Token", token.as_str())
                .send()
                .await
                .map_err(|e| SecretError::Http(redact_pam_error(&e.to_string(), &token)))?
                .error_for_status()
                .map_err(|e| SecretError::Http(redact_pam_error(&e.to_string(), &token)))?;
            let json = read_bounded_json(res, &token).await?;
            let data = json
                .get("data")
                .and_then(|d| d.get("data").or(Some(d)))
                .and_then(|v| v.as_object())
                .cloned()
                .unwrap_or_default();
            Ok(data
                .into_iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
                .collect())
        }
        PamProviderKind::OnePasswordConnect => {
            let res = client
                .get(endpoint)
                .bearer_auth(token.as_str())
                .send()
                .await
                .map_err(|e| SecretError::Http(redact_pam_error(&e.to_string(), &token)))?
                .error_for_status()
                .map_err(|e| SecretError::Http(redact_pam_error(&e.to_string(), &token)))?;
            let json = read_bounded_json(res, &token).await?;
            let mut out = HashMap::new();
            if let Some(fields) = json.get("fields").and_then(|v| v.as_array()) {
                for f in fields {
                    if let (Some(k), Some(v)) = (
                        f.get("label").and_then(|x| x.as_str()),
                        f.get("value").and_then(|x| x.as_str()),
                    ) {
                        out.insert(k.to_string(), v.to_string());
                    }
                }
            }
            Ok(out)
        }
        PamProviderKind::Bitwarden => {
            let res = client
                .get(endpoint)
                .bearer_auth(token.as_str())
                .send()
                .await
                .map_err(|e| SecretError::Http(redact_pam_error(&e.to_string(), &token)))?
                .error_for_status()
                .map_err(|e| SecretError::Http(redact_pam_error(&e.to_string(), &token)))?;
            let json = read_bounded_json(res, &token).await?;
            let mut out = HashMap::new();
            if let Some(pw) = json
                .get("data")
                .and_then(|d| d.get("login"))
                .and_then(|l| l.get("password"))
                .and_then(|v| v.as_str())
            {
                out.insert("password".into(), pw.to_string());
            }
            if let Some(fields) = json
                .get("data")
                .and_then(|d| d.get("fields"))
                .and_then(|v| v.as_array())
            {
                for f in fields {
                    if let (Some(k), Some(v)) = (
                        f.get("name").and_then(|x| x.as_str()),
                        f.get("value").and_then(|x| x.as_str()),
                    ) {
                        out.insert(k.to_string(), v.to_string());
                    }
                }
            }
            Ok(out)
        }
        PamProviderKind::DelineaSecretServer => {
            let res = client
                .get(endpoint)
                .bearer_auth(token.as_str())
                .send()
                .await
                .map_err(|e| SecretError::Http(redact_pam_error(&e.to_string(), &token)))?
                .error_for_status()
                .map_err(|e| SecretError::Http(redact_pam_error(&e.to_string(), &token)))?;
            let json = read_bounded_json(res, &token).await?;
            let mut out = HashMap::new();
            if let Some(items) = json.get("items").and_then(|v| v.as_array()) {
                for item in items {
                    if let (Some(k), Some(v)) = (
                        item.get("slug").and_then(|x| x.as_str()),
                        item.get("itemValue").and_then(|x| x.as_str()),
                    ) {
                        out.insert(k.to_string(), v.to_string());
                    }
                }
            }
            Ok(out)
        }
        PamProviderKind::Akeyless => {
            let res = client
                .post(endpoint)
                .json(&serde_json::json!({
                    "names": [req.secret_path],
                    "token": token.as_str(),
                }))
                .send()
                .await
                .map_err(|e| SecretError::Http(redact_pam_error(&e.to_string(), &token)))?
                .error_for_status()
                .map_err(|e| SecretError::Http(redact_pam_error(&e.to_string(), &token)))?;
            let json = read_bounded_json(res, &token).await?;
            let mut out = HashMap::new();
            if let Some(obj) = json.as_object() {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        out.insert(k.clone(), s.to_string());
                    }
                }
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_remote_http_and_non_https_pam_base_urls() {
        for bad in [
            "http://vault.example.com:8200",
            "http://10.0.0.10:8200",
            "http://192.0.2.1:8200",
            "http://0.0.0.0:8200",
            "http://localhost.evil.example:8200",
            "ftp://vault.example.com/v1",
            "file:///etc/passwd",
            "https://user:pass@vault.example.com:8200",
            "https://vault.example.com:8200?foo=bar",
            "https://vault.example.com:8200#frag",
            "",
        ] {
            assert!(
                validate_pam_base_url(bad).is_err(),
                "expected PAM base_url '{bad}' to be rejected"
            );
        }

        for ok in [
            "https://vault.example.com:8200",
            "https://vault.example.com/custom-prefix",
            "http://127.0.0.1:8200",
            "http://localhost:8087",
            "http://[::1]:8200",
        ] {
            assert!(
                validate_pam_base_url(ok).is_ok(),
                "expected PAM base_url '{ok}' to be accepted"
            );
        }
    }

    #[test]
    fn rejects_pam_path_traversal_delimiters_and_control_chars() {
        for bad in [
            "",
            "/",
            "//secret/data",
            "secret//data",
            "../sys/raw",
            "secret/../admin",
            "secret/./item",
            "secret/item?version=1",
            "secret/item#fragment",
            "secret\\admin",
            "secret/%2e%2e/admin",
            "secret/%2fadmin",
            "secret/%5cadmin",
            "secret/%3fquery",
            "secret/line1\r\nX-Injected: 1",
            "secret/null\0byte",
            "secret/trailing/",
        ] {
            assert!(
                validate_and_encode_secret_path(bad).is_err(),
                "expected malicious secret_path '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn percent_encodes_valid_segments_and_preserves_origin() {
        let encoded = validate_and_encode_secret_path("/secret/data/my vault/item+1").unwrap();
        assert_eq!(encoded, "secret/data/my%20vault/item%2B1");

        let url = build_pam_endpoint_url(
            &PamProviderKind::HashicorpVault,
            "https://vault.example.com:8200/",
            "/secret/data/soc team/rf@key",
        )
        .unwrap();
        assert_eq!(
            url.as_str(),
            "https://vault.example.com:8200/v1/secret/data/soc%20team/rf%40key"
        );
        assert!(url.query().is_none());
        assert!(url.fragment().is_none());
    }

    #[test]
    fn debug_and_error_redaction_never_expose_auth_tokens() {
        let req = PamFetchRequest {
            provider: PamProviderKind::HashicorpVault,
            base_url: "https://vault.example.com:8200".into(),
            auth_token: "super-secret-pam-token-99999999".into(),
            secret_path: "secret/data/soc".into(),
            verify_ssl: true,
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("super-secret-pam-token-99999999"));
        assert!(dbg.contains("[REDACTED]"));

        let err = redact_pam_error(
            "request failed with Bearer super_secret_bearer_token_123456 and custom super-secret-pam-token-99999999",
            "super-secret-pam-token-99999999",
        );
        assert!(!err.contains("super_secret_bearer_token_123456"));
        assert!(!err.contains("super-secret-pam-token-99999999"));
        assert!(err.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn fetch_pam_secrets_rejects_remote_http_and_traversal_before_network() {
        let remote_http = PamFetchRequest {
            provider: PamProviderKind::HashicorpVault,
            base_url: "http://vault.example.com:8200".into(),
            auth_token: "token-placeholder".into(),
            secret_path: "secret/data/soc".into(),
            verify_ssl: true,
        };
        let err = fetch_pam_secrets(&remote_http).await.unwrap_err();
        assert!(err.to_string().contains("https://"));

        let traversal = PamFetchRequest {
            provider: PamProviderKind::HashicorpVault,
            base_url: "https://vault.example.com:8200".into(),
            auth_token: "token-placeholder".into(),
            secret_path: "../sys/mounts?raw=1".into(),
            verify_ssl: true,
        };
        let err2 = fetch_pam_secrets(&traversal).await.unwrap_err();
        assert!(matches!(err2, SecretError::Http(_)));
    }
}
