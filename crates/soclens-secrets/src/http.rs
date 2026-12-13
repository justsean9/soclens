//! Hardened outbound HTTP client builder dedicated to `soclens-secrets` (PAM transports).
//! Enforces `redirect::Policy::none()`, TLS >= 1.2 (`rustls-tls`), explicit timeouts,
//! optional custom PEM CA bundle, and optional proxy wiring without creating a circular
//! dependency on `soclens-connectors`.

use crate::SecretError;
use soclens_core::redaction::redact_secrets;
use std::fs;
use std::path::Path;
use std::time::Duration;

pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 15;
pub const TLS_VERIFICATION_REQUIRED_MSG: &str = "Disabling TLS certificate verification (`verify_ssl = false`) is not permitted. Keep TLS verification enabled and configure a custom PEM CA bundle (`ca_bundle`) for internal or self-signed PKI.";

#[derive(Debug, Clone)]
pub struct HardenedHttpConfig {
    pub verify_ssl: bool,
    pub ca_bundle: Option<String>,
    pub https_proxy: Option<String>,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl Default for HardenedHttpConfig {
    fn default() -> Self {
        Self {
            verify_ssl: true,
            ca_bundle: None,
            https_proxy: None,
            connect_timeout: Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
        }
    }
}

pub fn build_hardened_http_client(
    cfg: &HardenedHttpConfig,
) -> Result<reqwest::Client, SecretError> {
    if !cfg.verify_ssl {
        return Err(SecretError::Http(TLS_VERIFICATION_REQUIRED_MSG.into()));
    }

    let pem_bytes = if let Some(ca_path) = cfg
        .ca_bundle
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let path = Path::new(ca_path);
        let bytes = fs::read(path).map_err(|e| {
            SecretError::Http(redact_secrets(&format!(
                "Failed to read CA bundle '{}': {e}",
                path.display()
            )))
        })?;
        Some((ca_path.to_string(), bytes))
    } else {
        None
    };

    build_client_with_pem(
        cfg,
        pem_bytes.as_ref().map(|(p, b)| (p.as_str(), b.as_slice())),
    )
}

/// Async variant of [`build_hardened_http_client`] that reads any configured CA bundle
/// via `tokio::fs::read` so Tokio worker threads are never blocked on filesystem I/O.
pub async fn build_hardened_http_client_async(
    cfg: &HardenedHttpConfig,
) -> Result<reqwest::Client, SecretError> {
    if !cfg.verify_ssl {
        return Err(SecretError::Http(TLS_VERIFICATION_REQUIRED_MSG.into()));
    }

    let pem_bytes = if let Some(ca_path) = cfg
        .ca_bundle
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let path = Path::new(ca_path);
        let bytes = tokio::fs::read(path).await.map_err(|e| {
            SecretError::Http(redact_secrets(&format!(
                "Failed to read CA bundle '{}': {e}",
                path.display()
            )))
        })?;
        Some((ca_path.to_string(), bytes))
    } else {
        None
    };

    build_client_with_pem(
        cfg,
        pem_bytes.as_ref().map(|(p, b)| (p.as_str(), b.as_slice())),
    )
}

fn build_client_with_pem(
    cfg: &HardenedHttpConfig,
    ca_pem: Option<(&str, &[u8])>,
) -> Result<reqwest::Client, SecretError> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .connect_timeout(cfg.connect_timeout)
        .timeout(cfg.request_timeout);

    if let Some((ca_path, pem_bytes)) = ca_pem {
        let path = Path::new(ca_path);
        let certs = reqwest::Certificate::from_pem_bundle(pem_bytes).map_err(|e| {
            SecretError::Http(redact_secrets(&format!(
                "Invalid PEM CA bundle '{}': {e}",
                path.display()
            )))
        })?;
        if certs.is_empty() {
            return Err(SecretError::Http(format!(
                "CA bundle '{}' contained no valid PEM certificates",
                path.display()
            )));
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }

    if let Some(proxy_url) = cfg
        .https_proxy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let proxy = reqwest::Proxy::all(proxy_url).map_err(|e| {
            let sanitized = e.to_string().replace(proxy_url, "[REDACTED_PROXY_URL]");
            SecretError::Http(redact_secrets(&format!(
                "Invalid HTTPS proxy configuration: {sanitized}"
            )))
        })?;
        builder = builder.proxy(proxy);
    }

    builder
        .build()
        .map_err(|e| SecretError::Http(redact_secrets(&e.to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn default_config_verifies_ssl_and_builds_cleanly() {
        let cfg = HardenedHttpConfig::default();
        assert!(cfg.verify_ssl);
        assert!(build_hardened_http_client(&cfg).is_ok());
    }

    #[test]
    fn disabled_verify_ssl_fails_closed_with_ca_bundle_guidance() {
        for ca_bundle in [None, Some("/etc/ssl/custom-ca.pem".to_string())] {
            let cfg = HardenedHttpConfig {
                verify_ssl: false,
                ca_bundle,
                ..Default::default()
            };
            let err = build_hardened_http_client(&cfg).unwrap_err();
            assert!(matches!(err, SecretError::Http(_)));
            let msg = err.to_string();
            assert!(
                msg.contains("ca_bundle") && msg.contains("TLS certificate verification"),
                "expected actionable CA bundle guidance"
            );
        }
    }

    #[test]
    fn missing_or_invalid_ca_bundle_fails_closed() {
        let missing = HardenedHttpConfig {
            ca_bundle: Some("/nonexistent/path/ca-bundle.pem".into()),
            ..Default::default()
        };
        assert!(build_hardened_http_client(&missing).is_err());

        let dir = TempDir::new().unwrap();
        let bad_pem = dir.path().join("bad.pem");
        fs::write(&bad_pem, b"not-a-valid-pem-cert").unwrap();
        let invalid = HardenedHttpConfig {
            ca_bundle: Some(bad_pem.to_string_lossy().into_owned()),
            ..Default::default()
        };
        assert!(build_hardened_http_client(&invalid).is_err());

        let empty_pem = dir.path().join("empty.pem");
        fs::write(&empty_pem, b"").unwrap();
        let empty = HardenedHttpConfig {
            ca_bundle: Some(empty_pem.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let empty_err = build_hardened_http_client(&empty).unwrap_err().to_string();
        assert!(
            empty_err.contains("contained no valid PEM certificates"),
            "0-byte CA bundle must fail closed via empty-bundle guard"
        );
    }

    #[test]
    fn invalid_proxy_redacts_embedded_credentials() {
        let cfg = HardenedHttpConfig {
            https_proxy: Some("not a valid://user:SuperSecretProxyPass99@proxy.example".into()),
            ..Default::default()
        };
        let err = build_hardened_http_client(&cfg).unwrap_err().to_string();
        assert!(
            !err.contains("SuperSecretProxyPass99"),
            "proxy secret must not leak into error: {err}"
        );
    }
}
