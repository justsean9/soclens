use super::ioc_guards::is_public_ip;
use super::{is_disallowed_metadata_domain, is_disallowed_metadata_ip, MAX_CACHED_CLIENTS};
use crate::ConnectorError;
use soclens_core::redaction::redact_secrets;
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};

static CA_PEM_CACHE: OnceLock<Mutex<HashMap<String, Vec<u8>>>> = OnceLock::new();

/// Custom `reqwest::dns::Resolve` implementation that validates every resolved IP
/// against SSRF metadata/private blocklists on every connection without rebuilding TLS pools.
#[derive(Debug, Clone, Copy)]
pub struct SsrfValidatingDnsResolver {
    pub require_public_ip: bool,
    pub allow_loopback: bool,
}

impl reqwest::dns::Resolve for SsrfValidatingDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let require_public_ip = self.require_public_ip;
        let allow_loopback = self.allow_loopback;
        Box::pin(async move {
            let host = name.as_str().to_string();
            if is_disallowed_metadata_domain(&host) {
                return Err(Box::new(ConnectorError::GuardBlocked(format!(
                    "Blocked DNS resolution for disallowed metadata host '{host}'."
                )))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| {
                    Box::new(ConnectorError::Http(redact_secrets(&format!(
                        "DNS resolution failed for '{host}': {e}"
                    )))) as Box<dyn std::error::Error + Send + Sync>
                })?
                .collect();
            if resolved.is_empty() {
                return Err(Box::new(ConnectorError::GuardBlocked(format!(
                    "DNS resolution returned no addresses for '{host}'."
                )))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let host_is_loopback = super::url_guards::is_loopback_host(&host);
            for addr in &resolved {
                let ip = addr.ip();
                let is_loopback = ip.to_canonical().is_loopback();
                if host_is_loopback && !is_loopback {
                    return Err(Box::new(ConnectorError::GuardBlocked(format!(
                        "Loopback host '{host}' resolved to a non-loopback IP address."
                    )))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                if is_disallowed_metadata_ip(ip) {
                    return Err(Box::new(ConnectorError::GuardBlocked(format!(
                        "Host '{host}' resolved to a disallowed metadata/link-local IP address."
                    )))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                if require_public_ip && !is_public_ip(ip) && !(allow_loopback && is_loopback) {
                    return Err(Box::new(ConnectorError::GuardBlocked(format!(
                        "Host '{host}' resolved to a disallowed non-public IP address."
                    )))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let iter: reqwest::dns::Addrs = Box::new(resolved.into_iter());
            Ok(iter)
        })
    }
}

pub(super) async fn preload_ca_bundle_async(path: &str) -> Result<Vec<u8>, ConnectorError> {
    let trimmed = path.trim();
    if let Some(cached) = CA_PEM_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .ok()
        .and_then(|g| g.get(trimmed).cloned())
    {
        return Ok(cached);
    }
    let bytes = tokio::fs::read(trimmed).await.map_err(|e| {
        ConnectorError::Http(redact_secrets(&format!(
            "Failed to read CA bundle '{trimmed}': {e}"
        )))
    })?;
    if let Ok(mut guard) = CA_PEM_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    {
        if guard.len() >= MAX_CACHED_CLIENTS {
            guard.clear();
        }
        guard.insert(trimmed.to_string(), bytes.clone());
    }
    Ok(bytes)
}

pub(super) fn read_ca_bundle_cached_sync(path: &str) -> Result<Vec<u8>, ConnectorError> {
    let trimmed = path.trim();
    if let Some(cached) = CA_PEM_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .ok()
        .and_then(|g| g.get(trimmed).cloned())
    {
        return Ok(cached);
    }
    let bytes = fs::read(trimmed).map_err(|e| {
        ConnectorError::Http(redact_secrets(&format!(
            "Failed to read CA bundle '{trimmed}': {e}"
        )))
    })?;
    if let Ok(mut guard) = CA_PEM_CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
    {
        if guard.len() >= MAX_CACHED_CLIENTS {
            guard.clear();
        }
        guard.insert(trimmed.to_string(), bytes.clone());
    }
    Ok(bytes)
}
