use super::RecordedFutureConnector;
use crate::http_client::{
    compute_exponential_backoff_ms, ensure_no_redirect_status, read_bounded_text,
    MAX_ERROR_BODY_BYTES, MAX_PAYLOAD_BYTES,
};
use crate::osint::truncate_chars;
use crate::ConnectorError;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

pub const RF_CORE_PROBE_COUNT: usize = 11;
pub const RF_SEPARATE_AUTH_COUNT: usize = 4;
const MAX_PROBE_RETRIES_CAP: usize = 5;
const MAX_PROBE_DELAY_MS_CAP: u64 = 5_000;
const MAX_PROBE_DETAIL_CHARS: usize = 400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RfCapabilityStatus {
    Active,
    Unauthorized,
    MissingApiPrivileges,
    MissingDataPermissions,
    RateLimited,
    NotFound,
    Blocked,
    Error,
    SeparateAuthRequired,
}

impl RfCapabilityStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Active => "200 Active",
            Self::Unauthorized => "401 Unauthorized",
            Self::MissingApiPrivileges => "403 Missing API privileges",
            Self::MissingDataPermissions => "403 Missing Data permissions",
            Self::RateLimited => "429 Rate Limited",
            Self::NotFound => "404 Not Found",
            Self::Blocked => "Blocked",
            Self::Error => "Error",
            Self::SeparateAuthRequired => "Separate auth required",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfCapabilityEntry {
    pub id: String,
    pub name: String,
    pub method: String,
    pub path: String,
    pub status: RfCapabilityStatus,
    pub status_label: String,
    pub http_status: Option<u16>,
    pub active: bool,
    pub separate_auth: bool,
    pub retries_attempted: usize,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfCapabilitiesReport {
    pub base_url: String,
    pub probed_at: String,
    pub capabilities: Vec<RfCapabilityEntry>,
    pub separate_auth_modules: Vec<RfCapabilityEntry>,
    pub active_count: usize,
    pub total_probed: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct RfProbeRetryConfig {
    pub max_retries: usize,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
    pub timeout_secs: u64,
}

impl Default for RfProbeRetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 2,
            base_delay_ms: 100,
            max_delay_ms: 500,
            timeout_secs: 8,
        }
    }
}

#[derive(Clone, Copy)]
enum ProbeMethod {
    Get,
    PostLimitOne,
}

#[derive(Clone, Copy)]
struct ProbeSpec {
    id: &'static str,
    name: &'static str,
    method: ProbeMethod,
    path: &'static str,
}

const RF_CORE_PROBES: [ProbeSpec; RF_CORE_PROBE_COUNT] = [
    ProbeSpec {
        id: "alerts_v3",
        name: "Classic Alerts v3",
        method: ProbeMethod::Get,
        path: "/alert/v3?limit=1",
    },
    ProbeSpec {
        id: "playbook_alerts",
        name: "Playbook Alerts",
        method: ProbeMethod::PostLimitOne,
        path: "/playbook-alert/search",
    },
    // Fixed RFC 5737 TEST-NET-3 documentation IP used solely as a read-only entitlement probe.
    ProbeSpec {
        id: "connect_ip_v2",
        name: "Connect API v2 (IP)",
        method: ProbeMethod::Get,
        path: "/v2/ip/203.0.113.1",
    },
    ProbeSpec {
        id: "threat_maps",
        name: "Threat Maps",
        method: ProbeMethod::Get,
        path: "/threat/maps",
    },
    ProbeSpec {
        id: "vulnerabilities_v2",
        name: "Vulnerabilities v2",
        method: ProbeMethod::Get,
        path: "/v2/vulnerability/search?limit=1",
    },
    ProbeSpec {
        id: "detection_rules",
        name: "Detection Rules",
        method: ProbeMethod::PostLimitOne,
        path: "/detection-rule/search",
    },
    ProbeSpec {
        id: "analyst_notes",
        name: "Analyst Notes",
        method: ProbeMethod::Get,
        path: "/analystnote/available-topics",
    },
    ProbeSpec {
        id: "lists",
        name: "Lists",
        method: ProbeMethod::PostLimitOne,
        path: "/list/search",
    },
    ProbeSpec {
        id: "links_metadata",
        name: "Links Metadata",
        method: ProbeMethod::Get,
        path: "/links/metadata/entities",
    },
    ProbeSpec {
        id: "identity_credentials",
        name: "Identity Credentials",
        method: ProbeMethod::PostLimitOne,
        path: "/identity/credentials/search",
    },
    ProbeSpec {
        id: "collective_insights",
        name: "Collective Insights",
        method: ProbeMethod::PostLimitOne,
        path: "/collective-insights/search",
    },
];

/// Classify a Recorded Future HTTP 403 error message as missing data permissions vs missing API privileges.
/// Ambiguous 403 responses fail closed to `MissingApiPrivileges`.
pub fn classify_rf_403_status(detail: &str) -> RfCapabilityStatus {
    let lower = detail.to_ascii_lowercase();
    let is_data_perm = [
        "missing data permission",
        "data permission",
        "data access",
        "no data permission",
        "entity permission",
        "insufficient data",
        "not licensed for data",
        "subscription does not include data",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    if is_data_perm {
        RfCapabilityStatus::MissingDataPermissions
    } else {
        RfCapabilityStatus::MissingApiPrivileges
    }
}

/// Static descriptors for Recorded Future modules requiring separate authentication credentials.
pub fn static_separate_auth_modules() -> Vec<RfCapabilityEntry> {
    let items: [(&str, &str, &str); RF_SEPARATE_AUTH_COUNT] = [
        (
            "asi",
            "ASI",
            "Attack Surface Intelligence requires a separate API token and base URL.",
        ),
        (
            "sandbox",
            "Sandbox",
            "Recorded Future Sandbox (Hatching Triage) requires separate API authentication.",
        ),
        (
            "pfi",
            "PFI",
            "Payment Fraud Intelligence requires separate module credentials.",
        ),
        (
            "riskrecon",
            "RiskRecon",
            "RiskRecon third-party risk API requires a separate JWT token and endpoint.",
        ),
    ];
    items
        .into_iter()
        .map(|(id, name, detail)| RfCapabilityEntry {
            id: id.into(),
            name: name.into(),
            method: "SEPARATE_AUTH".into(),
            path: String::new(),
            status: RfCapabilityStatus::SeparateAuthRequired,
            status_label: RfCapabilityStatus::SeparateAuthRequired.label().into(),
            http_status: None,
            active: false,
            separate_auth: true,
            retries_attempted: 0,
            latency_ms: 0,
            detail: detail.into(),
        })
        .collect()
}

fn parse_retry_after_ms(res: &reqwest::Response, fallback_ms: u64, max_delay_ms: u64) -> u64 {
    let cap = max_delay_ms.min(MAX_PROBE_DELAY_MS_CAP);
    if let Some(secs) = res
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        return secs.saturating_mul(1000).min(cap);
    }
    fallback_ms.min(cap)
}

fn make_entry(
    spec: ProbeSpec,
    status: RfCapabilityStatus,
    http_status: Option<u16>,
    retries_attempted: usize,
    latency_ms: u64,
    detail: String,
) -> RfCapabilityEntry {
    RfCapabilityEntry {
        id: spec.id.into(),
        name: spec.name.into(),
        method: match spec.method {
            ProbeMethod::Get => "GET".into(),
            ProbeMethod::PostLimitOne => "POST".into(),
        },
        path: spec.path.into(),
        status,
        status_label: status.label().into(),
        http_status,
        active: status == RfCapabilityStatus::Active,
        separate_auth: false,
        retries_attempted,
        latency_ms,
        detail,
    }
}

async fn wait_cancelled(cancel: Option<&CancellationToken>) {
    match cancel {
        Some(tok) => tok.cancelled().await,
        None => std::future::pending::<()>().await,
    }
}

impl RecordedFutureConnector {
    /// Probe all 11 official Recorded Future Core APIs and return static separate-auth descriptors.
    pub async fn probe_capabilities(&self) -> Result<RfCapabilitiesReport, ConnectorError> {
        self.probe_capabilities_with_options(None, None, RfProbeRetryConfig::default())
            .await
    }

    /// Probe all 11 official Recorded Future Core APIs using custom CA/proxy HTTP options.
    pub async fn probe_capabilities_with_http_options(
        &self,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
    ) -> Result<RfCapabilitiesReport, ConnectorError> {
        self.probe_capabilities_with_options(ca_bundle, https_proxy, RfProbeRetryConfig::default())
            .await
    }

    /// Probe all 11 official Recorded Future Core APIs with bounded retry/backoff configuration.
    pub async fn probe_capabilities_with_options(
        &self,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
        retry_cfg: RfProbeRetryConfig,
    ) -> Result<RfCapabilitiesReport, ConnectorError> {
        self.probe_capabilities_with_options_cancellable(ca_bundle, https_proxy, retry_cfg, None)
            .await
    }

    /// Probe all 11 official Recorded Future Core APIs with bounded retry/backoff and optional cancellation.
    pub async fn probe_capabilities_with_options_cancellable(
        &self,
        ca_bundle: Option<&str>,
        https_proxy: Option<&str>,
        retry_cfg: RfProbeRetryConfig,
        cancel: Option<&CancellationToken>,
    ) -> Result<RfCapabilitiesReport, ConnectorError> {
        if cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err(ConnectorError::GuardBlocked(
                "Recorded Future capability probe cancelled.".into(),
            ));
        }
        let timeout_secs = retry_cfg.timeout_secs.clamp(1, 30);
        let (client, base) = self.prepare_client(timeout_secs, ca_bundle, https_proxy)?;
        let mut capabilities = Vec::with_capacity(RF_CORE_PROBE_COUNT);
        for spec in RF_CORE_PROBES {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(ConnectorError::GuardBlocked(
                    "Recorded Future capability probe cancelled.".into(),
                ));
            }
            let Some(entry) = self
                .probe_single_capability(&client, &base, spec, retry_cfg, cancel)
                .await
            else {
                return Err(ConnectorError::GuardBlocked(
                    "Recorded Future capability probe cancelled.".into(),
                ));
            };
            capabilities.push(entry);
        }
        let active_count = capabilities.iter().filter(|c| c.active).count();
        Ok(RfCapabilitiesReport {
            base_url: base,
            probed_at: Utc::now().to_rfc3339(),
            total_probed: capabilities.len(),
            active_count,
            capabilities,
            separate_auth_modules: static_separate_auth_modules(),
        })
    }

    async fn probe_single_capability(
        &self,
        client: &reqwest::Client,
        base: &str,
        spec: ProbeSpec,
        retry_cfg: RfProbeRetryConfig,
        cancel: Option<&CancellationToken>,
    ) -> Option<RfCapabilityEntry> {
        let started = Instant::now();
        let url = format!("{base}{}", spec.path);
        let max_retries = retry_cfg.max_retries.min(MAX_PROBE_RETRIES_CAP);
        let max_delay_ms = retry_cfg.max_delay_ms.min(MAX_PROBE_DELAY_MS_CAP);
        let mut attempt = 0usize;

        loop {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return None;
            }
            let req = match spec.method {
                ProbeMethod::Get => client.get(&url),
                ProbeMethod::PostLimitOne => {
                    client.post(&url).json(&serde_json::json!({ "limit": 1 }))
                }
            }
            .header("X-RFToken", self.api_token.trim());

            let send_res = tokio::select! {
                biased;
                () = wait_cancelled(cancel) => return None,
                res = req.send() => res,
            };
            let res = match send_res {
                Ok(r) => r,
                Err(e) => {
                    let detail =
                        truncate_chars(&self.scrub_rf_text(&e.to_string()), MAX_PROBE_DETAIL_CHARS);
                    return Some(make_entry(
                        spec,
                        RfCapabilityStatus::Error,
                        None,
                        attempt,
                        started.elapsed().as_millis() as u64,
                        detail,
                    ));
                }
            };

            let code = res.status().as_u16();
            if let Err(err) = ensure_no_redirect_status(code, "Recorded Future probe") {
                let detail = truncate_chars(
                    &self.scrub_rf_text(&err.to_string()),
                    MAX_PROBE_DETAIL_CHARS,
                );
                return Some(make_entry(
                    spec,
                    RfCapabilityStatus::Blocked,
                    Some(code),
                    attempt,
                    started.elapsed().as_millis() as u64,
                    detail,
                ));
            }

            if code == 429 {
                if attempt < max_retries {
                    let fallback = compute_exponential_backoff_ms(
                        attempt + 1,
                        retry_cfg.base_delay_ms,
                        max_delay_ms,
                    );
                    let delay_ms = parse_retry_after_ms(&res, fallback, max_delay_ms);
                    attempt += 1;
                    if delay_ms > 0 {
                        tokio::select! {
                            biased;
                            () = wait_cancelled(cancel) => return None,
                            () = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                        }
                    }
                    continue;
                }
                let raw = tokio::select! {
                    biased;
                    () = wait_cancelled(cancel) => return None,
                    r = read_bounded_text(res, MAX_ERROR_BODY_BYTES) => r.unwrap_or_default(),
                };
                let detail = truncate_chars(
                    &self.scrub_rf_text(if raw.trim().is_empty() {
                        "Rate limited after bounded retries."
                    } else {
                        raw.trim()
                    }),
                    MAX_PROBE_DETAIL_CHARS,
                );
                return Some(make_entry(
                    spec,
                    RfCapabilityStatus::RateLimited,
                    Some(code),
                    attempt,
                    started.elapsed().as_millis() as u64,
                    detail,
                ));
            }

            let elapsed = started.elapsed().as_millis() as u64;
            if (200..300).contains(&code) {
                let body_res = tokio::select! {
                    biased;
                    () = wait_cancelled(cancel) => return None,
                    r = read_bounded_text(res, MAX_PAYLOAD_BYTES) => r,
                };
                if let Err(err) = body_res {
                    let detail = truncate_chars(
                        &self.scrub_rf_text(&err.to_string()),
                        MAX_PROBE_DETAIL_CHARS,
                    );
                    let status = match err {
                        ConnectorError::GuardBlocked(_) => RfCapabilityStatus::Blocked,
                        _ => RfCapabilityStatus::Error,
                    };
                    return Some(make_entry(
                        spec,
                        status,
                        Some(code),
                        attempt,
                        elapsed,
                        detail,
                    ));
                }
                return Some(make_entry(
                    spec,
                    RfCapabilityStatus::Active,
                    Some(code),
                    attempt,
                    elapsed,
                    "Entitlement active.".into(),
                ));
            }

            let raw = tokio::select! {
                biased;
                () = wait_cancelled(cancel) => return None,
                r = read_bounded_text(res, MAX_ERROR_BODY_BYTES) => r.unwrap_or_default(),
            };
            let detail = truncate_chars(&self.scrub_rf_text(raw.trim()), MAX_PROBE_DETAIL_CHARS);
            let status = match code {
                401 => RfCapabilityStatus::Unauthorized,
                403 => classify_rf_403_status(&detail),
                404 => RfCapabilityStatus::NotFound,
                _ => RfCapabilityStatus::Error,
            };
            return Some(make_entry(
                spec,
                status,
                Some(code),
                attempt,
                elapsed,
                detail,
            ));
        }
    }
}
