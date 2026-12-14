//! Passive enrichment across 16 live OSINT feeds (6 zero-key + 10 free-key),
//! routed strictly through `HttpJsonTransport` with fail-closed SSRF & private-IP blocking.

mod abusech_feeds;
pub mod catalog;
mod free_feeds;
mod keyed_feeds;

pub use catalog::{
    build_osint_feed_catalog, filter_osint_16_feed_secrets, filter_osint_secrets,
    validate_osint_external_url, OsintFeedCatalogResponse, OsintFeedDetailField, OsintFeedStatus,
    ALLOWED_OSINT_PORTAL_HOSTS,
};

use crate::http_client::{
    encode_path_segment, validate_external_ioc_target, validate_scheme_tokens_in_text,
};
use crate::transport::{HttpJsonTransport, ReqwestTransport, TransportRequest, TransportResponse};
use crate::ConnectorError;
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use soclens_core::ioc::{extract_iocs, refang_text, IocKind};
use soclens_core::redaction::redact_secrets;
use std::collections::HashMap;
use std::net::IpAddr;

pub const ALL_OSINT_FEEDS: &[&str] = &[
    "virustotal",
    "abuseipdb",
    "shodan_internetdb",
    "greynoise",
    "urlscan",
    "threatfox",
    "malwarebazaar",
    "urlhaus",
    "alienvault_otx",
    "pulsedive",
    "cisa_kev",
    "nvd_epss",
    "rdap_bgp",
    "crt_sh",
    "osv_dev",
    "feodo_tracker",
];

/// Verified 2025-2026 HTTPS endpoints for all 16 passive OSINT feeds.
pub mod endpoints {
    pub const SHODAN_BASE: &str = "https://internetdb.shodan.io";
    pub const EPSS_URL: &str = "https://api.first.org/data/v1/epss";
    pub const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
    pub const CISA_KEV_URL: &str =
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    pub const CRTSH_URL: &str = "https://crt.sh/";
    pub const RIPESTAT_NET_INFO: &str = "https://stat.ripe.net/data/network-info/data.json";
    pub const RIPESTAT_PREFIX_OVERVIEW: &str =
        "https://stat.ripe.net/data/prefix-overview/data.json";
    pub const RIPESTAT_AS_OVERVIEW: &str = "https://stat.ripe.net/data/as-overview/data.json";
    pub const OSV_VULNS_BASE: &str = "https://api.osv.dev/v1/vulns";
    pub const VT_API_BASE: &str = "https://www.virustotal.com/api/v3";
    pub const ABUSEIPDB_CHECK: &str = "https://api.abuseipdb.com/api/v2/check";
    pub const GREYNOISE_COMMUNITY_BASE: &str = "https://api.greynoise.io/v3/community";
    pub const URLSCAN_SEARCH: &str = "https://urlscan.io/api/v1/search/";
    pub const OTX_INDICATORS_BASE: &str = "https://otx.alienvault.com/api/v1/indicators";
    pub const PULSEDIVE_INDICATOR: &str = "https://pulsedive.com/api/indicator.php";
    pub const THREATFOX_API: &str = "https://threatfox-api.abuse.ch/api/v1/";
    pub const MALWAREBAZAAR_API: &str = "https://mb-api.abuse.ch/api/v1/";
    pub const URLHAUS_BASE: &str = "https://urlhaus-api.abuse.ch/v1";
    pub const FEODO_BLOCKLIST: &str =
        "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json";
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsintFeedHit {
    pub feed: String,
    pub status: String,
    pub verdict: String,
    pub summary: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub latency_ms: u64,
    #[serde(default)]
    pub score: Option<u8>,
    #[serde(default)]
    pub metrics: Vec<OsintFeedDetailField>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_data: Option<serde_json::Value>,
    #[serde(default)]
    pub external_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsintLookupBundle {
    pub indicator: String,
    pub kind: String,
    pub feeds: Vec<OsintFeedHit>,
    #[serde(default)]
    pub queried_at: String,
    #[serde(default)]
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetKind {
    Ipv4,
    Ipv6,
    Domain,
    Url,
    Sha256,
    Sha1,
    Md5,
    Cve,
    Email,
    Unknown,
}

impl TargetKind {
    pub(crate) fn is_ip(self) -> bool {
        matches!(self, Self::Ipv4 | Self::Ipv6)
    }
    pub(crate) fn is_hash(self) -> bool {
        matches!(self, Self::Sha256 | Self::Sha1 | Self::Md5)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct NormalizedTarget {
    pub value: String,
    pub kind_str: String,
    pub kind: TargetKind,
}

fn classify_indicator(raw: &str) -> NormalizedTarget {
    let refanged = refang_text(raw).trim().to_string();
    // Preserve full scheme://... single-token indicators before substring IOC extraction
    // so non-HTTP or credentialed URLs (e.g. ftp://u:p@host, HTTPS://u:p@1.1.1.1) are
    // never downgraded into inner email/IP substrings that bypass URL credential guards.
    if !refanged.is_empty() && !refanged.contains(char::is_whitespace) && refanged.contains("://") {
        return NormalizedTarget {
            value: refanged,
            kind_str: "url".into(),
            kind: TargetKind::Url,
        };
    }
    let extracted = extract_iocs(raw);
    if let Some(first) = extracted.first() {
        let kind = match first.kind {
            IocKind::Ipv4 => TargetKind::Ipv4,
            IocKind::Sha256 => TargetKind::Sha256,
            IocKind::Sha1 => TargetKind::Sha1,
            IocKind::Md5 => TargetKind::Md5,
            IocKind::Domain => TargetKind::Domain,
            IocKind::Url => TargetKind::Url,
            IocKind::Cve => TargetKind::Cve,
            IocKind::Email => TargetKind::Email,
        };
        let kind_str = format!("{:?}", first.kind).to_lowercase();
        return NormalizedTarget {
            value: first.value.clone(),
            kind_str,
            kind,
        };
    }
    let bare = refanged.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        let (kind, kind_str) = match ip {
            IpAddr::V4(_) => (TargetKind::Ipv4, "ipv4".into()),
            IpAddr::V6(_) => (TargetKind::Ipv6, "ipv6".into()),
        };
        return NormalizedTarget {
            value: bare.to_string(),
            kind_str,
            kind,
        };
    }
    NormalizedTarget {
        value: refanged,
        kind_str: "unknown".into(),
        kind: TargetKind::Unknown,
    }
}

pub(crate) fn make_hit(
    feed: &str,
    status: &str,
    verdict: &str,
    summary: impl AsRef<str>,
) -> OsintFeedHit {
    let (display_name, tier) = catalog::feed_display_and_tier(feed);
    OsintFeedHit {
        feed: feed.into(),
        status: status.into(),
        verdict: verdict.into(),
        summary: truncate_chars(&redact_secrets(summary.as_ref()), MAX_SUMMARY_LEN),
        display_name: display_name.into(),
        tier: tier.into(),
        latency_ms: 0,
        score: None,
        metrics: Vec::new(),
        tags: Vec::new(),
        raw_data: None,
        external_url: None,
    }
}

/// Construct a bounded, secret-scrubbed Recorded Future `OsintFeedHit` through the same
/// redaction and length-cap pipeline used by all 16 passive OSINT feeds.
pub fn build_recorded_future_hit(
    risk_score: i64,
    criticality: &str,
    summary: &str,
    entity_type: &str,
    latency_ms: u64,
    api_token: &str,
) -> OsintFeedHit {
    let tok = api_token.trim();
    let secret = (!tok.is_empty()).then_some(tok);
    let clamped_score = risk_score.clamp(0, 100) as u8;
    let clean_crit = truncate_chars(&scrub_secret(criticality, secret), MAX_TAG_LEN);
    let clean_summary = scrub_secret(summary, secret);
    let mut hit = make_hit(
        "recorded_future",
        "ok",
        &clean_crit,
        format!("Risk Score: {risk_score} — {clean_summary}"),
    );
    hit.latency_ms = latency_ms;
    enrich_hit(
        hit,
        Some(clamped_score),
        vec![
            ("Risk Score", format!("{risk_score}/100")),
            ("Criticality", clean_crit.clone()),
            ("Entity Type", entity_type.to_string()),
        ],
        vec![clean_crit],
        None,
        secret,
    )
}

pub(crate) const MAX_SUMMARY_LEN: usize = 500;
const MAX_METRIC_LABEL_LEN: usize = 64;
const MAX_METRIC_VALUE_LEN: usize = 300;
const MAX_TAG_LEN: usize = 80;

impl OsintLookupBundle {
    /// Strip full upstream `raw_data` payloads before returning bundles to LLM tool contexts
    /// so bounded tool JSON budgets preserve all feeds, metrics, tags, and local context.
    pub fn strip_raw_data(&mut self) {
        for hit in &mut self.feeds {
            hit.raw_data = None;
        }
    }
}

fn redact_credential_token(tok: &str) -> Option<String> {
    let stripped = tok.trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';'
        )
    });
    if stripped.is_empty() {
        return None;
    }
    if stripped.contains("://") {
        if let Ok(mut parsed) = url::Url::parse(stripped) {
            if !parsed.username().is_empty() || parsed.password().is_some() {
                let _ = parsed.set_username("[REDACTED]");
                let _ = parsed.set_password(None);
                return Some(parsed.to_string());
            }
        }
        if let Some(sep_idx) = stripped.find("://") {
            let after_sep = &stripped[sep_idx + 3..];
            let auth_end = after_sep.find(['/', '?', '#']).unwrap_or(after_sep.len());
            let authority = &after_sep[..auth_end];
            if let Some((_, host_part)) = authority.rsplit_once('@') {
                let prefix = &stripped[..sep_idx + 3];
                let rest = &after_sep[auth_end..];
                return Some(format!("{prefix}[REDACTED]@{host_part}{rest}"));
            }
        }
    }
    let head_end = stripped.find(['/', '?', '#']).unwrap_or(stripped.len());
    let head = &stripped[..head_end];
    if let Some((local, domain)) = head.rsplit_once('@') {
        if local.contains(':') {
            let rest = &stripped[head_end..];
            return Some(format!("[REDACTED]@{domain}{rest}"));
        }
    }
    None
}

pub fn redact_indicator_for_display(raw: &str) -> String {
    let refanged = refang_text(raw);
    let trimmed = refanged.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut parts: Vec<String> = Vec::new();
    let mut modified = false;
    for tok in trimmed.split_whitespace() {
        if let Some(redacted) = redact_credential_token(tok) {
            parts.push(redacted);
            modified = true;
        } else {
            parts.push(tok.to_string());
        }
    }
    let candidate = if modified {
        parts.join(" ")
    } else {
        trimmed.to_string()
    };
    redact_secrets(&candidate)
}

pub(crate) fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() > max_chars {
        let truncated: String = text.chars().take(max_chars).collect();
        format!("{truncated}...")
    } else {
        text.to_owned()
    }
}

pub(crate) fn enrich_hit(
    mut hit: OsintFeedHit,
    score: Option<u8>,
    metrics: Vec<(&str, String)>,
    tags: Vec<String>,
    raw_data: Option<serde_json::Value>,
    secret: Option<&str>,
) -> OsintFeedHit {
    hit.summary = truncate_chars(&scrub_secret(&hit.summary, secret), MAX_SUMMARY_LEN);
    hit.score = score.map(|s| s.min(100));
    hit.metrics = metrics
        .into_iter()
        .filter(|(_, v)| !v.trim().is_empty())
        .take(16)
        .map(|(label, value)| OsintFeedDetailField {
            label: truncate_chars(&scrub_secret(label, secret), MAX_METRIC_LABEL_LEN),
            value: truncate_chars(&scrub_secret(&value, secret), MAX_METRIC_VALUE_LEN),
        })
        .collect();
    hit.tags = tags
        .into_iter()
        .map(|t| truncate_chars(&scrub_secret(&t, secret), MAX_TAG_LEN))
        .filter(|t| !t.trim().is_empty())
        .take(20)
        .collect();
    hit.raw_data = raw_data.map(|v| catalog::redact_json_value(v, secret, 0));
    hit
}

fn lowercase_percent_escapes(encoded: &str) -> String {
    let bytes = encoded.as_bytes();
    let mut out = String::with_capacity(encoded.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            out.push('%');
            out.push((bytes[i + 1] as char).to_ascii_lowercase());
            out.push((bytes[i + 2] as char).to_ascii_lowercase());
            i += 3;
        } else {
            let ch = encoded[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

pub(crate) fn scrub_secret(text: &str, secret: Option<&str>) -> String {
    let mut out = redact_secrets(text);
    if let Some(s) = secret.map(str::trim).filter(|s| !s.is_empty()) {
        out = out.replace(s, "[REDACTED]");
        let pct = encode_path_segment(s);
        let form: String = url::form_urlencoded::byte_serialize(s.as_bytes()).collect();
        let pct_lower = lowercase_percent_escapes(&pct);
        let form_lower = lowercase_percent_escapes(&form);
        for variant in [pct, pct_lower, form, form_lower] {
            if !variant.is_empty() && variant != s {
                out = out.replace(&variant, "[REDACTED]");
            }
        }
    }
    out
}

pub(crate) fn not_applicable(feed: &str, target: &NormalizedTarget) -> OsintFeedHit {
    make_hit(
        feed,
        "not_applicable",
        "info",
        format!("Feed does not support {} indicators", target.kind_str),
    )
}

pub(crate) fn needs_key(feed: &str, setting_hint: &str) -> OsintFeedHit {
    make_hit(
        feed,
        "needs_key",
        "unconfigured",
        format!("Configure {setting_hint} in Settings -> Connectors"),
    )
}

pub(crate) fn resolve_key(
    api_keys: &HashMap<String, String>,
    candidates: &[&str],
) -> Option<String> {
    candidates
        .iter()
        .find_map(|&k| {
            api_keys.get(k).or_else(|| {
                api_keys
                    .iter()
                    .find(|(ak, _)| ak.eq_ignore_ascii_case(k))
                    .map(|(_, v)| v)
            })
        })
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

#[allow(clippy::result_large_err)]
pub(crate) async fn execute_checked(
    feed: &str,
    transport: &dyn HttpJsonTransport,
    req: TransportRequest,
    secret_to_scrub: Option<&str>,
) -> Result<TransportResponse, OsintFeedHit> {
    match transport.execute(req).await {
        Ok(resp) => match resp.status {
            300..=399 => Err(make_hit(
                feed,
                "blocked",
                "unknown",
                format!(
                    "Unexpected HTTP redirect ({}) blocked by no-redirect policy",
                    resp.status
                ),
            )),
            401 | 403 => Err(make_hit(
                feed,
                "auth_error",
                "unknown",
                scrub_secret(
                    &format!("Authentication failed (HTTP {})", resp.status),
                    secret_to_scrub,
                ),
            )),
            429 => Err(make_hit(
                feed,
                "rate_limited",
                "unknown",
                "Upstream rate limit exceeded (HTTP 429)",
            )),
            400 | 405..=499 => Err(make_hit(
                feed,
                "unavailable",
                "unknown",
                scrub_secret(
                    &format!("Upstream client error (HTTP {})", resp.status),
                    secret_to_scrub,
                ),
            )),
            500..=599 => Err(make_hit(
                feed,
                "unavailable",
                "unknown",
                scrub_secret(
                    &format!("Upstream server error (HTTP {})", resp.status),
                    secret_to_scrub,
                ),
            )),
            _ => Ok(resp),
        },
        Err(ConnectorError::GuardBlocked(msg)) => Err(make_hit(
            feed,
            "blocked",
            "unknown",
            scrub_secret(&msg, secret_to_scrub),
        )),
        Err(err) => Err(make_hit(
            feed,
            "unavailable",
            "unknown",
            scrub_secret(&err.to_string(), secret_to_scrub),
        )),
    }
}

pub async fn lookup_ioc_across_16_feeds(
    raw_indicator: &str,
    api_keys: &HashMap<String, String>,
) -> OsintLookupBundle {
    lookup_ioc_across_16_feeds_with_http_options(raw_indicator, api_keys, None, None).await
}

pub async fn lookup_ioc_across_16_feeds_with_http_options(
    raw_indicator: &str,
    api_keys: &HashMap<String, String>,
    ca_bundle: Option<&str>,
    https_proxy: Option<&str>,
) -> OsintLookupBundle {
    let transport = ReqwestTransport {
        verify_ssl: true,
        ca_bundle: ca_bundle.map(str::to_owned),
        https_proxy: https_proxy.map(str::to_owned),
        timeout_secs: 20,
        allow_loopback_http: false,
    };
    lookup_inner(raw_indicator, api_keys, &transport, true).await
}

pub async fn lookup_ioc_across_16_feeds_with_transport(
    raw_indicator: &str,
    api_keys: &HashMap<String, String>,
    transport: &dyn HttpJsonTransport,
) -> OsintLookupBundle {
    lookup_inner(raw_indicator, api_keys, transport, false).await
}

async fn lookup_inner(
    raw_indicator: &str,
    api_keys: &HashMap<String, String>,
    transport: &dyn HttpJsonTransport,
    use_cache: bool,
) -> OsintLookupBundle {
    let started = std::time::Instant::now();
    let queried_at = chrono::Utc::now().to_rfc3339();
    let target = classify_indicator(raw_indicator);
    let expected_kind = (target.kind != TargetKind::Unknown).then_some(target.kind_str.as_str());
    let refanged_raw = refang_text(raw_indicator).trim().to_string();
    let raw_guard = validate_scheme_tokens_in_text(&refanged_raw);
    if let Err(err) =
        raw_guard.and_then(|()| validate_external_ioc_target(&target.value, expected_kind))
    {
        let reason = redact_secrets(&err.to_string());
        let feeds = ALL_OSINT_FEEDS
            .iter()
            .map(|&feed| make_hit(feed, "blocked", "private_ip", &reason))
            .collect();
        return OsintLookupBundle {
            indicator: redact_indicator_for_display(raw_indicator),
            kind: target.kind_str,
            feeds,
            queried_at,
            duration_ms: started.elapsed().as_millis() as u64,
        };
    }

    let futures = ALL_OSINT_FEEDS.iter().map(|&feed| {
        let target = target.clone();
        async move {
            let feed_started = std::time::Instant::now();
            let mut hit = match feed {
                "shodan_internetdb" => free_feeds::query_shodan(&target, transport).await,
                "nvd_epss" => free_feeds::query_nvd_epss(&target, api_keys, transport).await,
                "cisa_kev" => free_feeds::query_cisa_kev(&target, transport, use_cache).await,
                "crt_sh" => free_feeds::query_crt_sh(&target, transport).await,
                "rdap_bgp" => free_feeds::query_rdap_bgp(&target, transport).await,
                "osv_dev" => free_feeds::query_osv_dev(&target, transport).await,
                "virustotal" => keyed_feeds::query_virustotal(&target, api_keys, transport).await,
                "abuseipdb" => keyed_feeds::query_abuseipdb(&target, api_keys, transport).await,
                "greynoise" => keyed_feeds::query_greynoise(&target, api_keys, transport).await,
                "urlscan" => keyed_feeds::query_urlscan(&target, api_keys, transport).await,
                "alienvault_otx" => keyed_feeds::query_otx(&target, api_keys, transport).await,
                "pulsedive" => keyed_feeds::query_pulsedive(&target, api_keys, transport).await,
                "threatfox" => abusech_feeds::query_threatfox(&target, api_keys, transport).await,
                "malwarebazaar" => {
                    abusech_feeds::query_malwarebazaar(&target, api_keys, transport).await
                }
                "urlhaus" => abusech_feeds::query_urlhaus(&target, api_keys, transport).await,
                "feodo_tracker" => {
                    abusech_feeds::query_feodo(&target, api_keys, transport, use_cache).await
                }
                _ => not_applicable(feed, &target),
            };
            if !matches!(
                hit.status.as_str(),
                "needs_key" | "not_applicable" | "blocked"
            ) {
                hit.latency_ms = feed_started.elapsed().as_millis() as u64;
            }
            if hit.status == "ok" && hit.external_url.is_none() {
                hit.external_url = catalog::build_external_url(feed, &target);
            }
            hit
        }
    });

    let feeds = join_all(futures).await;
    OsintLookupBundle {
        indicator: redact_indicator_for_display(&target.value),
        kind: target.kind_str,
        feeds,
        queried_at,
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::mock::MockJsonTransport;

    #[tokio::test]
    async fn blocks_private_loopback_cgnat_and_doc_ips_with_zero_egress() {
        let mock = MockJsonTransport::new();
        for addr in [
            "10.20.30.40",
            "192.168.1.5",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.10.20",
            "203.0.113.42",
            "fd00::1",
        ] {
            let bundle =
                lookup_ioc_across_16_feeds_with_transport(addr, &HashMap::new(), &mock).await;
            assert_eq!(bundle.feeds.len(), 16);
            assert!(
                bundle
                    .feeds
                    .iter()
                    .all(|f| f.status == "blocked" && f.verdict == "private_ip"),
                "expected all feeds blocked for {addr}"
            );
        }
        assert!(mock.recorded_requests().is_empty());
    }

    #[tokio::test]
    async fn blocks_obfuscated_ips_and_private_urls_with_zero_egress() {
        let mock = MockJsonTransport::new();
        let keys = HashMap::from([("virustotal_api_key".into(), "mock-vt-key-01".into())]);
        for target in [
            "010.0.0.1",
            "127.00.00.01",
            "0x7f000001",
            "2130706433",
            "127.1",
            "http://10.0.0.1/admin",
            "hxxp://10[.]0[.]0[.]1/admin",
            "https://127.0.0.1:8443/internal",
        ] {
            let bundle = lookup_ioc_across_16_feeds_with_transport(target, &keys, &mock).await;
            assert!(
                bundle.feeds.iter().all(|f| f.status == "blocked"),
                "expected all feeds blocked for {target}"
            );
        }
        assert!(mock.recorded_requests().is_empty());
    }
}
