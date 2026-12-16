//! Authoritative OSINT feed catalog, external portal URL builder, and bounded JSON redaction.

use super::{resolve_key, scrub_secret, truncate_chars, NormalizedTarget, TargetKind};
use crate::http_client::{
    contains_forbidden_invisible_char, encode_path_segment, validate_and_encode_path_segment,
};
use crate::ConnectorError;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use soclens_core::redaction::redact_secrets;
use std::collections::HashMap;
use url::{Host, Url};

const MAX_JSON_DEPTH: usize = 6;
const MAX_JSON_ARRAY_LEN: usize = 25;
const MAX_JSON_STR_LEN: usize = 500;
const MAX_JSON_OBJECT_KEYS: usize = 40;
const MAX_JSON_KEY_LEN: usize = 128;
const MAX_JSON_TOTAL_NODES: usize = 400;
pub const MAX_EXTERNAL_URL_LEN: usize = 2048;

pub const ALLOWED_OSINT_PORTAL_HOSTS: &[&str] = &[
    "www.shodan.io",
    "stat.ripe.net",
    "crt.sh",
    "nvd.nist.gov",
    "www.cisa.gov",
    "osv.dev",
    "www.virustotal.com",
    "www.abuseipdb.com",
    "viz.greynoise.io",
    "urlscan.io",
    "otx.alienvault.com",
    "pulsedive.com",
    "threatfox.abuse.ch",
    "bazaar.abuse.ch",
    "urlhaus.abuse.ch",
    "feodotracker.abuse.ch",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OsintFeedDetailField {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OsintFeedStatus {
    pub id: String,
    pub display_name: String,
    pub tier: String,
    pub category: String,
    pub supported_kinds: Vec<String>,
    pub description: String,
    pub what_it_returns: String,
    pub enabled: bool,
    pub configured: bool,
    pub setting_key: Option<String>,
    pub setting_label: Option<String>,
    pub cache_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OsintFeedCatalogResponse {
    pub osint_enabled: bool,
    pub recorded_future_enabled: bool,
    pub feeds: Vec<OsintFeedStatus>,
}

struct FeedSpec {
    id: &'static str,
    display_name: &'static str,
    tier: &'static str,
    category: &'static str,
    supported_kinds: &'static [&'static str],
    description: &'static str,
    what_it_returns: &'static str,
    key_candidates: &'static [&'static str],
    setting_key: Option<&'static str>,
    setting_label: Option<&'static str>,
    cache_note: &'static str,
}

const FEED_SPECS: &[FeedSpec] = &[
    FeedSpec {
        id: "shodan_internetdb",
        display_name: "Shodan InternetDB",
        tier: "zero_key",
        category: "Infrastructure",
        supported_kinds: &["ipv4"],
        description: "Fast passive port, CPE, hostname, and CVE index for public IPv4 hosts.",
        what_it_returns: "Open ports, hostnames, CPEs, known CVEs, and service tags",
        key_candidates: &[],
        setting_key: None,
        setting_label: None,
        cache_note: "Live",
    },
    FeedSpec {
        id: "rdap_bgp",
        display_name: "RIPEstat BGP / ASN",
        tier: "zero_key",
        category: "Infrastructure",
        supported_kinds: &["ipv4", "ipv6"],
        description: "Regional Internet Registry BGP routing and autonomous system ownership.",
        what_it_returns: "Announced BGP prefix, origin ASN, organization holder, and routing status",
        key_candidates: &[],
        setting_key: None,
        setting_label: None,
        cache_note: "Live",
    },
    FeedSpec {
        id: "crt_sh",
        display_name: "crt.sh CT Logs",
        tier: "zero_key",
        category: "Infrastructure",
        supported_kinds: &["domain"],
        description: "Certificate Transparency log search for domain certificates and subdomains.",
        what_it_returns: "Certificate Transparency entries, unique subdomains/CNs, CA issuers, and issuance dates",
        key_candidates: &[],
        setting_key: None,
        setting_label: None,
        cache_note: "Live",
    },
    FeedSpec {
        id: "nvd_epss",
        display_name: "NVD 2.0 + FIRST EPSS",
        tier: "zero_key",
        category: "Vulnerability",
        supported_kinds: &["cve"],
        description: "NIST NVD vulnerability metadata paired with FIRST EPSS exploitation probability.",
        what_it_returns: "CVSS v4.0/v3.1 base score, vector, CWE, description, and 30-day EPSS exploit probability",
        key_candidates: &["nvd_api_key"],
        setting_key: Some("nvd_api_key"),
        setting_label: Some("NVD API Key (optional rate boost)"),
        cache_note: "Live",
    },
    FeedSpec {
        id: "cisa_kev",
        display_name: "CISA KEV Catalog",
        tier: "zero_key",
        category: "Vulnerability",
        supported_kinds: &["cve"],
        description: "CISA Known Exploited Vulnerabilities catalog with mandatory remediation deadlines.",
        what_it_returns: "Known Exploited Vulnerabilities status, vendor/product, remediation due date, and ransomware use",
        key_candidates: &[],
        setting_key: None,
        setting_label: None,
        cache_note: "6h cache",
    },
    FeedSpec {
        id: "osv_dev",
        display_name: "Google OSV.dev",
        tier: "zero_key",
        category: "Vulnerability",
        supported_kinds: &["cve"],
        description: "Open-source vulnerability database across ecosystems and advisory aliases.",
        what_it_returns: "Open-source vulnerability advisories, affected packages/ecosystems, and GHSA aliases",
        key_candidates: &[],
        setting_key: None,
        setting_label: None,
        cache_note: "Live",
    },
    FeedSpec {
        id: "virustotal",
        display_name: "VirusTotal v3",
        tier: "api_key",
        category: "Reputation",
        supported_kinds: &["ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5"],
        description: "Multi-engine AV/URL reputation verdicts and community score.",
        what_it_returns: "Malicious, suspicious, and harmless vendor counts plus reputation score",
        key_candidates: &["virustotal_api_key"],
        setting_key: Some("virustotal_api_key"),
        setting_label: Some("VirusTotal API Key"),
        cache_note: "Live",
    },
    FeedSpec {
        id: "abuseipdb",
        display_name: "AbuseIPDB v2",
        tier: "api_key",
        category: "Reputation",
        supported_kinds: &["ipv4", "ipv6"],
        description: "Crowdsourced IP abuse confidence and ISP/country attribution.",
        what_it_returns: "Abuse confidence percentage, 90-day report volume, ISP, and country",
        key_candidates: &["abuseipdb_api_key"],
        setting_key: Some("abuseipdb_api_key"),
        setting_label: Some("AbuseIPDB API Key"),
        cache_note: "Live",
    },
    FeedSpec {
        id: "greynoise",
        display_name: "GreyNoise v3",
        tier: "api_key",
        category: "Reputation",
        supported_kinds: &["ipv4"],
        description: "Distinguishes opportunistic internet scanners and benign RIOT services.",
        what_it_returns: "Classification, internet noise flag, benign RIOT status, and actor name",
        key_candidates: &["greynoise_api_key"],
        setting_key: Some("greynoise_api_key"),
        setting_label: Some("GreyNoise API Key"),
        cache_note: "Live",
    },
    FeedSpec {
        id: "urlscan",
        display_name: "urlscan.io",
        tier: "api_key",
        category: "Reputation",
        supported_kinds: &["ipv4", "domain", "url", "sha256"],
        description: "Passive search across historical urlscan.io web page captures.",
        what_it_returns: "Historical scan hit count, latest page domain, and capture metadata",
        key_candidates: &["urlscan_api_key"],
        setting_key: Some("urlscan_api_key"),
        setting_label: Some("URLScan.io API Key"),
        cache_note: "Live",
    },
    FeedSpec {
        id: "alienvault_otx",
        display_name: "AlienVault OTX",
        tier: "api_key",
        category: "Threat Intel",
        supported_kinds: &["ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5", "cve"],
        description: "Community threat pulses and adversary indicator sightings.",
        what_it_returns: "Pulse count, top pulse names, and community threat tags",
        key_candidates: &["alienvault_otx_api_key"],
        setting_key: Some("alienvault_otx_api_key"),
        setting_label: Some("AlienVault OTX API Key"),
        cache_note: "Live",
    },
    FeedSpec {
        id: "pulsedive",
        display_name: "Pulsedive",
        tier: "api_key",
        category: "Threat Intel",
        supported_kinds: &["ipv4", "ipv6", "domain", "url"],
        description: "Aggregated indicator risk scoring, threat families, and feed sightings.",
        what_it_returns: "Risk level, linked threat count, and contributing feed count",
        key_candidates: &["pulsedive_api_key"],
        setting_key: Some("pulsedive_api_key"),
        setting_label: Some("Pulsedive API Key"),
        cache_note: "Live",
    },
    FeedSpec {
        id: "threatfox",
        display_name: "abuse.ch ThreatFox",
        tier: "api_key",
        category: "Malware & C2",
        supported_kinds: &["ipv4", "domain", "url", "md5", "sha256"],
        description: "Curated IOC database tracking active malware C2 infrastructure.",
        what_it_returns: "IOC match count, malware family, and confidence level",
        key_candidates: &["abusech_auth_key", "threatfox_api_key"],
        setting_key: Some("abusech_auth_key"),
        setting_label: Some("abuse.ch Auth-Key"),
        cache_note: "Live",
    },
    FeedSpec {
        id: "malwarebazaar",
        display_name: "abuse.ch MalwareBazaar",
        tier: "api_key",
        category: "Malware & C2",
        supported_kinds: &["sha256", "sha1", "md5"],
        description: "Malware sample repository with file metadata and YARA/signature tags.",
        what_it_returns: "Malware signature, file name, file type, and sample tags",
        key_candidates: &["abusech_auth_key", "malwarebazaar_api_key"],
        setting_key: Some("abusech_auth_key"),
        setting_label: Some("abuse.ch Auth-Key"),
        cache_note: "Live",
    },
    FeedSpec {
        id: "urlhaus",
        display_name: "abuse.ch URLhaus",
        tier: "api_key",
        category: "Malware & C2",
        supported_kinds: &["ipv4", "domain", "url", "md5", "sha256"],
        description: "Active malware distribution URLs, payload hosts, and hash sightings.",
        what_it_returns: "Malicious URL count, payload status, and threat classification",
        key_candidates: &["abusech_auth_key", "urlhaus_api_key"],
        setting_key: Some("abusech_auth_key"),
        setting_label: Some("abuse.ch Auth-Key"),
        cache_note: "Live",
    },
    FeedSpec {
        id: "feodo_tracker",
        display_name: "abuse.ch Feodo Tracker",
        tier: "api_key",
        category: "Malware & C2",
        supported_kinds: &["ipv4"],
        description: "Botnet C2 IP blocklist tracking Emotet, QakBot, Pikabot, and Dridex.",
        what_it_returns: "Botnet malware family, C2 port, online status, and ASN",
        key_candidates: &["abusech_auth_key", "feodo_tracker_api_key"],
        setting_key: Some("abusech_auth_key"),
        setting_label: Some("abuse.ch Auth-Key"),
        cache_note: "5m cache",
    },
    FeedSpec {
        id: "recorded_future",
        display_name: "Recorded Future",
        tier: "commercial",
        category: "Threat Intel",
        supported_kinds: &["ipv4", "domain", "url", "cve", "sha256", "sha1", "md5", "email"],
        description: "Enterprise threat intelligence risk score, evidence rules, and criticality.",
        what_it_returns: "Composite risk score (0-100), criticality level, and evidence summary",
        key_candidates: &["rf_token", "rf_api_token"],
        setting_key: Some("rf_api_token"),
        setting_label: Some("Recorded Future API Token"),
        cache_note: "Live",
    },
];

pub fn build_osint_feed_catalog(
    osint_enabled: bool,
    rf_enabled: bool,
    api_keys: &HashMap<String, String>,
) -> OsintFeedCatalogResponse {
    let feeds = FEED_SPECS
        .iter()
        .map(|spec| {
            let is_rf = spec.id == "recorded_future";
            let enabled = if is_rf { rf_enabled } else { osint_enabled };
            let configured = if spec.tier == "zero_key" {
                osint_enabled
            } else {
                resolve_key(api_keys, spec.key_candidates).is_some()
            };
            OsintFeedStatus {
                id: spec.id.into(),
                display_name: spec.display_name.into(),
                tier: spec.tier.into(),
                category: spec.category.into(),
                supported_kinds: spec.supported_kinds.iter().map(|s| (*s).into()).collect(),
                description: spec.description.into(),
                what_it_returns: spec.what_it_returns.into(),
                enabled,
                configured,
                setting_key: spec.setting_key.map(str::to_owned),
                setting_label: spec.setting_label.map(str::to_owned),
                cache_note: spec.cache_note.into(),
            }
        })
        .collect();

    OsintFeedCatalogResponse {
        osint_enabled,
        recorded_future_enabled: rf_enabled,
        feeds,
    }
}

pub(crate) fn feed_display_and_tier(feed: &str) -> (&'static str, &'static str) {
    if let Some(spec) = FEED_SPECS.iter().find(|s| s.id == feed) {
        return (spec.display_name, spec.tier);
    }
    if feed == "security_guard" {
        return ("Security Guard", "guard");
    }
    ("OSINT Feed", "api_key")
}

pub fn filter_osint_secrets(api_keys: &HashMap<String, String>) -> HashMap<String, String> {
    filter_secrets_by_pred(api_keys, |_| true)
}

pub fn filter_osint_16_feed_secrets(api_keys: &HashMap<String, String>) -> HashMap<String, String> {
    filter_secrets_by_pred(api_keys, |spec| spec.id != "recorded_future")
}

fn filter_secrets_by_pred(
    api_keys: &HashMap<String, String>,
    include_spec: impl Fn(&FeedSpec) -> bool,
) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for spec in FEED_SPECS.iter().filter(|s| include_spec(s)) {
        for &candidate in spec.key_candidates {
            if let Some((_, val)) = api_keys
                .iter()
                .find(|(k, v)| k.eq_ignore_ascii_case(candidate) && !v.trim().is_empty())
            {
                out.insert(candidate.to_string(), val.clone());
            }
        }
    }
    out
}

pub fn validate_osint_external_url(raw_url: &str) -> Result<String, ConnectorError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_EXTERNAL_URL_LEN {
        return Err(ConnectorError::GuardBlocked(
            "Blocked empty or oversized OSINT portal URL.".into(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || contains_forbidden_invisible_char(trimmed)
    {
        return Err(ConnectorError::GuardBlocked(
            "Blocked OSINT portal URL containing control, invisible Unicode, or whitespace characters."
                .into(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| ConnectorError::GuardBlocked("Blocked malformed OSINT portal URL.".into()))?;
    if parsed.scheme() != "https" {
        return Err(ConnectorError::GuardBlocked(
            "Blocked non-HTTPS OSINT portal URL.".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ConnectorError::GuardBlocked(
            "Blocked OSINT portal URL containing embedded credentials.".into(),
        ));
    }
    if parsed.port().is_some() {
        return Err(ConnectorError::GuardBlocked(
            "Blocked OSINT portal URL specifying a non-default port.".into(),
        ));
    }
    let Some(Host::Domain(host)) = parsed.host() else {
        return Err(ConnectorError::GuardBlocked(
            "Blocked OSINT portal URL with non-domain or IP literal host.".into(),
        ));
    };
    if !ALLOWED_OSINT_PORTAL_HOSTS
        .iter()
        .any(|allowed| host.eq_ignore_ascii_case(allowed))
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "Blocked non-allowlisted OSINT portal host '{host}'."
        )));
    }
    Ok(parsed.into())
}

fn sanitize_url_for_portal_query(raw: &str) -> Option<String> {
    let mut parsed = Url::parse(raw).ok()?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    parsed.set_query(None);
    parsed.set_fragment(None);
    Some(redact_secrets(parsed.as_str()))
}

pub(crate) fn build_external_url(feed: &str, target: &NormalizedTarget) -> Option<String> {
    let val = target.value.trim();
    if val.is_empty() {
        return None;
    }
    let candidate = match feed {
        "shodan_internetdb" if target.kind == TargetKind::Ipv4 => {
            let enc = validate_and_encode_path_segment(val).ok()?;
            Some(format!("https://www.shodan.io/host/{enc}"))
        }
        "rdap_bgp" if target.kind.is_ip() => {
            let enc = validate_and_encode_path_segment(val).ok()?;
            Some(format!("https://stat.ripe.net/app/launchpad/{enc}"))
        }
        "crt_sh" if target.kind == TargetKind::Domain => {
            let enc = validate_and_encode_path_segment(val).ok()?;
            Some(format!("https://crt.sh/?q={enc}"))
        }
        "nvd_epss" if target.kind == TargetKind::Cve => {
            let cve = val.to_ascii_uppercase();
            let enc = validate_and_encode_path_segment(&cve).ok()?;
            Some(format!("https://nvd.nist.gov/vuln/detail/{enc}"))
        }
        "cisa_kev" if target.kind == TargetKind::Cve => {
            Some("https://www.cisa.gov/known-exploited-vulnerabilities-catalog".into())
        }
        "osv_dev" if target.kind == TargetKind::Cve => {
            let cve = val.to_ascii_uppercase();
            let enc = validate_and_encode_path_segment(&cve).ok()?;
            Some(format!("https://osv.dev/vulnerability/{enc}"))
        }
        "virustotal" => match target.kind {
            TargetKind::Ipv4 | TargetKind::Ipv6 => {
                let enc = validate_and_encode_path_segment(val).ok()?;
                Some(format!("https://www.virustotal.com/gui/ip-address/{enc}"))
            }
            TargetKind::Domain => {
                let enc = validate_and_encode_path_segment(val).ok()?;
                Some(format!("https://www.virustotal.com/gui/domain/{enc}"))
            }
            k if k.is_hash() => {
                let enc = validate_and_encode_path_segment(val).ok()?;
                Some(format!("https://www.virustotal.com/gui/file/{enc}"))
            }
            TargetKind::Url => {
                let sanitized = sanitize_url_for_portal_query(val)?;
                let enc = encode_path_segment(&sanitized);
                Some(format!("https://www.virustotal.com/gui/search/{enc}"))
            }
            _ => None,
        },
        "abuseipdb" if target.kind.is_ip() => {
            let enc = validate_and_encode_path_segment(val).ok()?;
            Some(format!("https://www.abuseipdb.com/check/{enc}"))
        }
        "greynoise" if target.kind == TargetKind::Ipv4 => {
            let enc = validate_and_encode_path_segment(val).ok()?;
            Some(format!("https://viz.greynoise.io/ip/{enc}"))
        }
        "urlscan" => match target.kind {
            TargetKind::Ipv4 | TargetKind::Domain | TargetKind::Sha256 => {
                let enc = validate_and_encode_path_segment(val).ok()?;
                Some(format!("https://urlscan.io/search/#{enc}"))
            }
            TargetKind::Url => {
                let sanitized = sanitize_url_for_portal_query(val)?;
                let enc = encode_path_segment(&sanitized);
                Some(format!("https://urlscan.io/search/#{enc}"))
            }
            _ => None,
        },
        "alienvault_otx" => match target.kind {
            TargetKind::Ipv4 | TargetKind::Ipv6 => {
                let enc = validate_and_encode_path_segment(val).ok()?;
                Some(format!("https://otx.alienvault.com/indicator/ip/{enc}"))
            }
            TargetKind::Domain => {
                let enc = validate_and_encode_path_segment(val).ok()?;
                Some(format!("https://otx.alienvault.com/indicator/domain/{enc}"))
            }
            TargetKind::Cve => {
                let enc = validate_and_encode_path_segment(&val.to_ascii_uppercase()).ok()?;
                Some(format!("https://otx.alienvault.com/indicator/cve/{enc}"))
            }
            k if k.is_hash() => {
                let enc = validate_and_encode_path_segment(val).ok()?;
                Some(format!("https://otx.alienvault.com/indicator/file/{enc}"))
            }
            _ => None,
        },
        "pulsedive"
            if matches!(
                target.kind,
                TargetKind::Ipv4 | TargetKind::Ipv6 | TargetKind::Domain
            ) =>
        {
            let enc = validate_and_encode_path_segment(val).ok()?;
            Some(format!("https://pulsedive.com/indicator/?ioc={enc}"))
        }
        "threatfox" => Some("https://threatfox.abuse.ch/browse/".into()),
        "malwarebazaar" if target.kind.is_hash() => {
            let enc = validate_and_encode_path_segment(val).ok()?;
            Some(format!("https://bazaar.abuse.ch/sample/{enc}/"))
        }
        "urlhaus" => Some("https://urlhaus.abuse.ch/browse/".into()),
        "feodo_tracker" if target.kind == TargetKind::Ipv4 => {
            Some("https://feodotracker.abuse.ch/browse/".into())
        }
        _ => None,
    }?;
    validate_osint_external_url(&candidate).ok()
}

fn is_sensitive_json_key(key: &str) -> bool {
    let compact: String = key
        .trim()
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if matches!(
        compact.as_str(),
        "apikey"
            | "accesstoken"
            | "refreshtoken"
            | "clientsecret"
            | "secretkey"
            | "privatekey"
            | "password"
            | "passwd"
            | "passphrase"
            | "authtoken"
            | "authkey"
            | "authorization"
            | "proxyauthorization"
            | "cookie"
            | "setcookie"
            | "xapikey"
            | "xrftoken"
            | "xotxapikey"
            | "token"
            | "secret"
            | "sessionid"
            | "bearer"
            | "credential"
            | "credentials"
    ) {
        return true;
    }
    [
        "apikey",
        "secret",
        "token",
        "password",
        "passwd",
        "passphrase",
        "authkey",
        "privatekey",
        "credential",
        "credentials",
    ]
    .iter()
    .any(|suffix| compact.ends_with(suffix))
}

pub fn redact_json_value(val: Value, secret: Option<&str>, depth: usize) -> Value {
    let mut remaining = MAX_JSON_TOTAL_NODES;
    redact_json_bounded(val, secret, depth, &mut remaining)
}

fn redact_json_bounded(
    val: Value,
    secret: Option<&str>,
    depth: usize,
    remaining_nodes: &mut usize,
) -> Value {
    if depth >= MAX_JSON_DEPTH || *remaining_nodes == 0 {
        return Value::String("[truncated]".into());
    }
    *remaining_nodes = remaining_nodes.saturating_sub(1);
    match val {
        Value::String(s) => {
            Value::String(truncate_chars(&scrub_secret(&s, secret), MAX_JSON_STR_LEN))
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len().min(MAX_JSON_ARRAY_LEN));
            for item in arr.into_iter().take(MAX_JSON_ARRAY_LEN) {
                if *remaining_nodes == 0 {
                    out.push(Value::String("[truncated]".into()));
                    break;
                }
                out.push(redact_json_bounded(
                    item,
                    secret,
                    depth + 1,
                    remaining_nodes,
                ));
            }
            Value::Array(out)
        }
        Value::Object(map) => {
            let cap = map.len().min(MAX_JSON_OBJECT_KEYS);
            let mut out = Map::with_capacity(cap);
            for (k, v) in map.into_iter().take(MAX_JSON_OBJECT_KEYS) {
                if *remaining_nodes == 0 {
                    break;
                }
                let sensitive = is_sensitive_json_key(&k);
                let clean_key = truncate_chars(&scrub_secret(&k, secret), MAX_JSON_KEY_LEN);
                if sensitive {
                    *remaining_nodes = remaining_nodes.saturating_sub(1);
                    out.insert(clean_key, Value::String("[REDACTED]".into()));
                } else {
                    out.insert(
                        clean_key,
                        redact_json_bounded(v, secret, depth + 1, remaining_nodes),
                    );
                }
            }
            Value::Object(out)
        }
        other => other,
    }
}
