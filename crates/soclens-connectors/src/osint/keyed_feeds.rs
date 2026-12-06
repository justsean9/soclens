//! Six free-key passive OSINT feeds: VirusTotal v3, AbuseIPDB v2, GreyNoise v3,
//! urlscan.io v1, AlienVault OTX v1, and Pulsedive v1.

use super::endpoints::{
    ABUSEIPDB_CHECK, GREYNOISE_COMMUNITY_BASE, OTX_INDICATORS_BASE, PULSEDIVE_INDICATOR,
    URLSCAN_SEARCH, VT_API_BASE,
};
use super::{
    execute_checked, make_hit, needs_key, not_applicable, resolve_key, scrub_secret,
    NormalizedTarget, OsintFeedHit, TargetKind,
};
use crate::http_client::{encode_path_segment, validate_and_encode_path_segment};
use crate::transport::{HttpJsonTransport, TransportRequest};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use std::collections::HashMap;
use url::Url;

fn escape_es_query(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(
            ch,
            '\\' | '+'
                | '-'
                | '='
                | '&'
                | '|'
                | '!'
                | '('
                | ')'
                | '{'
                | '}'
                | '['
                | ']'
                | '^'
                | '"'
                | '~'
                | '*'
                | '?'
                | ':'
                | '/'
                | ' '
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

pub(super) async fn query_virustotal(
    target: &NormalizedTarget,
    api_keys: &HashMap<String, String>,
    transport: &dyn HttpJsonTransport,
) -> OsintFeedHit {
    let path = match target.kind {
        TargetKind::Ipv4 | TargetKind::Ipv6 => {
            match validate_and_encode_path_segment(&target.value) {
                Ok(seg) => format!("ip_addresses/{seg}"),
                Err(_) => return make_hit("virustotal", "blocked", "invalid", "Malformed IP."),
            }
        }
        TargetKind::Domain => match validate_and_encode_path_segment(&target.value) {
            Ok(seg) => format!("domains/{seg}"),
            Err(_) => return make_hit("virustotal", "blocked", "invalid", "Malformed domain."),
        },
        k if k.is_hash() => match validate_and_encode_path_segment(&target.value) {
            Ok(seg) => format!("files/{seg}"),
            Err(_) => return make_hit("virustotal", "blocked", "invalid", "Malformed hash."),
        },
        TargetKind::Url => format!("urls/{}", URL_SAFE_NO_PAD.encode(target.value.as_bytes())),
        _ => return not_applicable("virustotal", target),
    };
    let Some(key) = resolve_key(api_keys, &["virustotal_api_key"]) else {
        return needs_key("virustotal", "virustotal_api_key");
    };
    let req = TransportRequest::get(format!("{VT_API_BASE}/{path}")).header("x-apikey", &key);
    let resp = match execute_checked("virustotal", transport, req, Some(&key)).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    if resp.status == 404 {
        return make_hit("virustotal", "ok", "info", "Not found in VirusTotal v3");
    }
    let Ok(val) = resp.json() else {
        return make_hit(
            "virustotal",
            "unavailable",
            "unknown",
            "Malformed VirusTotal JSON",
        );
    };
    let stats = val.pointer("/data/attributes/last_analysis_stats");
    let mal = stats
        .and_then(|s| s.get("malicious"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let susp = stats
        .and_then(|s| s.get("suspicious"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let harm = stats
        .and_then(|s| s.get("harmless"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let rep = val
        .pointer("/data/attributes/reputation")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let verdict = if mal > 0 {
        "malicious"
    } else if susp > 0 {
        "suspicious"
    } else {
        "clean"
    };
    make_hit(
        "virustotal",
        "ok",
        verdict,
        format!("Malicious: {mal}, Suspicious: {susp}, Harmless: {harm}, Reputation: {rep}"),
    )
}

pub(super) async fn query_abuseipdb(
    target: &NormalizedTarget,
    api_keys: &HashMap<String, String>,
    transport: &dyn HttpJsonTransport,
) -> OsintFeedHit {
    if !target.kind.is_ip() {
        return not_applicable("abuseipdb", target);
    }
    let Some(key) = resolve_key(api_keys, &["abuseipdb_api_key"]) else {
        return needs_key("abuseipdb", "abuseipdb_api_key");
    };
    let mut req = TransportRequest::get(ABUSEIPDB_CHECK)
        .header("Key", &key)
        .header("Accept", "application/json");
    req.query.push(("ipAddress".into(), target.value.clone()));
    req.query.push(("maxAgeInDays".into(), "90".into()));
    let resp = match execute_checked("abuseipdb", transport, req, Some(&key)).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    let Ok(val) = resp.json() else {
        return make_hit(
            "abuseipdb",
            "unavailable",
            "unknown",
            "Malformed AbuseIPDB JSON",
        );
    };
    let score = val
        .pointer("/data/abuseConfidenceScore")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let reports = val
        .pointer("/data/totalReports")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let country = val
        .pointer("/data/countryCode")
        .and_then(Value::as_str)
        .unwrap_or("n/a");
    let isp = val
        .pointer("/data/isp")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let verdict = if score >= 50 {
        "malicious"
    } else if score >= 15 || reports > 0 {
        "suspicious"
    } else {
        "clean"
    };
    make_hit(
        "abuseipdb",
        "ok",
        verdict,
        format!("Abuse confidence: {score}%, Reports: {reports}, Country: {country}, ISP: {isp}"),
    )
}

pub(super) async fn query_greynoise(
    target: &NormalizedTarget,
    api_keys: &HashMap<String, String>,
    transport: &dyn HttpJsonTransport,
) -> OsintFeedHit {
    if target.kind != TargetKind::Ipv4 {
        return not_applicable("greynoise", target);
    }
    let Some(key) = resolve_key(api_keys, &["greynoise_api_key"]) else {
        return needs_key("greynoise", "greynoise_api_key");
    };
    let Ok(enc) = validate_and_encode_path_segment(&target.value) else {
        return make_hit("greynoise", "blocked", "invalid", "Malformed IP indicator.");
    };
    let req =
        TransportRequest::get(format!("{GREYNOISE_COMMUNITY_BASE}/{enc}")).header("key", &key);
    let resp = match execute_checked("greynoise", transport, req, Some(&key)).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    if resp.status == 404 {
        return make_hit(
            "greynoise",
            "ok",
            "info",
            "Not observed in GreyNoise noise or RIOT datasets",
        );
    }
    let Ok(val) = resp.json() else {
        return make_hit(
            "greynoise",
            "unavailable",
            "unknown",
            "Malformed GreyNoise JSON",
        );
    };
    let noise = val.get("noise").and_then(Value::as_bool).unwrap_or(false);
    let riot = val.get("riot").and_then(Value::as_bool).unwrap_or(false);
    let class = val
        .get("classification")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let name = val.get("name").and_then(Value::as_str).unwrap_or("unknown");
    let verdict = match class {
        "malicious" => "malicious",
        "benign" => "clean",
        _ if riot => "clean",
        _ if noise => "suspicious",
        _ => "info",
    };
    make_hit(
        "greynoise",
        "ok",
        verdict,
        format!("Classification: {class}, Noise: {noise}, RIOT: {riot}, Actor: {name}"),
    )
}

pub(super) async fn query_urlscan(
    target: &NormalizedTarget,
    api_keys: &HashMap<String, String>,
    transport: &dyn HttpJsonTransport,
) -> OsintFeedHit {
    let es_q = match target.kind {
        TargetKind::Domain => format!("page.domain:{}", escape_es_query(&target.value)),
        TargetKind::Ipv4 => format!("page.ip:{}", escape_es_query(&target.value)),
        TargetKind::Sha256 => format!("hash:{}", escape_es_query(&target.value)),
        TargetKind::Url => {
            let Ok(parsed) = Url::parse(&target.value) else {
                return make_hit("urlscan", "blocked", "invalid", "Malformed URL indicator.");
            };
            let Some(host) = parsed.host_str() else {
                return make_hit("urlscan", "blocked", "invalid", "URL missing host.");
            };
            format!("page.domain:{}", escape_es_query(host))
        }
        _ => return not_applicable("urlscan", target),
    };
    let Some(key) = resolve_key(api_keys, &["urlscan_api_key"]) else {
        return needs_key("urlscan", "urlscan_api_key");
    };
    let mut req = TransportRequest::get(URLSCAN_SEARCH).header("API-Key", &key);
    req.query.push(("q".into(), es_q));
    req.query.push(("size".into(), "5".into()));
    let resp = match execute_checked("urlscan", transport, req, Some(&key)).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    let Ok(val) = resp.json() else {
        return make_hit(
            "urlscan",
            "unavailable",
            "unknown",
            "Malformed urlscan JSON",
        );
    };
    let total = val.get("total").and_then(Value::as_u64).unwrap_or(0);
    let latest_dom = val
        .pointer("/results/0/page/domain")
        .and_then(Value::as_str)
        .unwrap_or("n/a");
    make_hit(
        "urlscan",
        "ok",
        "info",
        format!("Passive urlscan matches: {total} (latest page domain: {latest_dom})"),
    )
}

pub(super) async fn query_otx(
    target: &NormalizedTarget,
    api_keys: &HashMap<String, String>,
    transport: &dyn HttpJsonTransport,
) -> OsintFeedHit {
    let (otx_type, encoded) = match target.kind {
        TargetKind::Ipv4 => ("IPv4", validate_and_encode_path_segment(&target.value)),
        TargetKind::Ipv6 => ("IPv6", validate_and_encode_path_segment(&target.value)),
        TargetKind::Domain => ("domain", validate_and_encode_path_segment(&target.value)),
        TargetKind::Cve => (
            "cve",
            validate_and_encode_path_segment(&target.value.to_ascii_uppercase()),
        ),
        k if k.is_hash() => ("file", validate_and_encode_path_segment(&target.value)),
        TargetKind::Url => ("url", Ok(encode_path_segment(&target.value))),
        _ => return not_applicable("alienvault_otx", target),
    };
    let Some(key) = resolve_key(api_keys, &["alienvault_otx_api_key"]) else {
        return needs_key("alienvault_otx", "alienvault_otx_api_key");
    };
    let Ok(enc) = encoded else {
        return make_hit(
            "alienvault_otx",
            "blocked",
            "invalid",
            "Malformed indicator.",
        );
    };
    let url = format!("{OTX_INDICATORS_BASE}/{otx_type}/{enc}/general");
    let req = TransportRequest::get(url).header("X-OTX-API-KEY", &key);
    let resp = match execute_checked("alienvault_otx", transport, req, Some(&key)).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    if resp.status == 404 {
        return make_hit(
            "alienvault_otx",
            "ok",
            "info",
            "No OTX indicator record found",
        );
    }
    let Ok(val) = resp.json() else {
        return make_hit(
            "alienvault_otx",
            "unavailable",
            "unknown",
            "Malformed OTX JSON",
        );
    };
    let pulses = val
        .pointer("/pulse_info/count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let first_pulse = val
        .pointer("/pulse_info/pulses/0/name")
        .and_then(Value::as_str)
        .unwrap_or("none");
    let verdict = if pulses >= 5 {
        "malicious"
    } else if pulses > 0 {
        "suspicious"
    } else {
        "info"
    };
    make_hit(
        "alienvault_otx",
        "ok",
        verdict,
        format!("OTX pulses: {pulses} (top pulse: {first_pulse})"),
    )
}

pub(super) async fn query_pulsedive(
    target: &NormalizedTarget,
    api_keys: &HashMap<String, String>,
    transport: &dyn HttpJsonTransport,
) -> OsintFeedHit {
    if !matches!(
        target.kind,
        TargetKind::Ipv4 | TargetKind::Ipv6 | TargetKind::Domain | TargetKind::Url
    ) {
        return not_applicable("pulsedive", target);
    }
    let Some(key) = resolve_key(api_keys, &["pulsedive_api_key"]) else {
        return needs_key("pulsedive", "pulsedive_api_key");
    };
    let mut req = TransportRequest::get(PULSEDIVE_INDICATOR);
    req.query.push(("indicator".into(), target.value.clone()));
    req.query.push(("key".into(), key.clone()));
    let resp = match execute_checked("pulsedive", transport, req, Some(&key)).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    if resp.status == 404 {
        return make_hit(
            "pulsedive",
            "ok",
            "info",
            "Indicator not indexed in Pulsedive",
        );
    }
    let Ok(val) = resp.json() else {
        return make_hit(
            "pulsedive",
            "unavailable",
            "unknown",
            "Malformed Pulsedive JSON",
        );
    };
    if let Some(err_msg) = val.get("error").and_then(Value::as_str) {
        return make_hit("pulsedive", "ok", "info", scrub_secret(err_msg, Some(&key)));
    }
    let risk = val.get("risk").and_then(Value::as_str).unwrap_or("none");
    let threats = val
        .get("threats")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let feeds = val
        .get("feeds")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let verdict = match risk {
        "high" | "critical" => "malicious",
        "medium" | "low" => "suspicious",
        _ => "info",
    };
    let msg = format!("Pulsedive risk: {risk}, Threats: {threats}, Feeds: {feeds}");
    make_hit("pulsedive", "ok", verdict, scrub_secret(&msg, Some(&key)))
}
