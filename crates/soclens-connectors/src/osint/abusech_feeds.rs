//! Four abuse.ch passive OSINT feeds (ThreatFox, MalwareBazaar, URLhaus, Feodo Tracker),
//! all requiring `Auth-Key` via `abusech_auth_key` (or per-feed fallback key).

use super::endpoints::{FEODO_BLOCKLIST, MALWAREBAZAAR_API, THREATFOX_API, URLHAUS_BASE};
use super::{
    enrich_hit, execute_checked, make_hit, needs_key, not_applicable, resolve_key,
    NormalizedTarget, OsintFeedHit, TargetKind,
};
use crate::transport::{HttpJsonTransport, TransportBody, TransportRequest};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const FEODO_TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Clone)]
struct FeodoEntry {
    malware: String,
    port: u64,
    status: String,
    asn: String,
    summary: String,
}

#[derive(Clone)]
struct CachedFeodo {
    fetched_at: Instant,
    total: usize,
    entries: HashMap<String, FeodoEntry>,
}

static FEODO_CACHE: LazyLock<Mutex<Option<CachedFeodo>>> = LazyLock::new(|| Mutex::new(None));

pub(super) async fn query_threatfox(
    target: &NormalizedTarget,
    api_keys: &HashMap<String, String>,
    transport: &dyn HttpJsonTransport,
) -> OsintFeedHit {
    let payload = match target.kind {
        TargetKind::Md5 | TargetKind::Sha256 => {
            json!({ "query": "search_hash", "hash": target.value })
        }
        TargetKind::Ipv4 | TargetKind::Domain | TargetKind::Url => {
            json!({ "query": "search_ioc", "search_term": target.value, "exact_match": true })
        }
        _ => return not_applicable("threatfox", target),
    };
    let Some(key) = resolve_key(api_keys, &["abusech_auth_key", "threatfox_api_key"]) else {
        return needs_key("threatfox", "abusech_auth_key");
    };
    let mut req = TransportRequest::post(THREATFOX_API).header("Auth-Key", &key);
    req.body = Some(TransportBody::Json(payload));
    let resp = match execute_checked("threatfox", transport, req, Some(&key)).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    let Ok(val) = resp.json() else {
        return make_hit(
            "threatfox",
            "unavailable",
            "unknown",
            "Malformed ThreatFox JSON",
        );
    };
    if val.get("query_status").and_then(Value::as_str) != Some("ok") {
        return make_hit("threatfox", "ok", "info", "No ThreatFox IOC match");
    }
    let count = val
        .get("data")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let malware = val
        .pointer("/data/0/malware_printable")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let conf = val
        .pointer("/data/0/confidence_level")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let verdict = if conf >= 50 {
        "malicious"
    } else {
        "suspicious"
    };
    let threat_type = val
        .pointer("/data/0/threat_type")
        .and_then(Value::as_str)
        .unwrap_or("n/a");
    let metrics = vec![
        ("Matches", count.to_string()),
        ("Malware", malware.to_string()),
        ("Confidence", format!("{conf}%")),
        ("Threat Type", threat_type.to_string()),
    ];
    enrich_hit(
        make_hit(
            "threatfox",
            "ok",
            verdict,
            format!("ThreatFox matches: {count}, Malware: {malware}, Confidence: {conf}%"),
        ),
        Some(conf.min(100) as u8),
        metrics,
        vec![malware.to_string()],
        Some(val),
        Some(&key),
    )
}

pub(super) async fn query_malwarebazaar(
    target: &NormalizedTarget,
    api_keys: &HashMap<String, String>,
    transport: &dyn HttpJsonTransport,
) -> OsintFeedHit {
    if !target.kind.is_hash() {
        return not_applicable("malwarebazaar", target);
    }
    let Some(key) = resolve_key(api_keys, &["abusech_auth_key", "malwarebazaar_api_key"]) else {
        return needs_key("malwarebazaar", "abusech_auth_key");
    };
    let mut req = TransportRequest::post(MALWAREBAZAAR_API).header("Auth-Key", &key);
    req.body = Some(TransportBody::Form(vec![
        ("query".into(), "get_info".into()),
        ("hash".into(), target.value.clone()),
    ]));
    let resp = match execute_checked("malwarebazaar", transport, req, Some(&key)).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    let Ok(val) = resp.json() else {
        return make_hit(
            "malwarebazaar",
            "unavailable",
            "unknown",
            "Malformed MalwareBazaar JSON",
        );
    };
    if val.get("query_status").and_then(Value::as_str) != Some("ok") {
        return make_hit(
            "malwarebazaar",
            "ok",
            "info",
            "Hash not found in MalwareBazaar",
        );
    }
    let sig = val
        .pointer("/data/0/signature")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let fname = val
        .pointer("/data/0/file_name")
        .and_then(Value::as_str)
        .unwrap_or("n/a");
    let ftype = val
        .pointer("/data/0/file_type")
        .and_then(Value::as_str)
        .unwrap_or("n/a");
    let tags: Vec<String> = val
        .pointer("/data/0/tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .take(10)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let metrics = vec![
        ("Signature", sig.to_string()),
        ("File Name", fname.to_string()),
        ("File Type", ftype.to_string()),
    ];
    enrich_hit(
        make_hit(
            "malwarebazaar",
            "ok",
            "malicious",
            format!("MalwareBazaar match: signature={sig}, file={fname}"),
        ),
        Some(90),
        metrics,
        tags,
        Some(val),
        Some(&key),
    )
}

pub(super) async fn query_urlhaus(
    target: &NormalizedTarget,
    api_keys: &HashMap<String, String>,
    transport: &dyn HttpJsonTransport,
) -> OsintFeedHit {
    let (suffix, field) = match target.kind {
        TargetKind::Url => ("url/", "url"),
        TargetKind::Domain | TargetKind::Ipv4 => ("host/", "host"),
        TargetKind::Sha256 => ("payload/", "sha256_hash"),
        TargetKind::Md5 => ("payload/", "md5_hash"),
        _ => return not_applicable("urlhaus", target),
    };
    let Some(key) = resolve_key(api_keys, &["abusech_auth_key", "urlhaus_api_key"]) else {
        return needs_key("urlhaus", "abusech_auth_key");
    };
    let mut req =
        TransportRequest::post(format!("{URLHAUS_BASE}/{suffix}")).header("Auth-Key", &key);
    req.body = Some(TransportBody::Form(vec![(
        field.into(),
        target.value.clone(),
    )]));
    let resp = match execute_checked("urlhaus", transport, req, Some(&key)).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    let Ok(val) = resp.json() else {
        return make_hit(
            "urlhaus",
            "unavailable",
            "unknown",
            "Malformed URLhaus JSON",
        );
    };
    if val.get("query_status").and_then(Value::as_str) != Some("ok") {
        return make_hit("urlhaus", "ok", "info", "No URLhaus match");
    }
    let threat = val
        .get("threat")
        .or_else(|| val.get("signature"))
        .and_then(Value::as_str)
        .unwrap_or("malware");
    let count = val.get("url_count").and_then(Value::as_u64);
    let status = val
        .get("url_status")
        .and_then(Value::as_str)
        .unwrap_or("listed");
    let summary = match count {
        Some(n) => format!("URLhaus match: {n} malicious URL(s) on host (threat: {threat})"),
        None => format!("URLhaus match: status={status}, threat={threat}"),
    };
    let mut metrics = vec![
        ("Threat", threat.to_string()),
        ("Status", status.to_string()),
    ];
    if let Some(n) = count {
        metrics.push(("URL Count", n.to_string()));
    }
    enrich_hit(
        make_hit("urlhaus", "ok", "malicious", summary),
        Some(85),
        metrics,
        vec![threat.to_string()],
        Some(val),
        Some(&key),
    )
}

fn parse_feodo_list(val: &Value) -> Option<(usize, HashMap<String, FeodoEntry>)> {
    let arr = val.as_array()?;
    let mut map = HashMap::with_capacity(arr.len());
    for item in arr {
        if let Some(ip) = item.get("ip_address").and_then(Value::as_str) {
            let malware = item
                .get("malware")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let port = item.get("port").and_then(Value::as_u64).unwrap_or(0);
            let status = item
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let asn = item
                .get("as_number")
                .and_then(|v| {
                    v.as_u64()
                        .map(|n| n.to_string())
                        .or_else(|| v.as_str().map(str::to_owned))
                })
                .unwrap_or_else(|| "n/a".into());
            let summary = format!(
                "Feodo Tracker C2 match: {malware} (port {port}, status: {status}, AS{asn})"
            );
            map.insert(
                ip.to_string(),
                FeodoEntry {
                    malware,
                    port,
                    status,
                    asn,
                    summary,
                },
            );
        }
    }
    Some((arr.len(), map))
}

fn feodo_hit_from_entry(
    ip: &str,
    entry: Option<&FeodoEntry>,
    total: usize,
    key: &str,
) -> OsintFeedHit {
    match entry {
        Some(e) => {
            let metrics = vec![
                ("Malware", e.malware.clone()),
                ("C2 Port", e.port.to_string()),
                ("C2 Status", e.status.clone()),
                ("ASN", format!("AS{}", e.asn)),
            ];
            let raw = json!({
                "ip_address": ip,
                "malware": e.malware,
                "port": e.port,
                "status": e.status,
                "as_number": e.asn,
            });
            enrich_hit(
                make_hit("feodo_tracker", "ok", "malicious", &e.summary),
                Some(90),
                metrics,
                vec![e.malware.clone(), format!("{}/tcp", e.port)],
                Some(raw),
                Some(key),
            )
        }
        None => enrich_hit(
            make_hit(
                "feodo_tracker",
                "ok",
                "info",
                format!("Not listed in Feodo Tracker ({total} active C2s)"),
            ),
            None,
            vec![
                ("Status", "Not Listed".into()),
                ("Active C2s", total.to_string()),
            ],
            Vec::new(),
            None,
            Some(key),
        ),
    }
}

pub(super) async fn query_feodo(
    target: &NormalizedTarget,
    api_keys: &HashMap<String, String>,
    transport: &dyn HttpJsonTransport,
    use_cache: bool,
) -> OsintFeedHit {
    if target.kind != TargetKind::Ipv4 {
        return not_applicable("feodo_tracker", target);
    }
    let Some(key) = resolve_key(api_keys, &["abusech_auth_key", "feodo_tracker_api_key"]) else {
        return needs_key("feodo_tracker", "abusech_auth_key");
    };
    if use_cache {
        if let Ok(guard) = FEODO_CACHE.lock() {
            if let Some(cached) = guard
                .as_ref()
                .filter(|c| c.fetched_at.elapsed() < FEODO_TTL)
            {
                return feodo_hit_from_entry(
                    &target.value,
                    cached.entries.get(&target.value),
                    cached.total,
                    &key,
                );
            }
        }
    }
    let req = TransportRequest::get(FEODO_BLOCKLIST).header("Auth-Key", &key);
    let resp = match execute_checked("feodo_tracker", transport, req, Some(&key)).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    let Ok(val) = resp.json() else {
        return make_hit(
            "feodo_tracker",
            "unavailable",
            "unknown",
            "Malformed Feodo Tracker JSON",
        );
    };
    let Some((total, entries)) = parse_feodo_list(&val) else {
        return make_hit(
            "feodo_tracker",
            "unavailable",
            "unknown",
            "Unexpected Feodo JSON shape",
        );
    };
    let hit = feodo_hit_from_entry(&target.value, entries.get(&target.value), total, &key);
    if use_cache {
        if let Ok(mut guard) = FEODO_CACHE.lock() {
            *guard = Some(CachedFeodo {
                fetched_at: Instant::now(),
                total,
                entries,
            });
        }
    }
    hit
}
