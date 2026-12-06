//! Six zero-key passive OSINT feeds: Shodan InternetDB, FIRST EPSS + NVD 2.0,
//! CISA KEV, crt.sh, RIPEstat BGP/ASN (`rdap_bgp`), and Google OSV.dev (`osv_dev`).

use super::endpoints::{
    CISA_KEV_URL, CRTSH_URL, EPSS_URL, NVD_URL, OSV_VULNS_BASE, RIPESTAT_AS_OVERVIEW,
    RIPESTAT_NET_INFO, RIPESTAT_PREFIX_OVERVIEW, SHODAN_BASE,
};
use super::{
    execute_checked, make_hit, not_applicable, resolve_key, NormalizedTarget, OsintFeedHit,
    TargetKind,
};
use crate::http_client::validate_and_encode_path_segment;
use crate::transport::{HttpJsonTransport, TransportRequest};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const KEV_TTL: Duration = Duration::from_secs(6 * 3600);

#[derive(Clone)]
struct CachedKev {
    fetched_at: Instant,
    total: usize,
    entries: HashMap<String, String>,
}

static KEV_CACHE: LazyLock<Mutex<Option<CachedKev>>> = LazyLock::new(|| Mutex::new(None));

fn str_list<'a>(val: &'a Value, key: &str) -> Vec<&'a str> {
    val.get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

pub(super) async fn query_shodan(
    target: &NormalizedTarget,
    transport: &dyn HttpJsonTransport,
) -> OsintFeedHit {
    let f = "shodan_internetdb";
    if target.kind != TargetKind::Ipv4 {
        return not_applicable(f, target);
    }
    let Ok(enc) = validate_and_encode_path_segment(&target.value) else {
        return make_hit(f, "blocked", "invalid", "Malformed IP indicator.");
    };
    let req = TransportRequest::get(format!("{SHODAN_BASE}/{enc}"));
    let resp = match execute_checked(f, transport, req, None).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    if resp.status == 404 {
        return make_hit(
            f,
            "ok",
            "info",
            "No indexed open ports or CVEs on Shodan InternetDB",
        );
    }
    let Ok(json) = resp.json() else {
        return make_hit(f, "unavailable", "unknown", "Malformed Shodan JSON");
    };
    let ports = json
        .get("ports")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let hosts = json
        .get("hostnames")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let vulns = str_list(&json, "vulns");
    let tags = str_list(&json, "tags");
    let verdict = if vulns.is_empty() {
        "info"
    } else {
        "suspicious"
    };
    let mut summary = format!(
        "Open ports: {ports}, Known CVEs: {}, Hostnames: {hosts}",
        vulns.len()
    );
    if !vulns.is_empty() {
        let top: Vec<&str> = vulns.iter().take(3).copied().collect();
        summary.push_str(&format!(" ({})", top.join(", ")));
    }
    if !tags.is_empty() {
        summary.push_str(&format!(" [tags: {}]", tags.join(", ")));
    }
    make_hit(f, "ok", verdict, summary)
}

pub(super) async fn query_nvd_epss(
    target: &NormalizedTarget,
    api_keys: &HashMap<String, String>,
    transport: &dyn HttpJsonTransport,
) -> OsintFeedHit {
    if target.kind != TargetKind::Cve {
        return not_applicable("nvd_epss", target);
    }
    let cve = target.value.to_ascii_uppercase();
    if validate_and_encode_path_segment(&cve).is_err() {
        return make_hit("nvd_epss", "blocked", "invalid", "Malformed CVE indicator.");
    }

    let mut epss_req = TransportRequest::get(EPSS_URL);
    epss_req.query.push(("cve".into(), cve.clone()));
    let mut nvd_req = TransportRequest::get(NVD_URL);
    nvd_req.query.push(("cveId".into(), cve.clone()));
    let nvd_key = resolve_key(api_keys, &["nvd_api_key"]);
    if let Some(ref k) = nvd_key {
        nvd_req = nvd_req.header("apiKey", k);
    }

    let (epss_res, nvd_res) = tokio::join!(
        execute_checked("nvd_epss", transport, epss_req, None),
        execute_checked("nvd_epss", transport, nvd_req, nvd_key.as_deref()),
    );

    let mut parts: Vec<String> = Vec::new();
    let mut epss_score: f64 = 0.0;
    let mut cvss_score: f64 = 0.0;

    if let Ok(ref resp) = epss_res {
        if resp.status < 400 {
            if let Ok(val) = resp.json() {
                if let Some(row) = val.pointer("/data/0") {
                    let e = row.get("epss").and_then(Value::as_str).unwrap_or("0");
                    let p = row.get("percentile").and_then(Value::as_str).unwrap_or("0");
                    epss_score = e.parse::<f64>().unwrap_or(0.0);
                    parts.push(format!("FIRST EPSS: {e} (percentile: {p})"));
                }
            }
        }
    }

    if let Ok(ref resp) = nvd_res {
        if resp.status < 400 {
            if let Ok(val) = resp.json() {
                if let Some(cve_obj) = val.pointer("/vulnerabilities/0/cve") {
                    let metric = cve_obj
                        .pointer("/metrics/cvssMetricV40/0/cvssData")
                        .or_else(|| cve_obj.pointer("/metrics/cvssMetricV31/0/cvssData"));
                    if let Some(m) = metric {
                        cvss_score = m.get("baseScore").and_then(Value::as_f64).unwrap_or(0.0);
                        let sev = m
                            .get("baseSeverity")
                            .and_then(Value::as_str)
                            .unwrap_or("UNKNOWN");
                        parts.push(format!("NVD CVSS: {cvss_score:.1} ({sev})"));
                    } else if let Some(status) = cve_obj.get("vulnStatus").and_then(Value::as_str) {
                        parts.push(format!("NVD status: {status}"));
                    }
                }
            }
        }
    }

    if parts.is_empty() {
        if let Err(hit) = epss_res.and(nvd_res) {
            return hit;
        }
        return make_hit(
            "nvd_epss",
            "unavailable",
            "unknown",
            "EPSS/NVD lookup unavailable",
        );
    }
    let verdict = if cvss_score >= 9.0 || epss_score >= 0.7 {
        "malicious"
    } else if cvss_score >= 7.0 || epss_score >= 0.2 {
        "suspicious"
    } else {
        "info"
    };
    make_hit("nvd_epss", "ok", verdict, parts.join(" | "))
}

fn parse_kev_catalog(val: &Value) -> Option<(usize, HashMap<String, String>)> {
    let arr = val.get("vulnerabilities")?.as_array()?;
    let mut map = HashMap::with_capacity(arr.len());
    for item in arr {
        if let Some(id) = item.get("cveID").and_then(Value::as_str) {
            let vendor = item
                .get("vendorProject")
                .and_then(Value::as_str)
                .unwrap_or("");
            let product = item.get("product").and_then(Value::as_str).unwrap_or("");
            let name = item
                .get("vulnerabilityName")
                .and_then(Value::as_str)
                .unwrap_or("");
            let due = item.get("dueDate").and_then(Value::as_str).unwrap_or("n/a");
            let ransom = item
                .get("knownRansomwareCampaignUse")
                .and_then(Value::as_str)
                .unwrap_or("Unknown");
            let summary = format!(
                "CISA KEV match: {vendor} {product} — {name} (due: {due}, ransomware: {ransom})"
            );
            map.insert(id.to_ascii_uppercase(), summary);
        }
    }
    Some((arr.len(), map))
}

pub(super) async fn query_cisa_kev(
    target: &NormalizedTarget,
    transport: &dyn HttpJsonTransport,
    use_cache: bool,
) -> OsintFeedHit {
    if target.kind != TargetKind::Cve {
        return not_applicable("cisa_kev", target);
    }
    let cve = target.value.to_ascii_uppercase();
    if use_cache {
        if let Ok(guard) = KEV_CACHE.lock() {
            if let Some(cached) = guard.as_ref().filter(|c| c.fetched_at.elapsed() < KEV_TTL) {
                return match cached.entries.get(&cve) {
                    Some(summary) => make_hit("cisa_kev", "ok", "malicious", summary),
                    None => make_hit(
                        "cisa_kev",
                        "ok",
                        "info",
                        format!("Not listed in CISA KEV ({} catalog entries)", cached.total),
                    ),
                };
            }
        }
    }

    let req = TransportRequest::get(CISA_KEV_URL);
    let resp = match execute_checked("cisa_kev", transport, req, None).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    let Ok(val) = resp.json() else {
        return make_hit(
            "cisa_kev",
            "unavailable",
            "unknown",
            "Malformed CISA KEV JSON",
        );
    };
    let Some((total, entries)) = parse_kev_catalog(&val) else {
        return make_hit(
            "cisa_kev",
            "unavailable",
            "unknown",
            "CISA KEV missing vulnerabilities[]",
        );
    };
    let hit = match entries.get(&cve) {
        Some(summary) => make_hit("cisa_kev", "ok", "malicious", summary),
        None => make_hit(
            "cisa_kev",
            "ok",
            "info",
            format!("Not listed in CISA KEV ({total} catalog entries)"),
        ),
    };
    if use_cache {
        if let Ok(mut guard) = KEV_CACHE.lock() {
            *guard = Some(CachedKev {
                fetched_at: Instant::now(),
                total,
                entries,
            });
        }
    }
    hit
}

pub(super) async fn query_crt_sh(
    target: &NormalizedTarget,
    transport: &dyn HttpJsonTransport,
) -> OsintFeedHit {
    if target.kind != TargetKind::Domain {
        return not_applicable("crt_sh", target);
    }
    if validate_and_encode_path_segment(&target.value).is_err() {
        return make_hit(
            "crt_sh",
            "blocked",
            "invalid",
            "Malformed domain indicator.",
        );
    }
    let mut req = TransportRequest::get(CRTSH_URL);
    req.query.push(("q".into(), target.value.clone()));
    req.query.push(("output".into(), "json".into()));
    let resp = match execute_checked("crt_sh", transport, req, None).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    if resp.status == 404 {
        return make_hit("crt_sh", "ok", "info", "No crt.sh certificates found");
    }
    let Ok(val) = resp.json() else {
        return make_hit("crt_sh", "unavailable", "unknown", "Malformed crt.sh JSON");
    };
    let Some(arr) = val.as_array() else {
        return make_hit(
            "crt_sh",
            "unavailable",
            "unknown",
            "Unexpected crt.sh response shape",
        );
    };
    if arr.is_empty() {
        return make_hit("crt_sh", "ok", "info", "No crt.sh certificates found");
    }
    let unique_cn: HashSet<&str> = arr
        .iter()
        .filter_map(|r| r.get("common_name").and_then(Value::as_str))
        .collect();
    let latest_issuer = arr[0]
        .get("issuer_name")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let latest_ts = arr[0]
        .get("not_before")
        .or_else(|| arr[0].get("entry_timestamp"))
        .and_then(Value::as_str)
        .unwrap_or("n/a");
    make_hit(
        "crt_sh",
        "ok",
        "info",
        format!(
            "{} CT cert(s), {} unique CN(s); latest {latest_ts} ({latest_issuer})",
            arr.len(),
            unique_cn.len()
        ),
    )
}

pub(super) async fn query_rdap_bgp(
    target: &NormalizedTarget,
    transport: &dyn HttpJsonTransport,
) -> OsintFeedHit {
    if !target.kind.is_ip() {
        return not_applicable("rdap_bgp", target);
    }
    let mut net_req = TransportRequest::get(RIPESTAT_NET_INFO);
    net_req
        .query
        .push(("resource".into(), target.value.clone()));
    net_req.query.push(("sourceapp".into(), "soclens".into()));
    let net_resp = match execute_checked("rdap_bgp", transport, net_req, None).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    let Ok(net_val) = net_resp.json() else {
        return make_hit(
            "rdap_bgp",
            "unavailable",
            "unknown",
            "Malformed RIPEstat JSON",
        );
    };
    let prefix = net_val
        .pointer("/data/prefix")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let first_asn = net_val
        .pointer("/data/asns/0")
        .and_then(|v| {
            v.as_str()
                .map(str::to_owned)
                .or_else(|| v.as_u64().map(|n| n.to_string()))
        })
        .unwrap_or_default();

    let mut holder = String::new();
    let mut announced: Option<bool> = None;

    if !prefix.is_empty() {
        let mut p_req = TransportRequest::get(RIPESTAT_PREFIX_OVERVIEW);
        p_req.query.push(("resource".into(), prefix.clone()));
        p_req.query.push(("sourceapp".into(), "soclens".into()));
        if let Ok(r) = execute_checked("rdap_bgp", transport, p_req, None).await {
            if let Ok(pv) = r.json() {
                announced = pv.pointer("/data/announced").and_then(Value::as_bool);
                if let Some(h) = pv.pointer("/data/asns/0/holder").and_then(Value::as_str) {
                    holder = h.to_string();
                }
            }
        }
    }
    if holder.is_empty() && !first_asn.is_empty() {
        let mut a_req = TransportRequest::get(RIPESTAT_AS_OVERVIEW);
        a_req
            .query
            .push(("resource".into(), format!("AS{first_asn}")));
        a_req.query.push(("sourceapp".into(), "soclens".into()));
        if let Ok(r) = execute_checked("rdap_bgp", transport, a_req, None).await {
            if let Ok(av) = r.json() {
                if let Some(h) = av.pointer("/data/holder").and_then(Value::as_str) {
                    holder = h.to_string();
                }
                if announced.is_none() {
                    announced = av.pointer("/data/announced").and_then(Value::as_bool);
                }
            }
        }
    }

    if prefix.is_empty() && first_asn.is_empty() {
        return make_hit(
            "rdap_bgp",
            "ok",
            "info",
            "Unannounced / no RIPEstat BGP origin",
        );
    }
    let asn_label = if first_asn.is_empty() {
        "AS-unknown".into()
    } else if holder.is_empty() {
        format!("AS{first_asn}")
    } else {
        format!("AS{first_asn} ({holder})")
    };
    let ann_label = announced.map_or("unknown", |b| if b { "yes" } else { "no" });
    make_hit(
        "rdap_bgp",
        "ok",
        "info",
        format!("RIPEstat BGP prefix: {prefix}, origin: {asn_label}, announced: {ann_label}"),
    )
}

pub(super) async fn query_osv_dev(
    target: &NormalizedTarget,
    transport: &dyn HttpJsonTransport,
) -> OsintFeedHit {
    let f = "osv_dev";
    if target.kind != TargetKind::Cve {
        return not_applicable(f, target);
    }
    let cve = target.value.to_ascii_uppercase();
    let Ok(enc) = validate_and_encode_path_segment(&cve) else {
        return make_hit(f, "blocked", "invalid", "Malformed CVE indicator.");
    };
    let req = TransportRequest::get(format!("{OSV_VULNS_BASE}/{enc}"));
    let resp = match execute_checked(f, transport, req, None).await {
        Ok(r) => r,
        Err(hit) => return hit,
    };
    if resp.status == 404 {
        return make_hit(f, "ok", "info", format!("No OSV.dev advisory for {cve}"));
    }
    let Ok(val) = resp.json() else {
        return make_hit(f, "unavailable", "unknown", "Malformed OSV.dev JSON");
    };
    let title = val
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or("OSV advisory present");
    let affected = val
        .get("affected")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let aliases = str_list(&val, "aliases");
    let verdict = if affected > 0 { "suspicious" } else { "info" };
    let mut msg = format!("{title} (affected packages: {affected})");
    if !aliases.is_empty() {
        let top: Vec<&str> = aliases.into_iter().take(3).collect();
        msg.push_str(&format!(" [aliases: {}]", top.join(", ")));
    }
    make_hit(f, "ok", verdict, msg)
}
