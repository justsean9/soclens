//! Six zero-key passive OSINT feeds: Shodan InternetDB, FIRST EPSS + NVD 2.0,
//! CISA KEV, crt.sh, RIPEstat BGP/ASN (`rdap_bgp`), and Google OSV.dev (`osv_dev`).

use super::endpoints::{
    CISA_KEV_URL, CRTSH_URL, EPSS_URL, NVD_URL, OSV_VULNS_BASE, RIPESTAT_AS_OVERVIEW,
    RIPESTAT_NET_INFO, RIPESTAT_PREFIX_OVERVIEW, SHODAN_BASE,
};
use super::{
    enrich_hit, execute_checked, make_hit, not_applicable, resolve_key, NormalizedTarget,
    OsintFeedHit, TargetKind,
};
use crate::http_client::validate_and_encode_path_segment;
use crate::transport::{HttpJsonTransport, TransportRequest};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const KEV_TTL: Duration = Duration::from_secs(6 * 3600);

#[derive(Clone)]
struct KevEntry {
    vendor: String,
    product: String,
    vulnerability_name: String,
    date_added: String,
    due_date: String,
    known_ransomware: String,
    required_action: String,
    short_description: String,
    summary: String,
}

#[derive(Clone)]
struct CachedKev {
    fetched_at: Instant,
    total: usize,
    entries: HashMap<String, KevEntry>,
}

static KEV_CACHE: LazyLock<Mutex<Option<CachedKev>>> = LazyLock::new(|| Mutex::new(None));

fn str_list<'a>(val: &'a Value, key: &str) -> Vec<&'a str> {
    val.get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn u64_list(val: &Value, key: &str) -> Vec<u64> {
    val.get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_u64).collect())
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
    let ports: Vec<u64> = u64_list(&json, "ports").into_iter().take(32).collect();
    let hostnames: Vec<&str> = str_list(&json, "hostnames").into_iter().take(15).collect();
    let cpes: Vec<&str> = str_list(&json, "cpes").into_iter().take(12).collect();
    let vulns: Vec<&str> = str_list(&json, "vulns").into_iter().take(15).collect();
    let tags: Vec<&str> = str_list(&json, "tags").into_iter().take(15).collect();
    let verdict = if vulns.is_empty() {
        "info"
    } else {
        "suspicious"
    };
    let mut summary = format!(
        "Open ports: {}, Known CVEs: {}, Hostnames: {}",
        ports.len(),
        vulns.len(),
        hostnames.len()
    );
    if !vulns.is_empty() {
        let top: Vec<&str> = vulns.iter().take(3).copied().collect();
        summary.push_str(&format!(" ({})", top.join(", ")));
    }
    if !tags.is_empty() {
        summary.push_str(&format!(" [tags: {}]", tags.join(", ")));
    }

    let mut metrics: Vec<(&str, String)> = Vec::new();
    if !ports.is_empty() {
        metrics.push((
            "Open Ports",
            ports
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        ));
    }
    if !hostnames.is_empty() {
        metrics.push(("Hostnames", hostnames.join(", ")));
    }
    if !vulns.is_empty() {
        metrics.push(("Known CVEs", vulns.join(", ")));
    }
    if !cpes.is_empty() {
        metrics.push(("Software / CPEs", cpes.join(", ")));
    }
    if !tags.is_empty() {
        metrics.push(("Tags", tags.join(", ")));
    }

    let mut hit_tags: Vec<String> = ports.iter().take(6).map(|p| format!("{p}/tcp")).collect();
    hit_tags.extend(vulns.iter().take(6).map(|v| (*v).to_string()));
    hit_tags.extend(tags.iter().take(6).map(|t| (*t).to_string()));

    let score = (!vulns.is_empty()).then_some(65);
    enrich_hit(
        make_hit(f, "ok", verdict, summary),
        score,
        metrics,
        hit_tags,
        Some(json),
        None,
    )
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
    let mut metrics: Vec<(&str, String)> = Vec::new();
    let mut hit_tags: Vec<String> = Vec::new();
    let mut raw_obj = serde_json::Map::new();

    if let Ok(ref resp) = epss_res {
        if resp.status < 400 {
            if let Ok(val) = resp.json() {
                if let Some(row) = val.pointer("/data/0") {
                    let e = row.get("epss").and_then(Value::as_str).unwrap_or("0");
                    let p = row.get("percentile").and_then(Value::as_str).unwrap_or("0");
                    epss_score = e.parse::<f64>().unwrap_or(0.0);
                    let pct_display = p
                        .parse::<f64>()
                        .map(|v| format!("{:.1}%", v * 100.0))
                        .unwrap_or_else(|_| p.to_string());
                    let prob_display = format!("{:.2}%", epss_score * 100.0);
                    parts.push(format!("FIRST EPSS: {e} (percentile: {p})"));
                    metrics.push(("EPSS Probability", format!("{prob_display} ({e})")));
                    metrics.push(("EPSS Percentile", pct_display));
                    raw_obj.insert("epss".into(), row.clone());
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
                        let version = m.get("version").and_then(Value::as_str).unwrap_or("3.1");
                        let vector = m.get("vectorString").and_then(Value::as_str).unwrap_or("");
                        parts.push(format!("NVD CVSS: {cvss_score:.1} ({sev})"));
                        metrics
                            .push(("CVSS Score", format!("{cvss_score:.1} ({sev}, v{version})")));
                        if !vector.is_empty() {
                            metrics.push(("CVSS Vector", vector.to_string()));
                        }
                        hit_tags.push(sev.to_string());
                    } else if let Some(status) = cve_obj.get("vulnStatus").and_then(Value::as_str) {
                        parts.push(format!("NVD status: {status}"));
                    }
                    if let Some(status) = cve_obj.get("vulnStatus").and_then(Value::as_str) {
                        metrics.push(("NVD Status", status.to_string()));
                    }
                    if let Some(cwe) = cve_obj
                        .pointer("/weaknesses/0/description/0/value")
                        .and_then(Value::as_str)
                    {
                        metrics.push(("CWE", cwe.to_string()));
                        hit_tags.push(cwe.to_string());
                    }
                    if let Some(published) = cve_obj.get("published").and_then(Value::as_str) {
                        metrics.push(("Published", published.chars().take(10).collect()));
                    }
                    if let Some(desc) = cve_obj
                        .get("descriptions")
                        .and_then(Value::as_array)
                        .and_then(|arr| {
                            arr.iter()
                                .find(|d| d.get("lang").and_then(Value::as_str) == Some("en"))
                                .or_else(|| arr.first())
                        })
                        .and_then(|d| d.get("value"))
                        .and_then(Value::as_str)
                    {
                        let clipped: String = desc.chars().take(300).collect();
                        metrics.push(("Description", clipped));
                    }
                    let refs: Vec<&str> = cve_obj
                        .get("references")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|r| r.get("url").and_then(Value::as_str))
                                .take(5)
                                .collect()
                        })
                        .unwrap_or_default();
                    if !refs.is_empty() {
                        raw_obj.insert("references".into(), json!(refs));
                    }
                    raw_obj.insert("nvd".into(), cve_obj.clone());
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
    let score = if cvss_score > 0.0 {
        Some((cvss_score * 10.0).round().clamp(0.0, 100.0) as u8)
    } else if epss_score > 0.0 {
        Some((epss_score * 100.0).round().clamp(0.0, 100.0) as u8)
    } else {
        None
    };
    enrich_hit(
        make_hit("nvd_epss", "ok", verdict, parts.join(" | ")),
        score,
        metrics,
        hit_tags,
        Some(Value::Object(raw_obj)),
        nvd_key.as_deref(),
    )
}

fn parse_kev_catalog(val: &Value) -> Option<(usize, HashMap<String, KevEntry>)> {
    let arr = val.get("vulnerabilities")?.as_array()?;
    let mut map = HashMap::with_capacity(arr.len());
    for item in arr {
        if let Some(id) = item.get("cveID").and_then(Value::as_str) {
            let vendor = item
                .get("vendorProject")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let product = item
                .get("product")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let vulnerability_name = item
                .get("vulnerabilityName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let date_added = item
                .get("dateAdded")
                .and_then(Value::as_str)
                .unwrap_or("n/a")
                .to_string();
            let due_date = item
                .get("dueDate")
                .and_then(Value::as_str)
                .unwrap_or("n/a")
                .to_string();
            let known_ransomware = item
                .get("knownRansomwareCampaignUse")
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_string();
            let required_action = item
                .get("requiredAction")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let short_description = item
                .get("shortDescription")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let summary = format!(
                "CISA KEV match: {vendor} {product} — {vulnerability_name} (due: {due_date}, ransomware: {known_ransomware})"
            );
            map.insert(
                id.to_ascii_uppercase(),
                KevEntry {
                    vendor,
                    product,
                    vulnerability_name,
                    date_added,
                    due_date,
                    known_ransomware,
                    required_action,
                    short_description,
                    summary,
                },
            );
        }
    }
    Some((arr.len(), map))
}

fn kev_hit_from_entry(cve: &str, entry: Option<&KevEntry>, total: usize) -> OsintFeedHit {
    match entry {
        Some(e) => {
            let mut metrics = vec![
                (
                    "Vendor / Product",
                    format!("{} {}", e.vendor, e.product).trim().to_string(),
                ),
                ("Vulnerability", e.vulnerability_name.clone()),
                ("Due Date", e.due_date.clone()),
                ("Date Added", e.date_added.clone()),
                ("Ransomware Use", e.known_ransomware.clone()),
            ];
            if !e.required_action.is_empty() {
                metrics.push(("Required Action", e.required_action.clone()));
            }
            if !e.short_description.is_empty() {
                metrics.push(("Summary", e.short_description.clone()));
            }
            let mut tags = vec!["CISA KEV".to_string()];
            if e.known_ransomware.eq_ignore_ascii_case("known") {
                tags.push("Ransomware".into());
            }
            let raw = json!({
                "cveID": cve,
                "vendorProject": e.vendor,
                "product": e.product,
                "vulnerabilityName": e.vulnerability_name,
                "dateAdded": e.date_added,
                "dueDate": e.due_date,
                "knownRansomwareCampaignUse": e.known_ransomware,
                "requiredAction": e.required_action,
                "shortDescription": e.short_description,
            });
            enrich_hit(
                make_hit("cisa_kev", "ok", "malicious", &e.summary),
                Some(95),
                metrics,
                tags,
                Some(raw),
                None,
            )
        }
        None => enrich_hit(
            make_hit(
                "cisa_kev",
                "ok",
                "info",
                format!("Not listed in CISA KEV ({total} catalog entries)"),
            ),
            None,
            vec![
                ("Status", "Not Listed".into()),
                ("Catalog Entries", total.to_string()),
            ],
            Vec::new(),
            None,
            None,
        ),
    }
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
                return kev_hit_from_entry(&cve, cached.entries.get(&cve), cached.total);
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
    let hit = kev_hit_from_entry(&cve, entries.get(&cve), total);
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
    let unique_cn: BTreeSet<&str> = arr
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
    let latest_not_after = arr[0]
        .get("not_after")
        .and_then(Value::as_str)
        .unwrap_or("n/a");
    let top_cns: Vec<String> = unique_cn
        .iter()
        .take(15)
        .map(|s| (*s).to_string())
        .collect();
    let metrics = vec![
        ("CT Certificates", arr.len().to_string()),
        ("Unique CNs", unique_cn.len().to_string()),
        ("Latest Issuer", latest_issuer.to_string()),
        ("Latest Not Before", latest_ts.to_string()),
        ("Latest Not After", latest_not_after.to_string()),
        ("Observed CNs", top_cns.join(", ")),
    ];
    let hit_tags: Vec<String> = top_cns.iter().take(8).cloned().collect();
    let recent_certs: Vec<Value> = arr.iter().take(10).cloned().collect();
    enrich_hit(
        make_hit(
            "crt_sh",
            "ok",
            "info",
            format!(
                "{} CT cert(s), {} unique CN(s); latest {latest_ts} ({latest_issuer})",
                arr.len(),
                unique_cn.len()
            ),
        ),
        None,
        metrics,
        hit_tags,
        Some(Value::Array(recent_certs)),
        None,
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
    let mut metrics = vec![
        ("BGP Prefix", prefix.clone()),
        (
            "Origin ASN",
            if first_asn.is_empty() {
                "unknown".into()
            } else {
                format!("AS{first_asn}")
            },
        ),
        ("BGP Announced", ann_label.into()),
    ];
    if !holder.is_empty() {
        metrics.push(("Organization / Holder", holder.clone()));
    }
    let mut hit_tags = Vec::new();
    if !first_asn.is_empty() {
        hit_tags.push(format!("AS{first_asn}"));
    }
    if !prefix.is_empty() {
        hit_tags.push(prefix.clone());
    }
    enrich_hit(
        make_hit(
            "rdap_bgp",
            "ok",
            "info",
            format!("RIPEstat BGP prefix: {prefix}, origin: {asn_label}, announced: {ann_label}"),
        ),
        None,
        metrics,
        hit_tags,
        Some(net_val),
        None,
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
    let affected_pkgs: Vec<String> = val
        .get("affected")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let pkg = item.pointer("/package/name").and_then(Value::as_str)?;
                    let eco = item
                        .pointer("/package/ecosystem")
                        .and_then(Value::as_str)
                        .unwrap_or("pkg");
                    Some(format!("{eco}:{pkg}"))
                })
                .take(12)
                .collect()
        })
        .unwrap_or_default();
    let affected = val
        .get("affected")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let aliases: Vec<&str> = str_list(&val, "aliases").into_iter().take(8).collect();
    let modified = val.get("modified").and_then(Value::as_str).unwrap_or("");
    let verdict = if affected > 0 { "suspicious" } else { "info" };
    let mut msg = format!("{title} (affected packages: {affected})");
    if !aliases.is_empty() {
        let top: Vec<&str> = aliases.iter().take(3).copied().collect();
        msg.push_str(&format!(" [aliases: {}]", top.join(", ")));
    }
    let mut metrics = vec![
        ("Summary", title.to_string()),
        ("Affected Packages", affected.to_string()),
    ];
    if !affected_pkgs.is_empty() {
        metrics.push(("Packages", affected_pkgs.join(", ")));
    }
    if !aliases.is_empty() {
        metrics.push(("Aliases", aliases.join(", ")));
    }
    if !modified.is_empty() {
        metrics.push(("Modified", modified.chars().take(10).collect()));
    }
    let hit_tags: Vec<String> = aliases.iter().take(5).map(|s| (*s).to_string()).collect();
    enrich_hit(
        make_hit(f, "ok", verdict, msg),
        (affected > 0).then_some(60),
        metrics,
        hit_tags,
        Some(val),
        None,
    )
}
