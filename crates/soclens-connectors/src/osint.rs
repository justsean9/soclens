use crate::http_client::{
    build_http_client_with_options, read_bounded_json, validate_and_encode_path_segment,
    validate_external_ioc_target, HttpClientOptions, MAX_PAYLOAD_BYTES,
};
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use soclens_core::ioc::{extract_iocs, refang_text, IocKind};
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
    "threatminer",
    "feodo_tracker",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsintFeedHit {
    pub feed: String,
    pub status: String,
    pub verdict: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsintLookupBundle {
    pub indicator: String,
    pub kind: String,
    pub feeds: Vec<OsintFeedHit>,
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
    let refanged_raw = refang_text(raw_indicator).trim().to_string();
    let extracted = extract_iocs(raw_indicator);
    let (indicator, kind) = extracted
        .first()
        .map(|i| (i.value.clone(), format!("{:?}", i.kind).to_lowercase()))
        .unwrap_or_else(|| (refanged_raw, "unknown".into()));

    let expected_kind = (kind != "unknown").then_some(kind.as_str());
    let target_block_reason: Option<String> =
        validate_external_ioc_target(&indicator, expected_kind)
            .err()
            .map(|e| e.to_string());

    if let Some(reason) = target_block_reason {
        let feeds = ALL_OSINT_FEEDS
            .iter()
            .map(|&feed| OsintFeedHit {
                feed: feed.into(),
                status: "blocked".into(),
                verdict: "private_ip".into(),
                summary: reason.clone(),
            })
            .collect();
        return OsintLookupBundle {
            indicator,
            kind,
            feeds,
        };
    }

    let is_ip = extracted.first().is_some_and(|i| i.kind == IocKind::Ipv4)
        || indicator.trim().parse::<IpAddr>().is_ok();
    let is_cve = extracted.first().is_some_and(|i| i.kind == IocKind::Cve);
    let is_domain = extracted.first().is_some_and(|i| i.kind == IocKind::Domain);
    let client = build_http_client_with_options(&HttpClientOptions {
        verify_ssl: true,
        ca_bundle_path: ca_bundle,
        https_proxy,
        timeout_secs: 20,
        connect_timeout_secs: 10,
    })
    .ok();

    let futures = ALL_OSINT_FEEDS.iter().map(|&feed| {
        let ind = indicator.clone();
        let kind_str = kind.clone();
        let cl = client.clone();
        let keys = api_keys.clone();
        async move {
            match feed {
                "shodan_internetdb" if is_ip => {
                    let Ok(encoded_ip) = validate_and_encode_path_segment(&ind) else {
                        return OsintFeedHit {
                            feed: feed.into(),
                            status: "blocked".into(),
                            verdict: "invalid".into(),
                            summary: "Blocked malformed IP indicator.".into(),
                        };
                    };
                    if let Some(c) = cl {
                        if let Ok(resp) = c
                            .get(format!("https://internetdb.shodan.io/{encoded_ip}"))
                            .send()
                            .await
                        {
                            if resp.status().is_success() {
                                if let Ok(json) = read_bounded_json(resp, MAX_PAYLOAD_BYTES).await {
                                    let ports = json
                                        .get("ports")
                                        .and_then(|v| v.as_array())
                                        .map(|a| a.len())
                                        .unwrap_or(0);
                                    let vulns = json
                                        .get("vulns")
                                        .and_then(|v| v.as_array())
                                        .map(|a| a.len())
                                        .unwrap_or(0);
                                    return OsintFeedHit {
                                        feed: feed.into(),
                                        status: "ok".into(),
                                        verdict: if vulns > 0 {
                                            "suspicious".into()
                                        } else {
                                            "info".into()
                                        },
                                        summary: format!(
                                            "Open ports: {ports}, Known CVEs: {vulns}"
                                        ),
                                    };
                                }
                            }
                        }
                    }
                    OsintFeedHit {
                        feed: feed.into(),
                        status: "unavailable".into(),
                        verdict: "unknown".into(),
                        summary: "Offline or unreachable".into(),
                    }
                }
                "nvd_epss" if is_cve => {
                    let Ok(encoded_cve) = validate_and_encode_path_segment(&ind) else {
                        return OsintFeedHit {
                            feed: feed.into(),
                            status: "blocked".into(),
                            verdict: "invalid".into(),
                            summary: "Blocked malformed CVE indicator.".into(),
                        };
                    };
                    if let Some(c) = cl {
                        if let Ok(resp) = c
                            .get(format!(
                                "https://api.first.org/data/v1/epss?cve={encoded_cve}"
                            ))
                            .send()
                            .await
                        {
                            if resp.status().is_success() {
                                if let Ok(json) = read_bounded_json(resp, MAX_PAYLOAD_BYTES).await {
                                    let epss = json
                                        .pointer("/data/0/epss")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("0");
                                    return OsintFeedHit {
                                        feed: feed.into(),
                                        status: "ok".into(),
                                        verdict: "info".into(),
                                        summary: format!("FIRST EPSS score: {epss}"),
                                    };
                                }
                            }
                        }
                    }
                    OsintFeedHit {
                        feed: feed.into(),
                        status: "unavailable".into(),
                        verdict: "unknown".into(),
                        summary: "EPSS lookup unavailable".into(),
                    }
                }
                "crt_sh" if is_domain => OsintFeedHit {
                    feed: feed.into(),
                    status: "ready".into(),
                    verdict: "info".into(),
                    summary: format!("Certificate transparency query ready for {ind}"),
                },
                "virustotal" | "abuseipdb" | "greynoise" | "urlscan" | "alienvault_otx"
                | "pulsedive" => {
                    let key_name = format!("{feed}_api_key");
                    if keys.get(&key_name).is_some_and(|k| !k.trim().is_empty()) {
                        OsintFeedHit {
                            feed: feed.into(),
                            status: "ready".into(),
                            verdict: "info".into(),
                            summary: format!("API key configured; ready for {ind}"),
                        }
                    } else {
                        OsintFeedHit {
                            feed: feed.into(),
                            status: "needs_key".into(),
                            verdict: "unconfigured".into(),
                            summary: "Configure API key in Settings -> Connectors".into(),
                        }
                    }
                }
                _ => OsintFeedHit {
                    feed: feed.into(),
                    status: "ready".into(),
                    verdict: "info".into(),
                    summary: format!("Passive feed applicable to {kind_str} indicator"),
                },
            }
        }
    });

    let feeds = join_all(futures).await;
    OsintLookupBundle {
        indicator,
        kind,
        feeds,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocks_private_loopback_cgnat_and_doc_ips_from_external_osint() {
        for addr in [
            "10.20.30.40",
            "192.168.1.5",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.10.20",
            "203.0.113.42",
            "fd00::1",
        ] {
            let bundle = lookup_ioc_across_16_feeds(addr, &HashMap::new()).await;
            let shodan = bundle
                .feeds
                .iter()
                .find(|f| f.feed == "shodan_internetdb")
                .expect("shodan feed present");
            assert_eq!(shodan.status, "blocked", "expected blocked for {addr}");
            assert_eq!(
                shodan.verdict, "private_ip",
                "expected private_ip for {addr}"
            );
        }
    }

    #[tokio::test]
    async fn blocks_obfuscated_ips_and_private_urls_across_all_osint_feeds() {
        let keys = HashMap::from([("virustotal_api_key".into(), "demo-key".into())]);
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
            let bundle = lookup_ioc_across_16_feeds(target, &keys).await;
            assert!(
                bundle.feeds.iter().all(|f| f.status == "blocked"),
                "expected all feeds blocked for {target}, got: {:?}",
                bundle.feeds
            );
        }
    }
}
