//! Opt-in Phase 0 live E2E tests:
//! 1. Live public zero-key OSINT feeds (+ optional keyed OSINT feeds when env vars are set)
//! 2. Local Docker Mailpit SMTP ingest + HTTP fetch + RFC-5322 `.eml` alert parsing
//! 3. Local Docker Splunk Core management REST connection, index listing, and read-only SPL search
//!
//! Run targeted tests manually:
//! ```bash
//! cargo test -p soclens-connectors --test live_e2e_phase0 live_e2e_osint -- --ignored --nocapture
//! cargo test -p soclens-connectors --test live_e2e_phase0 live_e2e_mailpit -- --ignored --nocapture
//! SPLUNK_ADMIN_PASSWORD="<pw>" \
//!   cargo test -p soclens-connectors --test live_e2e_phase0 live_e2e_splunk -- --ignored --nocapture
//! ```

use soclens_connectors::eml_parser::{looks_like_eml, parse_eml_to_alert};
use soclens_connectors::osint::lookup_ioc_across_16_feeds;
use soclens_connectors::splunk::SplunkConnector;
use soclens_connectors::transport::{HttpJsonTransport, ReqwestTransport, TransportRequest};
use soclens_connectors::ConnectorError;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;
use uuid::Uuid;

fn env_opt(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn env_any(names: &[&str]) -> Option<String> {
    names.iter().find_map(|n| env_opt(n))
}

fn collect_optional_osint_keys() -> HashMap<String, String> {
    let mappings: &[(&[&str], &str)] = &[
        (
            &["SOCLENS_E2E_VT_API_KEY", "SOCLENS_VT_API_KEY"],
            "virustotal_api_key",
        ),
        (
            &["SOCLENS_E2E_ABUSEIPDB_API_KEY", "SOCLENS_ABUSEIPDB_API_KEY"],
            "abuseipdb_api_key",
        ),
        (
            &["SOCLENS_E2E_GREYNOISE_API_KEY", "SOCLENS_GREYNOISE_API_KEY"],
            "greynoise_api_key",
        ),
        (
            &["SOCLENS_E2E_URLSCAN_API_KEY", "SOCLENS_URLSCAN_API_KEY"],
            "urlscan_api_key",
        ),
        (
            &["SOCLENS_E2E_OTX_API_KEY", "SOCLENS_OTX_API_KEY"],
            "alienvault_otx_api_key",
        ),
        (
            &["SOCLENS_E2E_PULSEDIVE_API_KEY", "SOCLENS_PULSEDIVE_API_KEY"],
            "pulsedive_api_key",
        ),
        (
            &["SOCLENS_E2E_ABUSECH_AUTH_KEY", "SOCLENS_ABUSECH_AUTH_KEY"],
            "abusech_auth_key",
        ),
        (
            &["SOCLENS_E2E_NVD_API_KEY", "SOCLENS_NVD_API_KEY"],
            "nvd_api_key",
        ),
    ];
    let mut keys = HashMap::new();
    for (env_names, key_name) in mappings {
        if let Some(val) = env_any(env_names) {
            keys.insert((*key_name).to_string(), val);
        }
    }
    keys
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_osint_zero_key_and_optional_keyed() {
    let keys = collect_optional_osint_keys();
    eprintln!(
        "[info] live_e2e_osint: optional keyed feeds configured = {:?}",
        keys.keys().collect::<Vec<_>>()
    );

    // 1. Public IPv4 lookup (`1.1.1.1`) — zero-key feeds: shodan_internetdb, rdap_bgp.
    let ip_bundle = lookup_ioc_across_16_feeds("1.1.1.1", &keys).await;
    assert_eq!(ip_bundle.feeds.len(), 16);
    let ip_map: HashMap<&str, _> = ip_bundle
        .feeds
        .iter()
        .map(|h| (h.feed.as_str(), h))
        .collect();
    let shodan = ip_map["shodan_internetdb"];
    let rdap = ip_map["rdap_bgp"];
    eprintln!(
        "[info] 1.1.1.1 -> shodan=({}: {}) rdap=({}: {})",
        shodan.status, shodan.summary, rdap.status, rdap.summary
    );
    assert!(
        shodan.status == "ok" || rdap.status == "ok",
        "expected at least one zero-key IP OSINT feed to succeed (shodan={}, rdap={})",
        shodan.status,
        rdap.status
    );
    if keys.contains_key("virustotal_api_key") {
        let vt = ip_map["virustotal"];
        assert_ne!(vt.status, "not_configured");
        assert_ne!(vt.status, "auth_error", "VT auth failed: {}", vt.summary);
    }
    if keys.contains_key("abuseipdb_api_key") {
        let ab = ip_map["abuseipdb"];
        assert_ne!(ab.status, "not_configured");
        assert_ne!(
            ab.status, "auth_error",
            "AbuseIPDB auth failed: {}",
            ab.summary
        );
    }

    // 2. Known exploited CVE (`CVE-2021-44228`) — zero-key feeds: cisa_kev, nvd_epss, osv_dev.
    let cve_bundle = lookup_ioc_across_16_feeds("CVE-2021-44228", &keys).await;
    assert_eq!(cve_bundle.feeds.len(), 16);
    let cve_map: HashMap<&str, _> = cve_bundle
        .feeds
        .iter()
        .map(|h| (h.feed.as_str(), h))
        .collect();
    let kev = cve_map["cisa_kev"];
    let epss = cve_map["nvd_epss"];
    let osv = cve_map["osv_dev"];
    eprintln!(
        "[info] CVE-2021-44228 -> kev=({}/{}: {}) epss=({}/{}: {}) osv=({}/{}: {})",
        kev.status,
        kev.verdict,
        kev.summary,
        epss.status,
        epss.verdict,
        epss.summary,
        osv.status,
        osv.verdict,
        osv.summary
    );
    assert!(
        kev.status == "ok" || osv.status == "ok" || epss.status == "ok",
        "expected zero-key CVE feeds to respond (kev={}, epss={}, osv={})",
        kev.status,
        epss.status,
        osv.status
    );
    if kev.status == "ok" {
        assert_eq!(kev.verdict, "malicious", "Log4Shell must be in CISA KEV");
    }

    // 3. Domain lookup (`example.com`) — zero-key feeds: crt_sh, rdap_bgp.
    let dom_bundle = lookup_ioc_across_16_feeds("example.com", &keys).await;
    assert_eq!(dom_bundle.feeds.len(), 16);
    let dom_map: HashMap<&str, _> = dom_bundle
        .feeds
        .iter()
        .map(|h| (h.feed.as_str(), h))
        .collect();
    let crt = dom_map["crt_sh"];
    eprintln!(
        "[info] example.com -> crt_sh=({}/{}: {})",
        crt.status, crt.verdict, crt.summary
    );
    assert_ne!(crt.status, "blocked");
    assert_ne!(dom_map["rdap_bgp"].status, "blocked");

    // 4. Negative security invariant: RFC 1918 private IP must be blocked across all 16 feeds.
    let priv_bundle = lookup_ioc_across_16_feeds("10.0.0.1", &keys).await;
    assert_eq!(priv_bundle.feeds.len(), 16);
    assert!(
        priv_bundle
            .feeds
            .iter()
            .all(|h| h.status == "blocked" && h.verdict == "private_ip"),
        "private IP 10.0.0.1 must never leave the network"
    );
}

fn read_smtp_reply(reader: &mut BufReader<TcpStream>) -> Result<String, String> {
    let mut reply = String::new();
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("SMTP read error: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF from SMTP server".into());
        }
        reply.push_str(&line);
        let bytes = line.as_bytes();
        if bytes.len() < 4 || bytes[3] == b' ' {
            break;
        }
    }
    Ok(reply)
}

fn send_smtp_eml(smtp_addr: &str, raw_eml: &str) -> Result<(), String> {
    let stream = TcpStream::connect(smtp_addr)
        .map_err(|e| format!("connect {smtp_addr} failed (is mailpit profile up?): {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;

    let mut writer = stream.try_clone().map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let banner = read_smtp_reply(&mut reader)?;
    if !banner.starts_with("220") {
        return Err(format!("unexpected SMTP banner: {banner}"));
    }

    for (cmd, expected_prefix) in [
        ("EHLO soclens-e2e.example.test\r\n", "250"),
        ("MAIL FROM:<alerts@payroll-verify.example.test>\r\n", "250"),
        ("RCPT TO:<analyst@corp.example.com>\r\n", "250"),
        ("DATA\r\n", "354"),
    ] {
        writer
            .write_all(cmd.as_bytes())
            .and_then(|_| writer.flush())
            .map_err(|e| e.to_string())?;
        let resp = read_smtp_reply(&mut reader)?;
        if !resp.starts_with(expected_prefix) {
            return Err(format!("SMTP cmd '{cmd}' failed: {resp}"));
        }
    }

    let payload = format!("{}\r\n.\r\n", raw_eml.replace("\r\n.", "\r\n.."));
    writer
        .write_all(payload.as_bytes())
        .and_then(|_| writer.flush())
        .map_err(|e| e.to_string())?;
    let data_resp = read_smtp_reply(&mut reader)?;
    if !data_resp.starts_with("250") {
        return Err(format!("SMTP DATA rejected: {data_resp}"));
    }
    let _ = writer.write_all(b"QUIT\r\n");
    Ok(())
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_mailpit_eml_ingest() {
    let http_url =
        env_opt("MAILPIT_HTTP_URL").unwrap_or_else(|| "http://127.0.0.1:18025".to_string());
    let smtp_addr = env_opt("MAILPIT_SMTP_ADDR").unwrap_or_else(|| "127.0.0.1:11025".to_string());
    let base = http_url.trim_end_matches('/');

    let transport = ReqwestTransport {
        verify_ssl: true,
        ca_bundle: env_opt("SOCLENS_E2E_CA_BUNDLE"),
        allow_loopback_http: true,
        timeout_secs: 15,
        ..Default::default()
    };

    // 1. Confirm Mailpit HTTP API is ready.
    let info = transport
        .execute(TransportRequest::get(format!("{base}/api/v1/info")))
        .await
        .expect("Mailpit /api/v1/info failed — is the mailpit profile running?");
    assert_eq!(info.status, 200, "unexpected Mailpit info status");

    // 2. Submit synthetic RFC-2606/5737 phishing `.eml` via SMTP.
    let tag = Uuid::new_v4().to_string();
    let raw_submitted = format!(
        "From: \"IT Payroll\" <alerts@payroll-verify.example.test>\r\n\
         Reply-To: reply@harvest.example.net\r\n\
         To: analyst@corp.example.com\r\n\
         Subject: Urgent Invoice Review [{tag}]\r\n\
         Message-ID: <{tag}@payroll-verify.example.test>\r\n\
         Authentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail\r\n\
         X-Originating-IP: [198.51.100.77]\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         Please validate payroll credentials at https://login.verify-pay.example.test/reset from 198.51.100.77.\r\n"
    );
    let smtp_target = smtp_addr.clone();
    let raw_clone = raw_submitted.clone();
    tokio::task::spawn_blocking(move || send_smtp_eml(&smtp_target, &raw_clone))
        .await
        .expect("SMTP task panicked")
        .expect("SMTP submission to Mailpit failed");

    // 3. Query Mailpit HTTP API for the captured message and fetch its raw RFC-5322 source.
    let list = transport
        .execute(TransportRequest::get(format!(
            "{base}/api/v1/messages?limit=10"
        )))
        .await
        .expect("Mailpit /api/v1/messages failed");
    assert_eq!(list.status, 200);
    let list_json = list.json().expect("Mailpit messages JSON parse failed");
    let msg_id = list_json["messages"]
        .as_array()
        .and_then(|arr| {
            arr.iter().find_map(|m| {
                let subj = m["Subject"].as_str().unwrap_or_default();
                subj.contains(&tag)
                    .then(|| m["ID"].as_str().map(str::to_owned))
                    .flatten()
            })
        })
        .expect("seeded synthetic message not found in Mailpit");

    let raw_resp = transport
        .execute(TransportRequest::get(format!(
            "{base}/api/v1/message/{msg_id}/raw"
        )))
        .await
        .expect("Mailpit /api/v1/message/{id}/raw failed");
    assert_eq!(raw_resp.status, 200);
    assert!(
        looks_like_eml(&raw_resp.body),
        "Mailpit raw body must look like RFC-5322 .eml"
    );

    // 4. Parse into SOCLens normalized AlertQueueItem and verify extracted email evidence.
    let alert = parse_eml_to_alert(&raw_resp.body, Some("mailpit-e2e"), "ws_e2e");
    assert!(
        alert.title.contains(&tag),
        "title missing tag: {}",
        alert.title
    );
    assert_eq!(alert.source_category, "email_security");
    let email = alert
        .evidence
        .as_ref()
        .and_then(|e| e.email.as_ref())
        .expect("email evidence must be populated");
    assert_eq!(email.sender_domain, "payroll-verify.example.test");
    assert_eq!(email.auth.spf, "fail");
    assert_eq!(email.auth.dmarc, "fail");
    assert!(
        alert.entities.iter().any(|e| e.contains("198.51.100.77"))
            || email
                .links
                .iter()
                .any(|l| l.display_url.contains("example.test")),
        "expected synthetic RFC-5737/2606 IOCs in parsed email alert"
    );
    eprintln!(
        "[ok] live_e2e_mailpit_eml_ingest: captured msg {msg_id}, parsed alert '{}'",
        alert.title
    );
}

#[tokio::test]
#[ignore = "opt-in live E2E test"]
async fn live_e2e_splunk_core_connection_indexes_and_search() {
    let token = env_opt("SPLUNK_TOKEN").unwrap_or_default();
    let password = env_opt("SPLUNK_ADMIN_PASSWORD");
    if token.is_empty() && password.is_none() {
        eprintln!("[skip] live_e2e_splunk_core: set SPLUNK_ADMIN_PASSWORD (or SPLUNK_TOKEN)");
        return;
    }

    let base_url = env_opt("SPLUNK_URL").unwrap_or_else(|| "https://127.0.0.1:18089".to_string());
    let username = env_opt("SPLUNK_USERNAME").unwrap_or_else(|| "admin".to_string());

    let connector = SplunkConnector {
        base_url,
        token,
        username: password.as_ref().map(|_| username),
        password,
        app: Some("search".to_string()),
        verify_ssl: true,
        ca_bundle: env_opt("SPLUNK_CA_BUNDLE").or_else(|| env_opt("SOCLENS_E2E_CA_BUNDLE")),
    };

    // 1. Verify Splunk Core management REST handshake.
    let status = connector
        .check_connection()
        .await
        .expect("Splunk check_connection failed — is splunk-core profile healthy?");
    assert!(!status.trim().is_empty());

    // 2. List accessible indexes via read-only allowlisted SPL (`eventcount`).
    let idx_res = connector
        .oneshot_search(
            "| eventcount summarize=false index=* index=_* | head 20",
            "-24h",
            "now",
            20,
        )
        .await
        .expect("Splunk index listing oneshot_search failed");
    assert!(
        !idx_res.results.is_empty(),
        "expected at least one Splunk index from eventcount"
    );

    // 3. Execute deterministic read-only search with synthetic RFC-2606/5737 fields.
    let search_res = connector
        .oneshot_search(
            "| makeresults count=1 | eval host=\"workstation01.example.com\", src_ip=\"198.51.100.9\" | table host src_ip",
            "-15m",
            "now",
            5,
        )
        .await
        .expect("Splunk makeresults oneshot_search failed");
    assert_eq!(search_res.results.len(), 1);
    assert_eq!(
        search_res.results[0]["host"].as_str(),
        Some("workstation01.example.com")
    );

    // 4. Negative security check: mutating SPL (`delete`) must fail closed before network.
    let blocked = connector
        .oneshot_search("index=_internal | delete", "-15m", "now", 5)
        .await;
    assert!(
        matches!(blocked, Err(ConnectorError::GuardBlocked(_))),
        "destructive SPL must be rejected by read-only guardrail"
    );
    eprintln!(
        "[ok] live_e2e_splunk_core: {status} ({} indexes listed)",
        idx_res.results.len()
    );
}
