use crate::email_util::{
    defang_url_for_display, extract_domain_from_email, extract_host_from_url, redact_header_value,
    split_mailbox,
};
use crate::provider::{compute_alert_fingerprint, parse_email_auth_headers};
use crate::ConnectorError;
use chrono::Utc;
use regex::Regex;
use serde_json::json;
use soclens_core::ioc::{extract_iocs, IocKind};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EmailAttachment, EmailEvidence, EmailLink, EvidenceFact,
    NetworkEvidence, NormalizedAlertEvidence,
};
use std::collections::HashMap;
use std::sync::LazyLock;
use uuid::Uuid;

static SCRIPT_STYLE_CLOSED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<(?:script|style)\b[^>]*>.*?</(?:script|style)[^>]*>").unwrap()
});
static SCRIPT_STYLE_UNCLOSED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<(?:script|style)\b[^>]*>.*").unwrap());
static HTML_TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<[^>]*>?").unwrap());
static SYSLOG_PRI_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^<(\d{1,3})>(.*)$").unwrap());

pub fn looks_like_eml(raw: &str) -> bool {
    let mut hits = 0;
    for line in raw.lines().take(25) {
        let low = line.to_ascii_lowercase();
        if low.starts_with("from:")
            || low.starts_with("subject:")
            || low.starts_with("message-id:")
            || low.starts_with("return-path:")
            || low.starts_with("received:")
        {
            hits += 1;
        }
    }
    hits >= 2
}

pub fn strip_html_safely(html: &str) -> String {
    let no_closed_script = SCRIPT_STYLE_CLOSED_RE.replace_all(html, " ");
    let no_script = SCRIPT_STYLE_UNCLOSED_RE.replace_all(&no_closed_script, " ");
    let no_tags = HTML_TAG_RE.replace_all(&no_script, " ");
    // Intentionally keep &lt; / &gt; encoded so tag stripping cannot be reversed into raw HTML.
    no_tags
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn parse_eml_to_alert(
    raw: &str,
    provider_id: Option<&str>,
    workspace_id: &str,
) -> AlertQueueItem {
    let norm = raw.replace("\r\n", "\n");
    let (hdr_block, body_block) = norm.split_once("\n\n").unwrap_or((&norm, ""));
    let mut raw_headers: Vec<(String, String)> = Vec::new();
    for line in hdr_block.lines() {
        if (line.starts_with(' ') || line.starts_with('\t')) && !raw_headers.is_empty() {
            if let Some(last) = raw_headers.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((k, v)) = line.split_once(':') {
            raw_headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let headers: Vec<(String, String)> = raw_headers
        .into_iter()
        .map(|(k, v)| {
            let safe_v = redact_header_value(&k, &v);
            (k, safe_v)
        })
        .collect();
    let hget = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let (sender_display_name, sender_email) = split_mailbox(&hget("from"));
    let sender_domain = extract_domain_from_email(&sender_email);
    let recipients: Vec<String> = hget("to")
        .split(',')
        .map(|s| split_mailbox(s).1)
        .filter(|s| !s.is_empty())
        .collect();
    let cc: Vec<String> = hget("cc")
        .split(',')
        .map(|s| split_mailbox(s).1)
        .filter(|s| !s.is_empty())
        .collect();
    let subject = redact_secrets(&hget("subject"));
    let message_id = hget("message-id");
    let return_path = hget("return-path");
    let reply_to = hget("reply-to");
    let auth = parse_email_auth_headers(&headers);
    // Raw .eml headers are attacker-spoofable and NEVER establish a verified simulated phish.
    let is_simulated_phish = false;
    let unverified_phish_test_header = headers
        .iter()
        .find(|(k, v)| {
            matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "x-phish-test" | "x-kb4-phish-test" | "x-knowbe4-simulated"
            ) && !v.trim().is_empty()
        })
        .map(|(k, v)| format!("{k}: {v}"));

    let (mut attachments, mut plain_parts) = (Vec::new(), Vec::new());
    let ct = hget("content-type");
    if let Some(b_idx) = ct.to_ascii_lowercase().find("boundary=") {
        let boundary = ct[b_idx + 9..]
            .trim()
            .trim_matches('"')
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        if !boundary.is_empty() {
            for part in body_block.split(&format!("--{boundary}")).skip(1) {
                if part.trim_start().starts_with("--") {
                    continue;
                }
                let (p_hdr, p_body) = part
                    .trim_start_matches('\n')
                    .split_once("\n\n")
                    .unwrap_or(("", part));
                let low_hdr = p_hdr.to_ascii_lowercase();
                if low_hdr.contains("content-disposition: attachment")
                    || low_hdr.contains("filename=")
                {
                    let fname = extract_param_value(p_hdr, "filename")
                        .or_else(|| extract_param_value(p_hdr, "name"))
                        .unwrap_or_else(|| "attachment.bin".into());
                    attachments.push(EmailAttachment {
                        filename: fname,
                        content_type: first_header_val(p_hdr, "content-type"),
                        size_bytes: Some(p_body.len() as u64),
                        sha256: String::new(),
                        verdict: "unknown".into(),
                    });
                } else if low_hdr.contains("text/html") {
                    plain_parts.push(strip_html_safely(p_body));
                } else {
                    plain_parts.push(p_body.trim().to_string());
                }
            }
        }
    }
    let body_text = if !plain_parts.is_empty() {
        plain_parts.join("\n")
    } else if ct.to_ascii_lowercase().contains("text/html") {
        strip_html_safely(body_block)
    } else {
        body_block.trim().to_string()
    };
    let redacted_body_block = redact_secrets(body_block);
    let redacted_body_text = redact_secrets(&body_text);
    let body_preview: String = redacted_body_text.chars().take(800).collect();

    let links: Vec<EmailLink> =
        extract_iocs(&format!("{redacted_body_block}\n{redacted_body_text}"))
            .into_iter()
            .filter(|i| i.kind == IocKind::Url)
            .take(15)
            .map(|u| {
                let safe_url = redact_secrets(&u.value);
                EmailLink {
                    display_url: defang_url_for_display(&safe_url),
                    final_domain: extract_host_from_url(&safe_url),
                    domain_age_days: None,
                    verdict: "unknown".into(),
                    detections: String::new(),
                }
            })
            .collect();

    let mut entities = Vec::new();
    if !sender_email.is_empty() {
        entities.push(sender_email.clone());
    }
    for r in recipients.iter().take(5) {
        if !entities.contains(r) {
            entities.push(r.clone());
        }
    }
    for l in &links {
        if !l.final_domain.is_empty() && !entities.contains(&l.final_domain) {
            entities.push(l.final_domain.clone());
        }
    }
    let src = AlertSource::from_str_lossy(provider_id.unwrap_or("eml_import"));
    let ext_id = if !message_id.is_empty() {
        message_id
            .trim_matches(['<', '>'])
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(48)
            .collect()
    } else {
        format!("eml_{}", Uuid::new_v4().simple())
    };
    let severity = if auth.dmarc == "fail" || auth.spf == "fail" {
        "high"
    } else {
        "medium"
    }
    .to_string();
    let mut facts = vec![EvidenceFact {
        label: "Import Format".into(),
        value: "RFC-5322 (.eml)".into(),
        group: "overview".into(),
    }];
    if let Some(hdr_val) = unverified_phish_test_header {
        facts.push(EvidenceFact {
            label: "unverified_phish_test_header".into(),
            value: hdr_val,
            group: "email".into(),
        });
    }
    let fp = compute_alert_fingerprint(&src, "global", &[&sender_domain, &subject]);
    AlertQueueItem {
        id: format!("eml_{ext_id}"),
        workspace_id: workspace_id.into(),
        source: src,
        external_id: ext_id,
        title: if subject.is_empty() {
            "Imported RFC-5322 Email".into()
        } else {
            redact_secrets(&format!("Email: {subject}"))
        },
        severity,
        status: "new".into(),
        tenant_id: "global".into(),
        entities,
        summary: redact_secrets(&format!(
            "Imported .eml from {sender_email} (SPF={}, DKIM={}, DMARC={})",
            auth.spf, auth.dkim, auth.dmarc
        )),
        raw_json: crate::email_util::redact_json_value(&json!({
            "format": "eml",
            "headers_count": headers.len(),
            "headers": headers,
            "subject": subject,
            "sender": sender_email,
            "recipients": recipients,
            "body_preview": body_preview,
        })),
        occurred_at: Utc::now(),
        updated_at: Utc::now(),
        unread: true,
        source_label: "RFC-5322 Email (.eml)".into(),
        source_category: "email_security".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "email_security".into(),
            email: Some(EmailEvidence {
                message_id,
                sender_email,
                sender_display_name,
                sender_domain,
                return_path,
                reply_to,
                recipients,
                cc,
                subject,
                auth,
                threat_type: "Imported Email".into(),
                detecting_engine: "SOCLens RFC-5322 Parser".into(),
                quarantine_status: "imported".into(),
                pab_reported: false,
                is_simulated_phish,
                attachments,
                links,
                headers,
                body_preview,
            }),
            endpoint: None,
            network: None,
            facts,
            observables: Vec::new(),
        }),
        fingerprint: fp,
        ..AlertQueueItem::default()
    }
}

pub fn parse_cef_payload(
    raw: &str,
    provider_id: Option<&str>,
    workspace_id: &str,
) -> Result<Vec<AlertQueueItem>, ConnectorError> {
    let mut out = Vec::new();
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let Some(pos) = line.find("CEF:") else {
            continue;
        };
        let parts: Vec<&str> = line[pos + 4..].splitn(8, '|').collect();
        if parts.len() < 7 {
            continue;
        }
        let (vendor, product, sig_id, name, raw_sev) = (
            parts[1].trim(),
            parts[2].trim(),
            parts[4].trim(),
            parts[5].trim(),
            parts[6].trim(),
        );
        let ext = parse_cef_extensions(parts.get(7).copied().unwrap_or(""));
        let src = provider_id
            .map(AlertSource::from_str_lossy)
            .unwrap_or_else(|| AlertSource::from_str_lossy(&format!("{vendor}_{product}")));
        let ext_id = ext
            .get("externalId")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("cef_{sig_id}_{}", Uuid::new_v4().simple()));
        let tenant_id = ext
            .get("cs6")
            .or_else(|| ext.get("tenant"))
            .cloned()
            .unwrap_or_else(|| "global".into());
        let src_ip = ext.get("src").cloned().unwrap_or_default();
        let dest_ip = ext.get("dst").cloned().unwrap_or_default();
        let mut entities = Vec::new();
        for k in ["src", "dst", "shost", "dhost", "suser", "duser", "fileHash"] {
            if let Some(v) = ext.get(k).filter(|s| !s.is_empty()) {
                if !entities.contains(v) {
                    entities.push(v.clone());
                }
            }
        }
        let clean_name = redact_secrets(name);
        let summary = redact_secrets(ext.get("msg").map(String::as_str).unwrap_or(&clean_name));
        let fp =
            compute_alert_fingerprint(&src, &tenant_id, &[sig_id, &clean_name, &src_ip, &dest_ip]);
        out.push(AlertQueueItem {
            id: format!("cef_{ext_id}"),
            workspace_id: workspace_id.into(),
            source: src,
            external_id: ext_id,
            title: clean_name.clone(),
            severity: normalize_cef_severity(raw_sev),
            status: "new".into(),
            tenant_id,
            entities,
            summary,
            raw_json: json!({ "cef": redact_secrets(line), "extensions": ext }),
            occurred_at: Utc::now(),
            updated_at: Utc::now(),
            unread: true,
            source_label: format!("{vendor} {product}").trim().into(),
            source_category: "siem".into(),
            evidence: Some(NormalizedAlertEvidence {
                ui_card_type: "siem_notable".into(),
                email: None,
                endpoint: None,
                network: Some(NetworkEvidence {
                    src_ip,
                    src_port: ext.get("spt").and_then(|s| s.parse().ok()),
                    src_host: ext.get("shost").cloned().unwrap_or_default(),
                    dest_ip,
                    dest_port: ext.get("dpt").and_then(|s| s.parse().ok()),
                    dest_host: ext.get("dhost").cloned().unwrap_or_default(),
                    protocol: ext.get("proto").cloned().unwrap_or_default(),
                    rule_name: clean_name,
                    ..Default::default()
                }),
                facts: vec![EvidenceFact {
                    label: "CEF Signature".into(),
                    value: sig_id.into(),
                    group: "overview".into(),
                }],
                observables: Vec::new(),
            }),
            fingerprint: fp,
            ..AlertQueueItem::default()
        });
    }
    if out.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "No valid CEF records found in payload.".into(),
        ));
    }
    Ok(out)
}

pub fn parse_syslog_payload(
    raw: &str,
    provider_id: Option<&str>,
    workspace_id: &str,
) -> Vec<AlertQueueItem> {
    let src = AlertSource::from_str_lossy(provider_id.unwrap_or("syslog"));
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(50)
        .map(|line| {
            let (sev, body) = if let Some(cap) = SYSLOG_PRI_RE.captures(line) {
                let pri: u8 = cap[1].parse().unwrap_or(14);
                let s = match pri % 8 {
                    0..=2 => "critical",
                    3 => "high",
                    4 => "medium",
                    5 => "low",
                    _ => "info",
                };
                (s.to_string(), cap[2].trim().to_string())
            } else {
                ("medium".to_string(), line.to_string())
            };
            let clean = redact_secrets(&body);
            let entities: Vec<String> = extract_iocs(&clean).into_iter().map(|i| i.value).collect();
            let ext_id = format!("sys_{}", Uuid::new_v4().simple());
            let fp = compute_alert_fingerprint(
                &src,
                "global",
                &[&clean.chars().take(80).collect::<String>()],
            );
            AlertQueueItem {
                id: ext_id.clone(),
                workspace_id: workspace_id.into(),
                source: src.clone(),
                external_id: ext_id,
                title: clean.chars().take(96).collect(),
                severity: sev,
                status: "new".into(),
                tenant_id: "global".into(),
                entities,
                summary: clean.clone(),
                raw_json: json!({ "syslog": clean }),
                occurred_at: Utc::now(),
                updated_at: Utc::now(),
                unread: true,
                source_label: "Syslog Import".into(),
                source_category: "siem".into(),
                fingerprint: fp,
                ..AlertQueueItem::default()
            }
        })
        .collect()
}

fn parse_cef_extensions(ext: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let (mut cur_k, mut cur_v) = (String::new(), String::new());
    for tok in ext.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            if !k.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
            {
                if !cur_k.is_empty() {
                    let safe_v = redact_header_value(&cur_k, cur_v.trim());
                    map.insert(cur_k, safe_v);
                }
                cur_k = k.to_string();
                cur_v = v.to_string();
                continue;
            }
        }
        if !cur_k.is_empty() {
            cur_v.push(' ');
            cur_v.push_str(tok);
        }
    }
    if !cur_k.is_empty() {
        let safe_v = redact_header_value(&cur_k, cur_v.trim());
        map.insert(cur_k, safe_v);
    }
    map
}

fn extract_param_value(hdr: &str, key: &str) -> Option<String> {
    let idx = hdr.to_ascii_lowercase().find(&format!("{key}="))?;
    let rest = hdr[idx + key.len() + 1..].trim_start();
    if let Some(q) = rest.strip_prefix('"') {
        q.split('"').next().map(str::to_string)
    } else {
        rest.split([';', '\n', ' ']).next().map(str::to_string)
    }
}

fn first_header_val(hdr: &str, name: &str) -> String {
    hdr.lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.split(';').next().unwrap_or("").trim().to_string())
        })
        .unwrap_or_default()
}

fn normalize_cef_severity(raw: &str) -> String {
    if let Ok(n) = raw.parse::<u8>() {
        return match n {
            9..=10 => "critical",
            7..=8 => "high",
            4..=6 => "medium",
            _ => "low",
        }
        .into();
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "very_high" => "critical",
        "high" => "high",
        "low" => "low",
        "info" | "informational" => "info",
        _ => "medium",
    }
    .into()
}
