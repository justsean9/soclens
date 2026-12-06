use chrono::{DateTime, Utc};
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::{EmailAttachment, EmailEvidence, EmailLink, NormalizedObservable};

pub fn split_mailbox(raw: &str) -> (String, String) {
    let t = raw.trim();
    if let (Some(l), Some(r)) = (t.find('<'), t.rfind('>')) {
        if r > l {
            return (
                t[..l].trim().trim_matches('"').trim().to_string(),
                t[l + 1..r].trim().to_ascii_lowercase(),
            );
        }
    }
    (
        String::new(),
        t.trim_matches(['<', '>', '"']).to_ascii_lowercase(),
    )
}

pub fn extract_domain_from_email(raw: &str) -> String {
    let (_, addr) = split_mailbox(raw);
    addr.rsplit_once('@')
        .map(|(_, d)| {
            d.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
                .to_ascii_lowercase()
        })
        .unwrap_or_default()
}

pub fn defang_url_for_display(url: &str) -> String {
    let t = url.trim();
    let low = t.to_ascii_lowercase();
    if low.starts_with("https://") {
        return format!("hxxps://{}", &t[8..]);
    }
    if low.starts_with("http://") {
        return format!("hxxp://{}", &t[7..]);
    }
    if let Some(colon) = t.find(':') {
        let scheme: String = t[..colon]
            .chars()
            .filter(|c| !c.is_ascii_control() && !c.is_ascii_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        if matches!(scheme.as_str(), "javascript" | "data" | "vbscript") {
            return format!("[blocked-scheme]:{}", &t[colon + 1..]);
        }
    }
    t.into()
}

/// Redact secrets in an HTTP/email header value with full header-name context.
pub fn redact_header_value(name: &str, value: &str) -> String {
    let clean_name = name.trim();
    let clean_val = value.trim();
    if clean_name.is_empty() {
        return redact_secrets(clean_val);
    }
    let combined = format!("{clean_name}: {clean_val}");
    let redacted = redact_secrets(&combined);
    let prefix = format!("{clean_name}: ");
    if let Some(rest) = redacted.strip_prefix(&prefix) {
        redact_secrets(rest)
    } else if let Some((_, rest)) = redacted.split_once(':') {
        redact_secrets(rest.trim())
    } else {
        redact_secrets(clean_val)
    }
}

fn is_sensitive_json_key(key: &str) -> bool {
    let norm: String = key
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    matches!(
        norm.as_str(),
        "apikey"
            | "accesstoken"
            | "refreshtoken"
            | "clientsecret"
            | "secretkey"
            | "privatekey"
            | "password"
            | "passwd"
            | "authtoken"
            | "vaulttoken"
            | "bearertoken"
            | "sessiontoken"
            | "xrftoken"
            | "xgoogapikey"
            | "xapikey"
            | "xvaulttoken"
            | "authkey"
            | "xauthtoken"
    )
}

/// Recursively redact secrets across all JSON string values and secret-named object properties.
pub fn redact_json_value(val: &Value) -> Value {
    redact_json_value_depth(val, 0)
}

fn redact_json_value_depth(val: &Value, depth: usize) -> Value {
    const MAX_JSON_DEPTH: usize = 32;
    if depth >= MAX_JSON_DEPTH {
        let serialized = serde_json::to_string(val).unwrap_or_default();
        return Value::String(redact_secrets(&serialized));
    }
    match val {
        Value::String(s) => Value::String(redact_secrets(s)),
        Value::Array(arr) => {
            if arr.len() == 2 {
                if let (Some(k), Some(v)) = (arr[0].as_str(), arr[1].as_str()) {
                    return Value::Array(vec![
                        Value::String(redact_secrets(k)),
                        Value::String(redact_header_value(k, v)),
                    ]);
                }
            }
            Value::Array(
                arr.iter()
                    .map(|item| redact_json_value_depth(item, depth + 1))
                    .collect(),
            )
        }
        Value::Object(map) => {
            let header_name = map
                .get("header")
                .or_else(|| map.get("name"))
                .or_else(|| map.get("key"))
                .and_then(Value::as_str);
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let next_v = if let Some(s) = v.as_str() {
                    if is_sensitive_json_key(k) && !s.trim().is_empty() {
                        Value::String("[REDACTED]".into())
                    } else if k.eq_ignore_ascii_case("authorization")
                        || k.eq_ignore_ascii_case("proxy-authorization")
                    {
                        Value::String(redact_header_value(k, s))
                    } else if let Some(hname) = header_name {
                        if matches!(k.as_str(), "data" | "value") {
                            Value::String(redact_header_value(hname, s))
                        } else {
                            Value::String(redact_secrets(s))
                        }
                    } else {
                        Value::String(redact_secrets(s))
                    }
                } else {
                    redact_json_value_depth(v, depth + 1)
                };
                out.insert(k.clone(), next_v);
            }
            Value::Object(out)
        }
        _ => val.clone(),
    }
}

pub fn extract_host_from_url(url: &str) -> String {
    let refanged = soclens_core::ioc::refang_text(url);
    reqwest::Url::parse(refanged.trim())
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default()
}

pub fn json_str_at(val: &Value, ptrs: &[&str]) -> String {
    for p in ptrs {
        if let Some(s) = val.pointer(p).and_then(Value::as_str).map(str::trim) {
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    String::new()
}

pub fn json_rfc3339_at(val: &Value, ptrs: &[&str]) -> DateTime<Utc> {
    ptrs.iter()
        .find_map(|p| {
            val.pointer(p)
                .and_then(Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&Utc))
        })
        .unwrap_or_else(Utc::now)
}

pub fn json_str_list_at(val: &Value, ptrs: &[&str]) -> Vec<String> {
    for p in ptrs {
        let Some(v) = val.pointer(p) else { continue };
        if let Some(arr) = v.as_array() {
            let items: Vec<String> = arr
                .iter()
                .filter_map(|x| x.as_str().map(str::trim))
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if !items.is_empty() {
                return items;
            }
        } else if let Some(s) = v.as_str() {
            let items: Vec<String> = s
                .split([',', ';'])
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect();
            if !items.is_empty() {
                return items;
            }
        }
    }
    Vec::new()
}

pub fn parse_json_headers(raw: Option<&Value>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(raw) = raw else { return out };
    if let Some(obj) = raw.as_object() {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.push((k.clone(), redact_header_value(k, s)));
            }
        }
    } else if let Some(arr) = raw.as_array() {
        for item in arr {
            if let Some(pair) = item.as_array() {
                if let (Some(k), Some(v)) = (
                    pair.first().and_then(Value::as_str),
                    pair.get(1).and_then(Value::as_str),
                ) {
                    out.push((k.into(), redact_header_value(k, v)));
                }
            } else {
                let k = json_str_at(item, &["/header", "/name", "/key"]);
                let v = json_str_at(item, &["/data", "/value"]);
                if !k.is_empty() {
                    let safe_v = redact_header_value(&k, &v);
                    out.push((k, safe_v));
                }
            }
        }
    }
    out
}

pub fn parse_json_attachments(raw: Option<&Value>) -> Vec<EmailAttachment> {
    let Some(arr) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .map(|a| {
            let v = json_str_at(a, &["/verdict", "/status"]).to_ascii_lowercase();
            EmailAttachment {
                filename: json_str_at(a, &["/filename", "/name", "/fileName"]),
                content_type: json_str_at(a, &["/contentType", "/mimeType", "/content_type"]),
                size_bytes: a
                    .get("sizeBytes")
                    .or_else(|| a.get("size_bytes"))
                    .or_else(|| a.get("size"))
                    .and_then(Value::as_u64),
                sha256: json_str_at(a, &["/sha256", "/hash", "/md5"]),
                verdict: if v.is_empty() { "unknown".into() } else { v },
            }
        })
        .collect()
}

pub fn parse_json_links(raw: Option<&Value>, default_verdict: &str) -> Vec<EmailLink> {
    let Some(arr) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|l| {
            let raw_u = l.as_str().map(str::to_string).unwrap_or_else(|| {
                json_str_at(l, &["/targetUrl", "/url", "/displayUrl", "/display_url"])
            });
            if raw_u.is_empty() {
                return None;
            }
            let safe_u = redact_secrets(&raw_u);
            let dom =
                json_str_at(l, &["/finalDomain", "/final_domain", "/domain"]).to_ascii_lowercase();
            let v = json_str_at(l, &["/verdict", "/reputation"]).to_ascii_lowercase();
            Some(EmailLink {
                display_url: defang_url_for_display(&safe_u),
                final_domain: if dom.is_empty() {
                    extract_host_from_url(&safe_u)
                } else {
                    dom
                },
                domain_age_days: l
                    .get("domainAgeDays")
                    .or_else(|| l.get("domain_age_days"))
                    .and_then(Value::as_u64)
                    .map(|n| n as u32),
                verdict: if v.is_empty() {
                    default_verdict.into()
                } else {
                    v
                },
                detections: json_str_at(l, &["/detections"]),
            })
        })
        .collect()
}

pub fn collect_email_entities_and_observables(
    email: &EmailEvidence,
    sender_reputation: &str,
    sender_detail: String,
) -> (Vec<String>, Vec<NormalizedObservable>) {
    let (mut entities, mut observables) = (Vec::new(), Vec::new());
    if !email.sender_email.is_empty() {
        entities.push(email.sender_email.clone());
        observables.push(NormalizedObservable {
            kind: "email".into(),
            value: email.sender_email.clone(),
            role: "sender".into(),
            reputation: sender_reputation.to_string(),
            detail: if sender_detail.is_empty() {
                format!(
                    "SPF={}, DKIM={}, DMARC={}",
                    email.auth.spf, email.auth.dkim, email.auth.dmarc
                )
            } else {
                sender_detail
            },
        });
    }
    if !email.sender_domain.is_empty() && !entities.contains(&email.sender_domain) {
        entities.push(email.sender_domain.clone());
    }
    for r in email.recipients.iter().take(5) {
        if !entities.contains(r) {
            entities.push(r.clone());
        }
    }
    for att in &email.attachments {
        if !att.sha256.is_empty() {
            if !entities.contains(&att.sha256) {
                entities.push(att.sha256.clone());
            }
            observables.push(NormalizedObservable {
                kind: "sha256".into(),
                value: att.sha256.clone(),
                role: "attachment".into(),
                reputation: att.verdict.clone(),
                detail: att.filename.clone(),
            });
        }
    }
    for lnk in &email.links {
        if !lnk.final_domain.is_empty() {
            if !entities.contains(&lnk.final_domain) {
                entities.push(lnk.final_domain.clone());
            }
            observables.push(NormalizedObservable {
                kind: "domain".into(),
                value: lnk.final_domain.clone(),
                role: "link".into(),
                reputation: lnk.verdict.clone(),
                detail: lnk.detections.clone(),
            });
        }
    }
    (entities, observables)
}
