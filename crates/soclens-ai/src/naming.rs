use crate::providers::routing::{
    resolve_routing_config, resolve_task_model_with_routing, AiTaskKind,
};
use crate::providers::{
    build_openai_chat_request_body_with_max_tokens, is_local_openai_compat_target,
    normalize_ai_provider_id, normalize_openai_compat_base_url, parse_openai_sse_line,
    resolve_llm_api_key, resolve_local_probe_plan, resolve_provider_base_url,
    validate_openai_compat_base_url, OpenAiSseEvent,
};
use soclens_connectors::http_client::{build_http_client_with_bypass_proxy, HttpClientOptions};
use soclens_core::ioc::{extract_iocs, IocKind};
use soclens_core::redaction::redact_secrets;
use soclens_core::{AiTaskRoutingConfig, ConnectorSettings};
use soclens_storage::channels_repo;
use std::collections::HashMap;

const MAX_TITLE_CHARS: usize = 48;

const STOP_WORDS: &[&str] = &[
    "a", "an", "the", "and", "or", "for", "of", "to", "in", "on", "at", "by", "with", "from",
    "this", "that", "these", "those", "is", "are", "was", "were", "be", "been", "me", "my", "our",
    "we", "you", "your", "it", "its", "about", "into", "please",
];

const LEADING_FILLERS: &[&str] = &[
    "tell me about",
    "help me to",
    "help me",
    "i need to",
    "i need",
    "can you",
    "could you",
    "would you",
    "check if",
    "investigate",
    "please",
    "hello",
    "let's",
    "lets",
    "hey",
    "hi",
];

pub fn is_generic_placeholder_title(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    for base in [
        "new chat",
        "new hunt",
        "untitled",
        "hunt thread",
        "ioc pivot",
        "triage thread",
    ] {
        if lower == base {
            return true;
        }
        if let Some(rest) = lower.strip_prefix(base) {
            let r = rest.trim();
            if let Some(num) = r.strip_prefix('#') {
                let digits = num.trim();
                if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
                    return true;
                }
            } else if !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

pub fn slugify_title(title: &str) -> String {
    channels_repo::slugify_channel_name(title)
}

fn strip_sweep_window_prefixes(input: &str) -> &str {
    let mut s = input.trim_start();
    loop {
        let lower = s.to_ascii_lowercase();
        if lower.starts_with("[sweep window:") {
            if let Some(end_idx) = s.find(']') {
                s = s[end_idx + 1..].trim_start();
                continue;
            }
        }
        break;
    }
    s
}

fn strip_leading_fillers(input: &str) -> String {
    let mut s = input.trim().to_string();
    loop {
        let lower = s.to_ascii_lowercase();
        let mut matched = false;
        for filler in LEADING_FILLERS {
            if let Some(rest) = lower.strip_prefix(filler) {
                let next_ok = rest.is_empty()
                    || rest.starts_with(|c: char| {
                        c.is_whitespace() || matches!(c, ',' | ':' | '-' | '.')
                    });
                if next_ok {
                    s = s[filler.len()..]
                        .trim_start_matches(|c: char| {
                            c.is_whitespace() || matches!(c, ',' | ':' | '-' | '.')
                        })
                        .to_string();
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            break;
        }
    }
    s
}

fn truncate_clean(input: &str, max_chars: usize) -> String {
    let trimmed = input.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(max_chars).collect();
    if let Some(last_space) = prefix.rfind(' ') {
        if last_space >= max_chars / 3 {
            let candidate = prefix[..last_space].trim_end_matches([' ', '-', ':', ',', ';']);
            if !candidate.is_empty() {
                return candidate.to_string();
            }
        }
    }
    if max_chars > 3 {
        let mut cut: String = trimmed.chars().take(max_chars - 3).collect();
        cut = cut.trim_end().to_string();
        cut.push_str("...");
        cut
    } else {
        prefix
    }
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_sigma_yaml_title(yaml_body: &str) -> Option<String> {
    for line in yaml_body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .get(..6)
            .filter(|p| p.eq_ignore_ascii_case("title:"))
            .and_then(|_| trimmed.get(6..))
        {
            let val = rest.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() {
                return Some(collapse_ws(val));
            }
        }
    }
    None
}

fn title_case_word(word: &str) -> String {
    if word.is_empty() {
        return String::new();
    }
    if word.starts_with('[') && word.ends_with(']') {
        return word.to_string();
    }
    let alpha_count = word.chars().filter(|c| c.is_ascii_alphabetic()).count();
    let upper_count = word.chars().filter(|c| c.is_ascii_uppercase()).count();
    if alpha_count >= 2 && alpha_count == upper_count && word.len() <= 6 {
        return word.to_string();
    }
    let mut chars = word.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::new();
    for ch in first.to_uppercase() {
        out.push(ch);
    }
    out.push_str(&chars.as_str().to_lowercase());
    out
}

fn ioc_action_prefix(cleaned: &str) -> &'static str {
    let lower = cleaned.to_ascii_lowercase();
    if lower.contains("powershell") || lower.contains("encodedcommand") {
        "PowerShell"
    } else if lower.contains("lsass") || lower.contains("minidump") {
        "LSASS"
    } else if lower.contains("dns") {
        "DNS Check"
    } else if lower.contains("phish") {
        "Phishing"
    } else if lower.contains("beacon") || lower.contains("c2") {
        "C2 Beacon"
    } else if lower.contains("hunt") {
        "Threat Hunt"
    } else {
        "IOC Sweep"
    }
}

fn format_ioc_compact(value: &str, kind: &IocKind, max_len: usize) -> String {
    if value.chars().count() <= max_len {
        return value.to_string();
    }
    match kind {
        IocKind::Sha256 | IocKind::Sha1 | IocKind::Md5 => {
            let keep = max_len.saturating_sub(3).min(16);
            let head: String = value.chars().take(keep).collect();
            format!("{head}...")
        }
        _ => truncate_clean(value, max_len),
    }
}

fn strip_leading_persona_mention(input: &str) -> &str {
    let trimmed = input.trim_start();
    if let Some(after_at) = trimmed.strip_prefix('@') {
        let mut split = after_at.splitn(2, char::is_whitespace);
        let handle = split.next().unwrap_or("");
        if !handle.is_empty()
            && handle
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ',' | ':'))
        {
            return split.next().unwrap_or("").trim_start();
        }
    }
    trimmed
}

pub fn generate_chat_title(prompt: &str) -> String {
    let redacted = redact_secrets(prompt);
    let stripped_sweep = strip_sweep_window_prefixes(&redacted);
    let cleaned = strip_leading_persona_mention(stripped_sweep).trim();
    if cleaned.is_empty() {
        return "SOC Investigation".into();
    }

    let first_line = cleaned.lines().next().unwrap_or(cleaned).trim();
    let mut split_cmd = first_line.splitn(2, char::is_whitespace);
    let cmd = split_cmd.next().unwrap_or("");
    let rest_on_line = split_cmd.next().unwrap_or("").trim();
    let full_rest = cleaned
        .strip_prefix(cmd)
        .map(str::trim)
        .unwrap_or(rest_on_line);

    if cmd.eq_ignore_ascii_case("/sigma") {
        return match extract_sigma_yaml_title(full_rest) {
            Some(t) => truncate_clean(&format!("Sigma: {t}"), MAX_TITLE_CHARS),
            None => "Sigma Rule Conversion".into(),
        };
    }

    if cmd.eq_ignore_ascii_case("/lookup") || cmd.eq_ignore_ascii_case("/ioc") {
        let iocs = extract_iocs(full_rest);
        let target = iocs
            .first()
            .map(|i| format_ioc_compact(&i.value, &i.kind, 38))
            .or_else(|| {
                full_rest
                    .split_whitespace()
                    .next()
                    .map(|s| truncate_clean(s, 38))
            })
            .unwrap_or_default();
        return if target.is_empty() {
            "OSINT IOC Lookup".into()
        } else {
            truncate_clean(&format!("OSINT: {target}"), MAX_TITLE_CHARS)
        };
    }

    if cmd.eq_ignore_ascii_case("/spl") {
        let compact = collapse_ws(full_rest);
        return if compact.is_empty() {
            "SPL Query Check".into()
        } else {
            truncate_clean(&format!("SPL: {compact}"), MAX_TITLE_CHARS)
        };
    }

    if cmd.eq_ignore_ascii_case("/learn") {
        let compact = collapse_ws(full_rest);
        return if compact.is_empty() {
            "Knowledge Capture".into()
        } else {
            truncate_clean(&format!("Knowledge: {compact}"), MAX_TITLE_CHARS)
        };
    }

    for (skill_cmd, default_title, prefix) in [
        ("/triage", "Alert Triage", "Triage"),
        ("/hunt", "Threat Hunt", "Hunt"),
        ("/report", "Incident Report", "Report"),
        ("/mitre", "MITRE ATT&CK Mapping", "MITRE"),
        ("/decode", "Decode Payload", "Decode"),
        ("/swarm", "Swarm Investigation", "Swarm"),
        ("/research", "Deep Research", "Research"),
        ("/watch", "Scheduled Watch", "Watch"),
    ] {
        if cmd.eq_ignore_ascii_case(skill_cmd) {
            let compact = collapse_ws(full_rest);
            return if compact.is_empty() {
                default_title.into()
            } else {
                truncate_clean(&format!("{prefix}: {compact}"), MAX_TITLE_CHARS)
            };
        }
    }

    let iocs = extract_iocs(cleaned);
    if let Some(primary) = iocs.first() {
        let prefix = ioc_action_prefix(cleaned);
        let budget = MAX_TITLE_CHARS.saturating_sub(prefix.len() + 2);
        let compact_ioc = format_ioc_compact(&primary.value, &primary.kind, budget);
        return truncate_clean(&format!("{prefix}: {compact_ioc}"), MAX_TITLE_CHARS);
    }

    let prose = strip_leading_fillers(&collapse_ws(cleaned));

    let mut words: Vec<String> = Vec::new();
    for raw_tok in prose.split_whitespace() {
        let cleaned_tok = raw_tok.trim_matches(|c: char| {
            matches!(
                c,
                ',' | '.' | ';' | ':' | '!' | '?' | '"' | '\'' | '(' | ')' | '`'
            )
        });
        if cleaned_tok.is_empty() {
            continue;
        }
        let lower = cleaned_tok.to_ascii_lowercase();
        if STOP_WORDS.contains(&lower.as_str()) {
            continue;
        }
        words.push(title_case_word(cleaned_tok));
        if words.len() >= 6 {
            break;
        }
    }

    if words.is_empty() {
        return "SOC Investigation".into();
    }

    truncate_clean(&words.join(" "), MAX_TITLE_CHARS)
}

/// Generate a concise chat title routed to `triage_fast_model` (`max_tokens: 32`),
/// falling back deterministically to `generate_chat_title` when offline or unconfigured.
pub async fn generate_chat_title_with_llm(
    prompt: &str,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    admin_routing: Option<&AiTaskRoutingConfig>,
) -> String {
    let fallback = generate_chat_title(prompt);
    let prov = normalize_ai_provider_id(&settings.llm_provider);
    if prov != "openai" && prov != "ollama" {
        return fallback;
    }
    let key = resolve_llm_api_key(&prov, secrets);
    if prov == "openai" && key.is_empty() {
        return fallback;
    }
    let routing = resolve_routing_config(settings, admin_routing);
    let mut model = resolve_task_model_with_routing(settings, &routing, AiTaskKind::TriageFast);
    if model.is_empty() && prov == "ollama" {
        model = "llama3.1".to_string();
    }
    if model.is_empty() {
        return fallback;
    }
    let raw_base = resolve_provider_base_url(&prov, settings);
    let verify_ssl = settings.effective_verify_ssl();
    let ca_bundle = settings
        .custom_fields
        .get("ca_bundle")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty());
    let https_proxy = if routing.llm_bypass_proxy {
        None
    } else {
        settings
            .custom_fields
            .get("https_proxy")
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
    };
    let Ok(client) = build_http_client_with_bypass_proxy(
        &HttpClientOptions {
            verify_ssl,
            ca_bundle_path: ca_bundle,
            https_proxy,
            timeout_secs: 6,
            connect_timeout_secs: 4,
        },
        routing.llm_bypass_proxy,
    ) else {
        return fallback;
    };
    let clean_prompt: String = redact_secrets(prompt).chars().take(400).collect();
    let messages = vec![
        serde_json::json!({
            "role": "system",
            "content": "Generate a concise 3-6 word SOC investigation title with no quotes or secrets."
        }),
        serde_json::json!({
            "role": "user",
            "content": clean_prompt
        }),
    ];
    let (endpoint, body, fallback_openai_endpoint) = if prov == "ollama" {
        let Ok(plan) = resolve_local_probe_plan(&raw_base) else {
            return fallback;
        };
        let oai_body = build_openai_chat_request_body_with_max_tokens(
            &model,
            &messages,
            None,
            &[],
            None,
            Some(32),
        );
        if is_local_openai_compat_target(&raw_base) {
            (
                format!("{}/chat/completions", plan.openai_base),
                oai_body,
                None,
            )
        } else {
            (
                format!("{}/api/chat", plan.ollama_root),
                serde_json::json!({
                    "model": model,
                    "stream": false,
                    "messages": messages,
                }),
                Some((format!("{}/chat/completions", plan.openai_base), oai_body)),
            )
        }
    } else {
        let base = normalize_openai_compat_base_url(&raw_base);
        let Ok(validated) = validate_openai_compat_base_url(&base) else {
            return fallback;
        };
        let body = build_openai_chat_request_body_with_max_tokens(
            &model,
            &messages,
            None,
            &[],
            None,
            Some(32),
        );
        (
            format!(
                "{}/chat/completions",
                validated.as_str().trim_end_matches('/')
            ),
            body,
            None,
        )
    };
    let mut req = client.post(&endpoint).json(&body);
    if !key.trim().is_empty() {
        req = req.bearer_auth(key.trim());
    }
    let Ok(mut resp) = req.send().await else {
        return fallback;
    };
    if matches!(resp.status().as_u16(), 404 | 405) {
        if let Some((fb_ep, fb_body)) = fallback_openai_endpoint {
            let mut fb_req = client.post(&fb_ep).json(&fb_body);
            if !key.trim().is_empty() {
                fb_req = fb_req.bearer_auth(key.trim());
            }
            let Ok(fb_resp) = fb_req.send().await else {
                return fallback;
            };
            resp = fb_resp;
        }
    }
    if !resp.status().is_success() {
        return fallback;
    }
    let Ok(text) = resp.text().await else {
        return fallback;
    };
    let mut assembled = String::new();
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
        if let Some(content) = json.pointer("/message/content").and_then(|v| v.as_str()) {
            assembled.push_str(content);
        } else if let Some(content) = json
            .pointer("/choices/0/message/content")
            .and_then(|v| v.as_str())
        {
            assembled.push_str(content);
        }
    }
    if assembled.is_empty() {
        for line in text.lines() {
            if let OpenAiSseEvent::Delta(d) = parse_openai_sse_line(line) {
                if let Some(tok) = d.content {
                    assembled.push_str(&tok);
                }
            }
        }
    }
    let clean = redact_secrets(&collapse_ws(
        assembled.trim().trim_matches('"').trim_matches('\''),
    ));
    if clean.is_empty() {
        fallback
    } else {
        truncate_clean(&clean, MAX_TITLE_CHARS)
    }
}
