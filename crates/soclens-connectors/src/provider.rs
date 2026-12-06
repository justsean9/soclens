pub use crate::email_util::{
    defang_url_for_display, extract_domain_from_email, extract_host_from_url, split_mailbox,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use soclens_core::{
    AlertSource, CustomProviderConfig, EmailAuthResults, ProviderActionSpec, ProviderDescriptor,
    ProviderDispositionOption, ProviderOption,
};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloseoutWritebackRequest {
    pub alert_id: String,
    pub external_id: String,
    pub source: AlertSource,
    pub action_id: String,
    pub status: String,
    pub disposition: String,
    pub comment: String,
    #[serde(default)]
    pub extra_params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloseoutWritebackResult {
    pub synced: bool,
    pub message: String,
    #[serde(default)]
    pub upstream_action: String,
}

fn is_builtin_closed_status(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "closed" | "resolved" | "dismissed" | "no-action" | "4" | "5" | "9"
    )
}

fn opts(pairs: &[(&str, &str)]) -> Vec<ProviderOption> {
    pairs
        .iter()
        .map(|(v, l)| ProviderOption {
            value: (*v).into(),
            label: (*l).into(),
            is_closed: is_builtin_closed_status(v),
            is_custom: false,
        })
        .collect()
}

fn disps(rows: &[(&str, &str, &str)]) -> Vec<ProviderDispositionOption> {
    rows.iter()
        .map(|(v, l, t)| ProviderDispositionOption {
            value: (*v).into(),
            label: (*l).into(),
            tone: (*t).into(),
        })
        .collect()
}

fn act(
    id: &str,
    label: &str,
    kind: &str,
    risk: &str,
    status: &str,
    disp: &str,
    hint: &str,
) -> ProviderActionSpec {
    ProviderActionSpec {
        id: id.into(),
        label: label.into(),
        kind: kind.into(),
        risk_level: risk.into(),
        default_status: status.into(),
        default_disposition: disp.into(),
        requires_note: kind == "closeout" || kind == "remediation",
        requires_confirmation: !hint.is_empty(),
        confirmation_hint: hint.into(),
    }
}

fn std_disps() -> Vec<ProviderDispositionOption> {
    disps(&[
        ("true_positive", "True Positive", "danger"),
        ("benign_positive", "Benign Positive", "warn"),
        ("false_positive", "False Positive", "ok"),
        ("undetermined", "Undetermined", "neutral"),
    ])
}

#[allow(clippy::too_many_arguments)]
fn builtin_desc(
    id: &str,
    name: &str,
    badge: &str,
    cat: &str,
    card: &str,
    color: &str,
    poll_wb: bool,
    statuses: Vec<ProviderOption>,
    dispositions: Vec<ProviderDispositionOption>,
    actions: Vec<ProviderActionSpec>,
) -> ProviderDescriptor {
    ProviderDescriptor {
        id: id.into(),
        display_name: name.into(),
        short_badge: badge.into(),
        category: cat.into(),
        ui_card_type: card.into(),
        accent_color: color.into(),
        builtin: true,
        configured: !poll_wb,
        supports_polling: poll_wb,
        supports_writeback: poll_wb,
        statuses,
        dispositions,
        actions,
    }
}

/// Built-in plug-and-play alert provider descriptors matching the shared contract.
pub fn builtin_provider_descriptors() -> Vec<ProviderDescriptor> {
    vec![
        builtin_desc(
            "splunk_es", "Splunk ES", "SPLUNK", "siem", "siem_notable", "emerald", true,
            opts(&[("new", "New"), ("in_progress", "In Progress"), ("pending", "Pending"), ("resolved", "Resolved"), ("closed", "Closed")]),
            std_disps(),
            vec![
                act("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive", ""),
                act("close_benign_positive", "Close as Benign Positive", "closeout", "safe", "closed", "benign_positive", ""),
                act("mark_in_progress", "Mark In Progress", "triage", "safe", "in_progress", "undetermined", ""),
            ],
        ),
        builtin_desc(
            "sentinel_one", "SentinelOne", "S1", "edr", "endpoint_process", "violet", true,
            opts(&[("unresolved", "Unresolved"), ("in_progress", "In Progress"), ("resolved", "Resolved")]),
            disps(&[("false_positive", "False Positive", "ok"), ("true_positive", "True Positive", "danger"), ("suspicious", "Suspicious", "warn"), ("undetermined", "Undetermined", "neutral")]),
            vec![
                act("resolve_fp", "Resolve False Positive", "closeout", "safe", "resolved", "false_positive", ""),
                act("resolve_tp", "Resolve True Positive", "closeout", "safe", "resolved", "true_positive", ""),
            ],
        ),
        builtin_desc(
            "recorded_future", "Recorded Future", "RF", "threat_intel", "threat_intel", "sky", true,
            opts(&[("new", "New"), ("pending", "Pending"), ("in_progress", "Investigating"), ("resolved", "Resolved"), ("dismissed", "Dismissed"), ("no-action", "No Action")]),
            std_disps(),
            vec![
                act("resolve_confirmed", "Resolve Confirmed Alert", "closeout", "safe", "resolved", "true_positive", ""),
                act("dismiss_no_action", "Dismiss (No Action)", "closeout", "safe", "no-action", "false_positive", ""),
            ],
        ),
        builtin_desc(
            "checkpoint_harmony_email", "Check Point Harmony Email", "CP-EMAIL", "email_security", "email_security", "rose", true,
            opts(&[("new", "New / Pending"), ("in_progress", "Investigating"), ("closed", "Closed / Resolved")]),
            disps(&[("true_positive", "True Positive (Malicious)", "danger"), ("false_positive", "False Positive (Benign)", "ok"), ("benign_positive", "Spam / Graymail", "warn"), ("undetermined", "Undetermined", "neutral")]),
            vec![
                act("close_malicious_keep_quarantined", "Confirm Threat & Keep Quarantined", "closeout", "safe", "closed", "true_positive", ""),
                act("quarantine", "Quarantine Email", "remediation", "moderate", "closed", "true_positive", ""),
                act("restore", "Restore to Mailbox (False Positive)", "closeout", "destructive", "closed", "false_positive", "Releases this quarantined email directly into recipient mailbox(es)."),
                act("decline_restore_request", "Decline Restore Request", "closeout", "safe", "closed", "true_positive", ""),
            ],
        ),
        builtin_desc(
            "knowbe4_phisher", "KnowBe4 PhishER", "KB4", "email_security", "email_security", "orange", true,
            opts(&[("new", "Received / New"), ("in_progress", "In Review"), ("closed", "Resolved")]),
            disps(&[("threat", "Threat (Malicious)", "danger"), ("spam", "Spam / Graymail", "warn"), ("clean", "Clean / Benign", "ok"), ("undetermined", "Undetermined", "neutral")]),
            vec![
                act("close_threat", "Resolve as Threat", "closeout", "safe", "closed", "threat", ""),
                act("close_threat_phishrip", "Resolve as Threat & Run PhishRIP", "closeout", "destructive", "closed", "threat", "Executes KnowBe4 PhishRIP to locate and pull matching messages from user mailboxes."),
                act("close_spam", "Resolve as Spam", "closeout", "safe", "closed", "spam", ""),
                act("close_clean", "Resolve as Clean / Simulated Phish", "closeout", "safe", "closed", "clean", ""),
            ],
        ),
        builtin_desc(
            "demo", "Demo", "DEMO", "demo", "generic", "slate", false,
            opts(&[("new", "New"), ("in_progress", "Investigating"), ("closed", "Closed")]),
            std_disps(),
            vec![
                act("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive", ""),
            ],
        ),
    ]
}

/// Build complete provider catalog with live `configured` flags and user-saved custom providers.
pub fn list_all_provider_descriptors(
    configured_builtin_ids: &HashSet<String>,
    custom_providers: &[CustomProviderConfig],
) -> Vec<ProviderDescriptor> {
    let mut out = builtin_provider_descriptors();
    let mut seen = HashSet::new();
    for d in &mut out {
        if configured_builtin_ids.contains(&d.id) {
            d.configured = true;
        }
        seen.insert(d.id.clone());
    }
    for cfg in custom_providers {
        let desc = descriptor_from_custom_config(cfg);
        if seen.insert(desc.id.clone()) {
            out.push(desc);
        }
    }
    out
}

/// Convert a declarative `CustomProviderConfig` into a runtime `ProviderDescriptor`.
pub fn descriptor_from_custom_config(cfg: &CustomProviderConfig) -> ProviderDescriptor {
    let src = AlertSource::from_str_lossy(&cfg.id);
    let id = src.as_str().to_string();
    let display_name = if cfg.display_name.trim().is_empty() {
        src.default_display_label()
    } else {
        cfg.display_name.trim().to_string()
    };
    let short_badge = if cfg.short_badge.trim().is_empty() {
        id.chars()
            .filter(char::is_ascii_alphanumeric)
            .take(8)
            .collect::<String>()
            .to_ascii_uppercase()
    } else {
        cfg.short_badge.trim().to_ascii_uppercase()
    };
    let category = if cfg.category.trim().is_empty() {
        "custom".to_string()
    } else {
        cfg.category.trim().to_ascii_lowercase()
    };
    let ui_card_type = if !cfg.ui_card_type.trim().is_empty() {
        cfg.ui_card_type.trim().to_ascii_lowercase()
    } else {
        match category.as_str() {
            "email_security" => "email_security".into(),
            "edr" => "endpoint_process".into(),
            "siem" => "siem_notable".into(),
            "threat_intel" => "threat_intel".into(),
            _ => "generic".into(),
        }
    };
    let has_poll = !cfg.poll_url.trim().is_empty();
    ProviderDescriptor {
        id,
        display_name,
        short_badge,
        category,
        ui_card_type,
        accent_color: if cfg.accent_color.trim().is_empty() {
            "amber".into()
        } else {
            cfg.accent_color.trim().to_ascii_lowercase()
        },
        builtin: false,
        configured: has_poll,
        supports_polling: has_poll,
        supports_writeback: false,
        statuses: opts(&[
            ("new", "New"),
            ("in_progress", "Investigating"),
            ("closed", "Closed"),
        ]),
        dispositions: std_disps(),
        actions: vec![
            act(
                "close_true_positive",
                "Close as True Positive",
                "closeout",
                "safe",
                "closed",
                "true_positive",
                "",
            ),
            act(
                "close_false_positive",
                "Close as False Positive",
                "closeout",
                "safe",
                "closed",
                "false_positive",
                "",
            ),
        ],
    }
}

/// Deterministic SHA-256 alert fingerprint scoped to source + tenant_id + canonical key parts.
pub fn compute_alert_fingerprint(
    source: &AlertSource,
    tenant_id: &str,
    key_parts: &[&str],
) -> String {
    let t = tenant_id.trim().to_ascii_lowercase();
    let norm_tenant = if t.is_empty() { "global" } else { t.as_str() };
    let mut hasher = Sha256::new();
    hasher.update(source.as_str().as_bytes());
    hasher.update(b"|");
    hasher.update(norm_tenant.as_bytes());
    for part in key_parts {
        hasher.update(b"|");
        let norm: String = part
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        hasher.update(norm.as_bytes());
    }
    let digest = hex::encode(hasher.finalize());
    format!("{}:{}:{}", source.as_str(), norm_tenant, &digest[..16])
}

fn normalize_auth_token(raw: &str) -> String {
    let tok: String = raw
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect::<String>()
        .to_ascii_lowercase();
    match tok.as_str() {
        "pass" | "passed" | "ok" => "pass".into(),
        "fail" | "failed" | "hardfail" => "fail".into(),
        "softfail" | "neutral" | "temperror" | "permerror" | "bestguesspass" => tok,
        "none" | "missing" => "none".into(),
        "" => String::new(),
        other => other.into(),
    }
}

fn extract_auth_mech(val: &str, mech: &str) -> Option<String> {
    let idx = val.to_ascii_lowercase().find(&format!("{mech}="))?;
    let norm = normalize_auth_token(&val[idx + mech.len() + 1..]);
    (!norm.is_empty()).then_some(norm)
}

/// Parse SPF, DKIM, and DMARC verdicts from raw email headers.
pub fn parse_email_auth_headers(headers: &[(String, String)]) -> EmailAuthResults {
    let (mut res, mut has_dkim_sig) = (EmailAuthResults::default(), false);
    for (name, value) in headers {
        let key = name.trim().to_ascii_lowercase();
        let val = value.trim();
        if matches!(
            key.as_str(),
            "authentication-results" | "arc-authentication-results" | "x-authentication-results"
        ) {
            if res.spf.is_empty() {
                if let Some(v) = extract_auth_mech(val, "spf") {
                    res.spf = v;
                }
            }
            if res.dkim.is_empty() {
                if let Some(v) = extract_auth_mech(val, "dkim") {
                    res.dkim = v;
                }
            }
            if res.dmarc.is_empty() {
                if let Some(v) = extract_auth_mech(val, "dmarc") {
                    res.dmarc = v;
                }
            }
        } else if (key == "received-spf" || key == "x-spf") && res.spf.is_empty() {
            res.spf = normalize_auth_token(val);
        } else if key == "x-dkim" && res.dkim.is_empty() {
            res.dkim = normalize_auth_token(val);
        } else if key == "x-dmarc" && res.dmarc.is_empty() {
            res.dmarc = normalize_auth_token(val);
        } else if key == "dkim-signature" && !val.is_empty() {
            has_dkim_sig = true;
        }
    }
    if res.spf.is_empty() {
        res.spf = "none".into();
    }
    if res.dkim.is_empty() {
        res.dkim = if has_dkim_sig { "unknown" } else { "none" }.into();
    }
    if res.dmarc.is_empty() {
        res.dmarc = "none".into();
    }
    res
}
