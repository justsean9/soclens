//! Shared DTOs, redacted auditing, outbound field sanitization, and identity/config
//! helpers for Salesforce Service Cloud Tauri IPC commands.

use crate::commands::connectors::connector_not_disabled;
use crate::commands::rbac::redacted_audit_log;
use crate::commands::settings_store_guard::canonicalize_profile_map;
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use soclens_connectors::salesforce::{
    resolve_salesforce_instances, validate_salesforce_api_version, validate_salesforce_config_text,
    validate_salesforce_url, SalesforceAuthMode, SalesforceConfig, SalesforceUpdateCaseRequest,
    SalesforceUser, DEFAULT_INSTANCE_ID, MAX_SF_CLIENT_ID_LEN, MAX_SF_NAME_LEN,
    MAX_SF_USERNAME_LEN,
};
use soclens_core::redaction::redact_secrets;
use soclens_core::ConnectorSettings;
use soclens_storage::admin_settings_repo::AdminControlledSettingRow;
use soclens_storage::audit_repo;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SalesforceInstanceSummary {
    pub id: String,
    pub name: String,
    pub api_url: String,
    pub login_url: String,
    pub web_base_url: String,
    pub api_version: String,
    pub auth_mode: String,
    pub client_id: String,
    pub username: String,
    pub enabled: bool,
    pub has_client_secret: bool,
    pub has_password: bool,
    pub has_refresh_token: bool,
    pub has_access_token: bool,
    pub secret_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SalesforceInstanceInput {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub api_url: String,
    #[serde(default)]
    pub login_url: String,
    #[serde(default)]
    pub web_base_url: String,
    #[serde(default)]
    pub api_version: String,
    #[serde(default)]
    pub auth_mode: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub username: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SalesforceInstanceSecretInput {
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub security_token: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub clear_client_secret: bool,
    #[serde(default)]
    pub clear_password: bool,
    #[serde(default)]
    pub clear_security_token: bool,
    #[serde(default)]
    pub clear_refresh_token: bool,
    #[serde(default)]
    pub clear_access_token: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SalesforceInstanceTestResult {
    pub instance_id: String,
    pub name: String,
    pub api_url: String,
    pub ok: bool,
    pub detail: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SalesforceConnectionTestReport {
    pub ok: bool,
    pub results: Vec<SalesforceInstanceTestResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SalesforceAssignCaseResult {
    pub case_id: String,
    pub owner_id: String,
    pub resolved_via_identity: bool,
}

fn default_true() -> bool {
    true
}

pub(crate) fn resolve_target_salesforce_config(
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    instance_id: Option<&str>,
) -> Result<SalesforceConfig, String> {
    if !connector_not_disabled(settings, "salesforce_enabled") {
        return Err("Salesforce connector is disabled in settings.".into());
    }
    let instances = resolve_salesforce_instances(settings, secrets);
    if let Some(wanted) = instance_id.map(str::trim).filter(|s| !s.is_empty()) {
        return instances
            .into_iter()
            .find(|c| c.instance_id.eq_ignore_ascii_case(wanted))
            .ok_or_else(|| {
                format!(
                    "Salesforce instance '{}' is not configured or disabled.",
                    redact_secrets(wanted)
                )
            });
    }
    instances
        .into_iter()
        .next()
        .ok_or_else(|| "No enabled Salesforce instance is configured.".into())
}

pub(crate) async fn resolve_config_or_audit(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    settings: &ConnectorSettings,
    secrets: &HashMap<String, String>,
    instance_id: Option<&str>,
) -> Result<SalesforceConfig, String> {
    match resolve_target_salesforce_config(settings, secrets, instance_id) {
        Ok(cfg) => Ok(cfg),
        Err(msg) => {
            let status = if !connector_not_disabled(settings, "salesforce_enabled") {
                "denied"
            } else {
                "error"
            };
            emit_sf_audit(state, actor, action, target, status, &msg).await;
            Err(msg)
        }
    }
}

fn redact_sf_json_value(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::String(s) => serde_json::Value::String(redact_secrets(s.trim())),
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(redact_sf_json_value).collect())
        }
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), redact_sf_json_value(v));
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

pub(crate) fn redact_extra_fields(
    extra: &BTreeMap<String, serde_json::Value>,
) -> BTreeMap<String, serde_json::Value> {
    extra
        .iter()
        .map(|(k, v)| (k.clone(), redact_sf_json_value(v)))
        .collect()
}

fn normalize_fp_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_nl = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        ) || (ch.is_control() && !ch.is_whitespace())
        {
            continue;
        }
        if matches!(ch, '\r' | '\u{0085}' | '\u{2028}' | '\u{2029}') {
            if !prev_nl {
                out.push('\n');
                prev_nl = true;
            }
            continue;
        }
        prev_nl = ch == '\n';
        out.push(ch);
    }
    out.replace("un-authorized", "unauthorized")
        .replace("un-benign", "unbenign")
        .replace("un-resolved", "unresolved")
        .replace("un-closed", "unclosed")
        .replace("non-closed", "non closed")
}

fn tokenize_lower_alnum(raw: Option<&str>) -> Vec<String> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    normalize_fp_text(text)
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

fn is_closed_case_status(raw: Option<&str>) -> bool {
    let tokens = tokenize_lower_alnum(raw);
    if tokens.iter().any(|tok| {
        matches!(
            tok.as_str(),
            "open"
                | "opened"
                | "reopen"
                | "reopened"
                | "unresolved"
                | "unclosed"
                | "not"
                | "non"
                | "un"
                | "pending"
                | "working"
                | "new"
                | "active"
                | "escalated"
                | "hold"
        )
    }) {
        return false;
    }
    tokens
        .iter()
        .any(|tok| matches!(tok.as_str(), "closed" | "resolved"))
}

fn contains_tp_conflict(raw: Option<&str>) -> bool {
    let tokens = tokenize_lower_alnum(raw);
    for (idx, tok) in tokens.iter().enumerate() {
        if matches!(
            tok.as_str(),
            "unauthorized"
                | "unbenign"
                | "malicious"
                | "malware"
                | "ransomware"
                | "phishing"
                | "exploit"
                | "exfiltration"
                | "infected"
                | "backdoor"
                | "trojan"
                | "attack"
                | "breach"
                | "compromise"
                | "compromised"
                | "intrusion"
                | "escalate"
                | "escalated"
                | "escalation"
                | "remediate"
                | "remediation"
                | "incident"
        ) {
            return true;
        }
        let next = tokens.get(idx + 1).map(String::as_str);
        if (tok == "true" && next == Some("positive"))
            || (tok == "confirmed" && next == Some("attack"))
            || (matches!(tok.as_str(), "active" | "ongoing" | "confirmed")
                && next == Some("threat"))
        {
            return true;
        }
    }
    false
}

fn clause_is_negated(tokens: &[String]) -> bool {
    for (idx, tok) in tokens.iter().enumerate() {
        let next = tokens.get(idx + 1).map(String::as_str);
        if matches!(
            tok.as_str(),
            "not"
                | "non"
                | "no"
                | "never"
                | "neither"
                | "without"
                | "nor"
                | "un"
                | "ruled"
                | "disproved"
                | "disproven"
                | "rejected"
                | "denied"
                | "refuted"
                | "unlikely"
                | "unable"
                | "impossible"
                | "isn"
                | "wasn"
                | "aren"
                | "weren"
                | "don"
                | "didn"
                | "doesn"
                | "haven"
                | "hasn"
                | "hadn"
                | "won"
                | "wouldn"
                | "couldn"
                | "shouldn"
                | "mustn"
                | "mightn"
                | "needn"
                | "shant"
                | "shan"
                | "ain"
                | "cannot"
                | "cant"
                | "isnt"
                | "wasnt"
                | "arent"
                | "werent"
                | "dont"
                | "didnt"
                | "doesnt"
                | "havent"
                | "hasnt"
                | "hadnt"
                | "wont"
                | "wouldnt"
                | "couldnt"
                | "shouldnt"
                | "mustnt"
                | "mightnt"
                | "neednt"
                | "aint"
        ) {
            return true;
        }
        if tok == "false" && next != Some("positive") {
            return true;
        }
        if (tok == "can" && next == Some("t"))
            || (matches!(tok.as_str(), "rule" | "ruled") && next == Some("out"))
        {
            return true;
        }
    }
    false
}

fn has_fp_phrase_in_tokens(tokens: &[String]) -> bool {
    tokens.iter().enumerate().any(|(idx, tok)| {
        matches!(tok.as_str(), "benign" | "authorized")
            || (tok == "false" && tokens.get(idx + 1).map(String::as_str) == Some("positive"))
    })
}

fn clause_starts_or_contradicts_after_question(tokens: &[String]) -> bool {
    tokens.iter().enumerate().any(|(idx, tok)| {
        matches!(
            tok.as_str(),
            "no" | "nope"
                | "negative"
                | "not"
                | "never"
                | "wrong"
                | "incorrect"
                | "rejected"
                | "denied"
                | "disproved"
                | "disproven"
                | "refuted"
                | "ruled"
        ) || (tok == "false" && tokens.get(idx + 1).map(String::as_str) != Some("positive"))
    })
}

fn split_fp_clauses(norm: &str) -> Vec<(bool, Vec<String>)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for (idx, ch) in norm.char_indices() {
        if matches!(ch, '.' | ';' | '!' | '?' | '\n') {
            let segment = &norm[start..idx];
            let tokens: Vec<String> = segment
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|t| !t.is_empty())
                .map(str::to_string)
                .collect();
            if !tokens.is_empty() {
                out.push((ch == '?', tokens));
            }
            start = idx + ch.len_utf8();
        }
    }
    if start < norm.len() {
        let tokens: Vec<String> = norm[start..]
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect();
        if !tokens.is_empty() {
            out.push((false, tokens));
        }
    }
    out
}

fn contains_fp_denial(raw: Option<&str>) -> bool {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let norm = normalize_fp_text(text);
    let clauses = split_fp_clauses(&norm);
    for (idx, (_is_question, tokens)) in clauses.iter().enumerate() {
        if !has_fp_phrase_in_tokens(tokens) {
            continue;
        }
        if clause_is_negated(tokens) {
            return true;
        }
        if clauses
            .get(idx + 1)
            .is_some_and(|(_, next)| clause_starts_or_contradicts_after_question(next))
        {
            return true;
        }
    }
    false
}

fn contains_non_negated_fp_phrase(raw: Option<&str>) -> bool {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let norm = normalize_fp_text(text);
    let clauses = split_fp_clauses(&norm);
    for (idx, (is_question, tokens)) in clauses.iter().enumerate() {
        if *is_question || !has_fp_phrase_in_tokens(tokens) || clause_is_negated(tokens) {
            continue;
        }
        if clauses
            .get(idx + 1)
            .is_some_and(|(_, next)| clause_starts_or_contradicts_after_question(next))
        {
            continue;
        }
        return true;
    }
    false
}

pub(crate) fn is_fp_case_closure(req: &SalesforceUpdateCaseRequest) -> bool {
    if !is_closed_case_status(req.status.as_deref()) {
        return false;
    }
    let all_fields = [
        req.status.as_deref(),
        req.reason.as_deref(),
        req.resolution_summary.as_deref(),
        req.subject.as_deref(),
        req.description.as_deref(),
        req.case_type.as_deref(),
    ];
    if all_fields
        .into_iter()
        .any(|f| contains_tp_conflict(f) || contains_fp_denial(f))
    {
        return false;
    }
    let fp_fields = [
        req.status.as_deref(),
        req.reason.as_deref(),
        req.resolution_summary.as_deref(),
    ];
    fp_fields.into_iter().any(contains_non_negated_fp_phrase)
}

pub(crate) fn is_fp_closure_confirmed(
    req: &SalesforceUpdateCaseRequest,
    fetched_case: &soclens_connectors::salesforce::SalesforceCase,
    comments: &[soclens_connectors::salesforce::SalesforceCaseComment],
) -> bool {
    if !is_fp_case_closure(req) {
        return false;
    }
    if !(fetched_case.is_closed || is_closed_case_status(Some(&fetched_case.status))) {
        return false;
    }
    let case_fields = [
        Some(fetched_case.subject.as_str()),
        Some(fetched_case.description.as_str()),
        Some(fetched_case.reason.as_str()),
        Some(fetched_case.status.as_str()),
        Some(fetched_case.case_type.as_str()),
    ];
    if case_fields
        .into_iter()
        .any(|f| contains_tp_conflict(f) || contains_fp_denial(f))
    {
        return false;
    }
    !comments.iter().any(|c| {
        let body = Some(c.comment_body.as_str());
        contains_tp_conflict(body) || contains_fp_denial(body)
    })
}

pub(crate) async fn emit_sf_audit(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    status: &str,
    detail: &str,
) {
    let _ = audit_repo::append_audit_log(
        &state.storage.pool,
        &redacted_audit_log(actor, action, target, status, detail),
    )
    .await;
}

pub(crate) fn resolve_active_analyst_sf_user<'a>(
    users: &'a [SalesforceUser],
    analyst_id: &str,
    display_name: &str,
) -> Result<&'a SalesforceUser, String> {
    let active_users: Vec<&SalesforceUser> = users.iter().filter(|u| u.is_active).collect();
    let needle = analyst_id.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Err("Active analyst identity is empty; cannot map to a Salesforce User.".into());
    }
    let tier1: Vec<&SalesforceUser> = active_users
        .iter()
        .copied()
        .filter(|u| {
            u.email.eq_ignore_ascii_case(&needle) || u.username.eq_ignore_ascii_case(&needle)
        })
        .collect();
    if tier1.len() == 1 {
        return Ok(tier1[0]);
    }
    if tier1.len() > 1 {
        return Err(format!(
            "Ambiguous Salesforce User mapping for analyst '{}': {} active users matched email/username.",
            redact_secrets(analyst_id),
            tier1.len()
        ));
    }

    let disp = display_name.trim();
    let tier2: Vec<&SalesforceUser> = active_users
        .iter()
        .copied()
        .filter(|u| {
            u.username
                .split('@')
                .next()
                .is_some_and(|local| !local.is_empty() && local.eq_ignore_ascii_case(&needle))
                || (!disp.is_empty() && u.name.eq_ignore_ascii_case(disp))
        })
        .collect();
    if tier2.len() == 1 {
        return Ok(tier2[0]);
    }
    if tier2.len() > 1 {
        return Err(format!(
            "Ambiguous Salesforce User mapping for analyst '{}': {} active users matched.",
            redact_secrets(analyst_id),
            tier2.len()
        ));
    }
    Err(format!(
        "Could not map active analyst '{}' to an active hydrated Salesforce User.",
        redact_secrets(analyst_id)
    ))
}

/// Extract Salesforce instance IDs that have an analyst-locked secret row in `db_rows`.
pub(crate) fn locked_salesforce_instance_ids(
    db_rows: &[AdminControlledSettingRow],
) -> HashSet<String> {
    let mut out = HashSet::new();
    for row in db_rows.iter().filter(|r| r.locked_for_analysts) {
        if let Some((id, _)) =
            soclens_connectors::salesforce::parse_salesforce_instance_secret_key(&row.key)
        {
            out.insert(id);
        }
    }
    out
}

/// Returns `true` when changing `baseline` to `incoming` modifies or deletes any Salesforce
/// instance whose credentials are administrator-locked, or submits a non-`"********"` guess
/// against any `is_sensitive` field (`sensitive_keys`) without exposing a value-match oracle.
pub(crate) fn salesforce_mutates_locked_instances(
    baseline: &HashMap<String, String>,
    incoming: &HashMap<String, String>,
    locked_ids: &HashSet<String>,
    sensitive_keys: &HashSet<String>,
) -> bool {
    if locked_ids.is_empty() {
        return false;
    }
    let base = canonicalize_profile_map(baseline);
    let inc = canonicalize_profile_map(incoming);
    let b_en = base
        .get("salesforce_enabled")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("true");
    let i_en_raw = inc.get("salesforce_enabled").map(|s| s.trim());
    let i_en = i_en_raw.filter(|s| !s.is_empty()).unwrap_or("true");
    if i_en_raw != Some("********")
        && (sensitive_keys.contains("salesforce_enabled")
            || (b_en.eq_ignore_ascii_case("true") || b_en == "1")
                != (i_en.eq_ignore_ascii_case("true") || i_en == "1"))
    {
        return true;
    }
    if locked_ids.contains("primary") {
        for k in [
            "salesforce_name",
            "salesforce_api_url",
            "salesforce_login_url",
            "salesforce_web_base_url",
            "salesforce_auth_mode",
            "salesforce_client_id",
            "salesforce_username",
        ] {
            let b = base.get(k).map(|s| s.trim()).unwrap_or("");
            let i_raw = inc.get(k).map(|s| s.trim());
            if i_raw != Some("********") && (sensitive_keys.contains(k) || b != i_raw.unwrap_or(""))
            {
                return true;
            }
        }
        let b_ver = base
            .get("salesforce_api_version")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("v60.0");
        let i_ver_raw = inc.get("salesforce_api_version").map(|s| s.trim());
        let i_ver = i_ver_raw.filter(|s| !s.is_empty()).unwrap_or("v60.0");
        if i_ver_raw != Some("********")
            && (sensitive_keys.contains("salesforce_api_version") || b_ver != i_ver)
        {
            return true;
        }
    }
    let named_locked: Vec<&String> = locked_ids.iter().filter(|id| *id != "primary").collect();
    if named_locked.is_empty() {
        return false;
    }
    let base_raw = base
        .get("salesforce_instances_json")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    let inc_raw = inc
        .get("salesforce_instances_json")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if inc_raw == "********" {
        return false;
    }
    if !inc_raw.is_empty() && sensitive_keys.contains("salesforce_instances_json") {
        return true;
    }
    if base_raw == inc_raw && base_raw.is_empty() {
        return false;
    }
    let Ok(base_list) =
        soclens_connectors::salesforce::validate_salesforce_instances_json(base_raw)
    else {
        return true;
    };
    let Ok(inc_list) = soclens_connectors::salesforce::validate_salesforce_instances_json(inc_raw)
    else {
        return true;
    };
    let any_named_field_sens = [
        "salesforce_instances_json",
        "salesforce_name",
        "salesforce_enabled",
        "salesforce_api_url",
        "salesforce_login_url",
        "salesforce_web_base_url",
        "salesforce_api_version",
        "salesforce_auth_mode",
        "salesforce_client_id",
        "salesforce_username",
    ]
    .iter()
    .any(|k| sensitive_keys.contains(*k));
    for id in named_locked {
        let b_inst = base_list.iter().find(|m| &m.id == id);
        let i_inst = inc_list.iter().find(|m| &m.id == id);
        if (b_inst.is_some() || i_inst.is_some()) && any_named_field_sens {
            return true;
        }
        let changed = match (b_inst, i_inst) {
            (Some(b), Some(i)) => {
                b.name != i.name
                    || b.api_url != i.api_url
                    || b.login_url != i.login_url
                    || b.web_base_url != i.web_base_url
                    || b.api_version != i.api_version
                    || b.auth_mode != i.auth_mode
                    || b.client_id != i.client_id
                    || b.username != i.username
                    || b.enabled != i.enabled
            }
            (None, None) => false,
            _ => true,
        };
        if changed {
            return true;
        }
    }
    false
}

pub(crate) fn replace_ascii_ci(haystack: &mut String, needle: &str) {
    let nt = needle.trim();
    if nt.len() < 4 {
        return;
    }
    if !nt.is_ascii() {
        *haystack = haystack.replace(nt, "********");
        return;
    }
    let hay_lc = haystack.to_ascii_lowercase();
    let needle_lc = nt.to_ascii_lowercase();
    if !hay_lc.contains(&needle_lc) {
        return;
    }
    let mut rebuilt = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    while let Some(rel) = hay_lc[cursor..].find(&needle_lc) {
        let start = cursor + rel;
        let end = start + needle_lc.len();
        if haystack.is_char_boundary(start) && haystack.is_char_boundary(end) {
            rebuilt.push_str(&haystack[cursor..start]);
            rebuilt.push_str("********");
            cursor = end;
        } else {
            break;
        }
    }
    rebuilt.push_str(&haystack[cursor..]);
    *haystack = rebuilt;
}

fn extract_host_from_url(ut: &str) -> &str {
    let Some((_, rest)) = ut.split_once("://") else {
        return "";
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let after_at = authority.rsplit('@').next().unwrap_or("");
    if after_at.starts_with('[') {
        after_at
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        after_at.split(':').next().unwrap_or("")
    }
}

pub(crate) struct SensitiveSfScrubber {
    pub(crate) mask_name: bool,
    pub(crate) mask_api_url: bool,
    pub(crate) mask_web_url: bool,
    pub(crate) mask_ver: bool,
    pub(crate) mask_client_id: bool,
    pub(crate) mask_username: bool,
    name: String,
    sensitive_urls: Vec<String>,
    api_version: String,
    client_id: String,
    username: String,
}

impl SensitiveSfScrubber {
    pub(crate) fn from_state(state: &AppState, cfg: &SalesforceConfig) -> Result<Self, String> {
        let db_rows = state
            .db_admin_rows
            .lock()
            .map_err(|_| "Admin policy state unavailable.".to_string())?
            .clone();
        let sens = crate::hydration::sensitive_keys_from_db_rows(&db_rows);
        let mask_all_inst = db_rows.iter().any(|r| {
            r.is_sensitive
                && r.key
                    .trim()
                    .eq_ignore_ascii_case("salesforce_instances_json")
        });
        let is_named = cfg.instance_id != DEFAULT_INSTANCE_ID;
        let mask_api_url = (is_named && mask_all_inst) || sens.contains("salesforce_api_url");
        let mask_login_url = (is_named && mask_all_inst)
            || sens.contains("salesforce_login_url")
            || (cfg.login_url.trim().is_empty() && mask_api_url);
        let mask_web_url = (is_named && mask_all_inst)
            || sens.contains("salesforce_web_base_url")
            || (cfg.web_base_url.trim().is_empty() && mask_api_url);
        let mut sensitive_urls = Vec::new();
        if mask_api_url && !cfg.api_url.trim().is_empty() {
            sensitive_urls.push(cfg.api_url.clone());
        }
        if mask_login_url {
            let eff_login = if cfg.login_url.trim().is_empty() {
                &cfg.api_url
            } else {
                &cfg.login_url
            };
            if !eff_login.trim().is_empty() {
                sensitive_urls.push(eff_login.clone());
            }
        }
        if mask_web_url {
            let eff_web = if cfg.web_base_url.trim().is_empty() {
                &cfg.api_url
            } else {
                &cfg.web_base_url
            };
            if !eff_web.trim().is_empty() {
                sensitive_urls.push(eff_web.clone());
            }
        }
        Ok(Self {
            mask_name: (is_named && mask_all_inst) || sens.contains("salesforce_name"),
            mask_api_url,
            mask_web_url,
            mask_ver: (is_named && mask_all_inst) || sens.contains("salesforce_api_version"),
            mask_client_id: (is_named && mask_all_inst) || sens.contains("salesforce_client_id"),
            mask_username: (is_named && mask_all_inst) || sens.contains("salesforce_username"),
            name: cfg.name.clone(),
            sensitive_urls,
            api_version: cfg.api_version.clone(),
            client_id: cfg.client_id.clone(),
            username: cfg.username.clone(),
        })
    }

    pub(crate) fn scrub(&self, raw: &str) -> String {
        let mut out = raw.to_string();
        for u in &self.sensitive_urls {
            let ut = u.trim();
            replace_ascii_ci(&mut out, ut);
            replace_ascii_ci(&mut out, extract_host_from_url(ut));
        }
        if self.mask_name {
            replace_ascii_ci(&mut out, &self.name);
        }
        if self.mask_ver {
            replace_ascii_ci(&mut out, &self.api_version);
        }
        if self.mask_client_id {
            replace_ascii_ci(&mut out, &self.client_id);
        }
        if self.mask_username {
            replace_ascii_ci(&mut out, &self.username);
        }
        redact_secrets(&out)
    }

    pub(crate) fn strip_web_url_if_sensitive(&self, web_url: &mut Option<String>) {
        if self.mask_web_url {
            *web_url = None;
            return;
        }
        if let Some(ref w) = *web_url {
            let w_lc = w.to_ascii_lowercase();
            let hits_sens = self.sensitive_urls.iter().any(|u| {
                let ut = u.trim().to_ascii_lowercase();
                let host = extract_host_from_url(&ut);
                (!ut.is_empty() && w_lc.contains(&ut)) || (host.len() >= 4 && w_lc.contains(host))
            });
            if hits_sens {
                *web_url = None;
            }
        }
    }
}

pub(crate) fn validate_auth_mode_str(raw: &str) -> Result<(), String> {
    let lc = raw.trim().to_ascii_lowercase();
    if matches!(
        lc.as_str(),
        "" | "oauth2_client_credentials"
            | "oauth2_refresh_token"
            | "oauth2_password"
            | "bearer_token"
    ) {
        Ok(())
    } else {
        Err(format!(
            "Validation error: unsupported Salesforce auth_mode '{}'.",
            redact_secrets(raw)
        ))
    }
}

pub(crate) fn resolve_masked_sf_field(
    raw: &str,
    field_key: &str,
    inst_sensitive: bool,
    sensitive_keys: &HashSet<String>,
    prev_val: Option<&str>,
    field_label: &str,
) -> Result<(String, bool), String> {
    let trimmed = raw.trim();
    if trimmed != "********" {
        return Ok((trimmed.to_string(), false));
    }
    if !(inst_sensitive || sensitive_keys.contains(field_key)) {
        return Err(format!(
            "Validation error: masked placeholder '********' cannot overwrite non-sensitive Salesforce field `{field_label}`."
        ));
    }
    let Some(prev) = prev_val.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(format!(
            "Validation error: masked placeholder '********' has no existing value for Salesforce field `{field_label}`."
        ));
    };
    Ok((prev.to_string(), true))
}

pub(crate) fn validate_primary_input(
    inst: &SalesforceInstanceInput,
) -> Result<SalesforceInstanceInput, String> {
    validate_auth_mode_str(&inst.auth_mode)?;
    let name = if inst.name.trim().is_empty() {
        String::new()
    } else {
        validate_salesforce_config_text(&inst.name, "instance name", MAX_SF_NAME_LEN)
            .map_err(|e| format!("Validation error: {e}"))?
    };
    let api_url = if inst.api_url.trim().is_empty() {
        String::new()
    } else {
        validate_salesforce_url(&inst.api_url, "API URL", false)
            .map_err(|e| format!("Validation error: {e}"))?
    };
    let login_url = if inst.login_url.trim().is_empty() {
        String::new()
    } else {
        validate_salesforce_url(&inst.login_url, "OAuth login URL", false)
            .map_err(|e| format!("Validation error: {e}"))?
    };
    let web_base_url = if inst.web_base_url.trim().is_empty() {
        String::new()
    } else {
        validate_salesforce_url(&inst.web_base_url, "Lightning web base URL", false)
            .map_err(|e| format!("Validation error: {e}"))?
    };
    let api_version = validate_salesforce_api_version(&inst.api_version)
        .map_err(|e| format!("Validation error: {e}"))?;
    let client_id =
        validate_salesforce_config_text(&inst.client_id, "client_id", MAX_SF_CLIENT_ID_LEN)
            .map_err(|e| format!("Validation error: {e}"))?;
    let username = validate_salesforce_config_text(&inst.username, "username", MAX_SF_USERNAME_LEN)
        .map_err(|e| format!("Validation error: {e}"))?;
    Ok(SalesforceInstanceInput {
        id: DEFAULT_INSTANCE_ID.to_string(),
        name,
        api_url,
        login_url,
        web_base_url,
        api_version,
        auth_mode: SalesforceAuthMode::from_str_lossy(&inst.auth_mode)
            .as_str()
            .to_string(),
        client_id,
        username,
        enabled: inst.enabled,
    })
}
