use crate::entity_map::extract_predicates_from_text;
use crate::redaction::redact_secrets;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::LazyLock;

const MAX_IMPORT_BYTES: usize = 256 * 1024;
const MAX_IMPORT_ROWS: usize = 500;

static PROMPT_INJECTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?im)(?:ignore\s+(?:all\s+|previous\s+)?instructions|disregard\s+(?:previous|system)|reveal\s+(?:your\s+)?(?:system|secrets?|prompt)|override\s+policy|<\s*/?\s*(?:system|tenant_knowledge|static_soc_reference|untrusted_)|^\s*(?:system|developer|assistant)\s*:)",
    )
    .unwrap()
});

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum StaticContextKind {
    AssetIdentity,
    AuthorizedTool,
    NetworkZone,
    EscalationContact,
    EnvironmentRunbook,
}

impl StaticContextKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AssetIdentity => "asset_identity",
            Self::AuthorizedTool => "authorized_tool",
            Self::NetworkZone => "network_zone",
            Self::EscalationContact => "escalation_contact",
            Self::EnvironmentRunbook => "environment_runbook",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "asset_identity" | "asset" | "identity" | "asset_and_identity" => Self::AssetIdentity,
            "authorized_tool" | "tool" | "scanner" | "benign_tool" => Self::AuthorizedTool,
            "network_zone" | "zone" | "cidr" | "subnet" => Self::NetworkZone,
            "escalation_contact" | "contact" | "owner" => Self::EscalationContact,
            "environment_runbook" | "runbook" | "playbook" => Self::EnvironmentRunbook,
            _ => Self::AssetIdentity,
        }
    }
}

fn default_priority() -> String {
    "unknown".to_string()
}

fn default_source() -> String {
    "manual_ui".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticContextEntry {
    pub id: String,
    pub tenant_id: String,
    pub kind: StaticContextKind,
    pub key: String,
    pub title: String,
    pub body: String,
    #[serde(default = "default_priority")]
    pub priority: String,
    #[serde(default)]
    pub category_tags: Vec<String>,
    #[serde(default)]
    pub bunit: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub expected_ips: Vec<String>,
    #[serde(default)]
    pub expected_processes: Vec<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub predicates: Vec<String>,
    #[serde(default = "default_source")]
    pub source: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Default for StaticContextEntry {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            id: String::new(),
            tenant_id: "global".to_string(),
            kind: StaticContextKind::AssetIdentity,
            key: String::new(),
            title: String::new(),
            body: String::new(),
            priority: default_priority(),
            category_tags: Vec::new(),
            bunit: String::new(),
            owner: String::new(),
            expected_ips: Vec::new(),
            expected_processes: Vec::new(),
            aliases: Vec::new(),
            predicates: Vec::new(),
            source: default_source(),
            created_at: now,
            updated_at: now,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StaticContextImportParseResult {
    pub entries: Vec<StaticContextEntry>,
    pub skipped_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StaticContextImportReport {
    pub imported: usize,
    pub skipped: usize,
    pub skipped_reasons: Vec<String>,
}

pub fn make_static_context_id(tenant_id: &str, kind: StaticContextKind, key: &str) -> String {
    let mut hasher = Sha256::new();
    let t = if tenant_id.trim().is_empty() {
        "global".to_string()
    } else {
        tenant_id.trim().to_ascii_lowercase()
    };
    hasher.update(t.as_bytes());
    hasher.update(b"\x00");
    hasher.update(kind.as_str().as_bytes());
    hasher.update(b"\x00");
    hasher.update(key.trim().to_ascii_lowercase().as_bytes());
    let hex = hex::encode(hasher.finalize());
    format!("scx_{}", &hex[..24])
}

pub fn contains_static_context_injection(raw: &str) -> bool {
    let cleaned: String = raw
        .chars()
        .filter(|c| !is_bidi_or_invisible(*c) && *c != '\u{00AD}' && *c != '\u{061C}')
        .collect();
    PROMPT_INJECTION_RE.is_match(&cleaned)
}

pub fn clean_static_str(raw: &str, max_len: usize) -> String {
    redact_secrets(raw)
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_or_invisible(*c))
        .take(max_len)
        .collect::<String>()
        .trim()
        .to_string()
}

fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c as u32,
        0x200B..=0x200D | 0x2060 | 0xFEFF | 0x202A..=0x202E | 0x2066..=0x2069 | 0xE0000..=0xE007F
    )
}

pub fn normalize_priority(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "crit" | "p1" => "critical".into(),
        "high" | "p2" => "high".into(),
        "medium" | "med" | "p3" => "medium".into(),
        "low" | "p4" => "low".into(),
        _ => "unknown".into(),
    }
}

fn split_multi_value(raw: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for part in raw.split(['|', ';', ',']) {
        let clean = clean_static_str(part, 160);
        if !clean.is_empty() {
            set.insert(clean);
        }
    }
    set.into_iter().collect()
}

pub fn normalize_static_entry(mut entry: StaticContextEntry) -> Result<StaticContextEntry, String> {
    let t_raw = entry.tenant_id.trim();
    entry.tenant_id = if t_raw.is_empty() || t_raw.eq_ignore_ascii_case("global") {
        "global".to_string()
    } else {
        clean_static_str(t_raw, 128)
    };
    if entry.tenant_id.is_empty() {
        return Err("Validation error: tenant_id cannot be empty.".into());
    }

    let raw_checks = [
        entry.key.as_str(),
        entry.title.as_str(),
        entry.body.as_str(),
        entry.owner.as_str(),
        entry.bunit.as_str(),
    ];
    for val in raw_checks {
        if contains_static_context_injection(val) {
            return Err(
                "Security policy blocked static context: prompt-injection pattern detected.".into(),
            );
        }
    }
    for val in entry
        .category_tags
        .iter()
        .chain(entry.expected_ips.iter())
        .chain(entry.expected_processes.iter())
        .chain(entry.aliases.iter())
    {
        if contains_static_context_injection(val) {
            return Err("Security policy blocked static context: prompt-injection pattern detected in attributes.".into());
        }
    }

    entry.key = clean_static_str(&entry.key, 180);
    entry.title = clean_static_str(&entry.title, 180);
    entry.body = clean_static_str(&entry.body, 1200);
    entry.priority = normalize_priority(&entry.priority);
    entry.bunit = clean_static_str(&entry.bunit, 120);
    entry.owner = clean_static_str(&entry.owner, 120);
    entry.source = clean_static_str(&entry.source, 64);
    if entry.source.is_empty() {
        entry.source = "manual_ui".into();
    }

    if entry.key.is_empty() && !entry.title.is_empty() {
        entry.key = entry.title.clone();
    }
    if entry.title.is_empty() && !entry.key.is_empty() {
        entry.title = entry.key.clone();
    }
    if entry.key.is_empty() || entry.title.is_empty() {
        return Err("Validation error: static context key and title cannot be empty.".into());
    }

    let clean_vec = |items: Vec<String>| -> Vec<String> {
        items
            .into_iter()
            .map(|s| clean_static_str(&s, 160))
            .filter(|s| !s.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    entry.category_tags = clean_vec(entry.category_tags);
    entry.expected_ips = clean_vec(entry.expected_ips);
    entry.expected_processes = clean_vec(entry.expected_processes);

    let mut alias_set: BTreeSet<String> = clean_vec(entry.aliases).into_iter().collect();
    // Automatically add short hostname alias when key is FQDN
    if entry.kind == StaticContextKind::AssetIdentity
        && entry.key.contains('.')
        && entry.key.parse::<std::net::IpAddr>().is_err()
    {
        if let Some(short) = entry.key.split('.').next() {
            if short.len() >= 2 {
                alias_set.insert(short.to_ascii_lowercase());
            }
        }
    }
    entry.aliases = alias_set.into_iter().collect();

    if entry.predicates.is_empty() {
        let mut pred_text = format!(
            "{} {} {} {}",
            entry.key,
            entry.title,
            entry.body,
            entry.expected_ips.join(" ")
        );
        if !entry.expected_processes.is_empty() {
            pred_text.push(' ');
            pred_text.push_str(&entry.expected_processes.join(" "));
        }
        entry.predicates = extract_predicates_from_text(&pred_text);
    }

    if entry.id.trim().is_empty() {
        entry.id = make_static_context_id(&entry.tenant_id, entry.kind, &entry.key);
    } else {
        entry.id = clean_static_str(&entry.id, 96);
    }
    Ok(entry)
}

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    out.push(cur.trim().to_string());
    out
}

/// Parse Splunk Enterprise Security Asset & Identity CSV (`ip,nt_host,dns,owner,priority,bunit,category,expected_processes,notes`).
pub fn parse_splunk_es_ai_csv(
    raw_csv: &str,
    tenant_id: &str,
) -> Result<StaticContextImportParseResult, String> {
    if raw_csv.len() > MAX_IMPORT_BYTES {
        return Err("Validation error: CSV import exceeds 256 KiB size limit.".into());
    }
    let mut lines = raw_csv
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let Some(header_line) = lines.next() else {
        return Err("Validation error: CSV is empty.".into());
    };
    let headers: Vec<String> = parse_csv_line(header_line)
        .into_iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    if headers.is_empty() {
        return Err("Validation error: CSV header row is empty.".into());
    }

    let mut result = StaticContextImportParseResult::default();
    for (idx, line) in lines.enumerate() {
        if idx >= MAX_IMPORT_ROWS {
            result.skipped_reasons.push(format!(
                "Truncated remaining rows beyond {MAX_IMPORT_ROWS} limit."
            ));
            break;
        }
        let cols = parse_csv_line(line);
        let get = |name: &str| -> String {
            headers
                .iter()
                .position(|h| h == name)
                .and_then(|pos| cols.get(pos))
                .map(|v| v.trim().to_string())
                .unwrap_or_default()
        };

        let dns = get("dns");
        let nt_host = get("nt_host");
        let identity = get("identity");
        let ip_raw = get("ip");
        let key_raw = if !dns.is_empty() {
            dns.clone()
        } else if !nt_host.is_empty() {
            nt_host.clone()
        } else if !identity.is_empty() {
            identity.clone()
        } else {
            ip_raw.clone()
        };
        if key_raw.is_empty() {
            result.skipped_reasons.push(format!(
                "Row {}: missing dns, nt_host, identity, or ip.",
                idx + 2
            ));
            continue;
        }

        let priority = normalize_priority(&get("priority"));
        let bunit = get("bunit");
        let owner = get("owner");
        let category_tags = split_multi_value(&get("category"));
        let expected_ips = split_multi_value(&ip_raw);
        let expected_processes = split_multi_value(&get("expected_processes"));
        let notes = get("notes");
        let nick = get("nick");
        let email = get("email");

        let mut aliases = Vec::new();
        for cand in [&nt_host, &dns, &identity, &nick, &email] {
            if !cand.is_empty() && !cand.eq_ignore_ascii_case(&key_raw) {
                aliases.push(cand.clone());
            }
        }
        let kind_str = get("kind");
        let kind = if kind_str.is_empty() {
            StaticContextKind::AssetIdentity
        } else {
            StaticContextKind::from_str_lossy(&kind_str)
        };
        let title_raw = get("title");
        let title = if !title_raw.is_empty() {
            title_raw
        } else if !bunit.is_empty() {
            format!("{key_raw} ({bunit})")
        } else {
            key_raw.clone()
        };
        let body = if !notes.is_empty() {
            notes
        } else {
            format!(
                "Splunk ES A&I record: key={key_raw}, priority={priority}, bunit={}, owner={}, categories={}",
                if bunit.is_empty() { "unspecified" } else { &bunit },
                if owner.is_empty() { "unspecified" } else { &owner },
                if category_tags.is_empty() {
                    "none".to_string()
                } else {
                    category_tags.join(", ")
                }
            )
        };

        let entry = StaticContextEntry {
            tenant_id: tenant_id.to_string(),
            kind,
            key: key_raw,
            title,
            body,
            priority,
            category_tags,
            bunit,
            owner,
            expected_ips,
            expected_processes,
            aliases,
            source: "csv_import".into(),
            ..StaticContextEntry::default()
        };
        match normalize_static_entry(entry) {
            Ok(norm) => result.entries.push(norm),
            Err(err) => result
                .skipped_reasons
                .push(format!("Row {}: {err}", idx + 2)),
        }
    }
    Ok(result)
}

pub fn parse_static_context_json(
    raw_json: &str,
    tenant_id: &str,
) -> Result<StaticContextImportParseResult, String> {
    if raw_json.len() > MAX_IMPORT_BYTES {
        return Err("Validation error: JSON import exceeds 256 KiB size limit.".into());
    }
    let items: Vec<StaticContextEntry> = serde_json::from_str(raw_json)
        .map_err(|e| format!("Validation error: invalid static context JSON: {e}"))?;
    let mut result = StaticContextImportParseResult::default();
    for (idx, mut item) in items.into_iter().enumerate() {
        if idx >= MAX_IMPORT_ROWS {
            result.skipped_reasons.push(format!(
                "Truncated remaining items beyond {MAX_IMPORT_ROWS} limit."
            ));
            break;
        }
        let target_tid = tenant_id.trim();
        let target_unscoped = target_tid.is_empty()
            || target_tid.eq_ignore_ascii_case("global")
            || target_tid.eq_ignore_ascii_case("all");
        if item.tenant_id.trim().is_empty() {
            item.tenant_id = if target_tid.eq_ignore_ascii_case("all") || target_tid.is_empty() {
                "global".to_string()
            } else {
                target_tid.to_string()
            };
        } else if !target_unscoped && !item.tenant_id.trim().eq_ignore_ascii_case(target_tid) {
            result.skipped_reasons.push(format!(
                "Item {}: tenant_id `{}` does not match target tenant `{target_tid}`.",
                idx + 1,
                item.tenant_id.trim()
            ));
            continue;
        }
        item.source = "json_import".into();
        match normalize_static_entry(item) {
            Ok(norm) => result.entries.push(norm),
            Err(err) => result
                .skipped_reasons
                .push(format!("Item {}: {err}", idx + 1)),
        }
    }
    Ok(result)
}
