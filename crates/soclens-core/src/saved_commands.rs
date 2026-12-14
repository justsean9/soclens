//! Domain models, validation, redaction, and curated default seeds for
//! backend-persisted Saved Commands (personal and team-shared SOC templates).

use crate::redaction::redact_secrets;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const SAVED_COMMAND_CATEGORIES: &[&str] = &[
    "hunt",
    "triage",
    "detection",
    "osint",
    "reporting",
    "custom",
];

pub const SAVED_COMMAND_LOOKBACKS: &[&str] = &["-1h", "-4h", "-24h", "-7d", "-30d"];

pub const MAX_SAVED_COMMAND_ID_LEN: usize = 64;
pub const MAX_SAVED_COMMAND_TITLE_CHARS: usize = 80;
pub const MAX_SAVED_COMMAND_DESCRIPTION_CHARS: usize = 280;
pub const MAX_SAVED_COMMAND_TEMPLATE_CHARS: usize = 8_192;
pub const MAX_PERSONAL_SAVED_COMMANDS: i64 = 100;
pub const MAX_SHARED_SAVED_COMMANDS: i64 = 100;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SavedCommandScope {
    #[default]
    Personal,
    Shared,
}

impl SavedCommandScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Shared => "shared",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "personal" => Some(Self::Personal),
            "shared" => Some(Self::Shared),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedCommand {
    pub id: String,
    pub workspace_id: String,
    pub title: String,
    pub description: String,
    pub prompt_template: String,
    pub category: String,
    pub scope: SavedCommandScope,
    pub owner: String,
    pub default_persona_id: Option<String>,
    pub default_lookback: Option<String>,
    pub is_builtin: bool,
    pub use_count: i64,
    pub sort_order: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn default_saved_command_category() -> String {
    "hunt".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SaveSavedCommandInput {
    #[serde(default)]
    pub id: Option<String>,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub prompt_template: String,
    #[serde(default = "default_saved_command_category")]
    pub category: String,
    #[serde(default)]
    pub scope: SavedCommandScope,
    #[serde(default)]
    pub default_persona_id: Option<String>,
    #[serde(default)]
    pub default_lookback: Option<String>,
    #[serde(default)]
    pub sort_order: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSavedCommandInput {
    pub id: Option<String>,
    pub title: String,
    pub description: String,
    pub prompt_template: String,
    pub category: String,
    pub scope: SavedCommandScope,
    pub default_persona_id: Option<String>,
    pub default_lookback: Option<String>,
    pub sort_order: Option<i32>,
}

/// Returns `true` if `raw` contains invisible Unicode format/tag characters or
/// BiDi override/isolate controls that could conceal malicious prompt instructions.
pub fn contains_forbidden_saved_command_unicode(raw: &str, allow_multiline: bool) -> bool {
    raw.chars().any(|ch| {
        let invisible_or_bidi = matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        );
        if invisible_or_bidi {
            return true;
        }
        if ch.is_control() {
            if allow_multiline {
                !matches!(ch, '\n' | '\r' | '\t')
            } else {
                true
            }
        } else {
            false
        }
    })
}

pub fn validate_saved_command_identifier(raw: &str, field: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= MAX_SAVED_COMMAND_ID_LEN
        && !contains_forbidden_saved_command_unicode(trimmed, false)
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !valid {
        return Err(format!(
            "Validation error: `{field}` must be 1..={MAX_SAVED_COMMAND_ID_LEN} ASCII identifier characters."
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_text_field(
    raw: &str,
    field: &str,
    min: usize,
    max: usize,
    allow_multiline: bool,
) -> Result<String, String> {
    let trimmed = raw.trim();
    let len = trimmed.chars().count();
    if len < min || len > max {
        return Err(format!(
            "Validation error: {field} must be {min}..={max} characters."
        ));
    }
    if contains_forbidden_saved_command_unicode(trimmed, allow_multiline) {
        return Err(format!(
            "Validation error: {field} contains forbidden invisible or BiDi Unicode."
        ));
    }
    Ok(redact_secrets(trimmed))
}

pub fn validate_and_redact_saved_command_input(
    input: &SaveSavedCommandInput,
) -> Result<ValidatedSavedCommandInput, String> {
    let id = input
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| validate_saved_command_identifier(s, "id"))
        .transpose()?;
    let title = validate_text_field(
        &input.title,
        "title",
        1,
        MAX_SAVED_COMMAND_TITLE_CHARS,
        false,
    )?;
    let description = validate_text_field(
        &input.description,
        "description",
        0,
        MAX_SAVED_COMMAND_DESCRIPTION_CHARS,
        true,
    )?;
    let prompt_template = validate_text_field(
        &input.prompt_template,
        "prompt_template",
        1,
        MAX_SAVED_COMMAND_TEMPLATE_CHARS,
        true,
    )?;

    let raw_cat = input.category.trim();
    if contains_forbidden_saved_command_unicode(raw_cat, false) {
        return Err(
            "Validation error: category contains forbidden invisible or BiDi Unicode.".into(),
        );
    }
    let category = raw_cat.to_ascii_lowercase();
    if !SAVED_COMMAND_CATEGORIES.contains(&category.as_str()) {
        return Err(format!(
            "Validation error: invalid category `{}`; expected one of {}.",
            redact_secrets(raw_cat),
            SAVED_COMMAND_CATEGORIES.join(", ")
        ));
    }

    let default_persona_id = input
        .default_persona_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| validate_saved_command_identifier(s, "default_persona_id"))
        .transpose()?;

    let default_lookback = input
        .default_lookback
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            if contains_forbidden_saved_command_unicode(raw, false)
                || !SAVED_COMMAND_LOOKBACKS.contains(&raw)
            {
                Err(format!(
                    "Validation error: invalid default_lookback; expected one of {}.",
                    SAVED_COMMAND_LOOKBACKS.join(", ")
                ))
            } else {
                Ok(raw.to_string())
            }
        })
        .transpose()?;

    Ok(ValidatedSavedCommandInput {
        id,
        title,
        description,
        prompt_template,
        category,
        scope: input.scope,
        default_persona_id,
        default_lookback,
        sort_order: input.sort_order,
    })
}

struct SavedCommandSeedSpec {
    id: &'static str,
    title: &'static str,
    description: &'static str,
    prompt_template: &'static str,
    category: &'static str,
    default_persona_id: &'static str,
    default_lookback: Option<&'static str>,
    sort_order: i32,
}

/// Returns the 6 curated default SOC Saved Commands seeded into fresh workspaces.
pub fn default_saved_command_seeds(workspace_id: &str) -> Vec<SavedCommand> {
    let now = Utc::now();
    const SPECS: &[SavedCommandSeedSpec] = &[
        SavedCommandSeedSpec {
            id: "cmd_builtin_triage_high",
            title: "Triage High-Severity Alerts",
            description: "Rapidly summarize open critical/high alerts and recommend initial dispositions.",
            prompt_template: "/triage Review open critical and high-severity alerts for {{tenant}} across the active lookback window. Summarize blast radius, affected hosts/users, key IOCs, and recommended disposition.",
            category: "triage",
            default_persona_id: "tier1_rapid_triage",
            default_lookback: Some("-24h"),
            sort_order: 10,
        },
        SavedCommandSeedSpec {
            id: "cmd_builtin_hunt_powershell",
            title: "Hunt Suspicious PowerShell",
            description: "Hypothesis-driven SPL & EDR hunt for encoded commands and LOLBin cradles.",
            prompt_template: "Form a threat hunt hypothesis for encoded, obfuscated, or Office-spawned PowerShell execution. Query Splunk and SentinelOne telemetry for suspicious command lines, parent-child chains, and outbound download cradles, then list prioritized leads.",
            category: "hunt",
            default_persona_id: "deep_threat_hunter",
            default_lookback: Some("-24h"),
            sort_order: 20,
        },
        SavedCommandSeedSpec {
            id: "cmd_builtin_enrich_ioc",
            title: "Enrich IOC Bundle",
            description: "Correlate an IP, domain, hash, or URL across passive OSINT and SIEM telemetry.",
            prompt_template: "/ioc {{indicator}} Enrich this indicator across passive OSINT feeds and local telemetry. Summarize reputation, associated threat actors or malware families, internal sightings, and recommended pivot queries.",
            category: "osint",
            default_persona_id: "cti_adversary_profiler",
            default_lookback: Some("-7d"),
            sort_order: 30,
        },
        SavedCommandSeedSpec {
            id: "cmd_builtin_draft_sigma",
            title: "Draft Sigma Detection Rule",
            description: "Generate a production-ready Sigma YAML rule with SPL, CIM tstats, and S1QL.",
            prompt_template: "/sigma Draft a high-signal Sigma detection rule for {{behavior}}. Include MITRE ATT&CK tags, realistic false-positive tuning guidance, and verify field mappings for Splunk CIM and SentinelOne.",
            category: "detection",
            default_persona_id: "spl_detection_engineer",
            default_lookback: None,
            sort_order: 40,
        },
        SavedCommandSeedSpec {
            id: "cmd_builtin_lateral_movement",
            title: "Investigate Lateral Movement",
            description: "Pivot across RDP, SMB, WinRM, and Kerberos activity for a host or account.",
            prompt_template: "Investigate potential lateral movement involving {{host_or_user}}. Correlate RDP, SMB/admin share access, WinRM, Kerberos service tickets, and remote process creation to reconstruct the pivot timeline and scope.",
            category: "hunt",
            default_persona_id: "balanced_investigator",
            default_lookback: Some("-24h"),
            sort_order: 50,
        },
        SavedCommandSeedSpec {
            id: "cmd_builtin_exec_brief",
            title: "Executive Incident Brief",
            description: "Produce a concise BLUF summary, timeline, impact assessment, and containment plan.",
            prompt_template: "/report Produce an executive incident brief from this investigation: Bottom Line Up Front (BLUF), verified timeline, impacted assets/tenants, current containment status, and prioritized next actions.",
            category: "reporting",
            default_persona_id: "balanced_investigator",
            default_lookback: Some("-24h"),
            sort_order: 60,
        },
    ];

    SPECS
        .iter()
        .map(|spec| SavedCommand {
            id: spec.id.into(),
            workspace_id: workspace_id.into(),
            title: spec.title.into(),
            description: spec.description.into(),
            prompt_template: spec.prompt_template.into(),
            category: spec.category.into(),
            scope: SavedCommandScope::Shared,
            owner: "system".into(),
            default_persona_id: Some(spec.default_persona_id.into()),
            default_lookback: spec.default_lookback.map(str::to_string),
            is_builtin: true,
            use_count: 0,
            sort_order: spec.sort_order,
            created_at: now,
            updated_at: now,
        })
        .collect()
}
