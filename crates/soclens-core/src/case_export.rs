//! Pure-Rust redacted Evidence Locker & Case Export generator (Markdown, OCSF v1.3.0, STIX 2.1).
//! Every field and final output is unconditionally scrubbed via `redact_secrets`.

use crate::ioc::defang_indicator;
use crate::redaction::redact_secrets;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseExportFormat {
    Markdown,
    OcsfJson,
    Stix2Json,
}

impl CaseExportFormat {
    pub fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "markdown" | "md" => Ok(Self::Markdown),
            "ocsf" | "ocsf_json" => Ok(Self::OcsfJson),
            "stix" | "stix2" | "stix2_json" => Ok(Self::Stix2Json),
            other => Err(format!("Unsupported export format '{other}'.")),
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::OcsfJson => "ocsf.json",
            Self::Stix2Json => "stix2.json",
        }
    }

    pub fn mime_type(self) -> &'static str {
        match self {
            Self::Markdown => "text/markdown; charset=utf-8",
            Self::OcsfJson | Self::Stix2Json => "application/json; charset=utf-8",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CaseExportNote {
    pub author: String,
    pub timestamp: String,
    pub body: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CaseExportInput {
    pub scope_type: String,
    pub scope_id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub disposition: String,
    pub source: String,
    pub tenant: String,
    pub analyst: String,
    pub timestamp: String,
    pub summary: String,
    pub entities: Vec<String>,
    pub mitre_techniques: Vec<String>,
    pub notes: Vec<CaseExportNote>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseExportOutput {
    pub filename: String,
    pub mime_type: String,
    pub content: String,
    pub redaction_count: usize,
}

pub fn sanitize_export_filename(raw_id: &str, ext: &str) -> String {
    let slug: String = raw_id
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    let base = slug.trim_matches('_');
    let clean_base = if base.is_empty() {
        "investigation"
    } else {
        base
    };
    format!("soclens-{clean_base}.{ext}")
}

fn scrub(s: &str, count: &mut usize) -> String {
    let redacted = redact_secrets(s);
    if redacted != s {
        *count += 1;
    }
    redacted
}

fn stix_uuid(scope_id: &str, object_kind: &str, idx: usize) -> String {
    let mut h1 = DefaultHasher::new();
    scope_id.hash(&mut h1);
    object_kind.hash(&mut h1);
    idx.hash(&mut h1);
    let a = h1.finish();
    let mut h2 = DefaultHasher::new();
    a.hash(&mut h2);
    object_kind.len().hash(&mut h2);
    let b = h2.finish();
    let hex = format!("{a:016x}{b:016x}");
    format!(
        "{}-{}-4{}-8{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[13..16],
        &hex[17..20],
        &hex[20..32]
    )
}

fn ocsf_severity_id(sev: &str) -> u8 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" | "informational" => 1,
        _ => 0,
    }
}

fn stix_pattern_for_entity(entity: &str) -> Option<String> {
    let e = entity.trim();
    if e.is_empty() || e.contains('\'') || e.contains('\\') {
        return None;
    }
    if e.chars().all(|c| c.is_ascii_digit() || c == '.') && e.matches('.').count() == 3 {
        return Some(format!("[ipv4-addr:value = '{e}']"));
    }
    if e.len() == 64 && e.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(format!("[file:hashes.'SHA-256' = '{e}']"));
    }
    if e.len() == 32 && e.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(format!("[file:hashes.MD5 = '{e}']"));
    }
    if e.contains('.') && !e.contains(' ') {
        return Some(format!("[domain-name:value = '{e}']"));
    }
    None
}

pub fn build_redacted_case_export(
    input: &CaseExportInput,
    format: CaseExportFormat,
) -> CaseExportOutput {
    let mut redactions = 0usize;
    let title = scrub(&input.title, &mut redactions);
    let severity = scrub(&input.severity, &mut redactions);
    let status = scrub(&input.status, &mut redactions);
    let disposition = scrub(&input.disposition, &mut redactions);
    let source = scrub(&input.source, &mut redactions);
    let tenant = scrub(&input.tenant, &mut redactions);
    let analyst = scrub(&input.analyst, &mut redactions);
    let timestamp = scrub(&input.timestamp, &mut redactions);
    let summary = scrub(&input.summary, &mut redactions);
    let entities: Vec<String> = input
        .entities
        .iter()
        .map(|e| scrub(e, &mut redactions))
        .collect();
    let mitre: Vec<String> = input
        .mitre_techniques
        .iter()
        .map(|m| scrub(m, &mut redactions))
        .collect();
    let notes: Vec<CaseExportNote> = input
        .notes
        .iter()
        .map(|n| CaseExportNote {
            author: scrub(&n.author, &mut redactions),
            timestamp: scrub(&n.timestamp, &mut redactions),
            body: scrub(&n.body, &mut redactions),
        })
        .collect();

    let raw_content = match format {
        CaseExportFormat::Markdown => {
            let mut md = String::new();
            md.push_str(&format!("# SOCLens Investigation Brief: {title}\n\n"));
            md.push_str(&format!(
                "- **Scope:** `{}` (`{}`)\n- **Severity:** `{severity}` | **Status:** `{status}` | **Disposition:** `{disposition}`\n- **Source:** `{source}` | **Tenant:** `{tenant}`\n- **Analyst:** `{analyst}` | **Timestamp:** `{timestamp}`\n\n",
                input.scope_type, input.scope_id
            ));
            md.push_str("## Executive Summary\n\n");
            md.push_str(&format!("{summary}\n\n"));
            if !mitre.is_empty() {
                md.push_str(&format!(
                    "## MITRE ATT&CK Techniques\n\n- {}\n\n",
                    mitre.join(", ")
                ));
            }
            if !entities.is_empty() {
                md.push_str("## Observed Entities & Defanged IOCs\n\n");
                for ent in &entities {
                    md.push_str(&format!("- `{}`\n", defang_indicator(ent)));
                }
                md.push('\n');
            }
            if !notes.is_empty() {
                md.push_str("## Investigation Timeline & Notes\n\n");
                for n in &notes {
                    md.push_str(&format!(
                        "- **[{}] {}:** {}\n",
                        n.timestamp, n.author, n.body
                    ));
                }
            }
            md
        }
        CaseExportFormat::OcsfJson => {
            let payload = json!({
                "activity_id": 1,
                "category_uid": 2,
                "class_uid": 2001,
                "type_uid": 200101,
                "severity_id": ocsf_severity_id(&severity),
                "severity": severity,
                "status": status,
                "disposition": disposition,
                "time": timestamp,
                "metadata": {
                    "version": "1.3.0",
                    "product": {
                        "name": "SOCLens",
                        "vendor_name": "SOCLens",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                },
                "finding_info": {
                    "uid": input.scope_id,
                    "title": title,
                    "desc": summary,
                    "types": mitre,
                },
                "cloud": {
                    "account": { "uid": tenant }
                },
                "observables": entities.iter().map(|e| json!({ "name": "entity", "value": e })).collect::<Vec<_>>(),
                "actor": {
                    "user": { "name": analyst }
                },
                "unmapped": {
                    "source": source,
                    "notes": notes,
                }
            });
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        }
        CaseExportFormat::Stix2Json => {
            let incident_id = format!("incident--{}", stix_uuid(&input.scope_id, "incident", 0));
            let mut objects = vec![json!({
                "type": "incident",
                "spec_version": "2.1",
                "id": incident_id,
                "created": timestamp,
                "modified": timestamp,
                "name": title,
                "description": summary,
                "labels": [severity, status, source],
            })];
            for (idx, ent) in entities.iter().enumerate() {
                if let Some(pattern) = stix_pattern_for_entity(ent) {
                    let ind_id = format!("indicator--{}", stix_uuid(&input.scope_id, ent, idx + 1));
                    objects.push(json!({
                        "type": "indicator",
                        "spec_version": "2.1",
                        "id": ind_id,
                        "created": timestamp,
                        "modified": timestamp,
                        "name": defang_indicator(ent),
                        "pattern": pattern,
                        "pattern_type": "stix",
                        "valid_from": timestamp,
                    }));
                }
            }
            let bundle = json!({
                "type": "bundle",
                "id": format!("bundle--{}", stix_uuid(&input.scope_id, "bundle", 0)),
                "objects": objects,
            });
            serde_json::to_string_pretty(&bundle).unwrap_or_default()
        }
    };

    let final_content = scrub(&raw_content, &mut redactions);
    CaseExportOutput {
        filename: sanitize_export_filename(&input.scope_id, format.extension()),
        mime_type: format.mime_type().to_string(),
        content: final_content,
        redaction_count: redactions,
    }
}
