use crate::ast::SigmaRule;
use crate::parser::{parse_sigma_collection, MAX_SIGMA_YAML_BYTES};
use crate::pipelines::{resolve_index_clause, SigmaConversionProfile};
use crate::{convert_sigma_rule, SigmaError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use walkdir::WalkDir;

const MAX_WALK_DEPTH: usize = 16;
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn write_file_no_symlink_atomic(
    canonical_dir: &Path,
    filename: &str,
    content: &str,
) -> Result<PathBuf, SigmaError> {
    let out_path = canonical_dir.join(filename);
    if !out_path.starts_with(canonical_dir) || out_path.parent() != Some(canonical_dir) {
        return Err(SigmaError::InvalidRule {
            field: None,
            message: "Export target escaped output directory.".into(),
            line: None,
        });
    }
    if let Ok(meta) = fs::symlink_metadata(&out_path) {
        if meta.file_type().is_symlink() {
            return Err(SigmaError::InvalidRule {
                field: None,
                message: format!("Refusing to write export to symlink target '{filename}'."),
                line: None,
            });
        }
    }

    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{filename}.tmp.{pid}.{seq}");
    let tmp_path = canonical_dir.join(&tmp_name);
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(SigmaError::from(err));
    }

    if let Ok(meta) = fs::symlink_metadata(&out_path) {
        if meta.file_type().is_symlink() {
            let _ = fs::remove_file(&tmp_path);
            return Err(SigmaError::InvalidRule {
                field: None,
                message: format!("Refusing to overwrite symlink target '{filename}'."),
                line: None,
            });
        }
    }
    if let Err(err) = fs::rename(&tmp_path, &out_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SigmaError::from(err));
    }
    Ok(out_path)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkExportReport {
    pub total_rules: usize,
    pub exported_rules: usize,
    pub failed_rules: Vec<String>,
    pub generated_files: Vec<String>,
}

/// Sanitize INI stanza titles and values by stripping stanza delimiters (`[`, `]`),
/// line breaks (`\r`, `\n`), and ASCII/Unicode control characters.
pub fn sanitize_ini_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '\r' | '\n' | '\t' => out.push(' '),
            '[' | ']' => {}
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

/// Sanitize an INI `search = ...` SPL value by neutralizing line breaks and control chars
/// while preserving `[` and `]` needed for SPL subsearches and regex character classes.
fn sanitize_ini_spl_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

/// Sanitize a bulk-export bucket identifier strictly to `[A-Za-z0-9_-]+` (max 64 chars).
pub fn sanitize_bucket_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    let mut prev_sep = false;
    for ch in raw.chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
    }
    let trimmed = out.trim_matches(['_', '-']).to_string();
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed
    }
}

pub fn render_savedsearch_stanza(
    rule: &SigmaRule,
    profile: &SigmaConversionProfile,
    spl: &str,
) -> String {
    let stanza_title = sanitize_ini_value(&format!("{}{}", profile.stanza_prefix, rule.title));
    let severity = match rule
        .level
        .as_deref()
        .unwrap_or("medium")
        .to_lowercase()
        .as_str()
    {
        "critical" => "critical",
        "high" => "high",
        "low" | "informational" => "low",
        _ => "medium",
    };

    let mitre: Vec<String> = rule
        .mitre_tags()
        .into_iter()
        .map(|t| sanitize_ini_value(&t.trim_start_matches("attack.").to_uppercase()))
        .filter(|t| !t.is_empty())
        .collect();
    let safe_sigma_id = sanitize_ini_value(rule.id.as_deref().unwrap_or("local"));
    let annotations_json = serde_json::json!({
        "mitre_attack": mitre,
        "sigma_id": safe_sigma_id,
    });
    let annotations = annotations_json
        .to_string()
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>();

    let suppress_fields = if profile.suppress_fields.is_empty() {
        "host,user".to_string()
    } else {
        let joined: Vec<String> = profile
            .suppress_fields
            .iter()
            .map(|f| sanitize_ini_value(f))
            .filter(|f| !f.is_empty())
            .collect();
        if joined.is_empty() {
            "host,user".to_string()
        } else {
            joined.join(",")
        }
    };

    let description = sanitize_ini_value(rule.description.as_deref().unwrap_or(&rule.title));
    let clean_spl = sanitize_ini_spl_value(spl);

    format!(
        "[{stanza_title}]\n\
         description = {description}\n\
         search = {clean_spl}\n\
         cron_schedule = {}\n\
         dispatch.earliest_time = {}\n\
         dispatch.latest_time = {}\n\
         enableSched = 1\n\
         alert.suppress = 1\n\
         alert.suppress.fields = {suppress_fields}\n\
         alert.suppress.period = {}\n\
         action.notable = 1\n\
         action.notable.param.rule_title = {stanza_title}\n\
         action.notable.param.security_domain = {}\n\
         action.notable.param.severity = {severity}\n\
         action.notable.param.nes_fields = {suppress_fields}\n\
         action.correlationsearch.enabled = 1\n\
         action.correlationsearch.annotations = {annotations}\n",
        sanitize_ini_value(&profile.cron_schedule),
        sanitize_ini_value(&profile.earliest_time),
        sanitize_ini_value(&profile.latest_time),
        sanitize_ini_value(&profile.suppress_period),
        sanitize_ini_value(&profile.security_domain),
    )
}

pub fn export_directory_to_splunk(
    input_dir: &Path,
    output_dir: &Path,
    profile: &SigmaConversionProfile,
) -> Result<BulkExportReport, SigmaError> {
    fs::create_dir_all(output_dir)?;
    let canonical_output_dir = fs::canonicalize(output_dir)?;
    let mut total_rules = 0usize;
    let mut exported_rules = 0usize;
    let mut failed_rules = Vec::new();
    let mut buckets: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for entry in WalkDir::new(input_dir)
        .max_depth(MAX_WALK_DEPTH)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
    {
        let path = entry.path();
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if !ext.eq_ignore_ascii_case("yml") && !ext.eq_ignore_ascii_case("yaml") {
            continue;
        }
        total_rules += 1;
        if let Ok(meta) = fs::metadata(path) {
            if meta.len() as usize > MAX_SIGMA_YAML_BYTES {
                failed_rules.push(format!(
                    "{}: exceeds maximum Sigma YAML size ({MAX_SIGMA_YAML_BYTES} bytes)",
                    path.display()
                ));
                continue;
            }
        }
        let content = fs::read_to_string(path)?;
        let parsed_rules = match parse_sigma_collection(&content) {
            Ok(rules) => rules,
            Err(err) => {
                failed_rules.push(format!("{}: {err}", path.display()));
                continue;
            }
        };
        for rule in &parsed_rules {
            match convert_sigma_rule(rule, profile) {
                Ok(item) => {
                    exported_rules += 1;
                    let bucket_key = if profile.split_by_index {
                        let raw_bucket = resolve_index_clause(&rule.logsource, profile);
                        sanitize_bucket_name(&raw_bucket)
                    } else {
                        "sigma_savedsearches".into()
                    };
                    buckets
                        .entry(bucket_key)
                        .or_default()
                        .push(item.savedsearch_stanza);
                }
                Err(err) => {
                    failed_rules.push(format!("{}: {err}", path.display()));
                }
            }
        }
    }

    let mut generated_files = Vec::new();
    for (bucket, stanzas) in buckets {
        let safe_bucket = sanitize_bucket_name(&bucket);
        let filename = if bucket == "sigma_savedsearches" {
            "savedsearches.conf".to_string()
        } else {
            format!("savedsearches_{safe_bucket}.conf")
        };
        let filename_path = Path::new(&filename);
        let mut comps = filename_path.components();
        let valid_single_name =
            matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none();
        if !valid_single_name {
            return Err(SigmaError::InvalidRule {
                field: None,
                message: format!("Invalid export filename '{filename}'."),
                line: None,
            });
        }
        let out_path =
            write_file_no_symlink_atomic(&canonical_output_dir, &filename, &stanzas.join("\n"))?;
        generated_files.push(out_path.to_string_lossy().to_string());
    }

    Ok(BulkExportReport {
        total_rules,
        exported_rules,
        failed_rules,
        generated_files,
    })
}
