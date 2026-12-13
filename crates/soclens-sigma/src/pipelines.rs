use crate::ast::SigmaLogsource;
use serde::{Deserialize, Serialize};
use sigma_studio::{Dialect, TranspileOptions};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaConversionProfile {
    pub name: String,
    pub pipeline: String,
    pub index_map: BTreeMap<String, String>,
    pub default_index: Option<String>,
    pub index_override: Option<String>,
    pub sourcetype_map: BTreeMap<String, String>,
    pub field_map: BTreeMap<String, String>,
    pub table_fields: Vec<String>,
    pub suppress_fields: Vec<String>,
    pub tenant_field: Option<String>,
    pub cron_schedule: String,
    pub earliest_time: String,
    pub latest_time: String,
    pub suppress_period: String,
    pub stanza_prefix: String,
    pub security_domain: String,
    pub split_by_index: bool,
}

impl Default for SigmaConversionProfile {
    fn default() -> Self {
        let mut index_map = BTreeMap::new();
        index_map.insert("windows:security".into(), "wineventlog".into());
        index_map.insert("windows:sysmon".into(), "sysmon".into());
        index_map.insert("windows:powershell".into(), "powershell".into());
        index_map.insert("linux:auditd".into(), "auditd".into());
        index_map.insert("linux".into(), "linux".into());
        index_map.insert("aws:cloudtrail".into(), "aws".into());
        index_map.insert("cloudtrail".into(), "aws".into());
        index_map.insert("default".into(), "*".into());

        let mut sourcetype_map = BTreeMap::new();
        sourcetype_map.insert(
            "windows:sysmon".into(),
            "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational".into(),
        );

        Self {
            name: "default".into(),
            pipeline: "splunk_windows".into(),
            index_map,
            default_index: None,
            index_override: None,
            sourcetype_map,
            field_map: BTreeMap::new(),
            table_fields: vec![
                "_time".into(),
                "host".into(),
                "user".into(),
                "Image".into(),
                "CommandLine".into(),
            ],
            suppress_fields: vec!["host".into(), "user".into()],
            tenant_field: None,
            cron_schedule: "*/15 * * * *".into(),
            earliest_time: "-20m".into(),
            latest_time: "now".into(),
            suppress_period: "1h".into(),
            stanza_prefix: "SOCLens - ".into(),
            security_domain: "endpoint".into(),
            split_by_index: false,
        }
    }
}

pub fn lookup_logsource_mapping(
    logsource: &SigmaLogsource,
    mapping: &BTreeMap<String, String>,
) -> Option<String> {
    if mapping.is_empty() {
        return None;
    }
    let norm: BTreeMap<String, String> = mapping
        .iter()
        .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
        .collect();

    let product = logsource
        .product
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let service = logsource
        .service
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let category = logsource
        .category
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_lowercase();

    let mut candidates = Vec::new();
    if !product.is_empty() && !service.is_empty() && !category.is_empty() {
        candidates.push(format!("{product}:{service}:{category}"));
    }
    if !product.is_empty() && !service.is_empty() {
        candidates.push(format!("{product}:{service}"));
    }
    if !product.is_empty() && !category.is_empty() {
        candidates.push(format!("{product}:{category}"));
    }
    if !service.is_empty() && !category.is_empty() {
        candidates.push(format!("{service}:{category}"));
    }
    if !service.is_empty() {
        candidates.push(service.clone());
    }
    if !category.is_empty() {
        candidates.push(category.clone());
    }
    if !product.is_empty() {
        candidates.push(product.clone());
        match product.as_str() {
            "macos" => candidates.push("mac".into()),
            "mac" => candidates.push("macos".into()),
            "linux" => candidates.push("unix".into()),
            "unix" => candidates.push("linux".into()),
            "windows" => candidates.push("wineventlog".into()),
            _ => {}
        }
    }
    candidates.push("default".into());
    candidates.push("*".into());

    candidates.into_iter().find_map(|c| norm.get(&c).cloned())
}

pub fn resolve_index_clause(
    logsource: &SigmaLogsource,
    profile: &SigmaConversionProfile,
) -> String {
    let raw = profile
        .index_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| lookup_logsource_mapping(logsource, &profile.index_map))
        .or_else(|| profile.default_index.clone())
        .unwrap_or_else(|| "*".into());

    let tokens: Vec<String> = raw
        .split(',')
        .map(|s| {
            let trimmed = s.trim();
            let stripped = if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("index=") {
                &trimmed[6..]
            } else {
                trimmed
            };
            let cleaned: String = stripped
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '*' | '-'))
                .collect();
            let trimmed_dots = cleaned.trim_matches('.');
            trimmed_dots.to_string()
        })
        .filter(|s| !s.is_empty())
        .collect();

    if tokens.is_empty() {
        return "index=*".into();
    }
    if tokens.len() == 1 {
        return format!("index={}", tokens[0]);
    }
    let joined = tokens
        .iter()
        .map(|t| format!("index={t}"))
        .collect::<Vec<_>>()
        .join(" OR ");
    format!("({joined})")
}

impl SigmaConversionProfile {
    pub fn to_transpile_options(
        &self,
        _dialect: Dialect,
        pipeline_override: Option<&str>,
    ) -> TranspileOptions {
        let pipeline = pipeline_override
            .map(str::to_string)
            .unwrap_or_else(|| self.pipeline.clone());
        TranspileOptions {
            pipeline: Some(pipeline),
            field_mappings: self.field_map.clone(),
            ..TranspileOptions::default()
        }
    }
}

pub fn map_field_for_pipeline(
    field: &str,
    pipeline: &str,
    custom_map: &BTreeMap<String, String>,
) -> String {
    let options = TranspileOptions {
        pipeline: Some(pipeline.to_string()),
        field_mappings: custom_map.clone(),
        ..TranspileOptions::default()
    };
    sigma_studio::pipeline::map_field(field, Dialect::Spl, &options)
}
