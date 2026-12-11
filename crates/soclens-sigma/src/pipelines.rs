use crate::ast::SigmaLogsource;
use serde::{Deserialize, Serialize};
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

pub fn map_field_for_pipeline(
    field: &str,
    pipeline: &str,
    custom_map: &BTreeMap<String, String>,
) -> String {
    if let Some(mapped) = custom_map.get(field) {
        return mapped.clone();
    }
    match pipeline.to_lowercase().as_str() {
        "splunk_windows" | "splunk_windows_sysmon" => match field {
            "EventID" => "EventCode".into(),
            _ => field.to_string(),
        },
        "splunk_cim:network_traffic.all_traffic" => match field {
            "Image" | "OriginalFileName" | "CommandLine" | "SourceImage" | "TargetImage" => {
                "All_Traffic.app".into()
            }
            "User" => "All_Traffic.user".into(),
            "ComputerName" | "Hostname" => "All_Traffic.src".into(),
            "DestinationIp" => "All_Traffic.dest_ip".into(),
            "DestinationPort" => "All_Traffic.dest_port".into(),
            "DestinationHostname" => "All_Traffic.dest".into(),
            "SourceIp" => "All_Traffic.src_ip".into(),
            "SourcePort" => "All_Traffic.src_port".into(),
            _ => field.to_string(),
        },
        "splunk_cim:network_resolution.dns" => match field {
            "QueryName" => "DNS.query".into(),
            "QueryResults" => "DNS.answer".into(),
            "ComputerName" | "Hostname" | "SourceIp" => "DNS.src".into(),
            "DestinationIp" => "DNS.dest".into(),
            "Image" | "OriginalFileName" => "DNS.process_name".into(),
            _ => field.to_string(),
        },
        "splunk_cim:endpoint.filesystem" => match field {
            "TargetFilename" | "name" | "path" => "Filesystem.file_path".into(),
            "PipeName" | "FileName" => "Filesystem.file_name".into(),
            "User" => "Filesystem.user".into(),
            "ComputerName" | "Hostname" => "Filesystem.dest".into(),
            "Image" => "Filesystem.process_guid".into(),
            _ => field.to_string(),
        },
        "splunk_cim:endpoint.registry" => match field {
            "TargetObject" => "Registry.registry_path".into(),
            "Details" => "Registry.registry_value_data".into(),
            "User" => "Registry.user".into(),
            "ComputerName" | "Hostname" => "Registry.dest".into(),
            "Image" => "Registry.process_guid".into(),
            _ => field.to_string(),
        },
        "splunk_cim:change.all_changes" => match field {
            "eventSource" => "All_Changes.object_category".into(),
            "eventName" => "All_Changes.command".into(),
            "User" | "userIdentity" => "All_Changes.user".into(),
            "ComputerName" | "Hostname" => "All_Changes.dest".into(),
            _ => field.to_string(),
        },
        "splunk_cim" | "splunk_cim:endpoint.processes" => match field {
            "CommandLine" => "Processes.process".into(),
            "Image" => "Processes.process_path".into(),
            "OriginalFileName" => "Processes.process_name".into(),
            "ParentImage" => "Processes.parent_process_path".into(),
            "ParentCommandLine" => "Processes.parent_process".into(),
            "User" => "Processes.user".into(),
            "ComputerName" | "Hostname" => "Processes.dest".into(),
            "DestinationIp" => "All_Traffic.dest_ip".into(),
            "DestinationPort" => "All_Traffic.dest_port".into(),
            "SourceIp" => "All_Traffic.src_ip".into(),
            "QueryName" => "DNS.query".into(),
            "QueryResults" => "DNS.answer".into(),
            "TargetFilename" => "Filesystem.file_path".into(),
            "TargetObject" => "Registry.registry_path".into(),
            "Details" => "Registry.registry_value_data".into(),
            "SourceImage" => "Processes.parent_process_path".into(),
            "TargetImage" => "Processes.process_path".into(),
            "ImageLoaded" => "Processes.process_path".into(),
            "PipeName" => "Filesystem.file_name".into(),
            "Hashes" => "Processes.process_hash".into(),
            _ => field.to_string(),
        },
        "sentinelone_dv" => match field {
            "CommandLine" => "tgt.process.cmdline".into(),
            "Image" => "tgt.process.image.path".into(),
            "OriginalFileName" => "tgt.process.name".into(),
            "ParentImage" => "src.process.image.path".into(),
            "ParentCommandLine" => "src.process.cmdline".into(),
            "User" => "tgt.process.user".into(),
            "TargetFilename" => "tgt.file.path".into(),
            "DestinationIp" => "dst.ip.address".into(),
            "DestinationPort" => "dst.port.number".into(),
            "QueryName" => "event.dns.request".into(),
            "QueryResults" => "event.dns.response".into(),
            "TargetObject" => "registry.keyPath".into(),
            "Details" => "registry.value".into(),
            "SourceImage" => "src.process.image.path".into(),
            "TargetImage" => "tgt.process.image.path".into(),
            "ImageLoaded" => "module.path".into(),
            "PipeName" => "namedPipe.name".into(),
            "Hashes" => "tgt.file.sha256".into(),
            "ComputerName" | "Hostname" => "endpoint.name".into(),
            _ => field.to_string(),
        },
        _ => field.to_string(),
    }
}
