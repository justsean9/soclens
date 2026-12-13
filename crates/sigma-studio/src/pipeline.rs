use crate::ast::SigmaLogsource;
use crate::error::{SigmaError, TranspileWarning};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

/// Supported target query dialects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dialect {
    Spl,
    Kql,
    Logql,
    S1ql,
}

impl Dialect {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Spl => "spl",
            Self::Kql => "kql",
            Self::Logql => "logql",
            Self::S1ql => "s1ql",
        }
    }

    pub const fn all() -> [Dialect; 4] {
        [Self::Spl, Self::Kql, Self::Logql, Self::S1ql]
    }
}

impl fmt::Display for Dialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Dialect {
    type Err = SigmaError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "spl" | "splunk" => Ok(Self::Spl),
            "kql" | "sentinel" | "defender" => Ok(Self::Kql),
            "logql" | "loki" => Ok(Self::Logql),
            "s1ql" | "sentinelone" => Ok(Self::S1ql),
            other => Err(SigmaError::UnsupportedDialect {
                dialect: other.to_string(),
            }),
        }
    }
}

/// Parser stage inserted into generated LogQL queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogqlParser {
    #[default]
    Json,
    Logfmt,
    None,
}

/// Optional field-mapping, pipeline, and dialect-specific transpilation settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TranspileOptions {
    /// Optional named built-in pipeline (e.g. `splunk_windows`, `splunk_cim`,
    /// `sentinel_windows`, `defender_xdr`, `sentinelone_dv`, `loki_json`, `generic`).
    pub pipeline: Option<String>,
    /// Global custom Sigma -> target field mappings (applied before built-in pipeline).
    #[serde(default)]
    pub field_mappings: BTreeMap<String, String>,
    /// Per-dialect custom Sigma -> target field mappings (highest priority).
    #[serde(default)]
    pub dialect_field_mappings: BTreeMap<Dialect, BTreeMap<String, String>>,
    /// Optional SPL index override (e.g. `wineventlog` or `index=sysmon`).
    pub index: Option<String>,
    /// Optional SPL sourcetype override.
    pub sourcetype: Option<String>,
    /// Optional KQL table name override (e.g. `DeviceProcessEvents`).
    pub kql_table: Option<String>,
    /// Optional Loki stream selector override (e.g. `{job="syslog"}`).
    pub logql_stream_selector: Option<String>,
    /// Optional Loki log parser stage (`json`, `logfmt`, `none`).
    #[serde(default)]
    pub logql_parser: LogqlParser,
    /// Whether to append `| table ...` for `rule.fields` in SPL output.
    #[serde(default)]
    pub include_table_fields: bool,
}

/// Result of transpiling a single Sigma rule to a target dialect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranspileOutput {
    pub dialect: Dialect,
    pub query: String,
    pub warnings: Vec<TranspileWarning>,
    pub rule_title: String,
    pub rule_id: Option<String>,
}

/// Return the list of built-in named pipelines.
pub fn available_pipelines() -> &'static [&'static str] {
    &[
        "generic",
        "splunk_windows",
        "splunk_cim",
        "sentinel_windows",
        "defender_xdr",
        "loki_json",
        "loki_logfmt",
        "sentinelone_dv",
    ]
}

/// Resolve a Sigma field name through per-dialect overrides, global overrides, and built-in pipelines.
pub fn map_field(field: &str, dialect: Dialect, options: &TranspileOptions) -> String {
    if let Some(dialect_map) = options.dialect_field_mappings.get(&dialect) {
        if let Some(mapped) = dialect_map.get(field) {
            return mapped.clone();
        }
    }
    if let Some(mapped) = options.field_mappings.get(field) {
        return mapped.clone();
    }
    let pipeline = options
        .pipeline
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| default_pipeline_for_dialect(dialect).to_string());

    match pipeline.as_str() {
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
        "defender_xdr" => match field {
            "CommandLine" => "ProcessCommandLine".into(),
            "Image" => "FolderPath".into(),
            "OriginalFileName" => "FileName".into(),
            "ParentImage" => "InitiatingProcessFolderPath".into(),
            "ParentCommandLine" => "InitiatingProcessCommandLine".into(),
            "User" => "AccountName".into(),
            "ComputerName" | "Hostname" => "DeviceName".into(),
            "DestinationIp" => "RemoteIP".into(),
            "DestinationPort" => "RemotePort".into(),
            "SourceIp" => "LocalIP".into(),
            "TargetFilename" => "FolderPath".into(),
            _ => field.to_string(),
        },
        "sentinel_windows" => match field {
            "ComputerName" | "Hostname" => "Computer".into(),
            "User" => "Account".into(),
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
            "SourceIp" => "src.ip.address".into(),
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

fn default_pipeline_for_dialect(dialect: Dialect) -> &'static str {
    match dialect {
        Dialect::Spl => "generic",
        Dialect::Kql => "sentinel_windows",
        Dialect::Logql => "loki_json",
        Dialect::S1ql => "sentinelone_dv",
    }
}

/// Resolve a safe SPL `index=...` clause from options and rule logsource.
pub fn resolve_spl_index(logsource: &SigmaLogsource, options: &TranspileOptions) -> String {
    let raw = options
        .index
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            let product = logsource
                .product
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();
            let service = logsource
                .service
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase();
            match (product.as_str(), service.as_str()) {
                ("windows", "security") => "wineventlog".into(),
                ("windows", "sysmon") => "sysmon".into(),
                ("windows", "powershell") => "powershell".into(),
                ("windows", _) => "windows".into(),
                ("linux", _) => "linux".into(),
                ("aws", _) => "aws".into(),
                ("azure", _) => "azure".into(),
                _ => "*".into(),
            }
        });

    let stripped = if raw.len() >= 6 && raw[..6].eq_ignore_ascii_case("index=") {
        &raw[6..]
    } else {
        &raw
    };
    let cleaned: String = stripped
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '*' | '-'))
        .collect();
    let cleaned = cleaned.trim_matches('.');
    if cleaned.is_empty() {
        "index=*".into()
    } else {
        format!("index={cleaned}")
    }
}

/// Resolve KQL table name from options, pipeline, and rule logsource.
pub fn resolve_kql_table(
    logsource: &SigmaLogsource,
    options: &TranspileOptions,
    warnings: &mut Vec<TranspileWarning>,
) -> Result<String, SigmaError> {
    if let Some(custom) = options
        .kql_table
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let valid = crate::modifiers::validate_field_identifier(custom)?;
        return Ok(valid.to_string());
    }
    let is_defender = options
        .pipeline
        .as_deref()
        .is_some_and(|p| p.eq_ignore_ascii_case("defender_xdr"));
    let product = logsource
        .product
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let service = logsource
        .service
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let category = logsource
        .category
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    if is_defender {
        return Ok(match category.as_str() {
            "process_creation" => "DeviceProcessEvents".into(),
            "network_connection" => "DeviceNetworkEvents".into(),
            "file_event" | "file_change" => "DeviceFileEvents".into(),
            "registry_event" | "registry_set" => "DeviceRegistryEvents".into(),
            _ => "DeviceEvents".into(),
        });
    }

    match (product.as_str(), service.as_str(), category.as_str()) {
        ("windows", "security", _) => Ok("SecurityEvent".into()),
        ("windows", "sysmon", _) => Ok("Event".into()),
        ("windows", "powershell", _) => Ok("Event".into()),
        ("windows", _, "process_creation") => Ok("SecurityEvent".into()),
        ("linux", _, _) => Ok("Syslog".into()),
        ("aws", "cloudtrail", _) | ("aws", _, _) => Ok("AWSCloudTrail".into()),
        ("azure", "auditlogs", _) => Ok("AuditLogs".into()),
        ("azure", "signinlogs", _) => Ok("SigninLogs".into()),
        (_, _, "webserver") | (_, _, "proxy") | (_, _, "firewall") => {
            Ok("CommonSecurityLog".into())
        }
        _ => {
            warnings.push(TranspileWarning::new(
                "default_table",
                None,
                "Unmapped logsource; defaulting KQL table to 'SecurityEvent'",
            ));
            Ok("SecurityEvent".into())
        }
    }
}
