use crate::parse_sigma_rule;
use crate::parser::MAX_SIGMA_YAML_BYTES;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

const MAX_SCAN_DEPTH: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaLibraryEntry {
    pub id: String,
    pub title: String,
    pub level: String,
    pub logsource: String,
    pub mitre_tags: Vec<String>,
    pub source_path: String,
    pub yaml: String,
}

pub fn list_starter_rules() -> Vec<SigmaLibraryEntry> {
    let starters: &[(&str, &str)] = &[
        (
            "starter://powershell_encoded.yml",
            r#"title: Encoded PowerShell Execution
id: 6d6a1a4e-8b3d-4c5a-9b1f-111111111101
status: stable
level: high
description: Detects PowerShell invoked with encoded command flags.
logsource:
  category: process_creation
  product: windows
tags:
  - attack.execution
  - attack.t1059.001
detection:
  selection_img:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_cli:
    CommandLine|contains|windash:
      - ' -enc '
      - ' -encodedcommand '
  condition: selection_img and selection_cli
falsepositives:
  - Administrative deployment scripts
"#,
        ),
        (
            "starter://lsass_dump.yml",
            r#"title: Potential LSASS Memory Dump via Rundll32 or Comsvcs
id: 6d6a1a4e-8b3d-4c5a-9b1f-111111111102
status: stable
level: critical
description: Detects comsvcs.dll MiniDump execution targeting LSASS memory.
logsource:
  category: process_creation
  product: windows
tags:
  - attack.credential_access
  - attack.t1003.001
detection:
  selection:
    Image|endswith: '\rundll32.exe'
    CommandLine|contains|all:
      - 'comsvcs'
      - 'MiniDump'
  condition: selection
falsepositives:
  - Rare authorized crash diagnostics
"#,
        ),
        (
            "starter://suspicious_dns_tunnel.yml",
            r#"title: High-Entropy or Suspicious External DNS Tunneling Domain
id: 6d6a1a4e-8b3d-4c5a-9b1f-111111111103
status: experimental
level: medium
description: Detects DNS queries to known tunneling or dynamic staging suffixes.
logsource:
  category: dns_query
  product: windows
tags:
  - attack.command_and_control
  - attack.t1071.004
detection:
  selection:
    QueryName|endswith:
      - '.ngrok.io'
      - '.trycloudflare.com'
      - '.oastify.com'
  condition: selection
falsepositives:
  - Authorized developer tunneling
"#,
        ),
    ];

    starters
        .iter()
        .filter_map(|(src, yaml)| entry_from_yaml(src, yaml))
        .collect()
}

pub fn scan_sigma_directory(dir: &Path, limit: usize) -> Vec<SigmaLibraryEntry> {
    let mut out = Vec::new();
    for entry in WalkDir::new(dir)
        .max_depth(MAX_SCAN_DEPTH)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
    {
        let p = entry.path();
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if !ext.eq_ignore_ascii_case("yml") && !ext.eq_ignore_ascii_case("yaml") {
            continue;
        }
        if fs::metadata(p).is_ok_and(|m| m.len() as usize > MAX_SIGMA_YAML_BYTES) {
            continue;
        }
        if let Ok(yaml) = fs::read_to_string(p) {
            if let Some(item) = entry_from_yaml(&p.to_string_lossy(), &yaml) {
                out.push(item);
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
    out
}

fn entry_from_yaml(source_path: &str, yaml: &str) -> Option<SigmaLibraryEntry> {
    let rule = parse_sigma_rule(yaml).ok()?;
    let logsource = [
        rule.logsource.product.as_deref().unwrap_or(""),
        rule.logsource.service.as_deref().unwrap_or(""),
        rule.logsource.category.as_deref().unwrap_or(""),
    ]
    .into_iter()
    .filter(|s| !s.is_empty())
    .collect::<Vec<_>>()
    .join(":");

    Some(SigmaLibraryEntry {
        id: rule.id.clone().unwrap_or_else(|| source_path.to_string()),
        title: rule.title.clone(),
        level: rule.level.clone().unwrap_or_else(|| "medium".into()),
        logsource,
        mitre_tags: rule.mitre_tags(),
        source_path: source_path.to_string(),
        yaml: yaml.to_string(),
    })
}
