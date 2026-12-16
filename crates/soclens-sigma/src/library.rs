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
description: Detects PowerShell invoked with encoded command flags or renamed PowerShell binaries.
logsource:
  category: process_creation
  product: windows
tags:
  - attack.execution
  - attack.defense_evasion
  - attack.t1059.001
  - attack.t1027
detection:
  selection_img:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_orig:
    OriginalFileName:
      - 'PowerShell.EXE'
      - 'pwsh.dll'
  selection_cli:
    CommandLine|contains|windash:
      - ' -enc '
      - ' -ec '
      - ' -encodedcommand '
  condition: (selection_img or selection_orig) and selection_cli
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
        (
            "starter://linux_auditd_cron_persistence.yml",
            r#"title: Linux Auditd Cron Persistence Modification
id: 6d6a1a4e-8b3d-4c5a-9b1f-111111111104
status: stable
level: medium
description: Detects writes or modifications to system and user cron schedules via Linux auditd.
logsource:
  product: linux
  service: auditd
tags:
  - attack.persistence
  - attack.t1053.003
detection:
  selection:
    name|contains:
      - '/etc/crontab'
      - '/etc/cron.'
      - '/var/spool/cron/'
  condition: selection
falsepositives:
  - Authorized system administration and package upgrades
"#,
        ),
        (
            "starter://aws_cloudtrail_stop_logging.yml",
            r#"title: AWS CloudTrail Logging Disabled or Deleted
id: 6d6a1a4e-8b3d-4c5a-9b1f-111111111105
status: stable
level: critical
description: Detects attempts to stop or delete AWS CloudTrail audit trails to impair cloud visibility.
logsource:
  product: aws
  service: cloudtrail
tags:
  - attack.defense_evasion
  - attack.t1562.008
detection:
  selection:
    eventSource: 'cloudtrail.amazonaws.com'
    eventName:
      - 'StopLogging'
      - 'DeleteTrail'
  condition: selection
falsepositives:
  - Planned CloudTrail decommissioning by cloud platform engineering
"#,
        ),
        (
            "starter://windows_defender_firewall_tampering.yml",
            r#"title: Windows Defender or Firewall Registry Tampering
id: 6d6a1a4e-8b3d-4c5a-9b1f-111111111106
status: stable
level: high
description: Detects registry modifications disabling Windows Defender real-time protection or Windows Firewall profiles.
logsource:
  category: registry_set
  product: windows
tags:
  - attack.defense_evasion
  - attack.t1562.001
  - attack.t1562.004
detection:
  selection_defender:
    TargetObject|contains:
      - '\Policies\Microsoft\Windows Defender\DisableAntiSpyware'
      - '\Policies\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring'
    Details: 'DWORD (0x00000001)'
  selection_firewall:
    TargetObject|contains:
      - '\Services\SharedAccess\Parameters\FirewallPolicy\'
    TargetObject|endswith: '\EnableFirewall'
    Details: 'DWORD (0x00000000)'
  condition: selection_defender or selection_firewall
falsepositives:
  - Authorized endpoint security migrations via GPO or MDM
"#,
        ),
        (
            "starter://ifeo_appcompat_persistence.yml",
            r#"title: IFEO Debugger or AppCompat Shim Persistence
id: 6d6a1a4e-8b3d-4c5a-9b1f-111111111107
status: stable
level: high
description: Detects Image File Execution Options debugger hijacking or Application Compatibility shim registration.
logsource:
  category: registry_event
  product: windows
tags:
  - attack.persistence
  - attack.privilege_escalation
  - attack.t1546.012
  - attack.t1546.011
detection:
  selection_ifeo:
    TargetObject|contains: '\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\'
    TargetObject|endswith: '\Debugger'
  selection_shim:
    TargetObject|contains:
      - '\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB\'
      - '\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Custom\'
  condition: selection_ifeo or selection_shim
falsepositives:
  - Authorized application compatibility testing or developer debugging
"#,
        ),
        (
            "starter://lolbin_outbound_network.yml",
            r#"title: Suspicious LOLBin Outbound Network Connection
id: 6d6a1a4e-8b3d-4c5a-9b1f-111111111108
status: stable
level: high
description: Detects Living-off-the-Land binaries initiating outbound network connections commonly used for staging or C2.
logsource:
  category: network_connection
  product: windows
tags:
  - attack.command_and_control
  - attack.defense_evasion
  - attack.t1105
  - attack.t1218
detection:
  selection:
    Image|endswith:
      - '\certutil.exe'
      - '\mshta.exe'
      - '\msbuild.exe'
      - '\regsvr32.exe'
      - '\cmstp.exe'
      - '\hh.exe'
  condition: selection
falsepositives:
  - Legitimate enterprise certificate revocation checks by certutil.exe
"#,
        ),
        (
            "starter://sysinternals_eula_acceptance.yml",
            r#"title: Sysinternals Tool EULA Registry Acceptance
id: 6d6a1a4e-8b3d-4c5a-9b1f-111111111109
status: stable
level: low
description: Detects first-time Sysinternals tool execution via EulaAccepted registry key creation.
logsource:
  category: registry_event
  product: windows
tags:
  - attack.resource_development
  - attack.execution
  - attack.t1588.002
detection:
  selection:
    TargetObject|contains: '\Software\Sysinternals\'
    TargetObject|endswith: '\EulaAccepted'
  condition: selection
falsepositives:
  - Legitimate IT and SOC troubleshooting with Sysinternals utilities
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
