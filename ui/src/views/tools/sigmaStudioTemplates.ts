import type { SigmaDialect } from "../../ipc/sigmaStudioApi";

export interface SigmaTemplateOption {
  id: string;
  label: string;
  description: string;
  yaml: string;
}

export interface SigmaPipelineOption {
  value: string;
  label: string;
}

export interface SigmaDialectMeta {
  id: SigmaDialect;
  label: string;
  fullName: string;
  liveTarget?: "splunk" | "loki";
}

export const SIGMA_DIALECT_META: readonly SigmaDialectMeta[] = [
  { id: "spl", label: "SPL", fullName: "Splunk SPL", liveTarget: "splunk" },
  { id: "kql", label: "KQL", fullName: "Microsoft Sentinel KQL" },
  { id: "logql", label: "LogQL", fullName: "Grafana Loki LogQL", liveTarget: "loki" },
  { id: "s1ql", label: "S1QL", fullName: "SentinelOne S1QL" },
] as const;

export const SIGMA_PIPELINE_OPTIONS: readonly SigmaPipelineOption[] = [
  { value: "__default__", label: "Default (No Pipeline)" },
  { value: "splunk_cim", label: "Splunk CIM" },
  { value: "splunk_windows", label: "Splunk Windows Sysmon" },
  { value: "sentinel_kql", label: "Microsoft Sentinel KQL" },
  { value: "loki_json", label: "Grafana Loki JSON" },
  { value: "sentinelone", label: "SentinelOne Deep Visibility" },
] as const;

export const SIGMA_STARTER_TEMPLATES: readonly SigmaTemplateOption[] = [
  {
    id: "encoded_powershell",
    label: "Encoded PowerShell Execution",
    description: "Detects powershell.exe or pwsh.exe launched with -EncodedCommand",
    yaml: `title: Suspicious Encoded PowerShell Execution
id: 9f3c1e72-4a2b-4d6e-9c12-71a04f290001
status: test
description: Detects PowerShell invoked with -EncodedCommand or -enc flag
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
  condition: selection
level: high
tags:
  - attack.execution
  - attack.t1059.001
`,
  },
  {
    id: "linux_auth_bruteforce",
    label: "Linux SSH Failed Auth Burst (Loki / Syslog)",
    description: "Matches repeated sshd authentication failures in Linux syslog streams",
    yaml: `title: Linux SSH Authentication Failure
id: 6b4d2e11-8c3a-4f19-a014-82c19e440002
status: experimental
description: Detects failed SSH login attempts in Linux auth logs
logsource:
  product: linux
  service: sshd
detection:
  selection:
    message|contains:
      - 'Failed password for'
      - 'Invalid user'
  condition: selection
level: medium
tags:
  - attack.credential_access
  - attack.t1110
`,
  },
  {
    id: "lsass_credential_dump",
    label: "LSASS Memory Access Attempt",
    description: "Detects suspicious process access targeting lsass.exe",
    yaml: `title: Suspicious LSASS Memory Access
id: 3a9e7c55-2b18-4b71-9e08-51d2a7910003
status: test
description: Detects non-system processes accessing lsass.exe with credential read rights
logsource:
  category: process_access
  product: windows
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess|contains:
      - '0x1010'
      - '0x1410'
  filter_system:
    SourceImage|startswith: 'C:\\Windows\\System32\\'
  condition: selection and not filter_system
level: critical
tags:
  - attack.credential_access
  - attack.t1003.001
`,
  },
];
