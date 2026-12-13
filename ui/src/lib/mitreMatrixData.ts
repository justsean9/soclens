import type { AlertQueueItem, SigmaLibraryEntry } from "../types";

export interface MitreTechniqueDef {
  id: string;
  name: string;
  tacticId: string;
}

export interface MitreTacticCol {
  id: string;
  name: string;
  techniques: MitreTechniqueDef[];
}

export const MITRE_ENTERPRISE_MATRIX: MitreTacticCol[] = [
  {
    id: "TA0043",
    name: "Reconnaissance",
    techniques: [
      { id: "T1595", name: "Active Scanning", tacticId: "TA0043" },
      { id: "T1592", name: "Gather Victim Host Info", tacticId: "TA0043" },
      { id: "T1589", name: "Gather Victim Identity", tacticId: "TA0043" },
    ],
  },
  {
    id: "TA0042",
    name: "Resource Dev",
    techniques: [
      { id: "T1583", name: "Acquire Infrastructure", tacticId: "TA0042" },
      { id: "T1587", name: "Develop Capabilities", tacticId: "TA0042" },
      { id: "T1588", name: "Obtain Capabilities", tacticId: "TA0042" },
    ],
  },
  {
    id: "TA0001",
    name: "Initial Access",
    techniques: [
      { id: "T1566", name: "Phishing", tacticId: "TA0001" },
      { id: "T1566.001", name: "Spearphishing Attachment", tacticId: "TA0001" },
      { id: "T1078", name: "Valid Accounts", tacticId: "TA0001" },
      { id: "T1190", name: "Exploit Public App", tacticId: "TA0001" },
    ],
  },
  {
    id: "TA0002",
    name: "Execution",
    techniques: [
      { id: "T1059", name: "Command & Scripting", tacticId: "TA0002" },
      { id: "T1059.001", name: "PowerShell", tacticId: "TA0002" },
      { id: "T1047", name: "WMI Execution", tacticId: "TA0002" },
      { id: "T1204", name: "User Execution", tacticId: "TA0002" },
    ],
  },
  {
    id: "TA0003",
    name: "Persistence",
    techniques: [
      { id: "T1053.005", name: "Scheduled Task", tacticId: "TA0003" },
      { id: "T1547.001", name: "Registry Run Keys", tacticId: "TA0003" },
      { id: "T1136", name: "Create Account", tacticId: "TA0003" },
      { id: "T1543.003", name: "Windows Service", tacticId: "TA0003" },
    ],
  },
  {
    id: "TA0004",
    name: "Priv Escalation",
    techniques: [
      { id: "T1548", name: "Abuse Elevation Control", tacticId: "TA0004" },
      { id: "T1134", name: "Access Token Manip", tacticId: "TA0004" },
      { id: "T1068", name: "Exploit Priv Escalation", tacticId: "TA0004" },
    ],
  },
  {
    id: "TA0005",
    name: "Defense Evasion",
    techniques: [
      { id: "T1027", name: "Obfuscated Files", tacticId: "TA0005" },
      { id: "T1218", name: "Signed Binary Proxy", tacticId: "TA0005" },
      { id: "T1562", name: "Impair Defenses", tacticId: "TA0005" },
      { id: "T1070", name: "Indicator Removal", tacticId: "TA0005" },
    ],
  },
  {
    id: "TA0006",
    name: "Credential Access",
    techniques: [
      { id: "T1003", name: "OS Credential Dumping", tacticId: "TA0006" },
      { id: "T1003.001", name: "LSASS Memory", tacticId: "TA0006" },
      { id: "T1003.002", name: "Security Account Mgr", tacticId: "TA0006" },
      { id: "T1621", name: "MFA Request Generation", tacticId: "TA0006" },
      { id: "T1110", name: "Brute Force", tacticId: "TA0006" },
    ],
  },
  {
    id: "TA0007",
    name: "Discovery",
    techniques: [
      { id: "T1087", name: "Account Discovery", tacticId: "TA0007" },
      { id: "T1082", name: "System Info Discovery", tacticId: "TA0007" },
      { id: "T1046", name: "Network Service Scan", tacticId: "TA0007" },
    ],
  },
  {
    id: "TA0008",
    name: "Lateral Movement",
    techniques: [
      { id: "T1021.002", name: "SMB / Admin Shares", tacticId: "TA0008" },
      { id: "T1021.001", name: "Remote Desktop (RDP)", tacticId: "TA0008" },
      { id: "T1550", name: "Use Alternate Auth", tacticId: "TA0008" },
    ],
  },
  {
    id: "TA0009",
    name: "Collection",
    techniques: [
      { id: "T1114.003", name: "Email Forwarding Rule", tacticId: "TA0009" },
      { id: "T1560", name: "Archive Collected Data", tacticId: "TA0009" },
    ],
  },
  {
    id: "TA0011",
    name: "Command & Control",
    techniques: [
      { id: "T1071.001", name: "Web Protocols", tacticId: "TA0011" },
      { id: "T1105", name: "Ingress Tool Transfer", tacticId: "TA0011" },
      { id: "T1572", name: "Protocol Tunneling", tacticId: "TA0011" },
    ],
  },
  {
    id: "TA0010",
    name: "Exfiltration",
    techniques: [
      { id: "T1041", name: "Exfil Over C2 Channel", tacticId: "TA0010" },
      { id: "T1567", name: "Exfil Over Web Service", tacticId: "TA0010" },
    ],
  },
  {
    id: "TA0040",
    name: "Impact",
    techniques: [
      { id: "T1490", name: "Inhibit System Recovery", tacticId: "TA0040" },
      { id: "T1486", name: "Data Encrypted for Impact", tacticId: "TA0040" },
      { id: "T1489", name: "Service Stop", tacticId: "TA0040" },
    ],
  },
];

export interface TechniqueHeatmapCell {
  technique: MitreTechniqueDef;
  alertHits: AlertQueueItem[];
  sigmaRules: SigmaLibraryEntry[];
  peakSeverity: string;
  isGap: boolean;
}

export interface MitreHeatmapSummary {
  cellsById: Record<string, TechniqueHeatmapCell>;
  observedCount: number;
  sigmaCoveredCount: number;
  activeGapCount: number;
}

function extractMitreTechniqueIds(text: string): string[] {
  const matches = text.match(/(?:attack\.)?(T\d{4}(?:\.\d{3})?)/gi) ?? [];
  return Array.from(new Set(matches.map((t) => t.replace(/^attack\./i, "").toUpperCase())));
}

export function buildMitreHeatmap(
  queueItems: AlertQueueItem[],
  sigmaLibrary: SigmaLibraryEntry[],
): MitreHeatmapSummary {
  const cellsById: Record<string, TechniqueHeatmapCell> = {};
  for (const col of MITRE_ENTERPRISE_MATRIX) {
    for (const tech of col.techniques) {
      cellsById[tech.id] = {
        technique: tech,
        alertHits: [],
        sigmaRules: [],
        peakSeverity: "",
        isGap: false,
      };
    }
  }

  for (const alert of queueItems) {
    const ext = alert as AlertQueueItem & {
      mitre_techniques?: string[];
      tags?: string[];
    };
    const hay = [
      ...(ext.mitre_techniques ?? []),
      ...(alert.evidence?.network?.mitre_techniques ?? []),
      ...(ext.tags ?? []),
      alert.title,
      alert.summary,
      ...(alert.entities ?? []),
      JSON.stringify(alert.raw_json ?? {}),
    ]
      .filter(Boolean)
      .join(" ");
    const found = extractMitreTechniqueIds(hay);
    const matchedCellIds = new Set<string>();
    for (const tid of found) {
      const parent = tid.split(".")[0];
      const cell = cellsById[tid] ?? cellsById[parent];
      if (cell && !matchedCellIds.has(cell.technique.id)) {
        matchedCellIds.add(cell.technique.id);
        cell.alertHits.push(alert);
        if (!cell.peakSeverity || alert.severity.toLowerCase() === "critical") {
          cell.peakSeverity = alert.severity.toLowerCase();
        }
      }
    }
  }

  for (const rule of sigmaLibrary) {
    const hay = `${rule.title} ${(rule.mitre_tags ?? []).join(" ")} ${rule.yaml}`;
    const found = extractMitreTechniqueIds(hay);
    const matchedCellIds = new Set<string>();
    for (const tid of found) {
      const parent = tid.split(".")[0];
      const cell = cellsById[tid] ?? cellsById[parent];
      if (cell && !matchedCellIds.has(cell.technique.id)) {
        matchedCellIds.add(cell.technique.id);
        cell.sigmaRules.push(rule);
      }
    }
  }

  let observedCount = 0;
  let sigmaCoveredCount = 0;
  let activeGapCount = 0;
  for (const cell of Object.values(cellsById)) {
    if (cell.alertHits.length > 0) observedCount += 1;
    if (cell.sigmaRules.length > 0) sigmaCoveredCount += 1;
    if (cell.alertHits.length > 0 && cell.sigmaRules.length === 0) {
      cell.isGap = true;
      activeGapCount += 1;
    }
  }

  return { cellsById, observedCount, sigmaCoveredCount, activeGapCount };
}
