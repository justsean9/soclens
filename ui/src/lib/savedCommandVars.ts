export type SavedCommandScope = "personal" | "shared";

export type SavedCommandCategory =
  | "hunt"
  | "triage"
  | "detection"
  | "osint"
  | "reporting"
  | "custom";

export interface SavedCommandItem {
  id: string;
  workspace_id: string;
  title: string;
  description: string;
  prompt_template: string;
  category: SavedCommandCategory | string;
  scope: SavedCommandScope;
  owner: string;
  default_persona_id?: string | null;
  default_lookback?: string | null;
  is_builtin: boolean;
  use_count: number;
  sort_order: number;
  created_at: string;
  updated_at: string;
}

export interface SaveSavedCommandPayload {
  id?: string | null;
  title: string;
  description: string;
  prompt_template: string;
  category: SavedCommandCategory | string;
  scope: SavedCommandScope;
  default_persona_id?: string | null;
  default_lookback?: string | null;
  sort_order?: number;
}

export const SAVED_COMMAND_CATEGORIES: ReadonlyArray<{ id: SavedCommandCategory; label: string }> = [
  { id: "hunt", label: "Threat Hunt" },
  { id: "triage", label: "Alert Triage" },
  { id: "detection", label: "Detection" },
  { id: "osint", label: "OSINT" },
  { id: "reporting", label: "Reporting" },
  { id: "custom", label: "Custom" },
];

export const SAVED_COMMAND_LOOKBACKS: ReadonlyArray<{ value: string; label: string }> = [
  { value: "-1h", label: "Last 1 Hour (-1h)" },
  { value: "-4h", label: "Last 4 Hours (-4h)" },
  { value: "-24h", label: "Last 24 Hours (-24h)" },
  { value: "-7d", label: "Last 7 Days (-7d)" },
  { value: "-30d", label: "Last 30 Days (-30d)" },
];

const TEMPLATE_VAR_SOURCE = /\{\{([a-zA-Z0-9_ -]{1,40})\}\}/g.source;
const MAX_TEMPLATE_VARS = 12;

export function extractTemplateVariables(template: string): string[] {
  if (!template) return [];
  const seen = new Set<string>();
  const vars: string[] = [];
  const regex = new RegExp(TEMPLATE_VAR_SOURCE, "g");
  let match: RegExpExecArray | null;
  while ((match = regex.exec(template)) !== null) {
    const name = match[1].trim();
    if (!name || seen.has(name)) continue;
    seen.add(name);
    vars.push(name);
    if (vars.length >= MAX_TEMPLATE_VARS) break;
  }
  return vars;
}

export function interpolateTemplate(template: string, values: Record<string, string>): string {
  if (!template) return "";
  return template.replace(new RegExp(TEMPLATE_VAR_SOURCE, "g"), (fullMatch, rawName: string) => {
    const trimmed = rawName.trim();
    if (Object.prototype.hasOwnProperty.call(values, rawName)) return values[rawName] ?? "";
    if (Object.prototype.hasOwnProperty.call(values, trimmed)) return values[trimmed] ?? "";
    return fullMatch;
  });
}

const EPOCH = "2026-01-01T00:00:00Z";
const mkBuiltin = (
  id: string,
  sort_order: number,
  category: SavedCommandCategory,
  default_lookback: string,
  title: string,
  description: string,
  prompt_template: string,
): SavedCommandItem => ({
  id, workspace_id: "default", title, description, prompt_template, category,
  scope: "shared", owner: "system", default_persona_id: null, default_lookback,
  is_builtin: true, use_count: 0, sort_order, created_at: EPOCH, updated_at: EPOCH,
});

export const DEFAULT_BUILTIN_SAVED_COMMANDS: SavedCommandItem[] = [
  mkBuiltin("builtin_triage_high", 1, "triage", "-24h", "Triage High-Severity Alerts",
    "Review open high/critical alerts for a tenant and prioritize immediate containment.",
    "/triage Prioritize open high and critical alerts for {{tenant}} across the active lookback window. Summarize blast radius, affected hosts, and recommended actions."),
  mkBuiltin("builtin_hunt_powershell", 2, "hunt", "-24h", "Hunt Suspicious PowerShell",
    "Hypothesis-driven SIEM & EDR sweep for encoded commands and LOLBin child processes.",
    "Hunt for suspicious PowerShell execution (encoded commands, download cradles, AMSI bypass, or Office/WMI parent chains) and correlate findings across SIEM and EDR."),
  mkBuiltin("builtin_enrich_ioc", 3, "osint", "-7d", "Enrich IOC Bundle",
    "Enrich an IP, domain, URL, or hash across passive OSINT and local workspace sightings.",
    "/ioc {{indicator}} — Enrich across passive OSINT feeds and local sightings, synthesize verdict confidence, and propose next pivot queries."),
  mkBuiltin("builtin_draft_sigma", 4, "detection", "-7d", "Draft Sigma Detection Rule",
    "Author a Sigma YAML rule and transpile to Splunk SPL, CIM tstats, and S1QL.",
    "/sigma Draft a production-ready Sigma detection rule for {{behavior}} with realistic false-positive exclusions and MITRE ATT&CK tags."),
  mkBuiltin("builtin_lateral_movement", 5, "hunt", "-7d", "Investigate Lateral Movement",
    "Pivot on RDP, SMB, WinRM, and Kerberos anomalies for a target host or user.",
    "Investigate potential lateral movement involving {{host_or_user}} across RDP, SMB, WinRM, PsExec, and Kerberos authentication telemetry."),
  mkBuiltin("builtin_exec_brief", 6, "reporting", "-24h", "Executive Incident Brief",
    "Generate a structured BLUF, timeline, IOC table, and containment checklist.",
    "/report Produce an executive incident brief with BLUF, verified timeline, affected assets, confirmed IOCs, and prioritized containment actions."),
];
