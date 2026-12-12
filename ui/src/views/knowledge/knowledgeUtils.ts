import type { EntityKind, SocLearningEntry } from "../../types";

export const KNOWLEDGE_CATEGORIES = [
  "environment_fact",
  "false_positive_baseline",
  "false_positive",
  "fp_baseline",
  "scanner",
  "host_role",
  "environment",
  "triage_runbook",
  "playbook",
  "escalation_rule",
  "benign_tool",
  "watchlist",
  "threat_pattern",
  "takeaway",
] as const;

export const SPECULATIVE_TERMS = [
  "maybe",
  "probably",
  "might be",
  "consider checking",
  "could possibly",
];

export const SECRET_PATTERN =
  /(sk-[a-z0-9]{10,}|ghp_[a-z0-9]{10,}|xoxb-[a-z0-9-]+|bearer\s+[a-z0-9._-]{12,})/i;

export interface LessonGuardReport {
  hasSecret: boolean;
  issues: string[];
}

export function evaluateLessonGuard(title: string, lesson: string): LessonGuardReport {
  const issues: string[] = [];
  const hasSecret = SECRET_PATTERN.test(lesson) || SECRET_PATTERN.test(title);
  if (hasSecret) {
    issues.push("Potential secret/token string detected — redact before saving or approving.");
  }
  const lowerLesson = lesson.toLowerCase();
  for (const term of SPECULATIVE_TERMS) {
    if (lowerLesson.includes(term)) {
      issues.push(`Speculative phrasing detected ("${term}") — prefer deterministic facts.`);
      break;
    }
  }
  return { hasSecret, issues };
}

export function formatEntryCount(count: number): string {
  return count === 1 ? "1 entry" : `${count} entries`;
}

export function formatKnowledgeTimestamp(iso: string, timezone?: string): string {
  if (!iso) return "—";
  try {
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return iso;
    const tz = timezone && timezone !== "local" ? timezone : undefined;
    return dt.toLocaleString("en-US", {
      timeZone: tz,
      month: "short",
      day: "numeric",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return iso;
  }
}

const CATEGORY_LABELS: Record<string, string> = {
  false_positive: "False-Positive Baseline",
  false_positive_baseline: "False-Positive Baseline",
  fp_baseline: "False-Positive Baseline",
  scanner: "Authorized Scanner",
  host_role: "Host / Asset Role",
  environment: "Environment Architecture",
  environment_fact: "Environment Fact",
  environment_baseline: "Environment Baseline",
  chat_takeaway: "Analyst Takeaway",
  takeaway: "Analyst Takeaway",
  passive_discovery: "Auto-Discovered Context",
  closeout_pattern: "Alert Closeout Pattern",
  closeout_lesson: "Alert Closeout Lesson",
  threat_pattern: "Known Threat Pattern",
  triage_runbook: "Triage Runbook",
  playbook: "Response Playbook",
  escalation_rule: "Escalation Rule",
  benign_tool: "Authorized Admin Tool",
  watchlist: "Watchlist Context",
  general: "General Knowledge",
  pattern: "Detection Pattern",
};

const SOURCE_LABELS: Record<string, string> = {
  manual_ui: "Analyst-Entered",
  manual: "Analyst-Entered",
  analyst: "Analyst-Entered",
  chat: "Threat Hunt Chat",
  chat_learn_command: "Chat /learn",
  slash_learn_ai: "Chat /learn",
  queue_closeout: "Alert Closeout (Opt-in)",
  drift_teach: "Entity Drift Teach",
  splunk_es: "Splunk ES",
};

const ENTITY_KIND_LABELS: Record<string, string> = {
  host: "Host",
  ip: "IP Address",
  user: "User",
  service_account: "Service Account",
  process: "Process",
  domain: "Domain",
  url: "URL",
  email: "Email",
  hash: "File Hash",
  mitre_technique: "MITRE ATT&CK",
  change_ticket: "Change Ticket",
  rule: "Detection Rule",
  splunk_index: "Splunk Index",
  cve: "CVE",
};

const RELATION_LABELS: Record<string, string> = {
  runs_process: "Runs Process",
  spawned_process: "Spawned Process",
  accessed_process: "Accessed Process",
  logged_on_host: "Logged On Host",
  executed_process: "Executed Process",
  uses_ip: "Uses IP",
  communicates_with: "Communicates With",
  forwards_mail_to: "Forwards Mail To",
  authorized_by: "Authorized By Ticket",
  triggered_rule: "Triggered Rule",
  maps_to_technique: "Maps To MITRE",
  logs_to_index: "Logs To Index",
  described_by_knowledge: "Described By Rule",
  observed_with: "Observed With",
};

export function formatCategoryLabel(raw: string): string {
  const key = raw.trim().toLowerCase();
  if (CATEGORY_LABELS[key]) return CATEGORY_LABELS[key];
  return raw
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .trim() || "General";
}

export function formatSourceLabel(raw: string): string {
  const key = raw.trim().toLowerCase();
  if (SOURCE_LABELS[key]) return SOURCE_LABELS[key];
  return raw
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .trim() || "Unknown";
}

export function formatEntityKindLabel(kind: EntityKind | string): string {
  const key = String(kind).trim().toLowerCase();
  return ENTITY_KIND_LABELS[key] ?? formatCategoryLabel(key);
}

export function formatRelationLabel(rel: string): string {
  const key = rel.trim().toLowerCase();
  return RELATION_LABELS[key] ?? formatCategoryLabel(key);
}

export function computePerTenantPrefixChars(
  entries: SocLearningEntry[],
  tenantScopeFilter?: string,
): number {
  const target = (tenantScopeFilter ?? "").trim().toLowerCase();
  const approved = entries.filter((e) => e.status === "approved");
  if (!target || target === "__all__" || target === "all") {
    // Compute max per-tenant budget across tenants (matching actual runtime injection per turn)
    const globalChars = approved
      .filter((e) => e.tenant_id.toLowerCase() === "global")
      .reduce((acc, e) => acc + e.title.length + e.lesson.length + 24, 0);
    const byTenant = new Map<string, number>();
    for (const e of approved) {
      const tid = e.tenant_id.toLowerCase();
      if (tid === "global") continue;
      byTenant.set(tid, (byTenant.get(tid) ?? 0) + e.title.length + e.lesson.length + 24);
    }
    let maxTenant = 0;
    for (const v of byTenant.values()) {
      if (v > maxTenant) maxTenant = v;
    }
    return Math.min(2500, globalChars + maxTenant);
  }
  return Math.min(
    2500,
    approved
      .filter((e) => e.tenant_id.toLowerCase() === target || e.tenant_id.toLowerCase() === "global")
      .reduce((acc, e) => acc + e.title.length + e.lesson.length + 24, 0),
  );
}
