import type { AlertQueueItem, ProviderDescriptor } from "../types";
import { isAlertClosed, isStatusClosed, resolveProviderDescriptor } from "./alertProviders";

export interface QueueSlaConfig {
  enabled: boolean;
  criticalMins: number;
  highMins: number;
  mediumMins: number;
  lowMins: number;
}

export const DEFAULT_QUEUE_SLA_CONFIG: QueueSlaConfig = {
  enabled: true,
  criticalMins: 15,
  highMins: 60,
  mediumMins: 240,
  lowMins: 1440,
};

export type SlaStatusKind = "on_track" | "at_risk" | "breached" | "closed";

export interface AlertSlaEvaluation {
  status: SlaStatusKind;
  targetMins: number;
  elapsedMins: number;
  remainingMins: number;
  label: string;
}

export function isAlertClosedStatus(
  status: string,
  provider?: ProviderDescriptor | null,
): boolean {
  return isStatusClosed(status, provider);
}

export function targetMinutesForSeverity(severity: string, cfg: QueueSlaConfig): number {
  switch (severity.trim().toLowerCase()) {
    case "critical":
    case "p1":
      return Math.max(1, cfg.criticalMins);
    case "high":
    case "p2":
      return Math.max(1, cfg.highMins);
    case "medium":
    case "moderate":
    case "p3":
      return Math.max(1, cfg.mediumMins);
    default:
      return Math.max(1, cfg.lowMins);
  }
}

export function formatMinutesCompact(mins: number): string {
  const abs = Math.abs(Math.round(mins));
  if (abs < 60) return `${abs}m`;
  if (abs >= 1440) {
    const days = Math.floor(abs / 1440);
    const hrs = Math.floor((abs % 1440) / 60);
    return `${days}d ${hrs}h`;
  }
  const hrs = Math.floor(abs / 60);
  const rem = abs % 60;
  return rem > 0 ? `${hrs}h ${rem}m` : `${hrs}h`;
}

export function computeAlertSla(
  alert: AlertQueueItem,
  cfg: QueueSlaConfig = DEFAULT_QUEUE_SLA_CONFIG,
  nowMs: number = Date.now(),
  provider?: ProviderDescriptor | null,
): AlertSlaEvaluation {
  const targetMins = targetMinutesForSeverity(alert.severity, cfg);
  if (isAlertClosed(alert, provider)) {
    return {
      status: "closed",
      targetMins,
      elapsedMins: 0,
      remainingMins: targetMins,
      label: "SLA Met",
    };
  }
  const occurredMs = Date.parse(alert.occurred_at);
  const elapsedMins = Number.isFinite(occurredMs)
    ? Math.max(0, Math.round((nowMs - occurredMs) / 60000))
    : 0;
  const remainingMins = targetMins - elapsedMins;
  if (remainingMins < 0) {
    return {
      status: "breached",
      targetMins,
      elapsedMins,
      remainingMins,
      label: `SLA -${formatMinutesCompact(remainingMins)}`,
    };
  }
  if (remainingMins <= Math.max(5, Math.round(targetMins * 0.25))) {
    return {
      status: "at_risk",
      targetMins,
      elapsedMins,
      remainingMins,
      label: `${formatMinutesCompact(remainingMins)} left`,
    };
  }
  return {
    status: "on_track",
    targetMins,
    elapsedMins,
    remainingMins,
    label: `${formatMinutesCompact(remainingMins)} left`,
  };
}

export function buildShiftHandoffDigest(args: {
  alerts: AlertQueueItem[];
  slaConfig: QueueSlaConfig;
  analystId: string;
  pendingKnowledgeCount?: number;
  activeRunsCount?: number;
  nowMs?: number;
  providers?: ProviderDescriptor[];
  resolveProvider?: (source: string) => ProviderDescriptor | null | undefined;
}): string {
  const now = args.nowMs ?? Date.now();
  const resolveProv = (source: string): ProviderDescriptor | null | undefined => {
    if (args.resolveProvider) return args.resolveProvider(source);
    if (args.providers?.length) return resolveProviderDescriptor(source, args.providers);
    return undefined;
  };
  const openAlerts = args.alerts.filter((a) => !isAlertClosed(a, resolveProv(a.source)));
  const evaluated = openAlerts.map((a) => ({
    alert: a,
    sla: computeAlertSla(a, args.slaConfig, now, resolveProv(a.source)),
  }));
  const breached = evaluated.filter((x) => x.sla.status === "breached");
  const atRisk = evaluated.filter((x) => x.sla.status === "at_risk");
  const critHigh = openAlerts.filter((a) => {
    const s = a.severity.toLowerCase();
    return s === "critical" || s === "high";
  });
  const mine = openAlerts.filter(
    (a) => args.analystId && a.assignee.toLowerCase() === args.analystId.toLowerCase(),
  );

  const lines: string[] = [
    `# SOC Shift Handoff Digest`,
    `- **Outgoing Analyst:** ${args.analystId || "unassigned"}`,
    `- **Generated:** ${new Date(now).toISOString()}`,
    `- **Open Queue:** ${openAlerts.length} (${critHigh.length} Critical/High) | **SLA Breached:** ${breached.length} | **At Risk:** ${atRisk.length}`,
    `- **Active AI Runs:** ${args.activeRunsCount ?? 0} | **Pending Knowledge Reviews:** ${args.pendingKnowledgeCount ?? 0}`,
    "",
  ];

  if (breached.length > 0 || atRisk.length > 0) {
    lines.push("## Priority SLA Risks & Breaches");
    for (const item of [...breached, ...atRisk].slice(0, 10)) {
      lines.push(
        `- **[${item.alert.severity.toUpperCase()}] ${item.alert.title}** (${item.alert.source}, ${item.sla.label}) — Owner: ${item.alert.assignee || "Unassigned"}`,
      );
    }
    lines.push("");
  }

  if (mine.length > 0) {
    lines.push("## Assigned to Outgoing Analyst");
    for (const a of mine.slice(0, 8)) {
      lines.push(`- [${a.severity.toUpperCase()}] ${a.title} (${a.status})`);
    }
    lines.push("");
  }

  lines.push("## Handoff Notes");
  lines.push("- Review open P1/P2 items and pending Knowledge proposals at shift start.");
  return lines.join("\n");
}
