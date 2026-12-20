import type { AlertQueueItem, ProviderDescriptor } from "../types";
import { isAlertClosed, isStatusClosed, resolveProviderDescriptor } from "./alertProviders";

/**
 * @deprecated SLA tracking was removed in the Queue redesign.
 * Retained strictly as minimal no-op compatibility stubs for unowned files
 * (`ShiftHandoffModal.tsx`, `QueueCloseoutModals.tsx`, `useQueueFilteringAndSort.ts`,
 * `queueQueryParser.ts`, and older tests) until reconciliation finishes.
 */
export interface QueueSlaConfig {
  enabled: boolean;
  criticalMins: number;
  highMins: number;
  mediumMins: number;
  lowMins: number;
}

/** @deprecated SLA tracking has been removed. */
export const DEFAULT_QUEUE_SLA_CONFIG: QueueSlaConfig = {
  enabled: false,
  criticalMins: 0,
  highMins: 0,
  mediumMins: 0,
  lowMins: 0,
};

/** @deprecated SLA tracking has been removed. */
export type SlaStatusKind = "on_track" | "at_risk" | "breached" | "closed";

/** @deprecated SLA tracking has been removed. */
export interface AlertSlaEvaluation {
  status: SlaStatusKind;
  targetMins: number;
  elapsedMins: number;
  remainingMins: number;
  label: string;
}

/** @deprecated Use `isStatusClosed` from `./alertProviders`. */
export function isAlertClosedStatus(
  status: string,
  provider?: ProviderDescriptor | null,
): boolean {
  return isStatusClosed(status, provider);
}

/** @deprecated SLA tracking has been removed; always returns `0`. */
export function targetMinutesForSeverity(_severity: string, _cfg: QueueSlaConfig): number {
  return 0;
}

/** @deprecated SLA tracking has been removed; always returns `""`. */
export function formatMinutesCompact(_mins: number): string {
  return "";
}

/** @deprecated SLA tracking has been removed; returns an inert empty evaluation. */
export function computeAlertSla(
  _alert: AlertQueueItem,
  _cfg: QueueSlaConfig = DEFAULT_QUEUE_SLA_CONFIG,
  _nowMs: number = Date.now(),
  _provider?: ProviderDescriptor | null,
): AlertSlaEvaluation {
  return {
    status: "closed",
    targetMins: 0,
    elapsedMins: 0,
    remainingMins: 0,
    label: "",
  };
}

/** Build a Shift Handoff Digest without any SLA metrics or sections. */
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
    `- **Open Queue:** ${openAlerts.length} (${critHigh.length} Critical/High)`,
    `- **Active AI Runs:** ${args.activeRunsCount ?? 0} | **Pending Knowledge Reviews:** ${args.pendingKnowledgeCount ?? 0}`,
    "",
  ];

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
