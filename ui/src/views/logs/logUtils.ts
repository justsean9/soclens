import type { ForensicAuditLog } from "../../types";
import type { LogStreamKind } from "./LogsFilterBar";

export interface NormalizedLogEntry {
  raw: ForensicAuditLog;
  id: string;
  stream: Exclude<LogStreamKind, "ALL">;
  level: "INFO" | "WARN" | "ERROR" | "BLOCKED" | "AUDIT";
  blocked: boolean;
  service: string;
  module: string;
  runId: string;
  formattedTime: string;
  ocsf: Record<string, unknown>;
}

export function formatInTimezone(iso: string, timezone: string): string {
  try {
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return iso;
    return dt.toLocaleString("en-US", {
      timeZone: timezone === "local" ? undefined : timezone,
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}

export function classifyLog(entry: ForensicAuditLog, timezone: string): NormalizedLogEntry {
  const action = (entry.action || "").toLowerCase();
  const status = (entry.status || "").toLowerCase();
  const detail = (entry.detail || "").toLowerCase();
  const target = (entry.target || "").toLowerCase();

  const blocked =
    status.includes("block") ||
    status.includes("denied") ||
    action.includes("block") ||
    detail.includes("blocked");

  let stream: Exclude<LogStreamKind, "ALL"> = "APP_RUNTIME";
  if (
    status.includes("error") ||
    status.includes("fail") ||
    status.includes("denied") ||
    action.includes("error")
  ) {
    stream = "API_ERROR";
  } else if (
    action.includes("http") ||
    action.includes("wire") ||
    action.includes("sync") ||
    action.includes("pam") ||
    action.includes("oauth") ||
    action.includes("probe")
  ) {
    stream = "HTTP_WIRE";
  } else if (
    action.includes("ai") ||
    action.includes("chat") ||
    action.includes("llm") ||
    action.includes("spl") ||
    action.includes("sigma") ||
    action.includes("knowledge") ||
    action.includes("kill_switch") ||
    action.includes("policy") ||
    blocked
  ) {
    stream = "AI_AUDIT";
  } else if (
    action.includes("ui") ||
    action.includes("theme") ||
    action.includes("pref") ||
    action.includes("setting") ||
    action.includes("profile")
  ) {
    stream = "UI_AUDIT";
  }

  let level: NormalizedLogEntry["level"] = "INFO";
  if (blocked) level = "BLOCKED";
  else if (status.includes("error") || status.includes("fail")) level = "ERROR";
  else if (status.includes("warn")) level = "WARN";
  else if (stream === "AI_AUDIT") level = "AUDIT";

  const runMatch =
    (entry.target || "").match(/(run[_-][A-Za-z0-9_-]+)/i) ||
    (entry.detail || "").match(/(run[_-][A-Za-z0-9_-]+)/i);
  const runId = runMatch?.[1] ?? "";

  const service =
    action.includes("splunk") || target.includes("splunk")
      ? "splunk"
      : action.includes("s1") || action.includes("sentinel")
        ? "sentinelone"
        : action.includes("rf") || action.includes("recorded")
          ? "recorded_future"
          : stream === "AI_AUDIT"
            ? "ai_orchestrator"
            : "soclens_core";

  const moduleName = (entry.action || "").split(".")[0] || entry.action || "runtime";

  const ocsf: Record<string, unknown> = {
    metadata: { version: "1.3.0", product: { name: "SOCLens", vendor_name: "SOCLens" } },
    category_uid: 6,
    category_name: "Application Activity",
    class_uid: 6003,
    class_name: "API Activity",
    activity_name: entry.action,
    time: entry.created_at,
    severity: level,
    status: entry.status,
    actor: { user: { uid: entry.actor } },
    message: entry.detail,
    unmapped: { target: entry.target, stream, run_id: runId || undefined },
  };

  return {
    raw: entry,
    id: entry.id,
    stream,
    level,
    blocked,
    service,
    module: moduleName,
    runId,
    formattedTime: formatInTimezone(entry.created_at, timezone),
    ocsf,
  };
}

export interface LogFilterCriteria {
  activeStream: LogStreamKind;
  levelFilter: string;
  eventFilter: string;
  moduleFilter: string;
  searchText: string;
  blockedOnly: boolean;
  runFilter: string;
}

export function countActiveFilters(criteria: LogFilterCriteria): number {
  return (
    (criteria.activeStream !== "ALL" ? 1 : 0) +
    (criteria.levelFilter !== "ALL" ? 1 : 0) +
    (criteria.eventFilter !== "ALL" ? 1 : 0) +
    (criteria.moduleFilter !== "ALL" ? 1 : 0) +
    (criteria.searchText.trim().length > 0 ? 1 : 0) +
    (criteria.blockedOnly ? 1 : 0) +
    (criteria.runFilter.trim().length > 0 ? 1 : 0)
  );
}

export function countLogStreams(entries: NormalizedLogEntry[]): Record<LogStreamKind, number> {
  const counts: Record<LogStreamKind, number> = {
    ALL: entries.length,
    AI_AUDIT: 0,
    UI_AUDIT: 0,
    APP_RUNTIME: 0,
    API_ERROR: 0,
    HTTP_WIRE: 0,
  };
  for (const entry of entries) {
    counts[entry.stream] += 1;
  }
  return counts;
}

export function filterNormalizedLogs(
  entries: NormalizedLogEntry[],
  criteria: LogFilterCriteria,
): NormalizedLogEntry[] {
  const q = criteria.searchText.trim().toLowerCase();
  const rf = criteria.runFilter.trim().toLowerCase();
  return entries.filter((n) => {
    const action = (n.raw.action || "").toLowerCase();
    const actor = (n.raw.actor || "").toLowerCase();
    const target = (n.raw.target || "").toLowerCase();
    const detail = (n.raw.detail || "").toLowerCase();
    const runId = (n.runId || "").toLowerCase();

    if (criteria.activeStream !== "ALL" && n.stream !== criteria.activeStream) return false;
    if (criteria.levelFilter !== "ALL" && n.level !== criteria.levelFilter) return false;
    if (criteria.eventFilter !== "ALL" && n.raw.action !== criteria.eventFilter) return false;
    if (
      criteria.moduleFilter !== "ALL" &&
      n.service !== criteria.moduleFilter &&
      n.module !== criteria.moduleFilter
    ) {
      return false;
    }
    if (criteria.blockedOnly && !n.blocked) return false;
    if (rf && !runId.includes(rf) && !target.includes(rf) && !detail.includes(rf)) {
      return false;
    }
    if (q) {
      return (
        action.includes(q) ||
        actor.includes(q) ||
        target.includes(q) ||
        detail.includes(q) ||
        runId.includes(q)
      );
    }
    return true;
  });
}

export function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName.toLowerCase();
  if (tag === "input" || tag === "textarea" || tag === "select") return true;
  if (target.getAttribute("role") === "combobox") return true;
  if (target.isContentEditable) return true;
  const editableAncestor = target.closest("[contenteditable]");
  if (editableAncestor) {
    const attr = editableAncestor.getAttribute("contenteditable")?.toLowerCase();
    if (attr === "" || attr === "true" || attr === "plaintext-only") return true;
  }
  return false;
}

export function makeDetailRowId(id: string): string {
  const safe = id.replace(/[^A-Za-z0-9_-]/g, (ch) => `_x${ch.charCodeAt(0).toString(16)}_`);
  return `forensic-detail-${safe}`;
}

export function downloadTextFile(filename: string, content: string, mimeType: string): void {
  if (
    typeof document === "undefined" ||
    typeof Blob === "undefined" ||
    typeof URL === "undefined" ||
    typeof URL.createObjectURL !== "function"
  ) {
    return;
  }
  const a = document.createElement("a");
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  try {
    a.href = url;
    a.download = filename;
    a.rel = "noopener";
    a.style.display = "none";
    document.body?.appendChild(a);
    a.click();
  } finally {
    a.remove();
    if (typeof URL.revokeObjectURL === "function") {
      URL.revokeObjectURL(url);
    }
  }
}
