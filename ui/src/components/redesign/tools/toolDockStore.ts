import { useSyncExternalStore } from "react";
import { maskOptimisticPrompt } from "../../../lib/promptRedaction";
import type { OfflineDecodeMode } from "../../../views/threat/threatTypes";
import { pushToast } from "../toastStore";

export const MAX_TOOL_DOCK_PILLS = 10;
export const MAX_TOOL_HISTORY_ENTRIES = 30;

export type ToolPillKind = "scratchpad" | "decoder" | "osint";

export interface ToolDockPill {
  id: string;
  kind: ToolPillKind;
  title: string;
  input: string;
  decodeMode: OfflineDecodeMode;
  minimized: boolean;
  createdAt: number;
  lastOutput?: string;
  blockedReason?: string;
  osintResult?: string;
}

export interface ToolHistoryEntry {
  id: string;
  kind: ToolPillKind;
  title: string;
  summary: string;
  createdAt: number;
}

export interface ToolDockSnapshot {
  pills: readonly ToolDockPill[];
  activePillId: string | null;
  history: readonly ToolHistoryEntry[];
}

export interface OpenToolPillInput {
  kind?: ToolPillKind;
  title?: string;
  input?: string;
  decodeMode?: OfflineDecodeMode;
  minimized?: boolean;
}

export type OpenToolPillResult =
  | { ok: true; pill: ToolDockPill }
  | { ok: false; reason: "cap_reached"; message: string };

const MAX_TITLE_LEN = 48;
const MAX_SUMMARY_LEN = 240;

function redactClip(raw: string, maxLen: number): string {
  const safe = maskOptimisticPrompt(raw).trim();
  return safe.length > maxLen ? `${safe.slice(0, maxLen - 1)}…` : safe;
}

let seq = 0;
let pills: ToolDockPill[] = [];
let activePillId: string | null = null;
let history: ToolHistoryEntry[] = [];
const listeners = new Set<() => void>();

let snapshot: ToolDockSnapshot = {
  pills: Object.freeze([]),
  activePillId: null,
  history: Object.freeze([]),
};

function emit(): void {
  snapshot = {
    pills: Object.freeze([...pills]),
    activePillId,
    history: Object.freeze([...history]),
  };
  for (const listener of listeners) listener();
}

export function getToolDockSnapshot(): ToolDockSnapshot {
  return snapshot;
}

export function subscribeToolDock(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function useToolDock(): ToolDockSnapshot {
  return useSyncExternalStore(subscribeToolDock, getToolDockSnapshot, getToolDockSnapshot);
}

export function recordToolHistoryEntry(
  kind: ToolPillKind,
  title: string,
  summary: string,
): ToolHistoryEntry {
  seq += 1;
  const entry: ToolHistoryEntry = {
    id: `tool_hist_${Date.now()}_${seq}`,
    kind,
    title: redactClip(title, MAX_TITLE_LEN),
    summary: redactClip(summary, MAX_SUMMARY_LEN),
    createdAt: Date.now(),
  };
  history = [entry, ...history].slice(0, MAX_TOOL_HISTORY_ENTRIES);
  emit();
  return entry;
}

export function openToolPill(input: OpenToolPillInput = {}): OpenToolPillResult {
  if (pills.length >= MAX_TOOL_DOCK_PILLS) {
    const message = `Tool dock limit reached (${MAX_TOOL_DOCK_PILLS} pills max). Close a pill before opening another.`;
    pushToast({
      tone: "warning",
      title: `Maximum ${MAX_TOOL_DOCK_PILLS} tool pills open`,
      message,
      source: "tool-dock",
    });
    return { ok: false, reason: "cap_reached", message };
  }

  seq += 1;
  const kind = input.kind ?? "scratchpad";
  const defaultTitle =
    kind === "decoder"
      ? `Decoder ${seq}`
      : kind === "osint"
        ? `OSINT ${seq}`
        : `Scratchpad ${seq}`;
  const pill: ToolDockPill = {
    id: `tool_pill_${seq}`,
    kind,
    title: redactClip(input.title?.trim() || defaultTitle, MAX_TITLE_LEN),
    input: input.input ?? "",
    decodeMode: input.decodeMode ?? "base64",
    minimized: Boolean(input.minimized),
    createdAt: Date.now(),
  };

  pills = [...pills, pill];
  if (!pill.minimized) {
    activePillId = pill.id;
  }
  emit();
  return { ok: true, pill };
}

export function openScratchpadPill(): OpenToolPillResult {
  return openToolPill({ kind: "scratchpad" });
}

export function minimizeToolPill(id: string): void {
  let changed = false;
  pills = pills.map((p) => {
    if (p.id !== id || p.minimized) return p;
    changed = true;
    return { ...p, minimized: true };
  });
  if (activePillId === id) {
    activePillId = null;
    changed = true;
  }
  if (changed) emit();
}

export function restoreToolPill(id: string): void {
  const exists = pills.some((p) => p.id === id);
  if (!exists) return;
  pills = pills.map((p) => (p.id === id ? { ...p, minimized: false } : p));
  activePillId = id;
  emit();
}

export function toggleToolPill(id: string): void {
  const target = pills.find((p) => p.id === id);
  if (!target) return;
  if (!target.minimized && activePillId === id) {
    minimizeToolPill(id);
  } else {
    restoreToolPill(id);
  }
}

export function closeToolPill(id: string): void {
  const next = pills.filter((p) => p.id !== id);
  if (next.length === pills.length) return;
  pills = next;
  if (activePillId === id) {
    const nextOpen = [...pills].reverse().find((p) => !p.minimized);
    activePillId = nextOpen?.id ?? null;
  }
  emit();
}

export function updateToolPill(
  id: string,
  patch: Partial<
    Pick<ToolDockPill, "title" | "input" | "decodeMode" | "lastOutput" | "blockedReason" | "osintResult">
  >,
): void {
  let changed = false;
  pills = pills.map((p) => {
    if (p.id !== id) return p;
    changed = true;
    return {
      ...p,
      ...patch,
      title: patch.title !== undefined ? redactClip(patch.title, MAX_TITLE_LEN) : p.title,
    };
  });
  if (changed) emit();
}

export function resetToolDockStore(): void {
  pills = [];
  activePillId = null;
  history = [];
  seq = 0;
  emit();
}
