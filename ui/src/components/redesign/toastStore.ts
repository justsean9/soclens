import { useSyncExternalStore } from "react";
import { maskOptimisticPrompt } from "../../lib/promptRedaction";

export const MAX_VISIBLE_TOASTS = 4;
export const MAX_TOAST_HISTORY = 50;
export const DEFAULT_TOAST_DURATION_MS = 5000;

export type ToastTone = "info" | "success" | "warning" | "error";

export interface ToastAction {
  label: string;
  onClick: () => void;
}

export interface ToastItem {
  id: string;
  tone: ToastTone;
  title: string;
  message?: string;
  source?: string;
  createdAt: number;
  durationMs: number;
  read: boolean;
  action?: ToastAction;
}

export interface ToastInput {
  id?: string;
  tone?: ToastTone;
  title: string;
  message?: string;
  source?: string;
  durationMs?: number;
  action?: ToastAction;
}

export interface ToastSnapshot {
  toasts: readonly ToastItem[];
  history: readonly ToastItem[];
  unreadCount: number;
  bellOpen: boolean;
}

const MAX_TITLE_LEN = 160;
const MAX_MESSAGE_LEN = 600;
const MAX_SOURCE_LEN = 64;
const MAX_ACTION_LABEL_LEN = 40;

function sanitizeText(raw: string, maxLen: number): string {
  const redacted = maskOptimisticPrompt(raw).trim();
  return redacted.length > maxLen ? `${redacted.slice(0, maxLen - 1)}…` : redacted;
}

let seq = 0;
let locked = false;
let toasts: ToastItem[] = [];
let history: ToastItem[] = [];
let bellOpen = false;
const timers = new Map<string, ReturnType<typeof setTimeout>>();
const listeners = new Set<() => void>();

let snapshot: ToastSnapshot = {
  toasts: Object.freeze([]),
  history: Object.freeze([]),
  unreadCount: 0,
  bellOpen: false,
};

function rebuildAndEmit(): void {
  const unreadCount = history.reduce((sum, item) => sum + (item.read ? 0 : 1), 0);
  snapshot = {
    toasts: Object.freeze([...toasts]),
    history: Object.freeze([...history]),
    unreadCount,
    bellOpen,
  };
  for (const listener of listeners) listener();
}

function clearTimer(id: string): void {
  const timer = timers.get(id);
  if (timer !== undefined) {
    clearTimeout(timer);
    timers.delete(id);
  }
}

export function getToastSnapshot(): ToastSnapshot {
  return snapshot;
}

export function subscribeToasts(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function useToasts(): ToastSnapshot {
  return useSyncExternalStore(subscribeToasts, getToastSnapshot, getToastSnapshot);
}

export function isToastStoreLocked(): boolean {
  return locked;
}

/**
 * Push a redacted toast notification, enforcing visible stack cap and newest-first bell history.
 * Fails closed while locked by returning an ephemeral redacted item without mutating state.
 */
export function pushToast(input: ToastInput): ToastItem {
  seq += 1;
  const id = input.id?.trim() || `toast_${Date.now()}_${seq}`;
  const durationMs =
    typeof input.durationMs === "number" && Number.isFinite(input.durationMs)
      ? Math.max(0, input.durationMs)
      : DEFAULT_TOAST_DURATION_MS;

  const item: ToastItem = {
    id,
    tone: input.tone ?? "info",
    title: sanitizeText(input.title, MAX_TITLE_LEN),
    message: input.message ? sanitizeText(input.message, MAX_MESSAGE_LEN) : undefined,
    source: input.source ? sanitizeText(input.source, MAX_SOURCE_LEN) : undefined,
    createdAt: Date.now(),
    durationMs,
    read: locked,
    action: input.action
      ? {
          label: sanitizeText(input.action.label, MAX_ACTION_LABEL_LEN),
          onClick: input.action.onClick,
        }
      : undefined,
  };

  if (locked) {
    return item;
  }

  clearTimer(id);
  toasts = [...toasts.filter((t) => t.id !== id), item];
  while (toasts.length > MAX_VISIBLE_TOASTS) {
    const evicted = toasts.shift();
    if (evicted) clearTimer(evicted.id);
  }

  history = [item, ...history.filter((h) => h.id !== id)].slice(0, MAX_TOAST_HISTORY);

  if (durationMs > 0) {
    const handle = setTimeout(() => {
      dismissToast(id);
    }, durationMs);
    timers.set(id, handle);
  }

  rebuildAndEmit();
  return item;
}

export function dismissToast(id: string): void {
  clearTimer(id);
  const next = toasts.filter((t) => t.id !== id);
  if (next.length === toasts.length) return;
  toasts = next;
  rebuildAndEmit();
}

export function clearToasts(): void {
  for (const id of timers.keys()) clearTimer(id);
  if (toasts.length === 0) return;
  toasts = [];
  rebuildAndEmit();
}

export function markToastRead(id: string): void {
  let changed = false;
  history = history.map((entry) => {
    if (entry.id !== id || entry.read) return entry;
    changed = true;
    return { ...entry, read: true };
  });
  if (changed) rebuildAndEmit();
}

export function markAllToastsRead(): void {
  if (!history.some((entry) => !entry.read)) return;
  history = history.map((entry) => (entry.read ? entry : { ...entry, read: true }));
  rebuildAndEmit();
}

export function clearToastHistory(): void {
  if (history.length === 0) return;
  history = [];
  rebuildAndEmit();
}

export function setToastBellOpen(open: boolean): void {
  const next = Boolean(open);
  if (next === bellOpen) return;
  bellOpen = next;
  rebuildAndEmit();
}

export function toggleToastBell(): void {
  bellOpen = !bellOpen;
  rebuildAndEmit();
}

export function lockAndResetToastStore(): void {
  locked = true;
  for (const id of timers.keys()) clearTimer(id);
  toasts = [];
  history = [];
  bellOpen = false;
  rebuildAndEmit();
}

export function unlockToastStore(): void {
  for (const id of timers.keys()) clearTimer(id);
  toasts = [];
  history = [];
  bellOpen = false;
  locked = false;
  rebuildAndEmit();
}

export function resetToastStore(): void {
  for (const id of timers.keys()) clearTimer(id);
  locked = false;
  toasts = [];
  history = [];
  bellOpen = false;
  seq = 0;
  rebuildAndEmit();
}
