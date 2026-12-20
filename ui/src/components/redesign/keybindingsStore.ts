import { useSyncExternalStore } from "react";
import { isImeComposing, isMacPlatform } from "../../lib/keyboard";

export const KEYBINDINGS_STORAGE_KEY = "soclens.keybindings.v1";

export type KeybindingActionId =
  | "command-palette"
  | "view-free-chat"
  | "view-queue-chat"
  | "view-knowledge"
  | "view-tools"
  | "view-settings"
  | "view-swarm"
  | "open-tool"
  | "open-settings"
  | "lock-workspace"
  | "toggle-shortcuts";

export type KeybindingCategory = "navigation" | "actions" | "system";

export interface KeybindingActionMeta {
  id: KeybindingActionId;
  label: string;
  description: string;
  category: KeybindingCategory;
  defaultChord: string;
  scope: "global" | "non-input";
  alwaysShowHint?: boolean;
}

export const KEYBINDING_ACTIONS: readonly KeybindingActionMeta[] = [
  { id: "command-palette", label: "Commands", description: "Open the command palette", category: "actions", defaultChord: "Mod+K", scope: "global", alwaysShowHint: true },
  { id: "view-free-chat", label: "AI Threat Hunt", description: "Switch to the AI Threat Hunt workspace", category: "navigation", defaultChord: "Alt+1", scope: "non-input" },
  { id: "view-queue-chat", label: "Queue & Closeout", description: "Switch to the Queue & Closeout workspace", category: "navigation", defaultChord: "Alt+2", scope: "non-input" },
  { id: "view-knowledge", label: "Knowledge", description: "Switch to SOC Knowledge base", category: "navigation", defaultChord: "Alt+3", scope: "non-input" },
  { id: "view-tools", label: "Tools", description: "Switch to Sigma, OSINT, Cases, and ATT&CK tools", category: "navigation", defaultChord: "Alt+4", scope: "non-input" },
  { id: "view-settings", label: "Settings", description: "Switch to Settings", category: "navigation", defaultChord: "Alt+5", scope: "non-input" },
  { id: "view-swarm", label: "Investigation Swarm", description: "Switch to Investigation Swarm", category: "navigation", defaultChord: "Alt+6", scope: "non-input" },
  { id: "open-tool", label: "+ Tool", description: "Open quick tool launcher", category: "actions", defaultChord: "Mod+Shift+T", scope: "global" },
  { id: "open-settings", label: "Settings Dialog", description: "Open Settings overlay quickly", category: "system", defaultChord: "Mod+,", scope: "global" },
  { id: "lock-workspace", label: "Lock Workspace", description: "Lock the local encrypted workspace immediately", category: "system", defaultChord: "Mod+Shift+L", scope: "global" },
  { id: "toggle-shortcuts", label: "Keyboard Shortcuts", description: "Toggle keyboard shortcut hints", category: "system", defaultChord: "?", scope: "non-input" },
];

const ACTION_BY_ID = new Map<string, KeybindingActionMeta>(KEYBINDING_ACTIONS.map((a) => [a.id, a]));
const DEFAULT_BINDINGS = KEYBINDING_ACTIONS.reduce((acc, item) => {
  acc[item.id] = item.defaultChord;
  return acc;
}, {} as Record<KeybindingActionId, string>);

const RESERVED_IME_KEYS = new Set([
  "process", "dead", "unidentified", "compose", "convert", "nonconvert", "alphanumeric",
  "kanamode", "kanjimode", "hiragana", "katakana", "hiraganakatakana", "hangulmode",
  "hanjamode", "junjamode", "zenkaku", "hankaku", "zenkakuhankaku", "romaji", "modechange",
  "lang1", "lang2", "lang3", "lang4", "lang5",
]);

const MODIFIER_KEYS = new Set([
  "mod", "ctrl", "control", "alt", "option", "shift", "meta", "cmd", "command",
  "os", "super", "altgraph", "capslock", "numlock", "scrolllock",
]);

const INVISIBLE_UNICODE_RE =
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u1806\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF0-\uFFF8\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{E0FFF}]/u;
const CJK_OR_FULLWIDTH_RE = /[\u3000-\u30ff\u3400-\u9fff\uac00-\ud7af\uff00-\uffef]/;

const CODE_PUNCTUATION: Record<string, string> = {
  Comma: ",", Period: ".", Slash: "/", Minus: "-", Equal: "=", Backquote: "`",
  BracketLeft: "[", BracketRight: "]", Semicolon: ";", Quote: "'", Backslash: "\\",
};

const NAMED_KEY_MAP = new Map<string, string>([
  ["escape", "Escape"], ["esc", "Escape"], ["enter", "Enter"], ["tab", "Tab"],
  ["space", "Space"], [" ", "Space"], ["backspace", "Backspace"], ["delete", "Delete"],
  ["arrowup", "ArrowUp"], ["arrowdown", "ArrowDown"], ["arrowleft", "ArrowLeft"],
  ["arrowright", "ArrowRight"], ["home", "Home"], ["end", "End"],
  ["pageup", "PageUp"], ["pagedown", "PageDown"],
]);

export type KeybindingRejectReason =
  | "invalid"
  | "unknown-action"
  | "ime"
  | "modifier-only"
  | "modifier-required"
  | "conflict";

export type KeybindingValidationResult =
  | { ok: true; chord: string }
  | { ok: false; reason: KeybindingRejectReason; message: string; conflictWith?: KeybindingActionId };

export interface KeybindingsSnapshot {
  bindings: Readonly<Record<KeybindingActionId, string>>;
  showShortcutHints: boolean;
}

export interface KeyEventLike {
  key: string;
  code?: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  shiftKey?: boolean;
  isComposing?: boolean;
  keyCode?: number;
  nativeEvent?: { isComposing?: boolean; keyCode?: number };
}

function normalizeMainKeyToken(rawKey: string): string | null {
  const named = NAMED_KEY_MAP.get(rawKey.toLowerCase());
  if (named) return named;
  if (/^f(?:[1-9]|1[0-2])$/i.test(rawKey)) return rawKey.toUpperCase();
  if (rawKey.length === 1 && /^[\x21-\x7e]$/.test(rawKey)) {
    return /^[a-z]$/i.test(rawKey) ? rawKey.toUpperCase() : rawKey;
  }
  return null;
}

function resolveKeyFromCodeOrKey(e: KeyEventLike): string | null {
  const code = e.code ?? "";
  const digitMatch = /^Digit([0-9])$/.exec(code);
  if (digitMatch) return digitMatch[1];
  const letterMatch = /^Key([A-Z])$/.exec(code);
  if (letterMatch) return letterMatch[1];
  if (code === "Space") return "Space";
  if (code in CODE_PUNCTUATION) return CODE_PUNCTUATION[code];
  if (/^F(?:[1-9]|1[0-2])$/.test(code)) return code;
  if (code === "Escape" || code === "Enter" || code === "Tab" || code === "Backspace" || code === "Delete") {
    return code;
  }
  return normalizeMainKeyToken(e.key);
}

/** Canonicalize a user-supplied shortcut string (`Mod+Shift+T`, `Alt+1`, etc.). */
export function normalizeChordString(raw: string): KeybindingValidationResult {
  if (typeof raw !== "string") {
    return { ok: false, reason: "invalid", message: "Shortcut must be a string." };
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 64 || INVISIBLE_UNICODE_RE.test(trimmed)) {
    return { ok: false, reason: "invalid", message: "Shortcut is empty or contains invalid characters." };
  }
  const parts = trimmed.split("+").map((p) => p.trim());
  if (parts.some((p) => !p)) {
    return { ok: false, reason: "invalid", message: "Shortcut format is invalid." };
  }

  let hasMod = false;
  let hasCtrl = false;
  let hasAlt = false;
  let hasShift = false;
  let mainKey: string | null = null;

  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    const lower = part.toLowerCase();
    if (RESERVED_IME_KEYS.has(lower) || CJK_OR_FULLWIDTH_RE.test(part)) {
      return { ok: false, reason: "ime", message: "Reserved IME or composition keys cannot be bound as shortcuts." };
    }
    if (i < parts.length - 1) {
      if (lower === "mod" || lower === "meta" || lower === "cmd" || lower === "command") hasMod = true;
      else if (lower === "ctrl" || lower === "control") hasCtrl = true;
      else if (lower === "alt" || lower === "option") hasAlt = true;
      else if (lower === "shift") hasShift = true;
      else return { ok: false, reason: "invalid", message: `Unknown modifier "${part}".` };
      continue;
    }
    if (MODIFIER_KEYS.has(lower)) {
      return { ok: false, reason: "modifier-only", message: "Shortcuts must include a non-modifier key." };
    }
    mainKey = normalizeMainKeyToken(part);
    if (!mainKey) return { ok: false, reason: "invalid", message: `Unsupported key "${part}".` };
  }

  if (!mainKey) {
    return { ok: false, reason: "modifier-only", message: "Shortcuts must include a non-modifier key." };
  }
  const isStandaloneAllowed = mainKey === "?" || mainKey === "Escape" || /^F(?:[1-9]|1[0-2])$/.test(mainKey);
  if (!hasMod && !hasCtrl && !hasAlt && !isStandaloneAllowed) {
    return { ok: false, reason: "modifier-required", message: "Combine this key with Mod, Ctrl, or Alt." };
  }

  const ordered: string[] = [];
  if (hasMod) ordered.push("Mod");
  if (hasCtrl) ordered.push("Ctrl");
  if (hasAlt) ordered.push("Alt");
  if (hasShift) ordered.push("Shift");
  ordered.push(mainKey);
  return { ok: true, chord: ordered.join("+") };
}

/** Normalize a keyboard event using physical `e.code` so macOS Option+digit works reliably. */
export function normalizeKeyboardEvent(e: KeyEventLike, isMac = isMacPlatform()): KeybindingValidationResult {
  const rawKey = typeof e.key === "string" ? e.key : "";
  const lowerKey = rawKey.toLowerCase();
  if (isImeComposing(e) || RESERVED_IME_KEYS.has(lowerKey) || CJK_OR_FULLWIDTH_RE.test(rawKey)) {
    return { ok: false, reason: "ime", message: "IME composition keys cannot be used as shortcuts." };
  }
  if (MODIFIER_KEYS.has(lowerKey) || lowerKey === "") {
    return { ok: false, reason: "modifier-only", message: "Press a non-modifier key with your modifiers." };
  }
  const keyToken = resolveKeyFromCodeOrKey(e);
  if (!keyToken) {
    return { ok: false, reason: "invalid", message: "Unsupported key combination." };
  }

  const ordered: string[] = [];
  if (isMac) {
    if (e.metaKey) ordered.push("Mod");
    if (e.ctrlKey) ordered.push("Ctrl");
  } else if (e.ctrlKey || e.metaKey) {
    ordered.push("Mod");
  }
  if (e.altKey) ordered.push("Alt");
  if (e.shiftKey) ordered.push("Shift");
  ordered.push(keyToken);
  return normalizeChordString(ordered.join("+"));
}

export function validateKeybinding(
  id: KeybindingActionId,
  chord: string,
  currentBindings: Readonly<Record<KeybindingActionId, string>> = state.bindings,
): KeybindingValidationResult {
  if (!ACTION_BY_ID.has(id)) {
    return { ok: false, reason: "unknown-action", message: `Unknown action "${id}".` };
  }
  const normalized = normalizeChordString(chord);
  if (!normalized.ok) return normalized;
  for (const [otherId, existingChord] of Object.entries(currentBindings)) {
    if (otherId !== id && existingChord === normalized.chord) {
      const otherMeta = ACTION_BY_ID.get(otherId);
      return {
        ok: false,
        reason: "conflict",
        conflictWith: otherId as KeybindingActionId,
        message: `${normalized.chord} is already assigned to ${otherMeta?.label ?? otherId}.`,
      };
    }
  }
  return normalized;
}

export function matchesKeybinding(e: KeyEventLike, chord: string, isMac = isMacPlatform()): boolean {
  const target = normalizeChordString(chord);
  if (!target.ok) return false;
  const actual = normalizeKeyboardEvent(e, isMac);
  return actual.ok && actual.chord === target.chord;
}

export function matchActionFromEvent(
  e: KeyEventLike,
  bindings: Readonly<Record<KeybindingActionId, string>> = state.bindings,
  isMac = isMacPlatform(),
): KeybindingActionId | null {
  const actual = normalizeKeyboardEvent(e, isMac);
  if (!actual.ok) return null;
  for (const meta of KEYBINDING_ACTIONS) {
    if (bindings[meta.id] === actual.chord) return meta.id;
  }
  return null;
}

export function formatKeybinding(chord: string, isMac = isMacPlatform()): string {
  const normalized = normalizeChordString(chord);
  const parts = (normalized.ok ? normalized.chord : chord).split("+");
  if (!isMac) return parts.map((p) => (p === "Mod" ? "Ctrl" : p)).join("+");
  return parts
    .map((p) => (p === "Mod" ? "⌘" : p === "Ctrl" ? "⌃" : p === "Alt" ? "⌥" : p === "Shift" ? "⇧" : p))
    .join("");
}

function readPersistedState(): KeybindingsSnapshot {
  const nextBindings = { ...DEFAULT_BINDINGS };
  let showShortcutHints = false;
  try {
    if (typeof window === "undefined" || !window.localStorage) {
      return { bindings: Object.freeze(nextBindings), showShortcutHints };
    }
    const raw = window.localStorage.getItem(KEYBINDINGS_STORAGE_KEY);
    if (!raw) return { bindings: Object.freeze(nextBindings), showShortcutHints };
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { bindings: Object.freeze(nextBindings), showShortcutHints };
    }
    if (typeof parsed.showShortcutHints === "boolean") showShortcutHints = parsed.showShortcutHints;

    const rawBindings = parsed.bindings;
    if (rawBindings && typeof rawBindings === "object" && !Array.isArray(rawBindings)) {
      const assigned = new Set<string>();
      const claimed = new Set<KeybindingActionId>();
      // Pass 1: apply valid, non-conflicting user overrides.
      for (const meta of KEYBINDING_ACTIONS) {
        const candidate = (rawBindings as Record<string, unknown>)[meta.id];
        if (typeof candidate !== "string") continue;
        const check = normalizeChordString(candidate);
        if (check.ok && !assigned.has(check.chord)) {
          nextBindings[meta.id] = check.chord;
          assigned.add(check.chord);
          claimed.add(meta.id);
        }
      }
      // Pass 2: assign defaults only when unassigned so collisions never sneak in.
      for (const meta of KEYBINDING_ACTIONS) {
        if (claimed.has(meta.id)) continue;
        const fallback = DEFAULT_BINDINGS[meta.id];
        if (!assigned.has(fallback)) {
          nextBindings[meta.id] = fallback;
          assigned.add(fallback);
        } else {
          nextBindings[meta.id] = "";
        }
      }
    }
  } catch {
    return { bindings: Object.freeze({ ...DEFAULT_BINDINGS }), showShortcutHints: false };
  }
  return { bindings: Object.freeze(nextBindings), showShortcutHints };
}

function persistState(snapshot: KeybindingsSnapshot): void {
  try {
    if (typeof window === "undefined" || !window.localStorage) return;
    window.localStorage.setItem(
      KEYBINDINGS_STORAGE_KEY,
      JSON.stringify({ bindings: snapshot.bindings, showShortcutHints: snapshot.showShortcutHints }),
    );
  } catch {
    // Ignore storage quota or sandbox restrictions.
  }
}

let state: KeybindingsSnapshot = readPersistedState();
const listeners = new Set<() => void>();

function emit(next: KeybindingsSnapshot): void {
  state = next;
  persistState(state);
  for (const listener of listeners) listener();
}

export function getKeybindingsSnapshot(): KeybindingsSnapshot {
  return state;
}

export function subscribeKeybindings(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function useKeybindings(): KeybindingsSnapshot {
  return useSyncExternalStore(subscribeKeybindings, getKeybindingsSnapshot, getKeybindingsSnapshot);
}

export function isShortcutHintVisible(id: KeybindingActionId): boolean {
  return Boolean(ACTION_BY_ID.get(id)?.alwaysShowHint || state.showShortcutHints);
}

export function setKeybinding(id: KeybindingActionId, chord: string): KeybindingValidationResult {
  const check = validateKeybinding(id, chord, state.bindings);
  if (!check.ok) return check;
  emit({ bindings: Object.freeze({ ...state.bindings, [id]: check.chord }), showShortcutHints: state.showShortcutHints });
  return check;
}

export function resetKeybinding(id: KeybindingActionId): void {
  if (!ACTION_BY_ID.has(id)) return;
  const fallback = DEFAULT_BINDINGS[id];
  const nextBindings = { ...state.bindings };
  for (const meta of KEYBINDING_ACTIONS) {
    if (meta.id !== id && nextBindings[meta.id] === fallback) {
      const otherDefault = DEFAULT_BINDINGS[meta.id];
      const taken = Object.entries(nextBindings).some(([k, v]) => k !== meta.id && v === otherDefault);
      nextBindings[meta.id] = taken || otherDefault === fallback ? "" : otherDefault;
    }
  }
  nextBindings[id] = fallback;
  emit({ bindings: Object.freeze(nextBindings), showShortcutHints: state.showShortcutHints });
}

export function resetAllKeybindings(): void {
  emit({ bindings: Object.freeze({ ...DEFAULT_BINDINGS }), showShortcutHints: false });
}

export function setShowShortcutHints(show: boolean): void {
  const nextShow = Boolean(show);
  if (nextShow === state.showShortcutHints) return;
  emit({ bindings: state.bindings, showShortcutHints: nextShow });
}

export function reloadKeybindingsFromStorage(): KeybindingsSnapshot {
  state = readPersistedState();
  for (const listener of listeners) listener();
  return state;
}
