import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  formatKeybinding,
  getKeybindingsSnapshot,
  isShortcutHintVisible,
  KEYBINDING_ACTIONS,
  KEYBINDINGS_STORAGE_KEY,
  matchActionFromEvent,
  matchesKeybinding,
  normalizeKeyboardEvent,
  reloadKeybindingsFromStorage,
  resetAllKeybindings,
  resetKeybinding,
  setKeybinding,
  setShowShortcutHints,
  subscribeKeybindings,
  validateKeybinding,
} from "./keybindingsStore";

function fakeKeyEvent(init: {
  key: string;
  code?: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  shiftKey?: boolean;
  isComposing?: boolean;
  keyCode?: number;
}) {
  return {
    key: init.key,
    code: init.code ?? "",
    ctrlKey: Boolean(init.ctrlKey),
    metaKey: Boolean(init.metaKey),
    altKey: Boolean(init.altKey),
    shiftKey: Boolean(init.shiftKey),
    isComposing: Boolean(init.isComposing),
    keyCode: init.keyCode ?? 0,
  };
}

describe("keybindingsStore", () => {
  beforeEach(() => {
    window.localStorage.clear();
    resetAllKeybindings();
  });

  it("defaults Command Palette to Mod+K and aligns view shortcuts to the 5 views", () => {
    const snap = getKeybindingsSnapshot();
    expect(snap.bindings["command-palette"]).toBe("Mod+K");
    expect(snap.bindings["view-free-chat"]).toBe("Alt+1");
    expect(snap.bindings["view-queue-chat"]).toBe("Alt+2");
    expect(snap.bindings["view-threat"]).toBe("Alt+3");
    expect(snap.bindings["view-knowledge"]).toBe("Alt+4");
    expect(snap.bindings["view-swarm"]).toBe("Alt+5");
    expect(snap.bindings["open-settings"]).toBe("Mod+,");
    expect(snap.bindings["open-tool"]).toBe("Mod+Shift+T");
    expect(Object.keys(snap.bindings)).not.toContain("view-tools");
    expect(Object.keys(snap.bindings)).not.toContain("view-settings");
    expect(KEYBINDING_ACTIONS.length).toBeGreaterThanOrEqual(8);
  });

  it("defaults showShortcutHints to false while always showing the bottom-bar Commands key", () => {
    expect(getKeybindingsSnapshot().showShortcutHints).toBe(false);
    expect(isShortcutHintVisible("command-palette")).toBe(true);
    expect(isShortcutHintVisible("view-free-chat")).toBe(false);
    expect(isShortcutHintVisible("open-tool")).toBe(false);

    setShowShortcutHints(true);
    expect(getKeybindingsSnapshot().showShortcutHints).toBe(true);
    expect(isShortcutHintVisible("command-palette")).toBe(true);
    expect(isShortcutHintVisible("view-free-chat")).toBe(true);

    reloadKeybindingsFromStorage();
    expect(getKeybindingsSnapshot().showShortcutHints).toBe(true);
  });

  it("persists custom bindings to localStorage and notifies subscribers", () => {
    const listener = vi.fn();
    const unsub = subscribeKeybindings(listener);

    const res = setKeybinding("command-palette", "Mod+Shift+P");
    expect(res.ok).toBe(true);
    expect(getKeybindingsSnapshot().bindings["command-palette"]).toBe("Mod+Shift+P");
    expect(listener).toHaveBeenCalledTimes(1);

    const raw = window.localStorage.getItem(KEYBINDINGS_STORAGE_KEY);
    expect(raw).not.toBeNull();
    expect(raw).toContain("Mod+Shift+P");

    reloadKeybindingsFromStorage();
    expect(getKeybindingsSnapshot().bindings["command-palette"]).toBe("Mod+Shift+P");

    resetKeybinding("command-palette");
    expect(getKeybindingsSnapshot().bindings["command-palette"]).toBe("Mod+K");
    unsub();
  });

  it("detects and rejects conflicting shortcuts without mutating state", () => {
    const res = setKeybinding("open-tool", "Mod+K");
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.reason).toBe("conflict");
      expect(res.conflictWith).toBe("command-palette");
    }
    expect(getKeybindingsSnapshot().bindings["open-tool"]).toBe("Mod+Shift+T");

    // Self-binding is idempotent and allowed
    const selfRes = validateKeybinding("command-palette", "Mod+K");
    expect(selfRes.ok).toBe(true);
  });

  it("rejects reserved IME sequences, composing events, bare modifiers, and bare keys", () => {
    const imeEvents = [
      fakeKeyEvent({ key: "Process", code: "KeyK", ctrlKey: true }),
      fakeKeyEvent({ key: "Dead", code: "KeyE", altKey: true }),
      fakeKeyEvent({ key: "Unidentified", ctrlKey: true }),
      fakeKeyEvent({ key: "k", code: "KeyK", ctrlKey: true, isComposing: true }),
      fakeKeyEvent({ key: "k", code: "KeyK", ctrlKey: true, keyCode: 229 }),
      fakeKeyEvent({ key: "Convert" }),
      fakeKeyEvent({ key: "KanjiMode" }),
    ];
    for (const ev of imeEvents) {
      const normalized = normalizeKeyboardEvent(ev, false);
      expect(normalized.ok, `Expected IME reject for ${ev.key}`).toBe(false);
      if (!normalized.ok) expect(normalized.reason).toBe("ime");
    }

    const rejectedStrings = [
      "Process",
      "Mod+Process",
      "Dead",
      "Unidentified",
      "Alt+あ",
      "漢",
      "한",
      "Convert",
      "Mod",
      "Ctrl+Shift",
      "k",
      "",
      "Mod+K\u200B",
    ];
    for (const bad of rejectedStrings) {
      const res = setKeybinding("open-tool", bad);
      expect(res.ok, `Expected reject for '${bad}'`).toBe(false);
    }
    expect(getKeybindingsSnapshot().bindings["open-tool"]).toBe("Mod+Shift+T");
  });

  it("honors physical e.code for macOS Option+digit dead/accented glyphs", () => {
    const opt1 = fakeKeyEvent({ key: "¡", code: "Digit1", altKey: true });
    const opt2 = fakeKeyEvent({ key: "™", code: "Digit2", altKey: true });
    const opt3 = fakeKeyEvent({ key: "£", code: "Digit3", altKey: true });
    const opt5 = fakeKeyEvent({ key: "∞", code: "Digit5", altKey: true });
    const cmdComma = fakeKeyEvent({ key: ",", code: "Comma", metaKey: true });
    const cmdK = fakeKeyEvent({ key: "k", code: "KeyK", metaKey: true });
    const cmdShiftT = fakeKeyEvent({ key: "T", code: "KeyT", metaKey: true, shiftKey: true });

    expect(normalizeKeyboardEvent(opt1, true)).toEqual({ ok: true, chord: "Alt+1" });
    expect(matchesKeybinding(opt1, "Alt+1", true)).toBe(true);
    expect(matchActionFromEvent(opt1, undefined, true)).toBe("view-free-chat");
    expect(matchActionFromEvent(opt2, undefined, true)).toBe("view-queue-chat");
    expect(matchActionFromEvent(opt3, undefined, true)).toBe("view-threat");
    expect(matchActionFromEvent(opt5, undefined, true)).toBe("view-swarm");
    expect(matchActionFromEvent(cmdComma, undefined, true)).toBe("open-settings");
    expect(matchActionFromEvent(cmdK, undefined, true)).toBe("command-palette");
    expect(matchActionFromEvent(cmdShiftT, undefined, true)).toBe("open-tool");

    expect(formatKeybinding("Mod+K", true)).toBe("⌘K");
    expect(formatKeybinding("Mod+K", false)).toBe("Ctrl+K");
    expect(formatKeybinding("Alt+1", true)).toBe("⌥1");
  });

  it("recovers safely from corrupted or conflicting localStorage entries", () => {
    window.localStorage.setItem(KEYBINDINGS_STORAGE_KEY, "{not-json");
    reloadKeybindingsFromStorage();
    expect(getKeybindingsSnapshot().bindings["command-palette"]).toBe("Mod+K");

    window.localStorage.setItem(
      KEYBINDINGS_STORAGE_KEY,
      JSON.stringify({
        showShortcutHints: "yes",
        bindings: {
          "command-palette": "Mod+P",
          "open-tool": "Mod+P",
          "view-threat": "Process",
        },
      }),
    );
    reloadKeybindingsFromStorage();
    const snap = getKeybindingsSnapshot();
    expect(snap.showShortcutHints).toBe(false);
    expect(snap.bindings["command-palette"]).toBe("Mod+P");
    // Conflicting duplicate falls back to default instead of sharing a chord
    expect(snap.bindings["open-tool"]).toBe("Mod+Shift+T");
    expect(snap.bindings["view-threat"]).toBe("Alt+3");
  });
});
