import { render, renderHook, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AppSidebar } from "../components/shell/AppSidebar";
import { Topbar } from "../components/shell/Topbar";
import { useAppKeyboardShortcuts } from "../hooks/useAppKeyboardShortcuts";
import { DEFAULT_BUILT_IN_PROVIDERS } from "../lib/alertProviders";
import {
  formatSubmitShortcut,
  isMacPlatform,
  resolveViewShortcutDigit,
} from "../lib/keyboard";
import type {
  AlertQueueItem,
  AnalystIdentity,
  ProviderDescriptor,
  UiBranding,
  ViewId,
} from "../types";
import { HuntHeaderBar } from "../views/chat/HuntHeaderBar";
import { QueueCloseoutDialog } from "../views/queue/QueueCloseoutDialog";

const mockIpcListen = vi.fn();

vi.mock("../ipc/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../ipc/client")>();
  return {
    ...actual,
    ipcListen: (eventName: string, handler: (payload: unknown) => void) =>
      mockIpcListen(eventName, handler),
  };
});

const SAMPLE_BRANDING: UiBranding = {
  app_title: "SOCLens",
  subtitle: "Native",
  logo_text: "SL",
  accent_color: "#549cff",
  banner_text: "",
  banner_tone: "info",
};

const SAMPLE_IDENTITY: AnalystIdentity = {
  analyst_id: "alice.soc",
  display_name: "alice",
  source: "os_auto",
};

function makeSampleAlert(): AlertQueueItem {
  const nowIso = "2026-01-15T12:00:00.000Z";
  return {
    id: "es_alert_1",
    workspace_id: "ws_default",
    source: "splunk_es",
    source_label: "Splunk ES",
    source_category: "siem",
    external_id: "ES-MAC-101",
    title: "Suspicious Script Execution",
    severity: "high",
    status: "1",
    status_label: "New",
    disposition: "disposition:1",
    disposition_label: "True Positive - Suspicious Activity",
    assignee: "",
    tenant_id: "tenant-alpha",
    entities: ["host-01.example.com", "198.51.100.22"],
    summary: "Test alert summary",
    raw_json: {},
    occurred_at: nowIso,
    updated_at: nowIso,
    unread: true,
    ai_triage: null,
    notes: [],
  };
}

function makeSampleProvider(): ProviderDescriptor {
  const base = structuredClone(
    DEFAULT_BUILT_IN_PROVIDERS.find((p) => p.id === "splunk_es")!,
  );
  return {
    ...base,
    configured: true,
    statuses: [
      { value: "1", label: "New", is_closed: false, is_custom: false, is_default: true, rank: 1 },
      { value: "2", label: "In-progress", is_closed: false, is_custom: false, rank: 2 },
      { value: "5", label: "Closed", is_closed: true, is_custom: false, rank: 5 },
    ],
    dispositions: [
      { value: "disposition:1", label: "True Positive - Suspicious Activity", tone: "danger" },
    ],
  };
}

function readUiSrcFile(relFromSrc: string): string {
  const proc = (
    globalThis as {
      process?: {
        cwd: () => string;
        getBuiltinModule?: (id: string) => Record<string, (...args: unknown[]) => unknown>;
      };
    }
  ).process;
  const fsMod = proc?.getBuiltinModule?.("node:fs") as
    | { existsSync: (p: string) => boolean; readFileSync: (p: string, enc: string) => string }
    | undefined;
  const pathMod = proc?.getBuiltinModule?.("node:path") as
    | { join: (...parts: string[]) => string }
    | undefined;
  if (!fsMod || !pathMod || !proc) throw new Error("node:fs/node:path unavailable");
  const base = proc.cwd();
  const direct = pathMod.join(base, "src", relFromSrc);
  const target = fsMod.existsSync(direct) ? direct : pathMod.join(base, "ui", "src", relFromSrc);
  return fsMod.readFileSync(target, "utf8");
}

function renderShortcutHook(overrides?: {
  killSwitchOpen?: boolean;
}) {
  const onSelectView = vi.fn<(v: ViewId) => void>();
  const onToggleCommandPalette = vi.fn();
  const onToggleShortcuts = vi.fn();
  const onCloseModals = vi.fn();
  const onChangeUiZoom = vi.fn<(zoom: number) => void>();
  const onResetUiZoom = vi.fn();
  const onLockWorkspace = vi.fn();
  const isAdminRef = { current: false };
  const uiZoomRef = { current: 1 };
  const killSwitchOpenRef = { current: overrides?.killSwitchOpen ?? false };

  const hook = renderHook(() =>
    useAppKeyboardShortcuts({
      isAdminRef,
      uiZoomRef,
      killSwitchOpenRef,
      onSelectView,
      onToggleCommandPalette,
      onToggleShortcuts,
      onCloseModals,
      onChangeUiZoom,
      onResetUiZoom,
      onLockWorkspace,
    }),
  );

  return {
    ...hook,
    onSelectView,
    onToggleCommandPalette,
    onToggleShortcuts,
    onCloseModals,
    onChangeUiZoom,
    onResetUiZoom,
    onLockWorkspace,
    killSwitchOpenRef,
  };
}

function setNavigatorProps(platform: string, userAgent: string) {
  Object.defineProperty(window.navigator, "platform", {
    value: platform,
    configurable: true,
  });
  Object.defineProperty(window.navigator, "userAgent", {
    value: userAgent,
    configurable: true,
  });
}

describe("macOS shortcuts, platform utility deduplication, and WebKit polish", () => {
  const origOwnPlatform = Object.getOwnPropertyDescriptor(window.navigator, "platform");
  const origOwnUserAgent = Object.getOwnPropertyDescriptor(window.navigator, "userAgent");

  beforeEach(() => {
    mockIpcListen.mockReset();
    mockIpcListen.mockResolvedValue(() => {});
  });

  afterEach(() => {
    if (origOwnPlatform) {
      Object.defineProperty(window.navigator, "platform", origOwnPlatform);
    } else {
      Reflect.deleteProperty(window.navigator, "platform");
    }
    if (origOwnUserAgent) {
      Object.defineProperty(window.navigator, "userAgent", origOwnUserAgent);
    } else {
      Reflect.deleteProperty(window.navigator, "userAgent");
    }
  });

  it("routes Option+1..6 via e.code even with macOS dead-key/accented e.key values", () => {
    expect(resolveViewShortcutDigit({ code: "Digit1", key: "¡" })).toBe("1");
    expect(resolveViewShortcutDigit({ code: "Digit2", key: "™" })).toBe("2");
    expect(resolveViewShortcutDigit({ code: "Digit3", key: "£" })).toBe("3");
    expect(resolveViewShortcutDigit({ code: "Digit4", key: "¢" })).toBe("4");
    expect(resolveViewShortcutDigit({ code: "Digit5", key: "∞" })).toBe("5");
    expect(resolveViewShortcutDigit({ code: "Digit6", key: "§" })).toBe("6");
    expect(resolveViewShortcutDigit({ code: "", key: "4" })).toBe("4");
    expect(resolveViewShortcutDigit({ code: "Digit7", key: "7" })).toBeNull();
    expect(resolveViewShortcutDigit({ code: "KeyA", key: "å" })).toBeNull();

    const { onSelectView } = renderShortcutHook();
    const cases: Array<[string, string, ViewId]> = [
      ["Digit1", "¡", "free-chat"],
      ["Digit2", "™", "queue-chat"],
      ["Digit3", "£", "threat"],
      ["Digit4", "¢", "knowledge"],
      ["Digit5", "∞", "swarm"],
    ];

    for (const [code, key, expectedView] of cases) {
      onSelectView.mockClear();
      const evt = new KeyboardEvent("keydown", {
        key,
        code,
        altKey: true,
        bubbles: true,
        cancelable: true,
      });
      window.dispatchEvent(evt);
      expect(evt.defaultPrevented).toBe(true);
      expect(onSelectView).toHaveBeenCalledWith(expectedView);
    }

    onSelectView.mockClear();
    const unboundEvt = new KeyboardEvent("keydown", {
      key: "§",
      code: "Digit6",
      altKey: true,
      bubbles: true,
      cancelable: true,
    });
    window.dispatchEvent(unboundEvt);
    expect(unboundEvt.defaultPrevented).toBe(false);
    expect(onSelectView).not.toHaveBeenCalled();
  });

  it("opens Settings on Cmd+, (even inside text inputs) and ignores non-Settings modifier combos in inputs and IME composition", () => {
    const { onSelectView, killSwitchOpenRef } = renderShortcutHook();

    const input = document.createElement("input");
    const textarea = document.createElement("textarea");
    document.body.appendChild(input);
    document.body.appendChild(textarea);

    try {
      // Cmd+, inside text input opens settings
      const cmdComma = new KeyboardEvent("keydown", {
        key: ",",
        code: "Comma",
        metaKey: true,
        bubbles: true,
        cancelable: true,
      });
      input.dispatchEvent(cmdComma);
      expect(cmdComma.defaultPrevented).toBe(true);
      expect(onSelectView).toHaveBeenCalledWith("settings");

      // Ctrl+, inside textarea opens settings
      onSelectView.mockClear();
      const ctrlComma = new KeyboardEvent("keydown", {
        key: ",",
        code: "Comma",
        ctrlKey: true,
        bubbles: true,
        cancelable: true,
      });
      textarea.dispatchEvent(ctrlComma);
      expect(ctrlComma.defaultPrevented).toBe(true);
      expect(onSelectView).toHaveBeenCalledWith("settings");

      // Non-US layout where physical Comma key emits "m" must not open Settings
      onSelectView.mockClear();
      const nonUsComma = new KeyboardEvent("keydown", {
        key: "m",
        code: "Comma",
        metaKey: true,
        bubbles: true,
        cancelable: true,
      });
      window.dispatchEvent(nonUsComma);
      expect(nonUsComma.defaultPrevented).toBe(false);
      expect(onSelectView).not.toHaveBeenCalled();

      // Ignored when kill-switch dialog is open
      onSelectView.mockClear();
      killSwitchOpenRef.current = true;
      const blockedComma = new KeyboardEvent("keydown", {
        key: ",",
        code: "Comma",
        metaKey: true,
        bubbles: true,
        cancelable: true,
      });
      window.dispatchEvent(blockedComma);
      expect(blockedComma.defaultPrevented).toBe(false);
      expect(onSelectView).not.toHaveBeenCalled();
      killSwitchOpenRef.current = false;

      // Option+2 with macOS glyph inside <input> and <textarea> is ignored
      onSelectView.mockClear();
      for (const el of [input, textarea]) {
        const opt2 = new KeyboardEvent("keydown", {
          key: "™",
          code: "Digit2",
          altKey: true,
          bubbles: true,
          cancelable: true,
        });
        el.dispatchEvent(opt2);
        expect(opt2.defaultPrevented).toBe(false);
      }
      expect(onSelectView).not.toHaveBeenCalled();

      // Ctrl+Alt+2 / Meta+Alt+2 outside inputs are ignored
      for (const mods of [{ ctrlKey: true }, { metaKey: true }]) {
        const combo = new KeyboardEvent("keydown", {
          key: "™",
          code: "Digit2",
          altKey: true,
          bubbles: true,
          cancelable: true,
          ...mods,
        });
        window.dispatchEvent(combo);
        expect(combo.defaultPrevented).toBe(false);
      }
      expect(onSelectView).not.toHaveBeenCalled();

      // IME composition (isComposing / keyCode 229) is ignored
      const composingEvt = new KeyboardEvent("keydown", {
        key: ",",
        code: "Comma",
        metaKey: true,
        isComposing: true,
        bubbles: true,
        cancelable: true,
      });
      window.dispatchEvent(composingEvt);
      expect(composingEvt.defaultPrevented).toBe(false);

      const webkitImeEvt = new KeyboardEvent("keydown", {
        key: "™",
        code: "Digit2",
        altKey: true,
        bubbles: true,
        cancelable: true,
      });
      Object.defineProperty(webkitImeEvt, "keyCode", { value: 229 });
      window.dispatchEvent(webkitImeEvt);
      expect(webkitImeEvt.defaultPrevented).toBe(false);
      expect(onSelectView).not.toHaveBeenCalled();
    } finally {
      input.remove();
      textarea.remove();
    }
  });

  it("routes Tauri app:open-settings event to settings and cleans up listeners safely", async () => {
    const unlisten = vi.fn();
    let capturedHandler: ((payload: unknown) => void) | null = null;
    mockIpcListen.mockImplementation(
      async (eventName: string, handler: (payload: unknown) => void) => {
        if (eventName === "app:open-settings") capturedHandler = handler;
        return unlisten;
      },
    );

    const { onSelectView, killSwitchOpenRef, unmount } = renderShortcutHook();
    expect(mockIpcListen).toHaveBeenCalledWith("app:open-settings", expect.any(Function));
    expect(capturedHandler).not.toBeNull();

    // Ignored when kill-switch dialog is open (modal-guard parity with Cmd+,)
    killSwitchOpenRef.current = true;
    capturedHandler!(undefined);
    expect(onSelectView).not.toHaveBeenCalled();

    killSwitchOpenRef.current = false;
    capturedHandler!(undefined);
    expect(onSelectView).toHaveBeenCalledWith("settings");

    unmount();
    await Promise.resolve();
    expect(unlisten).toHaveBeenCalledTimes(1);

    // Async resolution after unmount calls unlisten immediately and ignores event
    let resolveDelayed!: (fn: () => void) => void;
    const delayedUnlisten = vi.fn();
    let delayedHandler: ((payload: unknown) => void) | null = null;
    mockIpcListen.mockImplementation(
      (_eventName: string, handler: (payload: unknown) => void) => {
        delayedHandler = handler;
        return new Promise<() => void>((resolve) => {
          resolveDelayed = resolve;
        });
      },
    );
    const second = renderShortcutHook();
    second.unmount();
    resolveDelayed(delayedUnlisten);
    await Promise.resolve();
    expect(delayedUnlisten).toHaveBeenCalledTimes(1);
    delayedHandler!(undefined);
    expect(second.onSelectView).not.toHaveBeenCalled();

    // Rejection from ipcListen is swallowed safely
    mockIpcListen.mockRejectedValueOnce(new Error("tauri listener unavailable"));
    const third = renderShortcutHook();
    await Promise.resolve();
    third.unmount();
  });

  it("renders Sigma Studio (Alt+4) instead of stale Alt+6 in HuntHeaderBar", async () => {
    const user = userEvent.setup();
    const onOpenView = vi.fn();
    render(
      <HuntHeaderBar
        testId="hunt-header"
        sidebarOpen
        tiledCount={1}
        layoutPreset="1"
        knowledgeOpen={false}
        pendingKnowledgeCount={0}
        showThinking
        showTools
        showMatchedFindings
        lookback="-24h"
        stepsExpanded={false}
        onToggleSidebar={vi.fn()}
        onRenameThread={vi.fn(async () => {})}
        onOpenShareModal={vi.fn()}
        onToggleKnowledgePopover={vi.fn()}
        onApplyLayoutPreset={vi.fn()}
        onAddTilePane={vi.fn()}
        onToggleVisibility={vi.fn()}
        onLookbackChange={vi.fn()}
        onExpandSteps={vi.fn()}
        onCollapseSteps={vi.fn()}
        onOpenView={onOpenView}
      />,
    );

    await user.click(screen.getByRole("button", { name: "Hunt Actions" }));
    const popover = screen.getByTestId("hunt-actions-popover");
    const sigmaBtn = within(popover).getByRole("button", { name: "Sigma Studio (Alt+4)" });
    expect(sigmaBtn).toBeInTheDocument();
    expect(within(popover).queryByText(/Alt\+6/)).not.toBeInTheDocument();
    await user.click(sigmaBtn);
    expect(onOpenView).toHaveBeenCalledWith("tools");
  });

  it("reuses isMacPlatform() and formatSubmitShortcut() in AppSidebar, Topbar, and QueueCloseoutDialog", async () => {
    const user = userEvent.setup();

    // macOS detected solely via userAgent (empty navigator.platform proves shared helper usage)
    setNavigatorProps(
      "",
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15",
    );
    expect(isMacPlatform()).toBe(true);
    expect(formatSubmitShortcut()).toBe("⌘↵");

    const sidebarMac = render(
      <AppSidebar
        activeView="tools"
        previousNonSettingsView="free-chat"
        branding={SAMPLE_BRANDING}
        collapsed={false}
        width={260}
        queueCount={0}
        pendingKnowledgeCount={0}
        isAdmin={false}
        onToggleCollapsed={vi.fn()}
        onResizeWidth={vi.fn()}
        onSelectView={vi.fn()}
        onNewHunt={vi.fn()}
        onOpenCommandPalette={vi.fn()}
        settingsSection="profile"
        settingsSearchQuery=""
        settingsConnectedOrgCount={0}
        settingsDbManagedCount={0}
        onSettingsSearchChange={vi.fn()}
        onSelectSettingsSection={vi.fn()}
        channels={[]}
        chatGroups={[]}
        currentAnalystId="alice.soc"
        activeChannelId=""
        personas={[]}
        activePersonaId={null}
        activeRuns={[]}
        availableTools={[]}
        onSelectChannel={vi.fn()}
        onOpenChannelInNewTile={vi.fn()}
        onSelectPersonaForHunt={vi.fn()}
        onDeleteThread={vi.fn(async () => {})}
        onClearThread={vi.fn(async () => {})}
        onDuplicateThread={vi.fn(async () => {})}
        onPinThread={vi.fn(async () => {})}
        onBootstrapRefresh={vi.fn(async () => {})}
      />,
    );
    expect(within(sidebarMac.container).getByTestId("sidebar-search")).toHaveAttribute(
      "title",
      "Search (⌘K)",
    );
    expect(within(sidebarMac.container).getByTitle("Threat (Alt+3)")).toBeInTheDocument();
    expect(within(sidebarMac.container).getByTitle("Knowledge (Alt+4)")).toBeInTheDocument();
    expect(within(sidebarMac.container).getByTitle("Swarm (Alt+5)")).toBeInTheDocument();
    sidebarMac.unmount();

    const topbarMac = render(
      <Topbar
        activeView="free-chat"
        branding={SAMPLE_BRANDING}
        identity={SAMPLE_IDENTITY}
        killSwitchEngaged={false}
        activeRuns={[]}
        onSelectView={vi.fn()}
        onToggleKillSwitch={vi.fn()}
        onStopRun={vi.fn()}
        onOpenCommandPalette={vi.fn()}
        onOpenShortcuts={vi.fn()}
        onOpenAnalystDialog={vi.fn()}
        onLockWorkspace={vi.fn()}
      />,
    );
    expect(within(topbarMac.container).getByRole("button", { name: "Open Command Palette" })).toHaveTextContent("⌘K");
    await user.click(within(topbarMac.container).getByRole("button", { name: /alice/i }));
    expect(screen.getByTestId("menu-lock-workspace")).toHaveTextContent("⌘⇧L");
    topbarMac.unmount();

    const closeoutMac = render(
      <QueueCloseoutDialog
        open
        mode="closeout"
        onModeChange={vi.fn()}
        onOpenChange={vi.fn()}
        alert={makeSampleAlert()}
        provider={makeSampleProvider()}
        closeoutNote="Verified activity"
        onCloseoutNoteChange={vi.fn()}
        selectedActionId=""
        onSelectActionId={vi.fn()}
        selectedDisposition="disposition:1"
        onSelectDisposition={vi.fn()}
        selectedStatus="2"
        onSelectStatus={vi.fn()}
        teachKnowledge={false}
        onToggleTeachKnowledge={vi.fn()}
        submitting={false}
        onRefineNote={vi.fn(async () => {})}
        onApproveAndClose={vi.fn(async () => true)}
      />,
    );
    expect(screen.getByTestId("queue-closeout-dialog")).toHaveTextContent("⌘↵");
    closeoutMac.unmount();

    // Non-macOS platform (Windows)
    setNavigatorProps(
      "Win32",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    );
    expect(isMacPlatform()).toBe(false);
    expect(formatSubmitShortcut()).toBe("Ctrl+↵");

    const sidebarWin = render(
      <AppSidebar
        activeView="tools"
        previousNonSettingsView="free-chat"
        branding={SAMPLE_BRANDING}
        collapsed={false}
        width={260}
        queueCount={0}
        pendingKnowledgeCount={0}
        isAdmin={false}
        onToggleCollapsed={vi.fn()}
        onResizeWidth={vi.fn()}
        onSelectView={vi.fn()}
        onNewHunt={vi.fn()}
        onOpenCommandPalette={vi.fn()}
        settingsSection="profile"
        settingsSearchQuery=""
        settingsConnectedOrgCount={0}
        settingsDbManagedCount={0}
        onSettingsSearchChange={vi.fn()}
        onSelectSettingsSection={vi.fn()}
        channels={[]}
        chatGroups={[]}
        currentAnalystId="alice.soc"
        activeChannelId=""
        personas={[]}
        activePersonaId={null}
        activeRuns={[]}
        availableTools={[]}
        onSelectChannel={vi.fn()}
        onOpenChannelInNewTile={vi.fn()}
        onSelectPersonaForHunt={vi.fn()}
        onDeleteThread={vi.fn(async () => {})}
        onClearThread={vi.fn(async () => {})}
        onDuplicateThread={vi.fn(async () => {})}
        onPinThread={vi.fn(async () => {})}
        onBootstrapRefresh={vi.fn(async () => {})}
      />,
    );
    expect(within(sidebarWin.container).getByTestId("sidebar-search")).toHaveAttribute(
      "title",
      "Search (Ctrl+K)",
    );
    sidebarWin.unmount();

    const topbarWin = render(
      <Topbar
        activeView="free-chat"
        branding={SAMPLE_BRANDING}
        identity={SAMPLE_IDENTITY}
        killSwitchEngaged={false}
        activeRuns={[]}
        onSelectView={vi.fn()}
        onToggleKillSwitch={vi.fn()}
        onStopRun={vi.fn()}
        onOpenCommandPalette={vi.fn()}
        onOpenShortcuts={vi.fn()}
        onOpenAnalystDialog={vi.fn()}
        onLockWorkspace={vi.fn()}
      />,
    );
    expect(within(topbarWin.container).getByRole("button", { name: "Open Command Palette" })).toHaveTextContent("Ctrl+K");
    await user.click(within(topbarWin.container).getByRole("button", { name: /alice/i }));
    expect(screen.getByTestId("menu-lock-workspace")).toHaveTextContent("Ctrl+Shift+L");
    topbarWin.unmount();

    const closeoutWin = render(
      <QueueCloseoutDialog
        open
        mode="closeout"
        onModeChange={vi.fn()}
        onOpenChange={vi.fn()}
        alert={makeSampleAlert()}
        provider={makeSampleProvider()}
        closeoutNote="Verified activity"
        onCloseoutNoteChange={vi.fn()}
        selectedActionId=""
        onSelectActionId={vi.fn()}
        selectedDisposition="disposition:1"
        onSelectDisposition={vi.fn()}
        selectedStatus="2"
        onSelectStatus={vi.fn()}
        teachKnowledge={false}
        onToggleTeachKnowledge={vi.fn()}
        submitting={false}
        onRefineNote={vi.fn(async () => {})}
        onApproveAndClose={vi.fn(async () => true)}
      />,
    );
    expect(screen.getByTestId("queue-closeout-dialog")).toHaveTextContent("Ctrl+↵");
    closeoutWin.unmount();
  });

  it("sets overscroll-behavior: none on html, body, #root for WebKit rubber-band suppression", () => {
    const css = readUiSrcFile("index.css");
    const match = css.match(/html,\s*body,\s*#root\s*\{([\s\S]*?)\}/);
    expect(match).not.toBeNull();
    expect(match![1]).toMatch(/overscroll-behavior:\s*none\s*;/);
  });
});
