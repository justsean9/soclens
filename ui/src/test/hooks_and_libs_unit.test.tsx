import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { renderHook, act, cleanup, waitFor } from "@testing-library/react";
import { useAppKeyboardShortcuts } from "../hooks/useAppKeyboardShortcuts";
import { useAvailableTools } from "../hooks/useAvailableTools";
import { useChatPointerDrag } from "../hooks/useChatPointerDrag";
import { useChatTiling } from "../hooks/useChatTiling";
import { useDisplayPrefs } from "../hooks/useDisplayPrefs";
import { useKillSwitchDialog } from "../hooks/useKillSwitchDialog";
import { useQueueActions } from "../hooks/useQueueActions";
import { cn } from "../lib/utils";
import { detectActiveTrigger, filterChatSkills, filterPersonas } from "../lib/chatSkills";
import { clampUiZoom, clampTextScale, stepUiZoom, formatZoomPercent } from "../lib/uiZoom";
import { defangIndicator } from "../lib/attackGraph";
import {
  resolveEnabledIntegrationSet,
  getEnabledTicketingSystems,
  getEnabledNotificationPlatforms,
} from "../lib/integrationCapabilities";
import { filterToolsByEnabledIntegrations, groupToolsByIntegration } from "../lib/toolCatalog";
import { isAdminSettingsSection, resolveNavigationForRole } from "../lib/navigation";
import {
  isAlertClosedStatus,
  targetMinutesForSeverity,
  formatMinutesCompact,
  computeAlertSla,
  DEFAULT_QUEUE_SLA_CONFIG,
} from "../lib/queueSla";
import { caseExportApi } from "../ipc/caseExportApi";
import { themesApi } from "../ipc/themesApi";
import { createMinimalBootstrap } from "./helpers/mockTauri";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...args: unknown[]) => mockInvoke(...args),
}));

describe("Custom Hooks, UI Libs & CaseExport/Themes IPC unit tests", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockInvoke.mockResolvedValue(null);
  });

  afterEach(() => {
    delete (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    cleanup();
  });

  it("tests all 7 active custom hooks", async () => {
    // 1. useDisplayPrefs
    mockInvoke.mockImplementation(async (cmd: string) => {
      if (cmd === "get_ui_prefs") {
        return { analyst_theme: "nord-dark", nav_layout: "rail", ui_zoom: 1.1, text_scale: 1.0 };
      }
      if (cmd === "list_custom_themes") return { personal: [], org_themes: [] };
      return null;
    });
    const { result: prefsRes } = renderHook(() => useDisplayPrefs());
    await waitFor(() => expect(prefsRes.current.activeThemeId).toBe("nord-dark"));

    // 2. useAvailableTools
    const { result: toolsRes } = renderHook(() => useAvailableTools(false, ["splunk_es"]));
    expect(toolsRes.current.length).toBeGreaterThan(0);

    // 3. useChatTiling
    const boot = createMinimalBootstrap();
    const onSelect = vi.fn();
    const { result: tileRes } = renderHook(() =>
      useChatTiling(boot.channels, "ch_general_hunt", onSelect),
    );
    expect(tileRes.current.tiledPanes.length).toBe(1);

    // 4. useChatPointerDrag
    const { result: dragRes } = renderHook(() => useChatPointerDrag({}));
    expect(dragRes.current.activeDrag).toBeNull();

    // 5. useKillSwitchDialog
    const onLoadBootstrap = vi.fn(async () => {});
    const onRefreshActiveRuns = vi.fn(async () => {});
    const onStatus = vi.fn();
    const { result: ksRes } = renderHook(() =>
      useKillSwitchDialog({
        bootstrap: boot,
        onLoadBootstrap,
        onRefreshActiveRuns,
        onStatus,
      }),
    );
    act(() => ksRes.current.requestKillSwitch(true));
    expect(ksRes.current.targetEngaged).toBe(true);

    // 6. useQueueActions
    const { result: qaRes } = renderHook(() => useQueueActions({}));
    await waitFor(() => expect(qaRes.current.providersLoading).toBe(false));
    expect(typeof qaRes.current.runAiTriage).toBe("function");

    // 7. useAppKeyboardShortcuts
    const onToggleCommandPalette = vi.fn();
    renderHook(() =>
      useAppKeyboardShortcuts({
        isAdminRef: { current: true },
        uiZoomRef: { current: 1 },
        onSelectView: vi.fn(),
        onToggleCommandPalette,
        onToggleShortcuts: vi.fn(),
        onCloseModals: vi.fn(),
        onChangeUiZoom: vi.fn(),
        onResetUiZoom: vi.fn(),
      }),
    );
    act(() => {
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "k", ctrlKey: true }));
    });
    expect(onToggleCommandPalette).toHaveBeenCalledTimes(1);
  });

  it("tests pure UI lib utilities and caseExportApi/themesApi IPC contracts", async () => {
    expect(cn("a", false && "b", "c")).toBe("a c");
    expect(detectActiveTrigger("/tri", 4)?.kind).toBe("/");
    expect(detectActiveTrigger("@sec", 4)?.kind).toBe("@");
    expect(filterChatSkills([], "").length).toBe(0);
    expect(filterPersonas([], "").length).toBe(0);

    expect(clampUiZoom(5)).toBe(1.5);
    expect(clampUiZoom(0.1)).toBe(0.75);
    expect(clampTextScale(2)).toBe(1.3);
    expect(stepUiZoom(1.0, 1)).toBe(1.1);
    expect(formatZoomPercent(1.25)).toBe("125%");

    expect(defangIndicator("198.51.100.10")).toBe("198[.]51[.]100[.]10");
    expect(defangIndicator("https://evil.example.com/p")).toBe("hxxps://evil[.]example[.]com/p");

    const enabled = resolveEnabledIntegrationSet(["servicenow", "slack"]);
    expect(getEnabledTicketingSystems(enabled)).toContain("servicenow");
    expect(getEnabledNotificationPlatforms(enabled)).toContain("slack");

    const filtered = filterToolsByEnabledIntegrations(
      [
        {
          name: "splunk_search",
          description: "Search",
          integration: "splunk",
          read_only: true,
        } as never,
      ],
      ["splunk"],
    );
    expect(filtered.length).toBe(1);
    expect(groupToolsByIntegration(filtered).length).toBe(1);

    expect(isAdminSettingsSection("ai_policy")).toBe(true);
    expect(isAdminSettingsSection("admin_policy")).toBe(false);
    const navAnalyst = resolveNavigationForRole(
      { view: "settings", settingsSection: "ai_policy" },
      false,
    );
    expect(navAnalyst.settingsSection).toBe("profile");

    expect(isAlertClosedStatus("closed")).toBe(true);
    expect(isAlertClosedStatus("new")).toBe(false);
    expect(targetMinutesForSeverity("critical", DEFAULT_QUEUE_SLA_CONFIG)).toBeGreaterThan(0);
    expect(formatMinutesCompact(90)).toBe("1h 30m");
    const sla = computeAlertSla(
      {
        id: "al_sla_1",
        workspace_id: "ws_default",
        source: "splunk_es",
        external_id: "ES-SLA-1",
        title: "Test SLA alert",
        severity: "high",
        status: "new",
        disposition: "undetermined",
        assignee: "",
        tenant_id: "default",
        entities: [],
        summary: "Test",
        raw_json: {},
        occurred_at: new Date(Date.now() - 10 * 60_000).toISOString(),
        updated_at: new Date().toISOString(),
        unread: true,
      },
      DEFAULT_QUEUE_SLA_CONFIG,
    );
    expect(sla.targetMins).toBeGreaterThan(0);

    // IPC wrapper contracts
    (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__ = { invoke: mockInvoke };
    await caseExportApi.exportBundle({
      scopeType: "channel",
      scopeId: "ch_1",
      format: "stix2_json",
    });
    expect(mockInvoke).toHaveBeenCalledWith("export_investigation_bundle", {
      scopeType: "channel",
      scopeId: "ch_1",
      format: "stix2_json",
    });

    await themesApi.listCustomThemes();
    expect(mockInvoke).toHaveBeenCalledWith("list_custom_themes", undefined);
    await themesApi.deleteCustomTheme("theme_1");
    expect(mockInvoke).toHaveBeenCalledWith("delete_custom_theme", { themeId: "theme_1" });
  });
});
