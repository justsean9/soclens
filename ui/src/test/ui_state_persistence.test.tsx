import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";
import {
  WORKSPACE_UI_STATE_STORAGE_KEY,
  getChatDraft,
  loadWorkspaceUiState,
  resetWorkspaceUiStateStore,
  sanitizeWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  setChatDraft,
  updateEphemeralUiState,
} from "../lib/workspaceUiState";
import type { Channel } from "../types";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

const NOW_ISO = "2026-12-13T06:00:00Z";

function makeChannels(count: number): Channel[] {
  return Array.from({ length: count }, (_, idx) => ({
    id: `ch_${idx + 1}`,
    workspace_id: "ws_default",
    slug: `hunt-${idx + 1}`,
    name: `Hunt Thread ${idx + 1}`,
    kind: "hunt_channel",
    is_shared: true,
    share_scope: "team",
    shared_with: [],
    group_id: null,
    sort_order: idx,
    auto_named: false,
    title_locked: true,
    owner: idx === 0 ? "system" : "bob",
    topic: `Topic ${idx + 1}`,
    unread_count: 0,
  }));
}

function dispatchPointer(
  target: Document | Node | Element | Window,
  type: string,
  opts: { clientX: number; clientY: number; button?: number; pointerId?: number },
) {
  const evt = new MouseEvent(type, {
    bubbles: true,
    cancelable: true,
    clientX: opts.clientX,
    clientY: opts.clientY,
    button: opts.button ?? 0,
  });
  Object.defineProperty(evt, "pointerId", { value: opts.pointerId ?? 1 });
  fireEvent(target, evt);
}

describe("Workspace UI State & Multi-Tile Persistence", () => {
  let channels: Channel[] = [];
  let isAdmin = true;
  let remoteUiPrefs: Record<string, unknown> = {
    analyst_theme: "default",
  };

  function setupMocks() {
    mockInvoke.mockReset();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      switch (cmd) {
        case "get_ui_prefs":
          return remoteUiPrefs;
        case "save_workspace_ui_state": {
          const uiState = (args?.uiState as Record<string, unknown>) ?? {};
          remoteUiPrefs = { ...remoteUiPrefs, workspace_ui_state: uiState };
          return remoteUiPrefs;
        }
        case "save_ui_prefs":
        case "save_queue_ui_prefs":
        case "mark_channel_read":
          return {};
        case "get_auth_status":
          return makeUnlockedAuthStatus();
        case "get_role_elevation_status":
          return makeRoleElevationStatus();
        case "get_bootstrap_state":
        case "rehydrate_settings":
          return {
            workspaces: [{ id: "ws_default", name: "Default SOC", slug: "default", backend: "sqlite", description: "" }],
            active_workspace: { id: "ws_default", name: "Default SOC", slug: "default", backend: "sqlite", description: "" },
            channels,
            chat_groups: [],
            queue_items: [
              {
                id: "alert_demo_1",
                workspace_id: "ws_default",
                source: "splunk_es",
                external_id: "ES-NOTABLE-4821",
                title: "Encoded PowerShell Staging",
                severity: "high",
                status: "new",
                disposition: "undetermined",
                assignee: "",
                tenant_id: "contoso-prod",
                entities: ["win-wks-042.contoso.example", "203.0.113.88"],
                summary: "winword.exe spawned powershell.exe",
                raw_json: { host: "win-wks-042.contoso.example" },
                occurred_at: NOW_ISO,
                updated_at: NOW_ISO,
                unread: true,
              },
            ],
            identity: { analyst_id: "bob", display_name: "bob (analyst)", source: "os_auto" },
            is_admin: isAdmin,
            policy: {
              kill_switch_engaged: false,
              max_tool_steps: 8,
              learning_mode: "manual",
              env_tenant_fields: ["tenant"],
              disabled_tools: [],
            },
            preferences: {
              minimize_to_tray: true,
              quit_on_close: false,
              desktop_notifications: true,
              timezone: "UTC",
              show_thinking: true,
              show_tools: true,
              show_matched_findings: true,
            },
            branding: {
              app_title: "SOCLens",
              subtitle: "Native",
              logo_text: "SL",
              accent_color: "#5865f2",
              banner_text: "",
              banner_tone: "info",
            },
            settings: {
              splunk_base_url: "https://splunk.example.com:8089",
              splunk_verify_ssl: true,
              splunk_ca_bundle: "",
              s1_base_url: "https://s1.example.com",
              s1_verify_ssl: true,
              rf_base_url: "https://rf.example.com",
              llm_provider: "openai",
              llm_base_url: "https://openai.example.com/v1",
              llm_model: "gpt-4.1",
              copilot_transport: "graph",
              copilot_tenant_id: "",
              copilot_client_id: "",
              pam_provider: "none",
              pam_url: "",
              pam_mount: "secret",
              custom_fields: {},
            },
            active_runs: [],
          };
        case "list_personas":
        case "list_active_runs":
        case "list_chat_skills":
        case "get_chat_messages":
        case "get_live_chat_states":
        case "list_discovered_tenants":
        case "list_knowledge_entities":
        case "list_static_context":
        case "list_entity_suggestions":
        case "list_salesforce_instances":
        case "list_sigma_library":
        case "sigma_validation_targets":
          return [];
        case "servicenow_search_records":
          return { records: [] };
        case "list_audit_logs":
          return [
            {
              id: "aud_1",
              actor: "bob",
              action: "splunk_search_oneshot",
              target: "index=edr",
              status: "ok",
              detail: "Read-only SPL guard passed",
              created_at: NOW_ISO,
            },
          ];
        case "list_knowledge":
          return [
            {
              id: "lrn_1",
              tenant_id: "contoso-prod",
              tenant_field: "tenant",
              tenant_scope: "tenant",
              category: "benign_tool",
              title: "Authorized Scanner",
              lesson: "Nightly scan at 02:00Z",
              status: "approved",
              source: "manual_ui",
              tags: ["scanner"],
              created_at: NOW_ISO,
            },
          ];
        case "list_ai_models":
          return {
            default_provider: "openai",
            default_model: "gpt-4.1",
            provider_defaults: { openai: "gpt-4.1" },
            providers: [
              { provider: "openai", ok: true, models: ["gpt-4.1", "gpt-4o"], base_url: "" },
              { provider: "ollama", ok: true, models: ["llama3"], base_url: "" },
            ],
          };
        case "get_alert_threads":
          return [
            {
              id: "thr_primary",
              alert_id: String(args?.alertId || "alert_demo_1"),
              title: "Initial Triage",
              created_by: "system",
              created_at: NOW_ISO,
            },
          ];
        case "get_structured_settings":
          return {
            categories: [{ id: "ai", label: "AI & LLM" }],
            settings: [],
            active_profile: "default",
            target_profile: "default",
            profiles: ["default"],
            settings_path: "/tmp/settings.json",
            encryption_summary: "AES-256-GCM-SIV",
          };
        case "test_connector_health":
          return [];
        case "get_chat_tool_config":
          return { tools_enabled: true, mode: "all", enabled_tools: [], disabled_tools: [] };
        default:
          return null;
      }
    });
  }

  beforeEach(() => {
    Object.defineProperty(window, "innerWidth", { configurable: true, writable: true, value: 1440 });
    channels = makeChannels(6);
    isAdmin = true;
    remoteUiPrefs = { analyst_theme: "default" };
    setupMocks();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("preserves 4-tile AI Chat layout, sidebar state, lookback, and multi-tile drafts across all other tabs", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(1));

    await user.click(screen.getByTestId("hunt-actions-menu-btn"));
    await user.click(await screen.findByRole("button", { name: "Tile Layout 4" }));
    await waitFor(() => expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(4));

    // Type an unsent draft in the first tile pane & collapse sidebar
    const panes = screen.getAllByTestId("chat-tile-pane");
    const firstComposer = within(panes[0]).getByPlaceholderText(/Message Hunt Thread 1/i) as HTMLTextAreaElement;
    await user.type(firstComposer, "unsent tile 1 query");
    await user.click(screen.getByTestId("sidebar-toggle-btn"));
    expect(screen.getByTestId("app-sidebar")).toHaveAttribute("data-collapsed", "true");

    // Swap through Queue, Threat, Knowledge, Swarm, Settings overlay and back to Hunt
    for (const title of [
      "Queue (Alt+2)",
      "Threat (Alt+3)",
      "Knowledge (Alt+4)",
      "Swarm (Alt+5)",
    ]) {
      await user.click(screen.getByTitle(title));
    }
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    const settingsDialog = await screen.findByTestId("settings-overlay-dialog");
    await user.click(within(settingsDialog).getByRole("button", { name: "Close Settings" }));
    await user.click(screen.getByTitle("Hunt (Alt+1)"));

    await waitFor(() => {
      expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(4);
    });
    expect(screen.getByTestId("app-sidebar")).toHaveAttribute("data-collapsed", "true");
    const restoredPanes = screen.getAllByTestId("chat-tile-pane");
    const restoredFirstComposer = within(restoredPanes[0]).getByPlaceholderText(/Message Hunt Thread 1/i) as HTMLTextAreaElement;
    expect(restoredFirstComposer.value).toBe("unsent tile 1 query");
  });

  it("preserves custom 3-tile gridSlot positions and empty slot across tab swaps", async () => {
    const user = userEvent.setup();
    const origElementsFromPoint = document.elementsFromPoint;
    try {
      render(<App />);
      await waitFor(() => expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(1));

      await user.click(screen.getByTestId("hunt-actions-menu-btn"));
      await user.click(await screen.findByRole("button", { name: "Tile Layout 2" }));
      await user.click(await screen.findByRole("button", { name: "Add Chat Tile" }));
      await waitFor(() => expect(screen.getByTestId("tile-empty-slot")).toHaveAttribute("data-grid-slot", "3"));

      const panesBefore = screen.getAllByTestId("chat-tile-pane");
      const tile0Key = panesBefore[0].getAttribute("data-scope-key");
      const emptySlot = screen.getByTestId("tile-empty-slot");
      document.elementsFromPoint = vi.fn(() => [emptySlot]);

      dispatchPointer(within(panesBefore[0]).getByTestId("tile-header"), "pointerdown", { clientX: 100, clientY: 50 });
      dispatchPointer(window, "pointermove", { clientX: 600, clientY: 500 });
      dispatchPointer(window, "pointerup", { clientX: 600, clientY: 500 });

      await waitFor(() => expect(screen.getByTestId("tile-empty-slot")).toHaveAttribute("data-grid-slot", "0"));

      await user.click(screen.getByTitle("Threat (Alt+3)"));
      await user.click(screen.getByTitle("Hunt (Alt+1)"));

      await waitFor(() => {
        expect(screen.getByTestId("tile-empty-slot")).toHaveAttribute("data-grid-slot", "0");
        const movedPane = screen
          .getAllByTestId("chat-tile-pane")
          .find((p) => p.getAttribute("data-scope-key") === tile0Key);
        expect(movedPane).toHaveAttribute("data-grid-slot", "3");
      });
    } finally {
      document.elementsFromPoint = origElementsFromPoint;
    }
  });

  it("preserves pinned Queue alert tile alongside existing tiles and restores maximized 4-tile grid after tab swap", async () => {
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(1));

    await user.click(screen.getByTestId("hunt-actions-menu-btn"));
    await user.click(await screen.findByRole("button", { name: "Tile Layout 4" }));
    await waitFor(() => expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(4));

    // Maximize first pane
    await user.click(within(screen.getAllByTestId("chat-tile-pane")[0]).getByRole("button", { name: /Maximize/i }));
    await waitFor(() => expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(1));

    // Swap to Queue and pin alert into Tile Workspace -> appends to current panes and persists
    await user.click(screen.getByTitle("Queue (Alt+2)"));
    await waitFor(() => expect(screen.getByText("Encoded PowerShell Staging")).toBeTruthy());
    await user.click(screen.getByText("Encoded PowerShell Staging"));

    const sheet = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(sheet).getByRole("tab", { name: "AI Chat" }));
    await user.click(within(sheet).getByRole("button", { name: "Open in Tile Workspace" }));

    await waitFor(() => {
      const panes = screen.getAllByTestId("chat-tile-pane");
      expect(panes).toHaveLength(2);
      expect(panes.some((p) => p.getAttribute("data-scope-key") === "queue:alert_demo_1:thr_primary")).toBe(true);
    });

    // Swap away and back -> still has both tiles
    await user.click(screen.getByTitle("Threat (Alt+3)"));
    await user.click(screen.getByTitle("Hunt (Alt+1)"));
    await waitFor(() => {
      const panes = screen.getAllByTestId("chat-tile-pane");
      expect(panes).toHaveLength(2);
      expect(panes.some((p) => p.getAttribute("data-scope-key") === "queue:alert_demo_1:thr_primary")).toBe(true);
    });
  });

  it("restores maximized 4-tile grid via Restore button even after swapping tabs", async () => {
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(1));

    await user.click(screen.getByTestId("hunt-actions-menu-btn"));
    await user.click(await screen.findByRole("button", { name: "Tile Layout 4" }));
    await waitFor(() => expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(4));

    await user.click(within(screen.getAllByTestId("chat-tile-pane")[0]).getByRole("button", { name: /Maximize/i }));
    await waitFor(() => expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(1));

    await user.click(screen.getByTestId("statusbar-settings-btn"));
    const settingsDialog = await screen.findByTestId("settings-overlay-dialog");
    await user.click(within(settingsDialog).getByRole("button", { name: "Close Settings" }));

    const restoreBtn = await screen.findByRole("button", { name: /Restore/i });
    await user.click(restoreBtn);
    await waitFor(() => expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(4));
  });

  it("prunes deleted channels from saved tile layout and restores full app state on unmount/remount + backend hydration", async () => {
    const user = userEvent.setup();
    const { unmount } = render(<App />);
    await waitFor(() => expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(1));

    await user.click(screen.getByTestId("hunt-actions-menu-btn"));
    await user.click(await screen.findByRole("button", { name: "Tile Layout 4" }));
    await waitFor(() => expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(4));

    // Select an alert in Queue (in Split mode so selectedAlert restores on remount) and switch inspector tab to Evidence
    await user.click(screen.getByTitle("Queue (Alt+2)"));
    await waitFor(() => expect(screen.getByText("Encoded PowerShell Staging")).toBeTruthy());
    await user.click(screen.getByTestId("queue-view-mode-split"));
    const sheet = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(sheet).getByRole("tab", { name: /Evidence/i }));

    // Simulate app restart: clear ephemeral in-memory cache while keeping localStorage durable state,
    // and delete ch_4 from channels
    unmount();
    resetWorkspaceUiStateStore({ keepDurable: true });
    channels = channels.filter((c) => c.id !== "ch_4");

    const remount = render(<App />);
    // Restores activeView ("queue-chat") and selectedAlert ("alert_demo_1")
    await waitFor(() => {
      expect(screen.getByRole("region", { name: "Alert Details" })).toBeTruthy();
    });
    // Switch to Hunt -> ch_4 was pruned so 3 surviving tiles remain
    await user.click(screen.getByTitle("Hunt (Alt+1)"));
    await waitFor(() => {
      expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(3);
    });
    remount.unmount();

    // Cold-start hydration from backend get_ui_prefs().workspace_ui_state when localStorage is empty
    window.localStorage.clear();
    resetWorkspaceUiStateStore();
    remoteUiPrefs = {
      analyst_theme: "default",
      workspace_ui_state: {
        shell: { activeView: "tools", activeChannelId: "ch_1", selectedAlertId: null, activeQueueThreadId: "default" },
        tools: { activeTab: "osint" },
      },
    };
    render(<App />);
    await waitFor(() => {
      expect(screen.getByTestId("threat-view")).toBeTruthy();
    });
  });

  it("persists Settings section across overlay reopen/tab swaps, enforces non-admin RBAC, and persists Threat/Logs/Knowledge state", async () => {
    const user = userEvent.setup();
    const { unmount } = render(<App />);
    await waitFor(() => expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(1));

    // Settings: pick AI Policy (admin), close overlay and swap to Threat
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    let settingsDialog = await screen.findByTestId("settings-overlay-dialog");
    await waitFor(() => expect(within(settingsDialog).getByTestId("settings-nav-ai_policy")).toBeTruthy());
    await user.click(within(settingsDialog).getByTestId("settings-nav-ai_policy"));
    await user.click(within(settingsDialog).getByRole("button", { name: "Close Settings" }));
    await user.click(screen.getByTitle("Threat (Alt+3)"));
    expect(await screen.findByTestId("threat-view")).toBeTruthy();

    // Knowledge: switch to Entity Map tab
    await user.click(screen.getByTitle("Knowledge (Alt+4)"));
    await user.click(await screen.findByRole("tab", { name: /Entity Map/i }));

    // Return to Settings -> still on AI Policy
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    settingsDialog = await screen.findByTestId("settings-overlay-dialog");
    await waitFor(() => {
      expect(within(settingsDialog).getByTestId("settings-nav-ai_policy")).toHaveAttribute("aria-current", "page");
    });

    // Logs (inside Settings -> Forensic Logs): type search
    await user.click(within(settingsDialog).getByTestId("settings-nav-forensic_logs"));
    const logSearch = await within(settingsDialog).findByLabelText("Search forensic logs") as HTMLInputElement;
    await user.type(logSearch, "splunk_search");

    // Return to Threat view
    await user.click(within(settingsDialog).getByRole("button", { name: "Close Settings" }));
    await user.click(screen.getByTitle("Threat (Alt+3)"));
    expect(await screen.findByTestId("threat-view")).toBeTruthy();

    // Return to Settings -> Forensic Logs -> search preserved
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    settingsDialog = await screen.findByTestId("settings-overlay-dialog");
    expect((await within(settingsDialog).findByLabelText("Search forensic logs") as HTMLInputElement).value).toBe("splunk_search");

    // Return to Knowledge -> Entity Map tab preserved
    await user.click(within(settingsDialog).getByRole("button", { name: "Close Settings" }));
    await user.click(screen.getByTitle("Knowledge (Alt+4)"));
    expect(await screen.findByRole("tab", { name: /Entity Map/i })).toHaveAttribute("aria-selected", "true");

    // Reset settings section to ai_policy before testing non-admin RBAC fallback
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    settingsDialog = await screen.findByTestId("settings-overlay-dialog");
    await user.click(within(settingsDialog).getByTestId("settings-nav-ai_policy"));

    // Non-admin RBAC fail-closed: persisted admin section ("ai_policy") falls back to "profile" when is_admin=false
    unmount();
    resetWorkspaceUiStateStore({ keepDurable: true });
    isAdmin = false;
    render(<App />);
    await user.click(await screen.findByTestId("statusbar-settings-btn"));
    settingsDialog = await screen.findByTestId("settings-overlay-dialog");
    await waitFor(() => {
      expect(within(settingsDialog).getByTestId("settings-nav-profile")).toHaveAttribute("aria-current", "page");
      expect(within(settingsDialog).queryByTestId("settings-nav-ai_policy")).toBeNull();
    });
  });

  it("sanitizes corrupt JSON, prototype pollution, invalid enums, >12 tiles, and never writes drafts/search to durable storage", () => {
    window.localStorage.setItem(WORKSPACE_UI_STATE_STORAGE_KEY, "{not-valid-json");
    resetWorkspaceUiStateStore();
    expect(loadWorkspaceUiState().shell.activeView).toBe("free-chat");

    const polluted = JSON.parse(
      JSON.stringify({
        shell: { activeView: "javascript:alert(1)", activeChannelId: "ch_1" },
        chat: {
          layoutPreset: "99",
          sidebarWidth: 9999,
          tiledPanes: Array.from({ length: 20 }, (_, i) => ({
            paneId: `p_${i}`,
            scopeType: "channel",
            scopeId: `ch_${i}`,
            subId: "default",
            gridSlot: i,
          })),
        },
        __proto__: { polluted: true },
      }),
    );
    const clean = sanitizeWorkspaceUiState(polluted);
    expect(clean.shell.activeView).toBe("free-chat");
    expect(clean.chat.layoutPreset).toBe("1");
    expect(clean.chat.sidebarWidth).toBe(480);
    expect(clean.chat.tiledPanes).toHaveLength(12);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();

    // Ephemeral drafts & searches MUST NOT appear in localStorage
    setChatDraft("channel:ch_1:default", "TOP_SECRET_PROMPT_DRAFT");
    updateEphemeralUiState({ chatSearch: "SECRET_SEARCH_QUERY", logsSearch: "SECRET_LOG_QUERY" });
    saveWorkspaceUiStatePatch("chat", { lookback: "-24h" });

    const rawStored = window.localStorage.getItem(WORKSPACE_UI_STATE_STORAGE_KEY) ?? "";
    expect(rawStored).toContain("-24h");
    expect(rawStored).not.toContain("TOP_SECRET_PROMPT_DRAFT");
    expect(rawStored).not.toContain("SECRET_SEARCH_QUERY");
    expect(rawStored).not.toContain("SECRET_LOG_QUERY");
    expect(getChatDraft("channel:ch_1:default")).toBe("TOP_SECRET_PROMPT_DRAFT");
  });
});
