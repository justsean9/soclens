import { act, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import {
  resetKeybinding,
  resetAllKeybindings,
  setKeybinding,
  setShowShortcutHints,
} from "../components/redesign/keybindingsStore";
import { useAdalineShellState } from "../components/redesign/useAdalineShellState";
import { getToastSnapshot, pushToast, resetToastStore } from "../components/redesign/toastStore";
import { resetToolDockStore } from "../components/redesign/tools/toolDockStore";
import { SettingsOverlayDialog } from "../components/redesign/SettingsOverlayDialog";
import { AppSidebar } from "../components/shell/AppSidebar";
import { StatusBar } from "../components/shell/StatusBar";
import { Topbar } from "../components/shell/Topbar";
import { soclensApi } from "../ipc/client";
import { configureThreatAdapter, resetThreatAdapter, tauriThreatAdapter } from "../ipc/threatApi";
import { resolveNavigationForRole, VIEW_META, VIEW_SHORTCUT_KEYS } from "../lib/navigation";
import {
  createDefaultWorkspaceUiState,
  resetWorkspaceUiStateStore,
  sanitizeWorkspaceUiState,
} from "../lib/workspaceUiState";
import { AppStatusSection } from "../views/settings/AppStatusSection";
import { KeybindingsSettingsSection } from "../views/settings/KeybindingsSettingsSection";
import type { BootstrapState } from "../types";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";

const mockInvoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

const NOW_ISO = "2026-12-20T00:15:00Z";

function makeBootstrap(isAdmin = true): BootstrapState {
  const ws = {
    id: "ws_default",
    name: "SOC Workspace",
    slug: "default",
    backend: "sqlite" as const,
    description: "",
  };
  return {
    workspaces: [ws],
    active_workspace: ws,
    channels: [
      {
        id: "ch_hunt",
        workspace_id: "ws_default",
        slug: "general-hunt",
        name: "general-hunt",
        kind: "hunt_channel",
        is_shared: true,
        owner: "system",
        topic: "Hunt",
        unread_count: 0,
      },
    ],
    queue_items: [
      {
        id: "al_1",
        workspace_id: "ws_default",
        source: "splunk_es",
        external_id: "ES-101",
        title: "Encoded PowerShell Alert",
        severity: "high",
        status: "new",
        disposition: "undetermined",
        assignee: "",
        tenant_id: "acme-corp",
        entities: ["ws-01.example.com"],
        summary: "Test alert",
        raw_json: {},
        occurred_at: NOW_ISO,
        updated_at: NOW_ISO,
        unread: true,
      },
    ],
    identity: { analyst_id: "analyst1", display_name: "Analyst One", source: "os_auto" },
    policy: {
      kill_switch_engaged: false,
      max_tool_steps: 8,
      learning_mode: "manual",
      env_tenant_fields: ["tenant"],
      disabled_tools: [],
      max_identical_tool_calls: 2,
      max_same_tool_failures: 10,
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
      s1_base_url: "",
      s1_verify_ssl: true,
      rf_base_url: "https://api.recordedfuture.example",
      llm_provider: "openai",
      llm_base_url: "",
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
    configured_secrets: ["splunk_token", "openai_api_key"],
    read_only_tool_count: 97,
    redactor_active: true,
    is_admin: isAdmin,
    caller_role: isAdmin ? "admin" : "analyst",
  };
}

function setupAppMocks(isAdmin = true) {
  const boot = makeBootstrap(isAdmin);
  mockInvoke.mockReset();
  mockInvoke.mockImplementation(async (cmd: string) => {
    switch (cmd) {
      case "get_auth_status":
        return makeUnlockedAuthStatus({
          os_identity: "analyst1",
          role_elevation: {
            base_role: isAdmin ? "admin" : "analyst",
            effective_role: isAdmin ? "admin" : "analyst",
            elevated_until_epoch_ms: null,
            can_write_admin_settings: isAdmin,
          },
        });
      case "get_role_elevation_status":
        return makeRoleElevationStatus({
          base_role: isAdmin ? "admin" : "analyst",
          effective_role: isAdmin ? "admin" : "analyst",
          can_write_admin_settings: isAdmin,
        });
      case "get_ui_prefs":
        return { analyst_theme: "default" };
      case "get_bootstrap_state":
      case "rehydrate_settings":
        return boot;
      case "get_structured_settings":
        return {
          categories: [{ id: "splunk", label: "Splunk & Splunk ES" }],
          settings: [],
          active_profile: "default",
          target_profile: "default",
          profiles: ["default"],
          settings_path: "local-vault://default",
          encryption_summary: "Argon2id + AES-256-GCM-SIV",
          db_backend: "sqlite",
          is_admin: isAdmin,
        };
      case "probe_rf_capabilities":
        return {
          base_url: "https://api.recordedfuture.example",
          probed_at: NOW_ISO,
          active_count: 1,
          total_probed: 1,
          capabilities: [
            {
              id: "detection_rules",
              name: "Detection Rules",
              method: "POST",
              path: "/detection-rule/search",
              status: "active",
              status_label: "200 Active",
              http_status: 200,
              active: true,
              separate_auth: false,
              retries_attempted: 0,
              latency_ms: 15,
              detail: "ok",
            },
          ],
          separate_auth_modules: [],
        };
      case "query_rf_cti":
        return {
          module: "detection_rules",
          data: {
            items: [],
            sigma_rules: [],
            untrusted_source: "recorded_future.detection_rules",
            untrusted_notice: "Untrusted external data.",
          },
        };
      case "list_splunk_telemetry_catalog":
      case "sync_splunk_telemetry_catalog":
        return {
          tenant_id: "acme-corp",
          indexes: [],
          total_indexes: 0,
          total_sourcetypes: 0,
          total_sources: 0,
          silent_sources: 0,
          cim_data_models: [],
          discovery_spl: "| tstats count where index=main by sourcetype",
          refreshed_at: NOW_ISO,
        };
      case "list_tenant_knowledge_summaries":
        return [];
      case "decode_offline_payload":
        return { ok: true, mode: "base64", output: "hello", byteLength: 5, iocs: [] };
      case "list_chat_skills":
      case "list_active_runs":
      case "list_personas":
      case "list_saved_commands":
      case "list_knowledge":
      case "list_discovered_tenants":
      case "list_knowledge_entities":
      case "list_static_context":
      case "list_entity_suggestions":
      case "get_chat_messages":
      case "get_live_chat_states":
      case "list_available_tools":
      case "sigma_validation_targets":
      case "list_sigma_library":
      case "list_providers":
        return [];
      case "sync_connectors_detailed":
        return { total_synced: 0, tenants_discovered: 0, sources: [] };
      default:
        return null;
    }
  });
}

describe("Adaline Floating Shell Wiring", () => {
  beforeEach(() => {
    window.localStorage.clear();
    resetAllKeybindings();
    resetToastStore();
    resetToolDockStore();
    resetWorkspaceUiStateStore();
    setupAppMocks(true);
  });

  it("defines exact 5-view navigation metadata and redirects obsolete tools routes safely", () => {
    expect(VIEW_META.map((v) => v.label)).toEqual(["Hunt", "Queue", "Threat", "Knowledge", "Swarm"]);
    expect(VIEW_META.map((v) => v.shortcut)).toEqual(["Alt+1", "Alt+2", "Alt+3", "Alt+4", "Alt+5"]);
    expect(VIEW_SHORTCUT_KEYS).toEqual({
      "1": "free-chat",
      "2": "queue-chat",
      "3": "threat",
      "4": "knowledge",
      "5": "swarm",
    });

    expect(resolveNavigationForRole({ view: "tools" }, false)).toEqual({
      view: "threat",
      osintIndicator: undefined,
    });
    expect(resolveNavigationForRole({ view: "tools", toolsTab: "osint", osintIndicator: "198.51.100.7" }, false)).toEqual({
      view: "threat",
      osintIndicator: "198.51.100.7",
    });
    expect(resolveNavigationForRole({ view: "tools", toolsTab: "sigma" }, false)).toEqual({
      view: "knowledge",
      toolsTab: "sigma",
    });
  });

  it("sanitizes swarm.chatSplitPct to 28..=56, drops chat.tenantId, and redirects obsolete tools activeView", () => {
    const def = createDefaultWorkspaceUiState();
    expect(def.swarm.chatSplitPct).toBe(40);
    expect("tenantId" in def.chat).toBe(false);

    expect(sanitizeWorkspaceUiState({ swarm: { chatSplitPct: 12 } }).swarm.chatSplitPct).toBe(28);
    expect(sanitizeWorkspaceUiState({ swarm: { chatSplitPct: 90 } }).swarm.chatSplitPct).toBe(56);
    expect(sanitizeWorkspaceUiState({ swarm: { chatSplitPct: 44 } }).swarm.chatSplitPct).toBe(44);
    expect(sanitizeWorkspaceUiState({ shell: { activeView: "tools" } }).shell.activeView).toBe("threat");
  });

  it("renders exactly 5 primary nav items in AppSidebar with zero Tools or Cases & Tickets entries", () => {
    const boot = makeBootstrap(true);
    render(
      <AppSidebar
        activeView="threat"
        previousNonSettingsView="free-chat"
        branding={boot.branding}
        collapsed={false}
        width={260}
        queueCount={1}
        pendingKnowledgeCount={2}
        isAdmin={true}
        callerRbacRole="admin"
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
        channels={boot.channels}
        chatGroups={[]}
        currentAnalystId="analyst1"
        activeChannelId="ch_hunt"
        personas={[]}
        activePersonaId={null}
        activeRuns={[]}
        availableTools={[]}
        onSelectChannel={vi.fn()}
        onOpenChannelInNewTile={vi.fn()}
        onSelectPersonaForHunt={vi.fn()}
        onDeleteThread={vi.fn()}
        onClearThread={vi.fn()}
        onDuplicateThread={vi.fn()}
        onPinThread={vi.fn()}
        onBootstrapRefresh={vi.fn()}
      />,
    );

    const nav = screen.getByTestId("primary-nav");
    expect(within(nav).getByTestId("nav-tab-free-chat")).toHaveTextContent("Hunt");
    expect(within(nav).getByTestId("nav-tab-queue-chat")).toHaveTextContent("Queue");
    expect(within(nav).getByTestId("nav-tab-threat")).toHaveTextContent("Threat");
    expect(within(nav).getByTestId("nav-tab-knowledge")).toHaveTextContent("Knowledge");
    expect(within(nav).getByTestId("nav-tab-swarm")).toHaveTextContent("Swarm");
    expect(within(nav).queryByTestId("nav-tab-tools")).not.toBeInTheDocument();
    expect(within(nav).queryByTestId("nav-tab-settings")).not.toBeInTheDocument();
    expect(within(nav).queryByText(/Cases & Tickets/i)).not.toBeInTheDocument();
    expect(screen.getByTestId("sidebar-view-slot")).toBeInTheDocument();
  });

  it("keeps AI Kill Switch always visible in Topbar for both admin and analyst, and wires top-right SOC Clock", async () => {
    const user = userEvent.setup();
    const boot = makeBootstrap(false);
    const onToggleKillSwitch = vi.fn();
    const onOpenTimezoneDialog = vi.fn();

    const { rerender } = render(
      <Topbar
        activeView="free-chat"
        branding={boot.branding}
        identity={boot.identity}
        isAdmin={false}
        callerRbacRole="analyst"
        killSwitchEngaged={false}
        timezone="UTC"
        activeRuns={[]}
        onSelectView={vi.fn()}
        onToggleKillSwitch={onToggleKillSwitch}
        onStopRun={vi.fn()}
        onOpenCommandPalette={vi.fn()}
        onOpenShortcuts={vi.fn()}
        onOpenAnalystDialog={vi.fn()}
        onOpenTimezoneDialog={onOpenTimezoneDialog}
      />,
    );

    const analystSwitch = screen.getByTestId("topbar-kill-switch");
    expect(analystSwitch).toBeInTheDocument();
    await user.click(analystSwitch);
    expect(onToggleKillSwitch).not.toHaveBeenCalled();

    const clock = screen.getByTestId("topbar-soc-clock");
    expect(clock).toHaveTextContent("UTC");
    await user.click(clock);
    expect(onOpenTimezoneDialog).toHaveBeenCalledTimes(1);

    rerender(
      <Topbar
        activeView="free-chat"
        branding={boot.branding}
        identity={boot.identity}
        isAdmin={true}
        callerRbacRole="admin"
        killSwitchEngaged={false}
        timezone="UTC"
        activeRuns={[]}
        onSelectView={vi.fn()}
        onToggleKillSwitch={onToggleKillSwitch}
        onStopRun={vi.fn()}
        onOpenCommandPalette={vi.fn()}
        onOpenShortcuts={vi.fn()}
        onOpenAnalystDialog={vi.fn()}
        onOpenTimezoneDialog={onOpenTimezoneDialog}
      />,
    );

    await user.click(screen.getByTestId("topbar-kill-switch"));
    expect(onToggleKillSwitch).toHaveBeenCalledTimes(1);
  });

  it("renders clean StatusBar with role badge, Settings, AI: Idle, always-visible Commands key, sync icon, and Recent Notifications bell", async () => {
    const user = userEvent.setup();
    setShowShortcutHints(false);
    setKeybinding("command-palette", "Mod+Shift+P");
    pushToast({ tone: "warning", title: "Splunk connector slow", message: "Latency 900ms", source: "sync" });

    const onOpenSettings = vi.fn();
    const onOpenCommandPalette = vi.fn();
    const onRefresh = vi.fn();

    render(
      <StatusBar
        workspace={makeBootstrap(true).active_workspace}
        timezone="UTC"
        activeRuns={[]}
        keysConfigured={true}
        configuredSecretsCount={4}
        roleLabel="ADM"
        onOpenSettings={onOpenSettings}
        onOpenCommandPalette={onOpenCommandPalette}
        onSelectView={vi.fn()}
        onOpenTimezoneDialog={vi.fn()}
        onStopRun={vi.fn()}
        onRefresh={onRefresh}
      />,
    );

    const footer = screen.getByRole("contentinfo", { name: "Workspace Status Bar" });
    expect(within(footer).getByTestId("statusbar-role-indicator")).toHaveTextContent("ADM");
    expect(within(footer).getByTestId("statusbar-settings-btn")).toHaveTextContent("Settings");
    expect(within(footer).getByText("AI: Idle")).toBeInTheDocument();
    expect(within(footer).getByTestId("statusbar-commands-btn")).toHaveTextContent("Commands");
    expect(within(footer).getByTestId("statusbar-commands-btn")).toHaveTextContent(/P/);
    expect(within(footer).queryByText(/default · sqlite/i)).not.toBeInTheDocument();
    expect(within(footer).queryByText(/Keys Ready/i)).not.toBeInTheDocument();

    await user.click(within(footer).getByTestId("statusbar-settings-btn"));
    expect(onOpenSettings).toHaveBeenCalledTimes(1);

    await user.click(within(footer).getByTestId("statusbar-commands-btn"));
    expect(onOpenCommandPalette).toHaveBeenCalledTimes(1);

    await user.click(within(footer).getByTestId("statusbar-sync-btn"));
    expect(onRefresh).toHaveBeenCalledTimes(1);

    await user.click(within(footer).getByTestId("statusbar-notifications-bell"));
    const popover = await screen.findByTestId("notifications-history-popover");
    expect(within(popover).getByText("Splunk connector slow")).toBeInTheDocument();
    await user.click(within(popover).getByRole("button", { name: /Mark all read/i }));
    await user.click(within(popover).getByRole("button", { name: /Clear/i }));
    expect(within(popover).getByText(/No recent notifications/i)).toBeInTheDocument();

    resetKeybinding("command-palette");
  });

  it("renders SettingsOverlayDialog as directional native dialog and displays AppStatusSection without secrets/DSNs", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    render(
      <SettingsOverlayDialog open={true} origin="bottom" activeSectionLabel="App Status" onClose={onClose}>
        <AppStatusSection
          workspace={{
            id: "ws_default",
            name: "Default",
            slug: "default",
            backend: "sqlite",
            description: "",
          }}
          keysConfigured={true}
          configuredSecretsCount={3}
          readOnlyToolCount={97}
          redactorActive={true}
          encryptionSummary="Argon2id + AES-256-GCM-SIV"
          activeRunsCount={0}
        />
      </SettingsOverlayDialog>,
    );

    const dialog = screen.getByTestId("settings-overlay-dialog");
    expect(dialog.tagName).toBe("DIALOG");
    expect(dialog).toHaveAttribute("data-origin", "bottom");
    expect(within(dialog).getByText("default · sqlite")).toBeInTheDocument();
    expect(within(dialog).getByText(/Keys Ready \(3\)/)).toBeInTheDocument();
    expect(within(dialog).getByText("97")).toBeInTheDocument();
    expect(within(dialog).getByText("Active")).toBeInTheDocument();
    expect(dialog.textContent).not.toMatch(/postgres:\/\/|postgresql:\/\/|password=|sk-/i);

    fireEvent(dialog, new Event("cancel", { cancelable: true }));
    expect(onClose).toHaveBeenCalledTimes(1);

    await user.click(within(dialog).getByLabelText("Close Settings"));
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it("fails closed to Inactive in AppStatusSection when redactorActive is false or omitted", () => {
    render(
      <AppStatusSection
        workspace={{
          id: "ws_default",
          name: "Default",
          slug: "default",
          backend: "sqlite",
          description: "",
        }}
        keysConfigured={false}
        configuredSecretsCount={0}
      />,
    );
    expect(screen.getByText("Inactive")).toBeInTheDocument();
    expect(screen.getByText("Keys Setup (0)")).toBeInTheDocument();
  });

  it("allows live keybinding capture and rejects conflicts in KeybindingsSettingsSection", async () => {
    const user = userEvent.setup();
    render(<KeybindingsSettingsSection />);

    const openToolBtn = screen.getByTestId("keybind-record-open-tool");
    await user.click(openToolBtn);
    fireEvent.keyDown(window, { key: "k", code: "KeyK", ctrlKey: true });
    expect(await screen.findByRole("alert")).toHaveTextContent(/already assigned/i);

    await user.click(screen.getByTestId("keybind-record-open-tool"));
    fireEvent.keyDown(window, { key: "j", code: "KeyJ", ctrlKey: true, shiftKey: true });
    await waitFor(() => expect(screen.getByTestId("keybind-record-open-tool")).toHaveTextContent(/J/));
  });

  it("mounts ToastStackOverlay, ContextualToolDock, ThreatView, SettingsOverlayDialog, and Sigma Studio routing inside App", async () => {
    const user = userEvent.setup();
    render(<App />);

    await screen.findByTestId("app-shell");
    expect(screen.getByTestId("contextual-tool-dock")).toBeInTheDocument();
    expect(screen.queryByTestId("nav-tab-tools")).not.toBeInTheDocument();

    act(() => {
      pushToast({ tone: "success", title: "Ready", message: "Toast check", source: "test" });
    });
    const stack = await screen.findByTestId("toast-stack-overlay");
    expect(stack.style.bottom).toBe("80px");

    await user.click(screen.getByTestId("nav-tab-threat"));
    await waitFor(() => expect(screen.getByTestId("threat-view")).toBeInTheDocument());

    await user.click(screen.getByTestId("statusbar-settings-btn"));
    await waitFor(() => expect(screen.getByTestId("settings-overlay-dialog")).toBeInTheDocument());
    expect(screen.getByTestId("app-shell")).toHaveAttribute("data-active-view", "threat");
    await user.click(screen.getByLabelText("Close Settings"));
    await waitFor(() => expect(screen.queryByTestId("settings-overlay-dialog")).not.toBeInTheDocument());

    // Queue -> ATT&CK / Detection Rules -> Knowledge -> Sigma Studio route works cleanly
    act(() => {
      window.history.replaceState(null, "", "/?view=tools");
    });
    expect(resolveNavigationForRole({ view: "tools", toolsTab: "sigma" }, true).view).toBe("knowledge");
    window.history.replaceState(null, "", "/");
  });

  it("routes Threat detection rule Open in Sigma Studio button directly to Knowledge -> Sigma Studio", async () => {
    const user = userEvent.setup();
    const baseImpl = mockInvoke.getMockImplementation();
    mockInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === "query_rf_cti") {
        return {
          module: "detection_rules",
          data: {
            items: [
              {
                id: "rf-1",
                title: "Test PowerShell Sigma",
                rule_type: "sigma",
                description: "Detects encoded PowerShell",
                sigma_yaml: "title: Test PowerShell Sigma\nstatus: test\nlevel: high",
              },
            ],
            sigma_rules: [],
            untrusted_source: "recorded_future.detection_rules",
            untrusted_notice: "Untrusted external data.",
          },
        };
      }
      return baseImpl ? baseImpl(cmd, args) : null;
    });

    configureThreatAdapter(tauriThreatAdapter);
    try {
      render(<App />);
      await screen.findByTestId("app-shell");
      await user.click(screen.getByTestId("nav-tab-threat"));
      await user.click(await screen.findByTestId("rf-cap-row-detection_rules"));
      const openSigmaBtn = await screen.findByTestId("rf-open-sigma-rf-1");
      await user.click(openSigmaBtn);
      await waitFor(() => expect(screen.getByTestId("knowledge-sigma-studio")).toBeInTheDocument());
      expect(screen.getByTestId("app-shell")).toHaveAttribute("data-active-view", "knowledge");
    } finally {
      resetThreatAdapter();
    }
  });

  it("invokes all 6 exact locked IPC commands with matching camelCase keys and no second arg on probe_rf_capabilities", async () => {
    await tauriThreatAdapter.probeCapabilities();
    await tauriThreatAdapter.queryCtiModule({
      module: "detection_rules",
      query: "powershell",
      limit: 25,
      tenantId: "acme-corp",
    });
    await soclensApi.listSplunkTelemetryCatalog({
      tenantId: "acme-corp",
      search: "sysmon",
      silentOnly: true,
    });
    await soclensApi.syncSplunkTelemetryCatalog({
      tenantId: "acme-corp",
      instanceId: "splunk-primary",
    });
    await soclensApi.listTenantKnowledgeSummaries({
      search: "acme",
      issuesOnly: true,
      limit: 20,
      offset: 0,
    });
    await soclensApi.decodeOfflinePayload({
      input: "aGVsbG8=",
      mode: "base64",
    });

    expect(mockInvoke).toHaveBeenCalledWith("probe_rf_capabilities", undefined);
    const probeCall = mockInvoke.mock.calls.find(([cmd]) => cmd === "probe_rf_capabilities");
    expect(probeCall?.[1]).toBeUndefined();
    expect(mockInvoke).toHaveBeenCalledWith("query_rf_cti", {
      module: "detection_rules",
      query: "powershell",
      limit: 25,
      tenantId: "acme-corp",
    });
    expect(mockInvoke).toHaveBeenCalledWith("list_splunk_telemetry_catalog", {
      tenantId: "acme-corp",
      search: "sysmon",
      silentOnly: true,
    });
    expect(mockInvoke).toHaveBeenCalledWith("sync_splunk_telemetry_catalog", {
      tenantId: "acme-corp",
      instanceId: "splunk-primary",
    });
    expect(mockInvoke).toHaveBeenCalledWith("list_tenant_knowledge_summaries", {
      search: "acme",
      issuesOnly: true,
      limit: 20,
      offset: 0,
    });
    expect(mockInvoke).toHaveBeenCalledWith("decode_offline_payload", {
      input: "aGVsbG8=",
      mode: "base64",
    });
  });

  it("routes long status/error notifications strictly to ToastStackOverlay without truncation or topbar banners", async () => {
    const longErr =
      "Provider action failed: Splunk ES rejected transition/update (local alert unchanged): Upstream API error (400): Splunk MC bulk_update error: Finding/Investigation is inaccessible. Error Content: Invalid finding/investigation id";
    const baseImpl = mockInvoke.getMockImplementation();
    mockInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
      if (cmd === "sync_connectors_detailed") {
        throw new Error(longErr);
      }
      if (cmd === "sync_connectors_now") {
        throw new Error(longErr);
      }
      return baseImpl ? baseImpl(cmd, args) : null;
    });

    const user = userEvent.setup();
    render(<App />);
    await screen.findByTestId("app-shell");
    await user.click(screen.getByTestId("statusbar-sync-btn"));

    const stack = await screen.findByTestId("toast-stack-overlay");
    expect(within(stack).getByText(/Invalid finding\/investigation id/i)).toBeInTheDocument();
    // Must render inside toast stack only — never in a topbar status banner
    expect(screen.queryByRole("button", { name: "Dismiss" })).toBeNull();
    expect(getToastSnapshot().toasts.length).toBeGreaterThanOrEqual(1);
    const toast = getToastSnapshot().toasts[getToastSnapshot().toasts.length - 1];
    expect(toast.title).toContain("Connector sync failed");
    expect(toast.message).toContain("Invalid finding/investigation id");
  });

  it("redacts secrets BEFORE splitToastContent across colon, Bearer-at-120, PEM, and hard-slice boundaries", async () => {
    const colonCanary = ["pw", "Canary", "ColonSecret987654"].join("_");
    const apiKeyCanary = ["xk", "Canary", "ApiHeaderSecret654321"].join("_");
    const bearerCanary = ["br", "Canary", "BearerSecret1234567890"].join("_");
    const skCanary = ["sk-", "proj-", "HardSliceCanary999888777666555"].join("");
    const pemBody = "MIIEowIBAAKCAQEAtestCanaryPemBody999888777666555444333222111";

    const cases: Array<{ label: string; payload: string; forbidden: string[] }> = [
      {
        label: "colon-password",
        payload: `${"Sync failed, "}${"pass" + "word"}: ${colonCanary} ${"x".repeat(140)}`,
        forbidden: [colonCanary],
      },
      {
        label: "colon-x-api-key",
        payload: `${"Sync failed, "}${"x-api-" + "key"}: ${apiKeyCanary} ${"x".repeat(140)}`,
        forbidden: [apiKeyCanary],
      },
      {
        label: "bearer-space-at-120",
        payload: `${"A".repeat(113)} ${"Bea" + "rer"} ${bearerCanary} ${"z".repeat(45)}`,
        forbidden: [bearerCanary],
      },
      {
        label: "pem-straddling-120",
        payload: `${"X".repeat(95)} ${"-----BEGIN " + "PRIVATE KEY-----"}\n${pemBody}\n${"-----END " + "PRIVATE KEY-----"} ${"y".repeat(60)}`,
        forbidden: ["testCanaryPemBody999888777666555444333222111"],
      },
      {
        label: "hard-slice-sk",
        payload: `${"Q".repeat(104)}-${skCanary}-${"Z".repeat(55)}`,
        forbidden: ["HardSliceCanary999888777666555", skCanary],
      },
    ];

    for (const c of cases) {
      resetToastStore();
      const baseImpl = mockInvoke.getMockImplementation();
      mockInvoke.mockImplementation(async (cmd: string, args?: unknown) => {
        if (cmd === "sync_connectors_detailed" || cmd === "sync_connectors_now") {
          throw new Error(c.payload);
        }
        return baseImpl ? baseImpl(cmd, args) : null;
      });
      const user = userEvent.setup();
      const { unmount } = render(<App />);
      await screen.findByTestId("app-shell");
      await user.click(screen.getByTestId("statusbar-sync-btn"));
      await screen.findByTestId("toast-stack-overlay");

      const snapStr = JSON.stringify(getToastSnapshot());
      const domStr = document.body.textContent ?? "";
      for (const secret of c.forbidden) {
        expect(snapStr, `${c.label} leaked into toastStore`).not.toContain(secret);
        expect(domStr, `${c.label} leaked into DOM`).not.toContain(secret);
      }
      unmount();
    }

    // Exercise raw useAdalineShellState.setStatusBanner with no ": " prefix so splitToastContent hits the 120-char hard slice directly
    resetToastStore();
    let capturedRaw = "";
    const { result } = renderHook(() =>
      useAdalineShellState({
        isAdminRef: { current: true },
        setActiveView: vi.fn(),
        setPreviousNonSettingsView: vi.fn(),
        setSettingsSection: vi.fn(),
        setActiveSettingsSection: vi.fn(),
        setSettingsIntegrationId: vi.fn(),
        setNavRevision: vi.fn(),
        setStatusBannerRaw: (action) => {
          capturedRaw = typeof action === "function" ? action(capturedRaw) : action;
        },
      }),
    );
    const noSpaceSecret = `${"Q".repeat(104)}-${skCanary}-${"Z".repeat(55)}`;
    act(() => {
      result.current.setStatusBanner(noSpaceSecret);
    });
    expect(capturedRaw).not.toContain("HardSliceCanary999888777666555");
    expect(JSON.stringify(getToastSnapshot())).not.toContain("HardSliceCanary999888777666555");

    const noSpacePem = `${"X".repeat(95)}_${"-----BEGIN " + "PRIVATE KEY-----"}\n${pemBody}\n${"-----END " + "PRIVATE KEY-----"}_${"y".repeat(60)}`;
    act(() => {
      result.current.setStatusBanner(noSpacePem);
    });
    expect(capturedRaw).not.toContain(pemBody);
    expect(JSON.stringify(getToastSnapshot())).not.toContain(pemBody);
  });
});
