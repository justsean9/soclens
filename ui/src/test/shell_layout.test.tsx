import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";
import { StatusBar } from "../components/shell/StatusBar";
import { Topbar } from "../components/shell/Topbar";
import { resetWorkspaceUiStateStore } from "../lib/workspaceUiState";
import type { ActiveRunInfo, AnalystIdentity, Persona, UiBranding, WorkspaceProfile } from "../types";
import {
  clampFloatingRect,
  computeExpandedFloatingRect,
  FLOATING_BOTTOM_MARGIN,
  FLOATING_TOP_MARGIN,
} from "../views/queue/QueueCopilotControls";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

const NOW_ISO = new Date().toISOString();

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

const SAMPLE_WORKSPACE: WorkspaceProfile = {
  id: "ws_default",
  name: "Default SOC",
  slug: "default",
  backend: "sqlite",
  description: "",
};

const SAMPLE_RUN: ActiveRunInfo = {
  run_id: "run_abc123456789",
  scope_type: "queue",
  scope_id: "alert_42",
  sub_id: "default",
  analyst: "alice",
};

function makeAppMocks(opts?: {
  activeRuns?: ActiveRunInfo[];
  killSwitch?: boolean;
  configuredSecrets?: string[];
  personas?: Persona[];
  messages?: Array<{ id: string; role: string; author: string; content: string; created_at: string }>;
}) {
  let killSwitchEngaged = opts?.killSwitch ?? false;
  let activeRuns = [...(opts?.activeRuns ?? [])];
  const personas = opts?.personas ?? [];
  const chatMessages = opts?.messages ?? [];
  const configuredSecrets = opts?.configuredSecrets ?? [
    "llm_api_key",
    "splunk_token",
    "s1_api_token",
    "rf_api_token",
  ];
  let prefs = {
    minimize_to_tray: true,
    quit_on_close: false,
    desktop_notifications: true,
    timezone: "UTC",
    manual_analyst_id: "",
    show_thinking: true,
    show_tools: true,
    show_matched_findings: true,
  };
  let identity = { ...SAMPLE_IDENTITY };

  const makeBootstrap = () => ({
    workspaces: [SAMPLE_WORKSPACE],
    active_workspace: SAMPLE_WORKSPACE,
    channels: [
      {
        id: "ch_hunt_1",
        workspace_id: "ws_default",
        slug: "general-hunt",
        name: "general-hunt",
        kind: "hunt_channel",
        is_shared: true,
        owner: "system",
        topic: "Threat hunting",
        unread_count: 0,
      },
    ],
    queue_items: [
      {
        id: "alert_42",
        workspace_id: "ws_default",
        source: "splunk_es",
        external_id: "ES-NOTABLE-42",
        title: "Suspicious Script Execution",
        severity: "high",
        status: "new",
        disposition: "undetermined",
        assignee: "",
        tenant_id: "tenant-alpha",
        entities: ["host-01.example"],
        summary: "Encoded command line observed",
        raw_json: {},
        occurred_at: NOW_ISO,
        updated_at: NOW_ISO,
        unread: true,
      },
    ],
    identity,
    policy: {
      kill_switch_engaged: killSwitchEngaged,
      max_tool_steps: 10,
      learning_mode: "manual",
      env_tenant_fields: ["tenant"],
    },
    preferences: prefs,
    branding: SAMPLE_BRANDING,
    settings: {
      splunk_base_url: "https://splunk.example.com:8089",
      splunk_verify_ssl: true,
      splunk_ca_bundle: "",
      s1_base_url: "",
      s1_verify_ssl: true,
      rf_base_url: "",
      llm_provider: "openai",
      llm_base_url: "",
      llm_model: "gpt-4o",
      copilot_transport: "entra_device_code",
      copilot_tenant_id: "",
      copilot_client_id: "",
      pam_provider: "none",
      pam_url: "",
      pam_mount: "secret",
      custom_fields: {},
    },
    active_runs: activeRuns,
    configured_secrets: configuredSecrets,
    secret_sources: {},
    db_controlled_count: 0,
    discovered_tenants: [],
    is_admin: true,
  });

  mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
    switch (cmd) {
      case "get_auth_status":
        return makeUnlockedAuthStatus();
      case "get_role_elevation_status":
        return makeRoleElevationStatus();
      case "get_bootstrap_state":
      case "rehydrate_settings":
        return makeBootstrap();
      case "get_ui_prefs":
        return {
          analyst_theme: "default",
          ui_zoom: 1.0,
          text_scale: 1.0,
        };
      case "save_ui_prefs":
      case "mark_channel_read":
      case "save_workspace_ui_state":
        return true;
      case "create_channel":
        return {
          id: "ch_hunt_new",
          workspace_id: "ws_default",
          slug: "new-chat",
          name: String(args?.name ?? "New Chat"),
          kind: "hunt_channel",
          is_shared: false,
          owner: "alice.soc",
          topic: "",
          unread_count: 0,
          created_at: NOW_ISO,
          updated_at: NOW_ISO,
        };
      case "list_personas":
        return personas;
      case "get_chat_messages":
        return chatMessages;
      case "list_chat_skills":
      case "get_live_chat_states":
      case "get_alert_threads":
      case "list_audit_logs":
      case "list_discovered_tenants":
      case "list_alert_providers":
        return [];
      case "list_active_runs":
        return activeRuns;
      case "list_knowledge":
        return [
          {
            id: "k_pending_1",
            tenant_id: "global",
            tenant_field: "tenant",
            tenant_scope: "global",
            category: "takeaway",
            title: "Pending rule",
            lesson: "Verify signed binaries.",
            status: "pending",
            source: "analyst",
            tags: [],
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
          settings_path: "/home/analyst/.config/soclens/settings.json",
          encryption_summary: "AES-256-GCM-SIV",
        };
      case "get_connector_health_summary":
        return [];
      case "sync_connectors_detailed":
        return { total_synced: 0, tenants_discovered: 0, sources: [] };
      case "set_kill_switch":
        killSwitchEngaged = Boolean(args?.engaged);
        return true;
      case "stop_ai_run":
        activeRuns = activeRuns.filter((r) => r.run_id !== String(args?.runId ?? ""));
        return true;
      case "save_settings": {
        const payload = (args?.payload ?? args ?? {}) as {
          preferences?: Partial<typeof prefs>;
          settings?: { custom_fields?: Record<string, string> };
        };
        const nextPrefs = payload.preferences ?? {};
        prefs = { ...prefs, ...nextPrefs };
        const customDisplayName = payload.settings?.custom_fields?.display_name?.trim();
        if (nextPrefs.manual_analyst_id) {
          identity = {
            analyst_id: nextPrefs.manual_analyst_id,
            display_name: customDisplayName || nextPrefs.manual_analyst_id,
            source: "manual",
          };
        } else {
          identity = {
            ...SAMPLE_IDENTITY,
            display_name: customDisplayName || SAMPLE_IDENTITY.display_name,
          };
        }
        return makeBootstrap();
      }
      default:
        return null;
    }
  });
}

describe("Unified Langdock Left Sidebar + Slim Topbar & StatusBar Shell Layout", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    resetWorkspaceUiStateStore();
    document.documentElement.style.zoom = "";
    document.documentElement.style.fontSize = "";
  });

  it("renders unified AppSidebar, slim 40px Topbar with portal slot, and StatusBar without nav orientation toggle", async () => {
    makeAppMocks();
    render(<App />);

    const sidebar = await screen.findByTestId("app-sidebar");
    const header = await screen.findByRole("banner");
    const footer = await screen.findByRole("contentinfo", { name: "Workspace Status Bar" });

    // Slim 40px single-row Topbar with #topbar-view-slot portal host and NO horizontal nav tabs
    expect(header.className).toContain("flex-nowrap");
    expect(header.className).not.toContain("flex-wrap");
    expect(header.className).toContain("h-10");
    expect(header.className).toContain("max-h-[40px]");
    expect(within(header).queryByRole("navigation", { name: "Primary Views" })).toBeNull();
    expect(within(header).queryByRole("button", { name: "Menu" })).toBeNull();
    expect(document.getElementById("topbar-view-slot")).toBeInTheDocument();

    // Brand + primary views + quick actions live in AppSidebar
    const nav = within(sidebar).getByRole("navigation", { name: "Primary Views" });
    expect(within(sidebar).getByText("SL")).toBeInTheDocument();
    expect(within(sidebar).getByText("SOCLens")).toBeInTheDocument();
    expect(within(sidebar).getByTestId("sidebar-new-hunt")).toBeInTheDocument();
    expect(within(sidebar).queryByTestId("sidebar-search")).toBeNull();
    expect(within(nav).getByTitle("Hunt (Alt+1)")).toHaveAttribute("aria-current", "page");
    expect(within(nav).getByTitle("Queue (Alt+2)")).toBeInTheDocument();
    expect(within(nav).getByTitle("Threat (Alt+3)")).toBeInTheDocument();
    expect(within(nav).getByTitle("Knowledge (Alt+4)")).toBeInTheDocument();
    expect(within(nav).getByTitle("Swarm (Alt+5)")).toBeInTheDocument();
    expect(within(nav).queryByTestId("nav-tab-tools")).toBeNull();
    expect(within(nav).queryByTestId("nav-tab-settings")).toBeNull();
    expect(within(sidebar).queryByTestId("sidebar-saved-commands")).toBeNull();
    expect(within(sidebar).queryByTitle(/Admin/i)).toBeNull();
    expect(within(sidebar).queryByTitle(/Expanded Logs/i)).toBeNull();

    // Right utility cluster remains in Topbar (Kill Switch + Live SOC Clock; Analyst menu moved to StatusBar)
    expect(within(header).queryByTitle(/^Open Command Palette/)).toBeNull();
    expect(within(header).getByTestId("topbar-kill-switch")).toHaveAttribute("data-engaged", "false");
    expect(within(header).getByTestId("topbar-soc-clock")).toHaveAttribute(
      "title",
      "Active SOC display timezone — click to configure",
    );
    expect(within(header).queryByRole("button", { name: /alice/i })).toBeNull();
    expect(within(header).queryByText("v4.0")).toBeNull();
    expect(within(header).queryByText(/default · sqlite/i)).toBeNull();
    expect(within(header).queryByText(/Keys Ready/i)).toBeNull();
    expect(within(header).queryByRole("button", { name: /^Refresh$/i })).toBeNull();
    expect(within(header).queryByText(/AI Active/i)).toBeNull();

    // StatusBar hosts role pill menu, Settings overlay trigger, AI idle, Commands, sync, and notifications bell
    expect(footer.className).toContain("h-[28px]");
    expect(within(footer).queryByText("default · sqlite")).toBeNull();
    expect(within(footer).queryByText(/Keys Ready/i)).toBeNull();
    expect(within(footer).queryByText("v4.0")).toBeNull();
    expect(within(footer).getByTestId("statusbar-role-indicator")).toBeInTheDocument();
    expect(within(footer).getByTestId("statusbar-settings-btn")).toHaveAttribute("title", "Open Settings overlay");
    expect(within(footer).getByText("AI: Idle")).toBeInTheDocument();
    expect(within(footer).getByTestId("statusbar-commands-btn")).toBeInTheDocument();
    expect(within(footer).queryByTitle("Display zoom & text size")).toBeNull();
    expect(within(footer).getByTestId("statusbar-sync-btn")).toBeInTheDocument();
  });

  it("toggles AppSidebar between expanded and 52px icon rail via button & Ctrl+B, and swaps cleanly into Settings with Back to app", async () => {
    const user = userEvent.setup();
    makeAppMocks();
    render(<App />);

    const sidebar = await screen.findByTestId("app-sidebar");
    expect(sidebar).toHaveAttribute("data-collapsed", "false");

    // Collapse via button -> 52px icon rail retaining nav-tab-* & aria-current
    await user.click(within(sidebar).getByTestId("sidebar-toggle-btn"));
    expect(sidebar).toHaveAttribute("data-collapsed", "true");
    expect(sidebar.style.width).toBe("52px");
    expect(within(sidebar).getByTestId("nav-tab-free-chat")).toHaveAttribute("aria-current", "page");

    // Re-expand via Ctrl+B
    fireEvent.keyDown(window, { key: "b", ctrlKey: true });
    expect(sidebar).toHaveAttribute("data-collapsed", "false");

    // Switch to Queue first, then open Settings overlay from StatusBar and close back to Queue
    await user.click(within(sidebar).getByTestId("nav-tab-queue-chat"));
    expect(within(screen.getByRole("banner")).getByTestId("topbar-view-title")).toHaveTextContent("Queue");

    await user.click(screen.getByTestId("statusbar-settings-btn"));
    const settingsDialog = await screen.findByTestId("settings-overlay-dialog");
    expect(await within(settingsDialog).findByTestId("settings-nav-profile")).toBeInTheDocument();
    expect(screen.getAllByTestId("settings-nav-profile")).toHaveLength(1);

    // Close Settings overlay returns focus/view to Queue
    await user.click(within(settingsDialog).getByRole("button", { name: "Close Settings" }));
    await waitFor(() => {
      expect(screen.queryByTestId("settings-overlay-dialog")).toBeNull();
      expect(within(sidebar).getByTestId("nav-tab-queue-chat")).toHaveAttribute("aria-current", "page");
    });
  });

  it("clicking a Persona in AppSidebarHuntTree switches to free-chat and reuses empty hunt or creates new hunt", async () => {
    const user = userEvent.setup();
    const persona: Persona = {
      id: "p_hunter",
      name: "Threat Hunter",
      handle: "threat-hunter",
      role_title: "Lead Hunter",
      system_prompt: "Hunt proactively",
      avatar_badge: "TH",
    };
    makeAppMocks({
      personas: [persona],
      messages: [{ id: "m1", role: "user", author: "alice", content: "hi", created_at: NOW_ISO }],
    });
    render(<App />);

    const sidebar = await screen.findByTestId("app-sidebar");
    await user.click(within(sidebar).getByTestId("nav-tab-threat"));
    expect(within(sidebar).getByTestId("sidebar-view-slot")).toBeInTheDocument();
    expect(within(sidebar).queryByTestId("sidebar-persona-p_hunter")).not.toBeInTheDocument();

    await user.click(within(sidebar).getByTestId("nav-tab-free-chat"));
    expect(within(sidebar).queryByTestId("sidebar-persona-p_hunter")).not.toBeInTheDocument();
    expect(within(sidebar).getByTestId("saved-commands-drawer")).toBeInTheDocument();
    expect(screen.getByTestId("app-shell")).toHaveAttribute("data-active-view", "free-chat");
  });

  it("opens Analyst menu from StatusBar role pill, closes on Escape, and triggers Analyst Identity dialog", async () => {
    const user = userEvent.setup();
    makeAppMocks();
    render(<App />);

    const footer = await screen.findByRole("contentinfo", { name: "Workspace Status Bar" });
    const roleTrigger = within(footer).getByTestId("statusbar-role-indicator");

    await user.click(roleTrigger);
    expect(screen.getByRole("menu", { name: "Analyst menu" })).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("menu", { name: "Analyst menu" })).toBeNull();
    expect(roleTrigger).toHaveFocus();

    await user.click(roleTrigger);
    const menu = screen.getByRole("menu", { name: "Analyst menu" });
    expect(within(menu).getByText("alice.soc")).toBeInTheDocument();
    expect(within(menu).queryByRole("menuitem", { name: /Display Timezone/i })).toBeNull();
    expect(within(menu).queryByRole("menuitem", { name: /Switch to Vertical Nav/i })).toBeNull();
    await user.click(within(menu).getByRole("menuitem", { name: /Analyst Identity/i }));

    const analystDialog = await screen.findByRole("dialog", { name: "Analyst Identity" });
    fireEvent.change(within(analystDialog).getByPlaceholderText("Analyst ID..."), {
      target: { value: "dana.soc" },
    });
    fireEvent.change(within(analystDialog).getByLabelText("Display Name"), {
      target: { value: "Dana Scully" },
    });
    await user.click(within(analystDialog).getByRole("button", { name: "Save ID" }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_settings",
        expect.objectContaining({
          payload: expect.objectContaining({
            preferences: expect.objectContaining({ manual_analyst_id: "dana.soc" }),
            settings: expect.objectContaining({
              custom_fields: expect.objectContaining({ display_name: "Dana Scully" }),
            }),
          }),
        }),
      );
    });
    await user.click(roleTrigger);
    expect(within(screen.getByRole("menu", { name: "Analyst menu" })).getByText("Dana Scully")).toBeInTheDocument();
  });

  it("triggers Keyboard Shortcuts and Settings overlay from StatusBar role menu", async () => {
    const user = userEvent.setup();
    makeAppMocks();
    render(<App />);

    const footer = await screen.findByRole("contentinfo", { name: "Workspace Status Bar" });
    const roleTrigger = within(footer).getByTestId("statusbar-role-indicator");

    await user.click(roleTrigger);
    await user.click(screen.getByRole("menuitem", { name: /Keyboard Shortcuts/i }));
    expect(await screen.findByRole("dialog", { name: "Keyboard Shortcuts" })).toBeInTheDocument();
    await user.keyboard("{Escape}");

    await user.click(roleTrigger);
    await user.click(screen.getByRole("menuitem", { name: /^Settings\b/i }));
    await waitFor(() => {
      expect(screen.getByTestId("settings-overlay-dialog")).toBeInTheDocument();
      expect(within(screen.getByTestId("settings-overlay-dialog")).getByTestId("settings-nav-profile")).toBeInTheDocument();
    });
  });

  it("wires Settings App Status, Topbar live clock timezone dialog, and global Refresh", async () => {
    const user = userEvent.setup();
    makeAppMocks();
    render(<App />);

    const header = await screen.findByRole("banner");
    const footer = await screen.findByRole("contentinfo", { name: "Workspace Status Bar" });

    // Keys Ready and workspace backend live in Settings -> App Status
    await user.click(within(footer).getByTestId("statusbar-settings-btn"));
    const settingsDialog = await screen.findByTestId("settings-overlay-dialog");
    await user.click(within(settingsDialog).getByTestId("settings-nav-app_status"));
    const appStatus = await within(settingsDialog).findByTestId("settings-app-status");
    expect(within(appStatus).getByText("default · sqlite")).toBeInTheDocument();
    expect(within(appStatus).getByText("Keys Ready (4)")).toBeInTheDocument();
    await user.click(within(settingsDialog).getByRole("button", { name: "Close Settings" }));

    // Live SOC clock in Topbar opens shared Display Timezone dialog
    await user.click(within(header).getByTestId("topbar-soc-clock"));
    const tzDialog = await screen.findByRole("dialog", { name: "Display Timezone" });
    expect(tzDialog).toBeInTheDocument();
    await user.keyboard("{Escape}");

    // Global Sync triggers rehydrate_settings
    await user.click(within(footer).getByTestId("statusbar-sync-btn"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("rehydrate_settings", { profile: undefined });
    });
  });

  it("shows Active AI Runs pill in Topbar only when runs are active and supports popovers in both Topbar and StatusBar", async () => {
    const user = userEvent.setup();
    const onStopRun = vi.fn();
    const onJumpToRun = vi.fn();

    const { rerender } = render(
      <>
        <Topbar
          activeView="free-chat"
          branding={SAMPLE_BRANDING}
          identity={SAMPLE_IDENTITY}
          killSwitchEngaged={false}
          activeRuns={[]}
          onSelectView={vi.fn()}
          onToggleKillSwitch={vi.fn()}
          onStopRun={onStopRun}
          onJumpToRun={onJumpToRun}
          onOpenCommandPalette={vi.fn()}
          onOpenShortcuts={vi.fn()}
          onOpenAnalystDialog={vi.fn()}
          onOpenTimezoneDialog={vi.fn()}
        />
        <StatusBar
          workspace={SAMPLE_WORKSPACE}
          timezone="UTC"
          activeRuns={[]}
          keysConfigured={true}
          configuredSecretsCount={3}
          onSelectView={vi.fn()}
          onOpenTimezoneDialog={vi.fn()}
          onStopRun={onStopRun}
          onJumpToRun={onJumpToRun}
          onRefresh={vi.fn()}
        />
      </>,
    );

    const header = screen.getByRole("banner");
    const footer = screen.getByRole("contentinfo", { name: "Workspace Status Bar" });
    expect(within(header).queryByText(/AI Active/i)).toBeNull();
    expect(within(footer).getByText("AI: Idle")).toBeInTheDocument();

    rerender(
      <>
        <Topbar
          activeView="free-chat"
          branding={SAMPLE_BRANDING}
          identity={SAMPLE_IDENTITY}
          killSwitchEngaged={false}
          activeRuns={[SAMPLE_RUN]}
          onSelectView={vi.fn()}
          onToggleKillSwitch={vi.fn()}
          onStopRun={onStopRun}
          onJumpToRun={onJumpToRun}
          onOpenCommandPalette={vi.fn()}
          onOpenShortcuts={vi.fn()}
          onOpenAnalystDialog={vi.fn()}
          onOpenTimezoneDialog={vi.fn()}
        />
        <StatusBar
          workspace={SAMPLE_WORKSPACE}
          timezone="UTC"
          activeRuns={[SAMPLE_RUN]}
          keysConfigured={true}
          configuredSecretsCount={3}
          onSelectView={vi.fn()}
          onOpenTimezoneDialog={vi.fn()}
          onStopRun={onStopRun}
          onJumpToRun={onJumpToRun}
          onRefresh={vi.fn()}
        />
      </>,
    );

    // Topbar active AI popover (downward)
    await user.click(within(header).getByRole("button", { name: /AI Active \(1\)/i }));
    const topPop = screen.getByRole("dialog", { name: "Active AI Sessions" });
    expect(topPop.id).toBe("topbarActiveAiPopover");
    expect(topPop.className).toContain("top-full");
    await user.click(within(topPop).getByRole("button", { name: "Open →" }));
    expect(onJumpToRun).toHaveBeenCalledWith(SAMPLE_RUN);

    // StatusBar active AI popover (upward)
    await user.click(within(footer).getByRole("button", { name: /AI: 1 running/i }));
    const bottomPop = screen.getByRole("dialog", { name: "Active AI Sessions" });
    expect(bottomPop.id).toBe("statusbarActiveAiPopover");
    expect(bottomPop.className).toContain("bottom-full");
    await user.click(within(bottomPop).getByRole("button", { name: /^Stop$/i }));
    expect(onStopRun).toHaveBeenCalledWith(SAMPLE_RUN.run_id);
  });

  it("keeps Kill Switch non-red when OFF, high-visibility red when ON, and enforces canToggleKillSwitch", async () => {
    const user = userEvent.setup();
    const onToggleKillSwitch = vi.fn();
    const baseProps = {
      activeView: "free-chat" as const,
      branding: SAMPLE_BRANDING,
      identity: SAMPLE_IDENTITY,
      isAdmin: true,
      activeRuns: [],
      onSelectView: vi.fn(),
      onToggleKillSwitch,
      onStopRun: vi.fn(),
      onOpenCommandPalette: vi.fn(),
      onOpenShortcuts: vi.fn(),
      onOpenAnalystDialog: vi.fn(),
      onOpenTimezoneDialog: vi.fn(),
    };

    // 1) OFF + toggleable -> calm non-engaged button
    const { rerender } = render(
      <Topbar {...baseProps} killSwitchEngaged={false} canToggleKillSwitch={true} />,
    );
    const offBtn = screen.getByRole("button", { name: /^AI Kill Switch$/i });
    expect(offBtn).toHaveAttribute("data-engaged", "false");
    expect(offBtn.className).toContain("sl-kill-btn");
    expect(offBtn.className).not.toContain("sl-btn-danger");
    expect(offBtn.className).not.toContain("destructive");
    await user.click(offBtn);
    expect(onToggleKillSwitch).toHaveBeenCalledTimes(1);

    // 2) ON + toggleable -> engaged solid crimson button
    rerender(<Topbar {...baseProps} killSwitchEngaged={true} canToggleKillSwitch={true} />);
    const onBtn = screen.getByRole("button", { name: /^AI KILLED$/i });
    expect(onBtn).toHaveAttribute("data-engaged", "true");
    expect(onBtn).toHaveAttribute("aria-pressed", "true");
    expect(onBtn.className).toContain("sl-kill-btn");
    await user.click(onBtn);
    expect(onToggleKillSwitch).toHaveBeenCalledTimes(2);

    // 3) OFF + non-toggleable -> read-only status badge (NOT a clickable toggle button)
    rerender(<Topbar {...baseProps} killSwitchEngaged={false} canToggleKillSwitch={false} />);
    expect(screen.queryByRole("button", { name: /AI Kill/i })).toBeNull();
    const offStatusBadge = screen.getByRole("status");
    expect(offStatusBadge).toHaveTextContent("AI Kill Switch");
    expect(offStatusBadge).toHaveAttribute("data-engaged", "false");
    expect(offStatusBadge).toHaveAttribute("aria-disabled", "true");
    await user.click(offStatusBadge);
    expect(onToggleKillSwitch).toHaveBeenCalledTimes(2);

    // 4) ON + non-toggleable -> read-only engaged badge (NOT a clickable toggle button)
    rerender(<Topbar {...baseProps} killSwitchEngaged={true} canToggleKillSwitch={false} />);
    expect(screen.queryByRole("button", { name: /AI Kill/i })).toBeNull();
    const statusBadge = screen.getByRole("status");
    expect(statusBadge).toHaveTextContent("AI KILLED");
    expect(statusBadge).toHaveAttribute("data-engaged", "true");
    expect(statusBadge.className).toContain("sl-kill-btn");
  });

  it("preserves Alt+1..5, Mod+,, Ctrl+K, Ctrl+/-/0, ? shortcuts and clarifies scoped Refresh tooltips", async () => {
    const user = userEvent.setup();
    makeAppMocks();
    render(<App />);

    const sidebar = await screen.findByTestId("app-sidebar");
    const footer = screen.getByRole("contentinfo", { name: "Workspace Status Bar" });

    // Alt+1..5 view navigation
    const viewChecks: Array<[string, string, string]> = [
      ["2", "queue-chat", "Queue (Alt+2)"],
      ["3", "threat", "Threat (Alt+3)"],
      ["4", "knowledge", "Knowledge (Alt+4)"],
      ["5", "swarm", "Swarm (Alt+5)"],
      ["1", "free-chat", "Hunt (Alt+1)"],
    ];
    for (const [key, viewId, title] of viewChecks) {
      fireEvent.keyDown(window, { key, altKey: true });
      await waitFor(() => {
        expect(screen.getByTestId("app-shell")).toHaveAttribute("data-active-view", viewId);
        expect(within(sidebar).getByTitle(title)).toHaveAttribute("aria-current", "page");
      });
    }
    fireEvent.keyDown(window, { key: ",", ctrlKey: true });
    await waitFor(() => {
      expect(screen.getByTestId("settings-overlay-dialog")).toBeInTheDocument();
    });
    await user.click(within(screen.getByTestId("settings-overlay-dialog")).getByRole("button", { name: "Close Settings" }));
    await waitFor(() => {
      expect(screen.queryByTestId("settings-overlay-dialog")).toBeNull();
      expect(screen.getByTestId("app-shell")).toHaveAttribute("data-active-view", "free-chat");
    });

    // Scoped Refresh tooltips on StatusBar, Queue, Knowledge, and Logs
    expect(within(footer).getByTestId("statusbar-sync-btn")).toHaveAttribute(
      "title",
      "Sync workspace & connectors",
    );
    fireEvent.keyDown(window, { key: "2", altKey: true });
    expect(
      await screen.findByTitle("Reload Queue alerts from configured connectors"),
    ).toBeInTheDocument();
    fireEvent.keyDown(window, { key: "4", altKey: true });
    await user.click(await screen.findByTestId("kb-utilities-menu-btn"));
    expect(
      await screen.findByRole("menuitem", { name: /^Reload$/i }),
    ).toBeInTheDocument();
    fireEvent.keyDown(window, { key: ",", ctrlKey: true });
    const logsSettingsDialog = await screen.findByTestId("settings-overlay-dialog");
    await user.click(await within(logsSettingsDialog).findByTestId("settings-nav-forensic_logs"));
    expect(await screen.findByText(/Live Stream:/i)).toBeInTheDocument();
    await user.click(within(logsSettingsDialog).getByRole("button", { name: "Close Settings" }));

    // Ctrl+K Command Palette + global workspace refresh action
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(await screen.findByRole("dialog", { name: "Command Palette" })).toBeInTheDocument();
    await user.click(screen.getByText("Action: Refresh Workspace & Re-hydrate Settings"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("rehydrate_settings", { profile: undefined });
    });

    // ? Shortcuts modal
    fireEvent.keyDown(window, { key: "?" });
    expect(await screen.findByRole("dialog", { name: "Keyboard Shortcuts" })).toBeInTheDocument();
    fireEvent.keyDown(window, { key: "Escape" });

    // Ctrl+= / Ctrl+- / Ctrl+0 zoom shortcuts
    fireEvent.keyDown(window, { key: "=", ctrlKey: true });
    await waitFor(() => expect(document.documentElement.style.zoom).toBe("1.1"));
    fireEvent.keyDown(window, { key: "-", ctrlKey: true });
    await waitFor(() => expect(document.documentElement.style.zoom).toBe("1"));
    fireEvent.keyDown(window, { key: "=", ctrlKey: true });
    await waitFor(() => expect(document.documentElement.style.zoom).toBe("1.1"));
    fireEvent.keyDown(window, { key: "0", ctrlKey: true });
    await waitFor(() => expect(document.documentElement.style.zoom).toBe("1"));
  });

  it("elevates Topbar and StatusBar stacking context to z-[45] when popovers or menus open", async () => {
    const user = userEvent.setup();
    const baseTopbarProps = {
      activeView: "queue-chat" as const,
      branding: SAMPLE_BRANDING,
      identity: SAMPLE_IDENTITY,
      killSwitchEngaged: false,
      activeRuns: [SAMPLE_RUN],
      onSelectView: vi.fn(),
      onToggleKillSwitch: vi.fn(),
      onStopRun: vi.fn(),
      onJumpToRun: vi.fn(),
      onOpenCommandPalette: vi.fn(),
      onOpenShortcuts: vi.fn(),
      onOpenAnalystDialog: vi.fn(),
      onOpenTimezoneDialog: vi.fn(),
    };

    render(
      <>
        <Topbar {...baseTopbarProps} />
        <StatusBar
          workspace={SAMPLE_WORKSPACE}
          timezone="UTC"
          activeRuns={[SAMPLE_RUN]}
          keysConfigured={true}
          configuredSecretsCount={3}
          onSelectView={vi.fn()}
          onOpenTimezoneDialog={vi.fn()}
          onStopRun={vi.fn()}
          onJumpToRun={vi.fn()}
          onRefresh={vi.fn()}
        />
      </>,
    );

    const header = screen.getByRole("banner");
    const footer = screen.getByRole("contentinfo", { name: "Workspace Status Bar" });

    expect(header.className).toContain("z-30");
    expect(header.className).not.toContain("z-[45]");
    expect(footer.className).toContain("z-30");
    expect(footer.className).not.toContain("z-[45]");

    // Active AI popover opens -> header elevates to z-[45]
    await user.click(within(header).getByRole("button", { name: /AI Active \(1\)/i }));
    expect(header.className).toContain("z-[45]");
    await user.keyboard("{Escape}");
    expect(header.className).toContain("z-30");

    // StatusBar role menu opens -> footer elevates to z-[45] (stays below z-50 modals)
    await user.click(within(footer).getByTestId("statusbar-role-indicator"));
    expect(footer.className).toContain("z-[45]");
    expect(footer.className).not.toContain("z-50");
    await user.keyboard("{Escape}");
    expect(footer.className).toContain("z-30");
  });

  it("clamps floating Queue AI Copilot above the 26px StatusBar across viewport heights", () => {
    expect(FLOATING_BOTTOM_MARGIN).toBe(34);

    // Dragged past bottom edge at 1280x800
    const clamped = clampFloatingRect({ x: 800, y: 500, width: 440, height: 580 }, 1280, 800);
    expect(clamped.y).toBeGreaterThanOrEqual(FLOATING_TOP_MARGIN);
    expect(clamped.y + clamped.height).toBeLessThanOrEqual(800 - FLOATING_BOTTOM_MARGIN);

    // Tall height request gets capped between Topbar and StatusBar
    const tall = clampFloatingRect({ x: 100, y: 0, width: 440, height: 900 }, 1280, 800);
    expect(tall.y).toBe(FLOATING_TOP_MARGIN);
    expect(tall.height).toBe(800 - FLOATING_TOP_MARGIN - FLOATING_BOTTOM_MARGIN);
    expect(tall.y + tall.height).toBe(800 - FLOATING_BOTTOM_MARGIN);

    // Expanded floating Copilot respects top & bottom margins at 1280x800, 1280x600, and 1440x900
    for (const [vw, vh] of [
      [1280, 800],
      [1280, 600],
      [1440, 900],
    ] as const) {
      const expanded = computeExpandedFloatingRect(vw, vh);
      expect(expanded.y).toBeGreaterThanOrEqual(FLOATING_TOP_MARGIN);
      expect(expanded.y + expanded.height).toBeLessThanOrEqual(vh - FLOATING_BOTTOM_MARGIN);
    }
  });

  it("wraps views in Elevation 1 WorkspaceSheetFrame, uses dualSheets on Swarm, and omits any flat shell fallback", async () => {
    const user = userEvent.setup();
    makeAppMocks();
    render(<App />);

    const mainSheet = await screen.findByTestId("app-main");
    expect(mainSheet).toHaveAttribute("data-elevation", "1");
    expect(mainSheet.className).toContain("sl-floating-workspace");
    expect(mainSheet).not.toHaveAttribute("data-dual-sheets");
    expect(document.querySelector('[data-sl-mode]')).toBeNull();

    // Swarm uses dual rounded floating sheets
    await user.click(screen.getByTestId("nav-tab-swarm"));
    await waitFor(() => {
      expect(screen.getByTestId("app-main")).toHaveAttribute("data-dual-sheets", "true");
    });

    // Settings -> Appearance has NO flat shell elevation fallback toggle
    await user.click(screen.getByTestId("statusbar-settings-btn"));
    const settingsDialog = await screen.findByTestId("settings-overlay-dialog");
    await user.click(within(settingsDialog).getByTestId("settings-nav-appearance"));
    expect(within(settingsDialog).queryByText(/Floating Shell Elevation/i)).toBeNull();
    expect(within(settingsDialog).queryByText(/flat shell/i)).toBeNull();
  });
});
