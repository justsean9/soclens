import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import App from "../App";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";
import { DEFAULT_CHAT_SKILLS } from "../lib/chatSkills";
import type {
  AlertQueueItem,
  AlertTriageThread,
  BootstrapState,
  Channel,
  ChatGroup,
  ChatMessage,
  ChatToolConfig,
  Persona,
  ShareScope,
  ToolDefinition,
} from "../types";

const { mockInvoke } = vi.hoisted(() => ({
  mockInvoke: vi.fn(),
}));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: mockInvoke,
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

const NOW_ISO = "2026-12-06T14:00:00Z";

function makeToolDefs(): ToolDefinition[] {
  return [
    { name: "splunk_search_oneshot", group: "SIEM", label: "Splunk SPL Search", description: "Run SPL" },
    { name: "osint_lookup_ioc", group: "TI", label: "OSINT Lookup", description: "Lookup IOC" },
  ];
}

describe("Modern Chat UX, Skills/Personas, Context Menu, Zoom & Drag-to-Tile", () => {
  let channels: Channel[];
  let chatGroups: ChatGroup[];
  let queueItems: AlertQueueItem[];
  let alertThreads: Record<string, AlertTriageThread[]>;
  let messagesByScope: Record<string, ChatMessage[]>;
  let personas: Persona[];
  let toolConfigs: Record<string, ChatToolConfig>;
  let uiPrefs: { analyst_theme: string; nav_layout: string; ui_zoom: number; text_scale: number };

  beforeEach(() => {
    vi.clearAllMocks();
    document.documentElement.style.zoom = "";
    document.documentElement.style.fontSize = "";

    chatGroups = [];
    channels = [
      {
        id: "ch_1",
        workspace_id: "ws_default",
        slug: "c2-beacon-pivot",
        name: "C2 Beacon Pivot",
        kind: "hunt_channel",
        is_shared: false,
        share_scope: "private",
        shared_with: [],
        group_id: null,
        sort_order: 1,
        owner: "analyst.demo",
        topic: "Egress to 203.0.113.42",
        unread_count: 0,
        is_pinned: false,
      },
      {
        id: "ch_2",
        workspace_id: "ws_default",
        slug: "lateral-movement",
        name: "Lateral Movement",
        kind: "hunt_channel",
        is_shared: true,
        share_scope: "team",
        shared_with: [],
        group_id: null,
        sort_order: 2,
        owner: "analyst.demo",
        topic: "WinRM / SMB sweep",
        unread_count: 0,
        is_pinned: false,
      },
    ];

    queueItems = [
      {
        id: "alert_1",
        workspace_id: "ws_default",
        source: "splunk_es",
        external_id: "ES-NOTABLE-4821",
        title: "Encoded PowerShell Staging",
        severity: "high",
        status: "in_progress",
        disposition: "undetermined",
        assignee: "analyst.demo",
        tenant_id: "acme-corp",
        entities: ["WS-FIN-042.example.com", "203.0.113.42"],
        summary: "powershell.exe -EncodedCommand",
        raw_json: {},
        occurred_at: NOW_ISO,
        updated_at: NOW_ISO,
        unread: true,
      },
    ];

    alertThreads = {
      alert_1: [
        {
          id: "_primary",
          alert_id: "alert_1",
          title: "Primary Triage",
          created_by: "analyst.demo",
          created_at: NOW_ISO,
        },
      ],
    };

    messagesByScope = {
      "channel:ch_1:default": [
        {
          id: "m_1",
          scope_type: "channel",
          scope_id: "ch_1",
          sub_id: "default",
          role: "assistant",
          author: "SOC Investigator",
          content: [
            "Observed outbound C2 beacons:",
            "",
            "| Host | Dest IP | Verdict |",
            "| --- | --- | --- |",
            "| `WS-FIN-042.example.com` | `203.0.113.42` | Malicious |",
          ].join("\n"),
          thinking_steps: ["Scoped search to acme-corp", "Correlated network_connect events"],
          tool_calls: [
            { tool_name: "splunk_search_oneshot", summary: "3 events (120ms)", status: "ok", duration_ms: 120 },
          ],
          matched_findings: [],
          created_at: NOW_ISO,
        },
      ],
    };

    personas = [
      {
        id: "soc-investigator",
        name: "SOC Investigator",
        handle: "soc-investigator",
        role_title: "Lead Incident Investigator",
        system_prompt: "Investigate methodically.",
        avatar_badge: "SI",
      },
      {
        id: "threat-hunter",
        name: "Threat Hunter",
        handle: "threat-hunter",
        role_title: "Proactive Threat Hunter",
        system_prompt: "Hunt lateral movement and C2.",
        avatar_badge: "TH",
      },
    ];

    toolConfigs = {};
    uiPrefs = { analyst_theme: "default", nav_layout: "horizontal", ui_zoom: 1, text_scale: 1 };

    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      switch (cmd) {
        case "get_auth_status": return makeUnlockedAuthStatus();
        case "get_role_elevation_status": return makeRoleElevationStatus();
        case "get_bootstrap_state": {
          const state: BootstrapState = {
            workspaces: [{ id: "ws_default", name: "Default", slug: "default", backend: "sqlite", description: "" }],
            active_workspace: { id: "ws_default", name: "Default", slug: "default", backend: "sqlite", description: "" },
            channels: [...channels],
            chat_groups: [...chatGroups],
            queue_items: [...queueItems],
            identity: { analyst_id: "analyst.demo", display_name: "Demo Analyst", source: "os_env" },
            policy: {
              kill_switch_engaged: false,
              max_tool_steps: 8,
              learning_mode: "passive",
              env_tenant_fields: ["customer_code"],
            },
            preferences: {
              minimize_to_tray: false,
              quit_on_close: true,
              desktop_notifications: true,
              timezone: "UTC",
              show_thinking: true,
              show_tools: true,
              show_matched_findings: true,
            },
            branding: {
              app_title: "SOCLens",
              subtitle: "Native Threat Hunt",
              logo_text: "SL",
              accent_color: "#38bdf8",
              banner_text: "",
              banner_tone: "info",
            },
            settings: {
              splunk_base_url: "splunk.example.com:8089",
              splunk_verify_ssl: true,
              splunk_ca_bundle: "",
              s1_base_url: "s1.example.com",
              s1_verify_ssl: true,
              rf_base_url: "rf.example.com",
              llm_provider: "openai",
              llm_base_url: "openai.example.com/v1",
              llm_model: "gpt-4o",
              copilot_transport: "graph",
              copilot_tenant_id: "",
              copilot_client_id: "",
              pam_provider: "none",
              pam_url: "",
              pam_mount: "",
              custom_fields: {},
            },
            active_runs: [],
            configured_secrets: ["llm_api_key"],
            secret_sources: {},
            db_controlled_count: 0,
            discovered_tenants: [],
          };
          return state;
        }
        case "get_ui_prefs":
          return uiPrefs;
        case "save_ui_prefs":
          uiPrefs = {
            analyst_theme: String(args?.themeId ?? uiPrefs.analyst_theme),
            nav_layout: String(args?.navLayout ?? uiPrefs.nav_layout),
            ui_zoom: args?.uiZoom !== undefined ? Number(args.uiZoom) : uiPrefs.ui_zoom,
            text_scale: args?.textScale !== undefined ? Number(args.textScale) : uiPrefs.text_scale,
          };
          return null;
        case "list_personas":
          return personas;
        case "list_chat_skills":
          return DEFAULT_CHAT_SKILLS;
        case "list_ai_models":
          return {
            default_provider: "openai",
            default_model: "gpt-4o",
            provider_defaults: { openai: "gpt-4o" },
            providers: [{ provider: "openai", ok: true, models: ["gpt-4o"], base_url: "openai.example.com/v1" }],
          };
        case "list_available_tools":
          return makeToolDefs();
        case "get_chat_tool_config":
          return toolConfigs[`${args?.scopeType}:${args?.scopeId}:${args?.subId}`] ?? {
            tools_enabled: true,
            mode: "all",
            enabled_tools: [],
            disabled_tools: [],
          };
        case "get_chat_messages":
          return [...(messagesByScope[`${args?.scopeType}:${args?.scopeId}:${args?.subId}`] ?? [])];
        case "get_live_chat_states":
          return [];
        case "list_active_runs":
          return [];
        case "list_chat_groups":
          return [...chatGroups];
        case "list_known_analysts":
          return ["analyst.demo", "alice"];
        case "list_knowledge":
          return [];
        case "list_audit_logs":
          return [];
        case "list_sigma_library":
          return [];
        case "list_queue_items":
          return [...queueItems];
        case "get_alert_threads":
          return [...(alertThreads[String(args?.alertId ?? "")] ?? [])];
        case "list_discovered_tenants":
          return [];
        case "get_structured_settings":
          return {
            categories: [{ id: "ai", label: "AI Providers" }],
            settings: [],
            active_profile: "default",
            target_profile: "default",
            profiles: ["default"],
            settings_path: "local-vault://default",
            encryption_summary: "Argon2id + AES-256-GCM-SIV",
            db_backend: "sqlite",
          };
        case "sync_connectors_now":
        case "sync_connectors_detailed":
          return { total_synced: 0, tenants_discovered: 0, sources: [] };
        case "create_channel": {
          const ch: Channel = {
            id: `ch_${channels.length + 10}`,
            workspace_id: "ws_default",
            slug: String(args?.name ?? "new-hunt").toLowerCase().replace(/\s+/g, "-"),
            name: String(args?.name ?? "New Hunt"),
            kind: (args?.kind as Channel["kind"]) ?? "hunt_channel",
            is_shared: Boolean(args?.isShared),
            share_scope: (args?.shareScope as ShareScope) ?? "private",
            shared_with: (args?.sharedWith as string[]) ?? [],
            group_id: (args?.groupId as string | null) ?? null,
            sort_order: channels.length + 1,
            owner: "analyst.demo",
            topic: String(args?.topic ?? ""),
            unread_count: 0,
            is_pinned: false,
          };
          channels = [...channels, ch];
          return ch;
        }
        case "rename_channel": {
          channels = channels.map((c) => (c.id === args?.channelId ? { ...c, name: String(args?.name) } : c));
          return channels.find((c) => c.id === args?.channelId);
        }
        case "set_channel_pinned": {
          channels = channels.map((c) =>
            c.id === args?.channelId ? { ...c, is_pinned: Boolean(args?.pinned) } : c,
          );
          return channels.find((c) => c.id === args?.channelId);
        }
        case "mark_channel_read": {
          channels = channels.map((c) =>
            c.id === args?.channelId ? { ...c, unread_count: 0 } : c,
          );
          return channels.find((c) => c.id === args?.channelId);
        }
        case "assign_channel_group": {
          channels = channels.map((c) =>
            c.id === args?.channelId ? { ...c, group_id: (args?.groupId as string | null) ?? null } : c,
          );
          return channels.find((c) => c.id === args?.channelId);
        }
        case "duplicate_channel": {
          const src = channels.find((c) => c.id === args?.channelId)!;
          const copy: Channel = {
            ...src,
            id: `${src.id}_copy`,
            name: `${src.name} (Copy)`,
            is_pinned: false,
          };
          channels = [...channels, copy];
          return copy;
        }
        case "clear_channel_messages": {
          messagesByScope[`channel:${String(args?.channelId)}:default`] = [];
          return null;
        }
        case "delete_channel": {
          channels = channels.filter((c) => c.id !== args?.channelId);
          delete messagesByScope[`channel:${String(args?.channelId)}:default`];
          return null;
        }
        case "send_chat_message": {
          const key = `${args?.scopeType}:${args?.scopeId}:${args?.subId}`;
          const existing = messagesByScope[key] ?? [];
          const userMsg: ChatMessage = {
            id: `u_${Date.now()}`,
            scope_type: String(args?.scopeType),
            scope_id: String(args?.scopeId),
            sub_id: String(args?.subId),
            role: "user",
            author: "analyst.demo",
            content: String(args?.prompt ?? ""),
            thinking_steps: [],
            tool_calls: [],
            matched_findings: [],
            created_at: NOW_ISO,
          };
          const aiMsg: ChatMessage = {
            id: `a_${Date.now()}`,
            scope_type: String(args?.scopeType),
            scope_id: String(args?.scopeId),
            sub_id: String(args?.subId),
            role: "assistant",
            author: "Threat Hunter",
            content: `Completed: ${String(args?.prompt ?? "")}`,
            thinking_steps: ["Executed skill"],
            tool_calls: [],
            matched_findings: [],
            created_at: NOW_ISO,
          };
          messagesByScope[key] = [...existing, userMsg, aiMsg];
          return aiMsg;
        }
        default:
          return null;
      }
    });
  });

  afterEach(() => {
    document.documentElement.style.zoom = "";
    document.documentElement.style.fontSize = "";
  });

  it("renders clean 0-chat empty state without Template/TRY ASKING strip and auto-creates private chat on first send", async () => {
    channels = [];
    messagesByScope = {};
    const user = userEvent.setup();
    render(<App />);

    expect(await screen.findByText("Start a threat hunt")).toBeTruthy();
    expect(screen.queryByText(/TRY ASKING/i)).toBeNull();
    expect(screen.queryByText(/Template:/i)).toBeNull();
    expect(screen.queryByLabelText("Prompt Suggestions")).toBeNull();

    const composer = screen.getByPlaceholderText(/Start a new threat hunt/i);
    await user.type(composer, "Investigate 203.0.113.42{Enter}");

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "create_channel",
        expect.objectContaining({ isShared: false, shareScope: "private" }),
      );
      expect(mockInvoke).toHaveBeenCalledWith(
        "send_chat_message",
        expect.objectContaining({ prompt: "Investigate 203.0.113.42" }),
      );
    });
  });

  it("supports right-click context menu on sidebar chat (Pin, Rename inline, Duplicate, Clear, Delete)", async () => {
    const user = userEvent.setup();
    render(<App />);

    const sidebar = await screen.findByTestId("hunt-sidebar");
    const chatBtn = within(sidebar).getByText("C2 Beacon Pivot");
    fireEvent.contextMenu(chatBtn);

    // Pin to Top
    await user.click(await screen.findByRole("menuitem", { name: "Pin to Top" }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("set_channel_pinned", { channelId: "ch_1", pinned: true });
    });

    // Duplicate Chat
    fireEvent.contextMenu(within(sidebar).getByText("C2 Beacon Pivot"));
    await user.click(await screen.findByRole("menuitem", { name: "Duplicate Chat" }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("duplicate_channel", { channelId: "ch_1" });
    });

    // Clear Messages
    fireEvent.contextMenu(within(sidebar).getByText("C2 Beacon Pivot"));
    await user.click(await screen.findByRole("menuitem", { name: "Clear Messages" }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("clear_channel_messages", { channelId: "ch_1" });
    });

    // Inline Rename
    fireEvent.contextMenu(within(sidebar).getByText("C2 Beacon Pivot"));
    await user.click(await screen.findByRole("menuitem", { name: "Rename" }));
    const renameInput = await screen.findByLabelText("Rename C2 Beacon Pivot");
    await user.clear(renameInput);
    await user.type(renameInput, "Renamed Hunt{Enter}");
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("rename_channel", { channelId: "ch_1", name: "Renamed Hunt" });
    });

    // Delete Chat
    fireEvent.contextMenu(within(sidebar).getByText("Renamed Hunt"));
    await user.click(await screen.findByRole("menuitem", { name: "Delete Chat" }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("delete_channel", { channelId: "ch_1" });
    });
  });

  it("supports / skills & @ persona autocomplete menus and chaining in both Hunt Chat and Queue Triage Chat", async () => {
    const user = userEvent.setup();
    render(<App />);

    const huntComposer = (await screen.findByPlaceholderText(/Message hunt/i)) as HTMLTextAreaElement;

    // @ persona menu filtering & insertion
    await user.type(huntComposer, "@thr");
    const personaMenu = await screen.findByRole("listbox");
    expect(within(personaMenu).getByText("@threat-hunter")).toBeTruthy();
    await user.keyboard("{Enter}");
    expect(huntComposer.value).toContain("@threat-hunter ");
    expect(screen.getByRole("button", { name: "Clear active persona" })).toBeTruthy();

    // / skills menu filtering & insertion
    await user.type(huntComposer, "/io");
    const skillMenu = await screen.findByRole("listbox");
    expect(within(skillMenu).getByText("/ioc")).toBeTruthy();
    await user.keyboard("{Enter}");
    expect(huntComposer.value).toBe("@threat-hunter /ioc ");

    await user.type(huntComposer, "203.0.113.42");
    expect(huntComposer.value).toBe("@threat-hunter /ioc 203.0.113.42");
    await user.click(screen.getByRole("button", { name: /^Send$/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "send_chat_message",
        expect.objectContaining({
          scopeType: "channel",
          prompt: expect.stringContaining("@threat-hunter /ioc 203.0.113.42"),
        }),
      );
    });

    // /clear client action clears current channel messages
    await user.type(huntComposer, "/clear");
    const clearMenu = await screen.findByRole("listbox");
    expect(within(clearMenu).getByText("/clear")).toBeTruthy();
    await user.keyboard("{Enter}");
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("clear_channel_messages", { channelId: "ch_1" });
    });

    // Queue Alert Triage Chat parity for @ and /
    await user.click(screen.getByText("Queue & Closeout"));
    await user.click(await screen.findByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(dialog).getByRole("tab", { name: "AI Chat" }));

    const queueComposer = within(dialog).getByPlaceholderText(/Ask about focused queue finding/i) as HTMLTextAreaElement;
    await user.type(queueComposer, "@threat");
    expect(await within(dialog).findByRole("listbox")).toBeTruthy();
    await user.keyboard("{Enter}");
    await user.type(queueComposer, "/ioc 203.0.113.42{Enter}");

    await waitFor(
      () => {
        expect(mockInvoke).toHaveBeenCalledWith(
          "send_chat_message",
          expect.objectContaining({
            scopeType: "queue",
            scopeId: "alert_1",
            prompt: "@threat-hunter /ioc 203.0.113.42",
          }),
        );
      },
      { timeout: 3000 },
    );
  });

  it("controls entire-UI Zoom and Text Size via keyboard shortcuts, Topbar Display popover, and Settings Appearance", async () => {
    const user = userEvent.setup();
    render(<App />);
    await screen.findByTestId("hunt-sidebar");

    // Keyboard shortcuts Ctrl+= / Ctrl+- / Ctrl+0
    fireEvent.keyDown(window, { key: "=", ctrlKey: true });
    await waitFor(() => {
      expect(Number(document.documentElement.style.zoom)).toBeGreaterThan(1);
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_ui_prefs",
        expect.objectContaining({ uiZoom: 1.1 }),
      );
    });

    fireEvent.keyDown(window, { key: "-", ctrlKey: true });
    await waitFor(() => {
      expect(document.documentElement.style.zoom).toBe("1");
    });

    fireEvent.keyDown(window, { key: "=", ctrlKey: true });
    await waitFor(() => expect(document.documentElement.style.zoom).toBe("1.1"));
    fireEvent.keyDown(window, { key: "0", ctrlKey: true });
    await waitFor(() => expect(document.documentElement.style.zoom).toBe("1"));

    // Topbar Display & Zoom popover
    await user.click(screen.getByTitle(/Display zoom, text size/i));
    const displayPop = await screen.findByRole("dialog", { name: "Display & Zoom" });
    await user.click(within(displayPop).getByRole("button", { name: "XL" }));
    await waitFor(() => {
      expect(document.documentElement.style.fontSize).toBe("19.2px");
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_ui_prefs",
        expect.objectContaining({ textScale: 1.2 }),
      );
    });

    // Settings -> Appearance Zoom / Text Size
    await user.click(screen.getByTitle("Settings (Alt+5)"));
    await user.click(await screen.findByRole("button", { name: /Appearance/i }));
    await user.click(await screen.findByRole("button", { name: "125%" }));
    await waitFor(() => {
      expect(document.documentElement.style.zoom).toBe("1.25");
    });
  });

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

  it("supports pointer drag-chat-to-tile (right split) and swapping two tiles", async () => {
    const origElementsFromPoint = document.elementsFromPoint;
    try {
      render(<App />);
      const sidebar = await screen.findByTestId("hunt-sidebar");
      expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(1);

      const pane = screen.getAllByTestId("chat-tile-pane")[0];
      const dropTarget = pane.querySelector("[data-drop-tile-pane-id]") as HTMLElement;
      expect(dropTarget).toBeTruthy();
      vi.spyOn(dropTarget, "getBoundingClientRect").mockReturnValue({
        left: 0,
        top: 0,
        right: 800,
        bottom: 600,
        width: 800,
        height: 600,
        x: 0,
        y: 0,
        toJSON: () => ({}),
      });

      const ch2Row = within(sidebar).getByText("Lateral Movement").closest("[role='button']") as HTMLElement;
      document.elementsFromPoint = vi.fn(() => [dropTarget]);

      // Pointer drag ch_2 onto right edge (clientX = 760) -> creates 2-pane split
      dispatchPointer(ch2Row, "pointerdown", { clientX: 50, clientY: 120 });
      dispatchPointer(window, "pointermove", { clientX: 760, clientY: 300 });
      dispatchPointer(window, "pointerup", { clientX: 760, clientY: 300 });

      await waitFor(() => {
        expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(2);
      });

      // Swap tile 0 onto tile 1 via pointer drag
      const panes = screen.getAllByTestId("chat-tile-pane");
      const firstKey = panes[0].getAttribute("data-scope-key");
      const secondKey = panes[1].getAttribute("data-scope-key");
      const firstHeader = within(panes[0]).getByTestId("tile-header");

      document.elementsFromPoint = vi.fn(() => [panes[1]]);
      dispatchPointer(firstHeader, "pointerdown", { clientX: 100, clientY: 40 });
      dispatchPointer(window, "pointermove", { clientX: 500, clientY: 40 });
      dispatchPointer(window, "pointerup", { clientX: 500, clientY: 40 });

      await waitFor(() => {
        const updated = screen.getAllByTestId("chat-tile-pane");
        expect(updated[0].getAttribute("data-scope-key")).toBe(secondKey);
        expect(updated[1].getAttribute("data-scope-key")).toBe(firstKey);
      });
    } finally {
      document.elementsFromPoint = origElementsFromPoint;
    }
  });

  it("supports pointer drag-to-group onto group container", async () => {
    const origElementsFromPoint = document.elementsFromPoint;
    chatGroups = [
      {
        id: "grp_ir",
        workspace_id: "ws_default",
        name: "IR Active",
        color: "#38bdf8",
        owner: "analyst.demo",
        is_shared: false,
        sort_order: 1,
        is_collapsed: false,
        created_at: NOW_ISO,
        updated_at: NOW_ISO,
      },
    ];
    try {
      render(<App />);
      const sidebar = await screen.findByTestId("hunt-sidebar");
      const ch1Row = within(sidebar).getByText("C2 Beacon Pivot").closest("[role='button']") as HTMLElement;
      const groupContainer = sidebar.querySelector('[data-drop-group-id="grp_ir"]') as HTMLElement;
      expect(groupContainer).toBeTruthy();

      document.elementsFromPoint = vi.fn(() => [groupContainer]);
      dispatchPointer(ch1Row, "pointerdown", { clientX: 40, clientY: 200 });
      dispatchPointer(window, "pointermove", { clientX: 40, clientY: 80 });
      dispatchPointer(window, "pointerup", { clientX: 40, clientY: 80 });

      await waitFor(() => {
        expect(mockInvoke).toHaveBeenCalledWith("assign_channel_group", {
          channelId: "ch_1",
          groupId: "grp_ir",
        });
      });
    } finally {
      document.elementsFromPoint = origElementsFromPoint;
    }
  });

  it("opens Queue alert chat in main window with Topbar/Header Back to Queue and allows closing solo Queue tile", async () => {
    const user = userEvent.setup();
    render(<App />);

    await screen.findByTestId("hunt-sidebar");
    await user.click(screen.getByText("Queue & Closeout"));
    await user.click(await screen.findByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(dialog).getByRole("tab", { name: "AI Chat" }));
    await user.click(within(dialog).getByRole("button", { name: "Open in Tile Workspace" }));

    // Topbar & HuntHeaderBar reflect Queue context and Back to Queue
    await waitFor(() => {
      expect(screen.getByText(/Queue · ES-NOTABLE-4821/i)).toBeTruthy();
      expect(screen.getByText("← Back to Queue")).toBeTruthy();
      expect(screen.getByText("Queue Triage")).toBeTruthy();
    });

    // Clicking Back to Queue returns to Queue view with alert inspector open
    await user.click(screen.getByText("← Back to Queue"));
    expect(await screen.findByRole("region", { name: "Alert Details" })).toBeTruthy();

    // Re-open in solo Queue tile mode (preset 1) and verify solo Queue tile can be closed
    const dialog2 = screen.getByRole("region", { name: "Alert Details" });
    await user.click(within(dialog2).getByRole("tab", { name: "AI Chat" }));
    await user.click(within(dialog2).getByRole("button", { name: "Open in Tile Workspace" }));
    await user.click(await screen.findByRole("button", { name: "Tile Layout 1" }));
    const soloQueuePane = screen.getAllByTestId("chat-tile-pane")[0];
    expect(soloQueuePane.getAttribute("data-scope-key")).toBe("queue:alert_1:_primary");
    await user.click(within(soloQueuePane).getByRole("button", { name: /^Close /i }));

    await waitFor(() => {
      expect(screen.queryByText("Queue Triage")).toBeNull();
    });
  });

  it("renders unread badge on unfocused channel and clears it via markChannelRead when focused", async () => {
    const user = userEvent.setup();
    channels = channels.map((c) => (c.id === "ch_2" ? { ...c, unread_count: 3 } : c));
    render(<App />);

    const huntTree = await screen.findByTestId("app-sidebar-hunt-tree");
    const badge = await within(huntTree).findByTestId("unread-badge-ch_2");
    expect(badge).toHaveTextContent("3");

    await user.click(within(huntTree).getByText("Lateral Movement"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("mark_channel_read", { channelId: "ch_2" });
      expect(within(huntTree).queryByTestId("unread-badge-ch_2")).toBeNull();
    });
  });

  it("renders Markdown GFM tables, collapsible Reasoning · Tools accordion, and message Copy button", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn(async () => {});
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    render(<App />);

    // GFM table rendered
    expect(await screen.findByRole("table")).toBeTruthy();
    expect(screen.getByText("WS-FIN-042.example.com")).toBeTruthy();

    // Collapsible Rox InvestigationTraceCard
    const traceSummary = screen.getByText(/Completed · 2 reasoning steps · 1 tool call/i);
    const traceBtn = traceSummary.closest("button") as HTMLButtonElement;
    expect(traceBtn).toBeTruthy();
    expect(traceBtn).toHaveAttribute("aria-expanded", "false");
    await user.click(traceBtn);
    expect(traceBtn).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByText("Scoped search to acme-corp")).toBeTruthy();
    expect(screen.getByText(/splunk_search_oneshot/i)).toBeTruthy();

    // Copy message button
    const copyBtn = screen.getByRole("button", { name: "Copy message" });
    await user.click(copyBtn);
    expect(writeText).toHaveBeenCalledWith(expect.stringContaining("Observed outbound C2 beacons:"));
  });
});
