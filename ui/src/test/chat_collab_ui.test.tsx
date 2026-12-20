import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";
import type { Channel, ChatGroup, ChatMessage, ChatToolConfig, WorkspaceSyncEvent } from "../types";

const mockInvoke = vi.fn();
const eventListeners = new Map<string, Array<(evt: { payload: unknown }) => void>>();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (eventName: string, cb: (evt: { payload: unknown }) => void) => {
    const list = eventListeners.get(eventName) ?? [];
    list.push(cb);
    eventListeners.set(eventName, list);
    return () => {
      const cur = eventListeners.get(eventName) ?? [];
      eventListeners.set(
        eventName,
        cur.filter((fn) => fn !== cb),
      );
    };
  }),
}));

const NOW_ISO = "2026-12-05T14:00:00Z";

function makeChannel(overrides: Partial<Channel> & { id: string; name: string }): Channel {
  return {
    workspace_id: "ws_default",
    slug: overrides.name.toLowerCase().replace(/[^a-z0-9]+/g, "-"),
    kind: "hunt_channel",
    is_shared: true,
    share_scope: "team",
    shared_with: [],
    group_id: null,
    sort_order: 0,
    auto_named: false,
    title_locked: false,
    owner: "bob",
    topic: "SOC Threat Hunt",
    unread_count: 0,
    ...overrides,
  };
}

describe("Chat Collaboration UI (Sharing, Grouping, Auto-Naming, Per-Chat Tools)", () => {
  let currentAnalyst = "bob";
  let channels: Channel[] = [];
  let chatGroups: ChatGroup[] = [];
  let toolConfigs: Record<string, ChatToolConfig> = {};
  const knownAnalysts = ["bob", "alice", "charlie", "dana"];

  function emitSyncEvent(evt: Partial<WorkspaceSyncEvent> & { event_type: string }) {
    const payload: WorkspaceSyncEvent = {
      scope_type: "channel",
      scope_id: "",
      sub_id: "default",
      timestamp: NOW_ISO,
      ...evt,
    };
    for (const cb of eventListeners.get("workspace:sync_event") ?? []) {
      cb({ payload });
    }
  }

  beforeEach(() => {
    eventListeners.clear();
    Object.defineProperty(window, "__TAURI_INTERNALS__", {
      configurable: true,
      writable: true,
      value: { invoke: mockInvoke },
    });

    currentAnalyst = "bob";
    channels = [
      makeChannel({
        id: "ch_alpha",
        name: "Alpha Private Hunt",
        owner: "bob",
        is_shared: false,
        share_scope: "private",
        shared_with: [],
        title_locked: true,
      }),
      makeChannel({
        id: "ch_beta",
        name: "Beta Team Hunt",
        owner: "alice",
        is_shared: true,
        share_scope: "team",
        shared_with: [],
        title_locked: true,
      }),
      makeChannel({
        id: "ch_new_hunt",
        name: "New Hunt",
        owner: "bob",
        is_shared: false,
        share_scope: "private",
        auto_named: false,
        title_locked: false,
      }),
    ];
    chatGroups = [];
    toolConfigs = {};

    mockInvoke.mockReset();
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "get_auth_status") {
        return makeUnlockedAuthStatus();
      }
      if (cmd === "get_role_elevation_status") {
        return makeRoleElevationStatus();
      }
      if (cmd === "get_ui_prefs") {
        return { analyst_theme: "default" };
      }
      if (cmd === "get_bootstrap_state") {
        return {
          workspaces: [
            { id: "ws_default", name: "Default SOC", slug: "default", backend: "sqlite", description: "" },
          ],
          active_workspace: {
            id: "ws_default",
            name: "Default SOC",
            slug: "default",
            backend: "sqlite",
            description: "",
          },
          channels: channels.map((c) => ({
            ...c,
            tool_config: toolConfigs[`channel:${c.id}:default`],
          })),
          chat_groups: chatGroups,
          queue_items: [],
          identity: {
            analyst_id: currentAnalyst,
            display_name: `${currentAnalyst} (analyst)`,
            source: "os_auto",
          },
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
      }
      if (cmd === "list_personas" || cmd === "list_active_runs" || cmd === "list_knowledge") {
        return [];
      }
      if (cmd === "list_ai_models") {
        return {
          default_provider: "openai",
          default_model: "gpt-4.1",
          provider_defaults: { openai: "gpt-4.1" },
          providers: [{ provider: "openai", ok: true, models: ["gpt-4.1"], base_url: "" }],
        };
      }
      if (cmd === "get_chat_messages" || cmd === "get_live_chat_states") {
        return [];
      }
      if (cmd === "list_known_analysts") {
        return knownAnalysts;
      }
      if (cmd === "update_channel_sharing") {
        const channelId = String(args?.channelId);
        const shareScope = String(args?.shareScope) as Channel["share_scope"];
        const sharedWith = Array.isArray(args?.sharedWith) ? (args.sharedWith as string[]) : [];
        let updated: Channel | undefined;
        channels = channels.map((c) => {
          if (c.id !== channelId) return c;
          updated = {
            ...c,
            share_scope: shareScope,
            is_shared: shareScope === "team",
            shared_with: shareScope === "users" ? sharedWith : [],
          };
          return updated;
        });
        return updated;
      }
      if (cmd === "list_chat_groups") {
        return chatGroups;
      }
      if (cmd === "create_chat_group") {
        const created: ChatGroup = {
          id: `grp_${chatGroups.length + 1}`,
          workspace_id: "ws_default",
          name: String(args?.name || "New Group"),
          color: String(args?.color || ""),
          owner: currentAnalyst,
          is_shared: args?.isShared !== false,
          sort_order: chatGroups.length,
          is_collapsed: false,
          created_at: NOW_ISO,
          updated_at: NOW_ISO,
        };
        chatGroups = [...chatGroups, created];
        return created;
      }
      if (cmd === "update_chat_group") {
        const gid = String(args?.groupId);
        let updated: ChatGroup | undefined;
        chatGroups = chatGroups.map((g) => {
          if (g.id !== gid) return g;
          updated = {
            ...g,
            name: args?.name !== undefined ? String(args.name) : g.name,
            is_collapsed:
              args?.isCollapsed !== undefined ? Boolean(args.isCollapsed) : g.is_collapsed,
          };
          return updated;
        });
        return updated;
      }
      if (cmd === "delete_chat_group") {
        const gid = String(args?.groupId);
        channels = channels.map((c) => (c.group_id === gid ? { ...c, group_id: null } : c));
        chatGroups = chatGroups.filter((g) => g.id !== gid);
        return null;
      }
      if (cmd === "assign_channel_group") {
        const channelId = String(args?.channelId);
        const groupId = (args?.groupId as string | null) ?? null;
        let updated: Channel | undefined;
        channels = channels.map((c) => {
          if (c.id !== channelId) return c;
          updated = { ...c, group_id: groupId };
          return updated;
        });
        return updated;
      }
      if (cmd === "rename_channel") {
        const channelId = String(args?.channelId);
        const name = String(args?.name);
        let updated: Channel | undefined;
        channels = channels.map((c) => {
          if (c.id !== channelId) return c;
          updated = { ...c, name, auto_named: false, title_locked: true };
          return updated;
        });
        return updated;
      }
      if (cmd === "list_available_tools") {
        return null;
      }
      if (cmd === "get_chat_tool_config") {
        const key = `${args?.scopeType}:${args?.scopeId}:${args?.subId}`;
        return (
          toolConfigs[key] ?? {
            tools_enabled: true,
            mode: "all",
            enabled_tools: [],
            disabled_tools: [],
          }
        );
      }
      if (cmd === "set_chat_tool_config") {
        const key = `${args?.scopeType}:${args?.scopeId}:${args?.subId}`;
        const cfg = args?.config as ChatToolConfig;
        toolConfigs[key] = cfg;
        return cfg;
      }
      return null;
    });
  });

  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  });

  it("supports team vs specific individual user sharing and enforces non-owner read-only guard", async () => {
    const user = userEvent.setup();
    render(<App />);

    const huntTree = await screen.findByTestId("app-sidebar-hunt-tree");
    await waitFor(() => {
      expect(within(huntTree).getByRole("button", { name: "Actions for Alpha Private Hunt" })).toBeTruthy();
    });

    // Open Share modal on Bob's owned channel via ChatContextMenu
    await user.click(within(huntTree).getByRole("button", { name: "Actions for Alpha Private Hunt" }));
    await user.click(await screen.findByRole("menuitem", { name: "Share..." }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/Share Chat — #Alpha Private Hunt/i)).toBeTruthy();

    // Switch Private -> Specific Individual Users, add suggested analyst & freeform ID, then remove one
    await user.click(within(dialog).getByLabelText(/Specific Individual Users/i));
    await user.click(within(dialog).getByRole("button", { name: "+ alice" }));
    await user.type(within(dialog).getByPlaceholderText(/Analyst ID/i), "charlie");
    await user.click(within(dialog).getByRole("button", { name: /^Add$/i }));
    await user.click(within(dialog).getByRole("button", { name: "Remove charlie" }));

    await user.click(within(dialog).getByRole("button", { name: "Save Sharing" }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("update_channel_sharing", {
        channelId: "ch_alpha",
        shareScope: "users",
        sharedWith: ["alice"],
      });
    });

    // Reopen and switch to Entire Team
    await user.click(within(huntTree).getByRole("button", { name: "Actions for Alpha Private Hunt" }));
    await user.click(await screen.findByRole("menuitem", { name: "Share..." }));
    const dialog2 = await screen.findByRole("dialog");
    await user.click(within(dialog2).getByLabelText(/Entire Team/i));
    await user.click(within(dialog2).getByRole("button", { name: "Save Sharing" }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("update_channel_sharing", {
        channelId: "ch_alpha",
        shareScope: "team",
        sharedWith: [],
      });
    });

    // Non-owner (Bob) opening Share modal on Alice's channel sees read-only guard
    await user.click(within(huntTree).getByRole("button", { name: "Actions for Beta Team Hunt" }));
    await user.click(await screen.findByRole("menuitem", { name: "Share..." }));
    const nonOwnerDialog = await screen.findByRole("dialog");
    expect(
      within(nonOwnerDialog).getByText(/Only the channel owner \(alice\) can modify sharing settings/i),
    ).toBeTruthy();
    expect(within(nonOwnerDialog).queryByRole("button", { name: "Save Sharing" })).toBeNull();
    expect(within(nonOwnerDialog).getByLabelText(/Private \(Owner Only\)/i)).toBeDisabled();
  });

  it("creates chat groups, assigns channels, collapses/expands, and deletes safely to Ungrouped", async () => {
    const user = userEvent.setup();
    render(<App />);

    const sidebar = await screen.findByTestId("app-sidebar-hunt-tree");
    await waitFor(() => {
      expect(within(sidebar).getByRole("button", { name: "Actions for Alpha Private Hunt" })).toBeTruthy();
    });

    // Open group modal for Alpha Private Hunt via ChatContextMenu -> Move to Group -> Create Group...
    await user.click(within(sidebar).getByRole("button", { name: "Actions for Alpha Private Hunt" }));
    await user.click(await screen.findByRole("menuitem", { name: /Move to Group/i }));
    await user.click(await screen.findByRole("menuitem", { name: "Create Group..." }));
    const groupDialog = await screen.findByRole("dialog");
    await user.type(
      within(groupDialog).getByPlaceholderText(/Group name/i),
      "Ransomware Response",
    );
    await user.click(within(groupDialog).getByRole("button", { name: /^Create$/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "create_chat_group",
        expect.objectContaining({ name: "Ransomware Response" }),
      );
      expect(mockInvoke).toHaveBeenCalledWith("assign_channel_group", {
        channelId: "ch_alpha",
        groupId: "grp_1",
      });
    });

    await user.click(within(groupDialog).getAllByRole("button", { name: "Close" })[0]);

    expect(within(sidebar).getByText("Ransomware Response")).toBeTruthy();
    expect(within(sidebar).getByText("Alpha Private Hunt")).toBeTruthy();

    // Collapse group -> assigned channel hidden; expand -> visible again
    await user.click(within(sidebar).getByRole("button", { name: /^Ransomware Response/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("update_chat_group", {
        groupId: "grp_1",
        isCollapsed: true,
      });
      expect(within(sidebar).queryByText("Alpha Private Hunt")).toBeNull();
    });

    await user.click(within(sidebar).getByRole("button", { name: /^Ransomware Response/i }));
    await waitFor(() => {
      expect(within(sidebar).getByText("Alpha Private Hunt")).toBeTruthy();
    });

    // Delete group -> channel safely remains visible as ungrouped
    await user.click(within(sidebar).getByRole("button", { name: "Manage Chat Groups" }));
    const manageDialog = await screen.findByRole("dialog");
    await user.click(within(manageDialog).getByRole("button", { name: "Delete group Ransomware Response" }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("delete_chat_group", { groupId: "grp_1" });
    });
    await user.click(within(manageDialog).getAllByRole("button", { name: "Close" })[0]);

    expect(within(sidebar).queryByText("Ransomware Response")).toBeNull();
    expect(within(sidebar).getByText("Alpha Private Hunt")).toBeTruthy();
  });

  it("updates generic channel name on channel_updated sync event and locks on manual rename", async () => {
    const user = userEvent.setup();
    render(<App />);

    const huntTree = await screen.findByTestId("app-sidebar-hunt-tree");
    await waitFor(() => {
      expect(within(huntTree).getByText("New Hunt")).toBeTruthy();
    });

    // Select the generic "New Hunt" channel
    await user.click(within(huntTree).getByText("New Hunt"));

    // Simulate backend auto-naming + sync_event broadcast (must have a message or active stream to leave empty landing)
    const origImpl = mockInvoke.getMockImplementation()!;
    mockInvoke.mockImplementation(async (cmd, args) => {
      if (cmd === "get_chat_messages" && args && (args as { scopeId?: string }).scopeId === "ch_new_hunt") {
        return [
          {
            id: "m_auto_1",
            scope_type: "channel",
            scope_id: "ch_new_hunt",
            sub_id: "default",
            role: "user",
            author: "bob",
            content: "Sweep 203.0.113.88",
            thinking_steps: [],
            tool_calls: [],
            matched_findings: [],
            created_at: NOW_ISO,
          },
        ];
      }
      return origImpl(cmd, args);
    });
    channels = channels.map((c) =>
      c.id === "ch_new_hunt"
        ? { ...c, name: "IOC Sweep: 203.0.113.88", auto_named: true, title_locked: false }
        : c,
    );
    await act(async () => {
      emitSyncEvent({
        event_type: "channel_updated",
        scope_type: "channel",
        scope_id: "ch_new_hunt",
        sub_id: "default",
      });
    });

    await waitFor(() => {
      expect(screen.getAllByText("IOC Sweep: 203.0.113.88").length).toBeGreaterThan(0);
      expect(screen.getByText("Auto")).toBeTruthy();
    });

    // Manual rename in header invokes rename_channel and removes Auto badge
    await user.click(screen.getByRole("button", { name: "Rename Chat" }));
    const titleInput = screen.getByLabelText("Rename Chat Title");
    await user.clear(titleInput);
    await user.type(titleInput, "Confirmed C2 Pivot");
    await user.click(screen.getByRole("button", { name: "Save Chat Title" }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("rename_channel", {
        channelId: "ch_new_hunt",
        name: "Confirmed C2 Pivot",
      });
      expect(screen.getAllByText("Confirmed C2 Pivot").length).toBeGreaterThan(0);
    });
  });

  it("allows non-admin analyst to customize tools on Chat A while keeping Chat B isolated", async () => {
    const user = userEvent.setup();
    render(<App />);

    const densityToggle = await screen.findByTestId("hunt-composer-density-toggle");
    await user.click(within(densityToggle).getByRole("button", { name: "Standard" }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Chat Tools" })).toBeTruthy();
    });

    // Non-admin analyst ("bob") opens per-chat tool picker on Chat A (ch_alpha)
    expect(screen.getByRole("button", { name: "Chat Tools" })).toHaveTextContent("27 Suites · 90 Tools");
    await user.click(screen.getByRole("button", { name: "Chat Tools" }));

    const toolDialog = await screen.findByRole("dialog");
    expect(within(toolDialog).getByText(/Per-Chat Tools — Alpha Private Hunt/i)).toBeTruthy();

    // Switch to Custom Subset and toggle off sigma_convert_rule
    await user.click(within(toolDialog).getByRole("button", { name: "Custom Subset" }));
    const sigmaSwitch = within(toolDialog).getByRole("switch", {
      name: "Toggle tool sigma_convert_rule",
    });
    expect(sigmaSwitch).toHaveAttribute("aria-checked", "true");
    await user.click(sigmaSwitch);
    expect(sigmaSwitch).toHaveAttribute("aria-checked", "false");

    await user.click(within(toolDialog).getByRole("button", { name: "Save Chat Tools" }));
    await waitFor(() => {
      const saveCall = mockInvoke.mock.calls.find(([cmd]) => cmd === "set_chat_tool_config");
      expect(saveCall).toBeTruthy();
      expect(saveCall?.[1]).toEqual(
        expect.objectContaining({
          scopeType: "channel",
          scopeId: "ch_alpha",
          subId: "default",
          config: expect.objectContaining({
            tools_enabled: true,
            mode: "custom",
          }),
        }),
      );
      const sentCfg = (saveCall?.[1] as { config: ChatToolConfig }).config;
      expect(sentCfg.enabled_tools).not.toContain("sigma_convert_rule");
      expect(sentCfg.enabled_tools).toHaveLength(89);
    });

    expect(screen.getByRole("button", { name: "Chat Tools" })).toHaveTextContent("27 Suites · 89/90 Tools");

    // Switch to Chat B (ch_beta) -> remains completely isolated at 88/88 with sigma_convert_rule enabled
    await user.click(within(screen.getByTestId("app-sidebar-hunt-tree")).getByText("Beta Team Hunt"));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Chat Tools" })).toHaveTextContent("27 Suites · 90 Tools");
    });

    await user.click(screen.getByRole("button", { name: "Chat Tools" }));
    const chatBDialog = await screen.findByRole("dialog");
    expect(within(chatBDialog).getByText(/Per-Chat Tools — Beta Team Hunt/i)).toBeTruthy();
    expect(
      within(chatBDialog).getByRole("switch", { name: "Toggle tool sigma_convert_rule" }),
    ).toHaveAttribute("aria-checked", "true");
  });

  it("renders AI error bubbles and inline send error alerts cleanly in Hunt Chat", async () => {
    const user = userEvent.setup();
    let msgs: ChatMessage[] = [
      {
        id: "msg_err_1",
        scope_type: "channel",
        scope_id: "ch_alpha",
        sub_id: "default",
        role: "assistant",
        author: "SOCLens AI",
        content: "**AI Error (gemini / gemini-3.6-flash):** HTTP 400: INVALID_ARGUMENT",
        thinking_steps: [],
        tool_calls: [],
        matched_findings: [],
        sigma_card: null,
        created_at: new Date().toISOString(),
      },
    ];

    const origImpl = mockInvoke.getMockImplementation()!;
    mockInvoke.mockImplementation(async (cmd, args) => {
      if (cmd === "get_chat_messages") return msgs;
      if (cmd === "send_chat_message") {
        throw new Error("AI Kill Switch is engaged");
      }
      return origImpl(cmd, args);
    });

    render(<App />);
    expect(await screen.findByText(/HTTP 400: INVALID_ARGUMENT/)).toBeTruthy();
    expect(screen.getByText("Error")).toBeTruthy();

    const composer = screen.getByRole("combobox", { name: "Message composer" });
    await user.type(composer, "research 1.1.1.1{Enter}");

    const alert = await screen.findByRole("alert");
    expect(within(alert).getByText("Chat Request Failed")).toBeTruthy();
    expect(within(alert).getByText(/AI Kill Switch is engaged/)).toBeTruthy();
    expect(msgs).toHaveLength(1);
  });
});
