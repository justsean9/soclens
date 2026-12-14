import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { makeRoleElevationStatus, makeUnlockedAuthStatus } from "./helpers/authTestFixtures";
import { computeTileGridLayout, resolveTileSlotAssignments } from "../components/chat/tileLayout";
import type { Channel, ChatTilePane, ChatToolConfig } from "../types";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

const NOW_ISO = "2026-12-05T14:00:00Z";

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

describe("Responsive Multi-Chat Tiling, Dynamic Layout & Queue Dual-Chat Parity", () => {
  let channels: Channel[] = [];
  let toolConfigs: Record<string, ChatToolConfig> = {};

  function setViewportWidth(width: number) {
    Object.defineProperty(window, "innerWidth", {
      configurable: true,
      writable: true,
      value: width,
    });
    fireEvent(window, new Event("resize"));
  }

  beforeEach(() => {
    setViewportWidth(1440);
    channels = makeChannels(6);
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
        return { analyst_theme: "default", nav_layout: "horizontal" };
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
      if (cmd === "list_personas" || cmd === "list_active_runs") {
        return [];
      }
      if (cmd === "list_knowledge") {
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
          {
            id: "lrn_2",
            tenant_id: "fabrikam-eu",
            tenant_field: "tenant",
            tenant_scope: "tenant",
            category: "triage_runbook",
            title: "LSASS Rule",
            lesson: "Escalate LSASS alerts",
            status: "pending",
            source: "chat_learning",
            tags: ["lsass"],
            created_at: NOW_ISO,
          },
        ];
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
      if (cmd === "get_alert_threads") {
        return [
          {
            id: "thr_primary",
            alert_id: String(args?.alertId || "alert_demo_1"),
            title: "Initial Triage",
            created_by: "system",
            created_at: NOW_ISO,
          },
        ];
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
    setViewportWidth(1440);
  });

  it("computes responsive grid layout for 1, 2, 4, 6, and 8 panes across viewports", () => {
    const widths = [1600, 1280, 960, 760, 600] as const;

    // 1 pane: always 1x1
    for (const w of widths) {
      expect(computeTileGridLayout(1, w)).toEqual({ cols: 1, rows: 1, stackedScroll: false });
    }

    // 2 panes
    expect(computeTileGridLayout(2, 1600)).toEqual({ cols: 2, rows: 1, stackedScroll: false });
    expect(computeTileGridLayout(2, 1280)).toEqual({ cols: 2, rows: 1, stackedScroll: false });
    expect(computeTileGridLayout(2, 960)).toEqual({ cols: 2, rows: 1, stackedScroll: false });
    expect(computeTileGridLayout(2, 760)).toEqual({ cols: 1, rows: 2, stackedScroll: true });
    expect(computeTileGridLayout(2, 600)).toEqual({ cols: 1, rows: 2, stackedScroll: true });

    // 4 panes
    expect(computeTileGridLayout(4, 1600)).toEqual({ cols: 2, rows: 2, stackedScroll: false });
    expect(computeTileGridLayout(4, 1280)).toEqual({ cols: 2, rows: 2, stackedScroll: false });
    expect(computeTileGridLayout(4, 960)).toEqual({ cols: 2, rows: 2, stackedScroll: true });
    expect(computeTileGridLayout(4, 760)).toEqual({ cols: 2, rows: 2, stackedScroll: true });
    expect(computeTileGridLayout(4, 600)).toEqual({ cols: 1, rows: 4, stackedScroll: true });

    // 6 panes
    expect(computeTileGridLayout(6, 1600)).toEqual({ cols: 3, rows: 2, stackedScroll: false });
    expect(computeTileGridLayout(6, 1280)).toEqual({ cols: 2, rows: 3, stackedScroll: true });
    expect(computeTileGridLayout(6, 960)).toEqual({ cols: 2, rows: 3, stackedScroll: true });
    expect(computeTileGridLayout(6, 760)).toEqual({ cols: 1, rows: 6, stackedScroll: true });
    expect(computeTileGridLayout(6, 600)).toEqual({ cols: 1, rows: 6, stackedScroll: true });

    // 8 panes (6+ concurrency)
    expect(computeTileGridLayout(8, 1600)).toEqual({ cols: 3, rows: 3, stackedScroll: true });
    expect(computeTileGridLayout(8, 1280)).toEqual({ cols: 2, rows: 4, stackedScroll: true });
    expect(computeTileGridLayout(8, 960)).toEqual({ cols: 2, rows: 4, stackedScroll: true });
    expect(computeTileGridLayout(8, 760)).toEqual({ cols: 1, rows: 8, stackedScroll: true });
    expect(computeTileGridLayout(8, 600)).toEqual({ cols: 1, rows: 8, stackedScroll: true });
  });

  it("collapses/expands sidebar & model controls and streamlines knowledge into on-demand popover", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("hunt-sidebar")).toBeTruthy();
      expect(screen.getByRole("button", { name: "Model and reasoning settings" })).toBeTruthy();
    });

    // Static Knowledge & Tenants card must NOT be present in HuntSidebar
    const sidebar = screen.getByTestId("hunt-sidebar");
    expect(screen.queryByTestId("static-knowledge-card")).toBeNull();
    expect(within(sidebar).queryByText(/Knowledge & Tenants/i)).toBeNull();

    // Collapse sidebar -> HuntSidebar becomes hidden/collapsed (w-0, aria-hidden)
    await user.click(screen.getByRole("button", { name: "Toggle Chat Sidebar" }));
    expect(screen.getByTestId("hunt-sidebar")).toHaveAttribute("aria-hidden", "true");
    expect(screen.getByTestId("hunt-sidebar").className).toContain("w-0");

    // Re-expand sidebar
    await user.click(screen.getByRole("button", { name: "Toggle Chat Sidebar" }));
    expect(screen.getByTestId("hunt-sidebar")).not.toHaveAttribute("aria-hidden", "true");

    // Open & close Model Configuration popover from composer footer
    const modelBtn = screen.getByRole("button", { name: "Model and reasoning settings" });
    await user.click(modelBtn);
    expect(screen.getByRole("dialog", { name: "Model Configuration" })).toBeTruthy();
    await user.click(modelBtn);
    expect(screen.queryByRole("dialog", { name: "Model Configuration" })).toBeNull();

    // Open on-demand Knowledge Context popover via Hunt Actions menu -> shows tenant pills & counts, inserts tenant into composer
    await user.click(screen.getByRole("button", { name: "Hunt Actions" }));
    await user.click(screen.getByRole("button", { name: "Knowledge Context" }));
    const pop = await screen.findByRole("dialog", { name: "Knowledge & Tenant Context" });
    expect(within(pop).getByText("contoso-prod (1)")).toBeTruthy();
    expect(within(pop).getByText("fabrikam-eu (1)")).toBeTruthy();
    await user.click(within(pop).getByRole("button", { name: "contoso-prod (1)" }));

    const composer = screen.getByPlaceholderText(/Message hunt/i) as HTMLTextAreaElement;
    expect(composer.value).toContain("tenant=contoso-prod");
  });

  it("renders 1, 4, and 6 concurrent chat panes with header/timeline/composer and responsive grid reflow", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(1);
    });

    // 1-pane mode omits Prompt Suggestions strip
    expect(screen.queryByLabelText("Prompt Suggestions")).toBeNull();
    expect(screen.getByTestId("tile-header")).toBeTruthy();
    expect(screen.getByTestId("tile-timeline")).toBeTruthy();
    expect(screen.getByTestId("tile-composer")).toBeTruthy();

    // Switch to 4-pane preset
    await user.click(screen.getByRole("button", { name: "Tile Layout 4" }));
    await waitFor(() => {
      expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(4);
    });
    expect(screen.queryByLabelText("Prompt Suggestions")).toBeNull();
    for (const pane of screen.getAllByTestId("chat-tile-pane")) {
      expect(within(pane).getByTestId("tile-header")).toBeTruthy();
      expect(within(pane).getByTestId("tile-timeline")).toBeTruthy();
      expect(within(pane).getByTestId("tile-composer")).toBeTruthy();
    }

    // Switch to 6-pane preset at 1600px -> 3-column grid
    setViewportWidth(1600);
    await user.click(screen.getByRole("button", { name: "Tile Layout 6" }));
    await waitFor(() => {
      expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(6);
    });
    expect(screen.getByTestId("tile-grid").style.gridTemplateColumns).toBe(
      "repeat(3, minmax(0, 1fr))",
    );
    for (const pane of screen.getAllByTestId("chat-tile-pane")) {
      expect(within(pane).getByTestId("tile-header")).toBeTruthy();
      expect(within(pane).getByTestId("tile-timeline")).toBeTruthy();
      expect(within(pane).getByTestId("tile-composer")).toBeTruthy();
    }

    // Reflow 6 panes at 1280px -> 2 columns; at 760px -> 1 column
    setViewportWidth(1280);
    await waitFor(() => {
      expect(screen.getByTestId("tile-grid").style.gridTemplateColumns).toBe(
        "repeat(2, minmax(0, 1fr))",
      );
    });
    setViewportWidth(760);
    await waitFor(() => {
      expect(screen.getByTestId("tile-grid").style.gridTemplateColumns).toBe(
        "repeat(1, minmax(0, 1fr))",
      );
    });
  });

  it("enforces Queue Dual-Chat parity: per-thread Tools, unified Investigation Mode, collapsible controls & Open in Tile Workspace", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Queue & Closeout")).toBeTruthy();
    });

    await user.click(screen.getByText("Queue & Closeout"));
    await waitFor(() => {
      expect(screen.getByText("Encoded PowerShell Staging")).toBeTruthy();
    });
    await user.click(screen.getByText("Encoded PowerShell Staging"));

    const sheet = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(sheet).getByRole("tab", { name: "AI Chat" }));
    // Controls start collapsed by default; expand to inspect Investigation Mode & dropdowns
    expect(within(sheet).queryByLabelText("Queue AI Provider")).toBeNull();
    await user.click(within(sheet).getByRole("button", { name: "Toggle Queue Chat Controls" }));

    // Per-thread Tools button available to regular analyst + unified Investigation Mode
    const toolsBtn = within(sheet).getByRole("button", { name: "Queue Thread Tools" });
    expect(toolsBtn).toHaveTextContent("Tools (90/90)");
    const modeSelect = within(sheet).getByLabelText("Investigation Mode") as HTMLSelectElement;
    expect(modeSelect.value).toBe("full");

    // Switching Investigation Mode to "ask" persists set_chat_tool_config(tools_enabled: false) & updates Tools badge
    await user.selectOptions(modeSelect, "ask");
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "set_chat_tool_config",
        expect.objectContaining({
          scopeType: "queue",
          scopeId: "alert_demo_1",
          subId: "thr_primary",
          config: expect.objectContaining({ tools_enabled: false }),
        }),
      );
      expect(within(sheet).getByRole("button", { name: "Queue Thread Tools" })).toHaveTextContent(
        "Ask-Only (0/90)",
      );
    });

    // Open per-thread ChatToolPickerModal and switch back to All Tools
    await user.click(within(sheet).getByRole("button", { name: "Queue Thread Tools" }));
    const picker = await screen.findByRole("dialog", { name: /Per-Chat Tools/i });
    await user.click(within(picker).getByRole("button", { name: "All Tools (90)" }));
    await user.click(within(picker).getByRole("button", { name: "Save Chat Tools" }));
    await waitFor(() => {
      expect((within(sheet).getByLabelText("Investigation Mode") as HTMLSelectElement).value).toBe(
        "full",
      );
      expect(within(sheet).getByRole("button", { name: "Queue Thread Tools" })).toHaveTextContent(
        "Tools (90/90)",
      );
    });

    // Toggle Queue Chat Controls collapses/expands the dropdown row
    await user.click(within(sheet).getByRole("button", { name: "Toggle Queue Chat Controls" }));
    expect(within(sheet).queryByLabelText("Queue AI Provider")).toBeNull();
    await user.click(within(sheet).getByRole("button", { name: "Toggle Queue Chat Controls" }));
    expect(within(sheet).getByLabelText("Queue AI Provider")).toBeTruthy();

    // Pin queue triage thread into Multi-Chat Tile Workspace
    await user.click(within(sheet).getByRole("button", { name: "Open in Tile Workspace" }));
    await waitFor(() => {
      const panes = screen.getAllByTestId("chat-tile-pane");
      expect(panes.length).toBeGreaterThanOrEqual(2);
      expect(
        panes.some((p) => p.getAttribute("data-scope-key") === "queue:alert_demo_1:thr_primary"),
      ).toBe(true);
    });
  });

  it("maximizing a channel tile from multi-tile mode provides a restore control back to prior tiles", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(1);
    });

    await user.click(screen.getByRole("button", { name: "Tile Layout 4" }));
    await waitFor(() => {
      expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(4);
    });

    const panes = screen.getAllByTestId("chat-tile-pane");
    const maxBtn = within(panes[0]).getByRole("button", { name: /Maximize/i });
    await user.click(maxBtn);

    await waitFor(() => {
      expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(1);
    });

    const restoreBtn = screen.getByRole("button", { name: /Restore|Unmaximize|Exit Full/i });
    await user.click(restoreBtn);

    await waitFor(() => {
      expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(4);
    });
  });

  it("resolves tile slot assignments, pinned moves, swaps, and out-of-range collapses", () => {
    const panes3: ChatTilePane[] = [
      { paneId: "p0", scopeType: "channel", scopeId: "ch_1", subId: "default" },
      { paneId: "p1", scopeType: "channel", scopeId: "ch_2", subId: "default" },
      { paneId: "p2", scopeType: "channel", scopeId: "ch_3", subId: "default" },
    ];
    const r1 = resolveTileSlotAssignments(panes3, 4);
    expect(r1.paneSlots.get("p0")).toBe(0);
    expect(r1.paneSlots.get("p1")).toBe(1);
    expect(r1.paneSlots.get("p2")).toBe(2);
    expect(r1.emptySlots).toEqual([3]);

    // Move p0 to slot 3 -> slot 0 becomes empty
    const movedPanes: ChatTilePane[] = [
      { ...panes3[0], gridSlot: 3 },
      { ...panes3[1], gridSlot: 1 },
      { ...panes3[2], gridSlot: 2 },
    ];
    const r2 = resolveTileSlotAssignments(movedPanes, 4);
    expect(r2.paneSlots.get("p0")).toBe(3);
    expect(r2.paneSlots.get("p1")).toBe(1);
    expect(r2.paneSlots.get("p2")).toBe(2);
    expect(r2.emptySlots).toEqual([0]);

    // Swap p1 (slot 1) and p2 (slot 2) while empty slot 0 is preserved
    const swappedPanes: ChatTilePane[] = [
      { ...movedPanes[0] },
      { ...movedPanes[2], gridSlot: 1 },
      { ...movedPanes[1], gridSlot: 2 },
    ];
    const r3 = resolveTileSlotAssignments(swappedPanes, 4);
    expect(r3.paneSlots.get("p2")).toBe(1);
    expect(r3.paneSlots.get("p1")).toBe(2);
    expect(r3.paneSlots.get("p0")).toBe(3);
    expect(r3.emptySlots).toEqual([0]);

    // Collapse from 3 panes to 2 in 2 total slots -> out-of-range gridSlot=3 re-assigned cleanly
    const collapsed = resolveTileSlotAssignments([movedPanes[0], movedPanes[1]], 2);
    expect(collapsed.paneSlots.get("p1")).toBe(1);
    expect(collapsed.paneSlots.get("p0")).toBe(0);
    expect(collapsed.emptySlots).toEqual([]);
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

  it("renders empty slot in 3-tile grid and supports moving tile, swapping tiles, dragging chat to empty slot, and + Add Tile Here", async () => {
    const user = userEvent.setup();
    const origElementsFromPoint = document.elementsFromPoint;
    try {
      render(<App />);
      await waitFor(() => expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(1));

      // Create 3 tiles -> 2x2 grid with 1 empty slot at index 3
      await user.click(screen.getByRole("button", { name: "Tile Layout 2" }));
      await user.click(screen.getByRole("button", { name: "Add Chat Tile" }));
      await waitFor(() => {
        expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(3);
        expect(screen.getByTestId("tile-empty-slot")).toHaveAttribute("data-grid-slot", "3");
      });

      // Pointer-drag tile 0 header onto empty slot 3 -> tile 0 moves to slot 3, slot 0 becomes empty
      const panesBeforeMove = screen.getAllByTestId("chat-tile-pane");
      const tile0Key = panesBeforeMove[0].getAttribute("data-scope-key");
      const tile0Header = within(panesBeforeMove[0]).getByTestId("tile-header");
      const emptySlot = screen.getByTestId("tile-empty-slot");
      document.elementsFromPoint = vi.fn(() => [emptySlot]);

      dispatchPointer(tile0Header, "pointerdown", { clientX: 100, clientY: 50 });
      dispatchPointer(window, "pointermove", { clientX: 600, clientY: 500 });
      dispatchPointer(window, "pointerup", { clientX: 600, clientY: 500 });

      await waitFor(() => {
        expect(screen.getByTestId("tile-empty-slot")).toHaveAttribute("data-grid-slot", "0");
        const movedPane = screen
          .getAllByTestId("chat-tile-pane")
          .find((p) => p.getAttribute("data-scope-key") === tile0Key);
        expect(movedPane).toHaveAttribute("data-grid-slot", "3");
      });

      // Swap tile at slot 1 with tile at slot 2 while empty slot 0 remains at slot 0
      const panesBeforeSwap = screen.getAllByTestId("chat-tile-pane");
      const slot1Pane = panesBeforeSwap.find((p) => p.getAttribute("data-grid-slot") === "1")!;
      const slot2Pane = panesBeforeSwap.find((p) => p.getAttribute("data-grid-slot") === "2")!;
      const slot1Key = slot1Pane.getAttribute("data-scope-key");
      const slot2Key = slot2Pane.getAttribute("data-scope-key");

      document.elementsFromPoint = vi.fn(() => [slot2Pane]);
      dispatchPointer(within(slot1Pane).getByTestId("tile-header"), "pointerdown", { clientX: 500, clientY: 50 });
      dispatchPointer(window, "pointermove", { clientX: 100, clientY: 400 });
      dispatchPointer(window, "pointerup", { clientX: 100, clientY: 400 });

      await waitFor(() => {
        expect(screen.getByTestId("tile-empty-slot")).toHaveAttribute("data-grid-slot", "0");
        const newSlot1 = screen
          .getAllByTestId("chat-tile-pane")
          .find((p) => p.getAttribute("data-grid-slot") === "1");
        const newSlot2 = screen
          .getAllByTestId("chat-tile-pane")
          .find((p) => p.getAttribute("data-grid-slot") === "2");
        expect(newSlot1?.getAttribute("data-scope-key")).toBe(slot2Key);
        expect(newSlot2?.getAttribute("data-scope-key")).toBe(slot1Key);
      });

      // Drag sidebar chat Hunt Thread 4 onto empty slot 0 -> fills all 4 slots and removes empty slot
      const sidebar = screen.getByTestId("hunt-sidebar");
      const ch4Row = within(sidebar).getByText("Hunt Thread 4").closest("[role='button']") as HTMLElement;
      const emptySlot0 = screen.getByTestId("tile-empty-slot");
      document.elementsFromPoint = vi.fn(() => [emptySlot0]);

      dispatchPointer(ch4Row, "pointerdown", { clientX: 40, clientY: 220 });
      dispatchPointer(window, "pointermove", { clientX: 250, clientY: 120 });
      dispatchPointer(window, "pointerup", { clientX: 250, clientY: 120 });

      await waitFor(() => {
        expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(4);
        expect(screen.queryByTestId("tile-empty-slot")).toBeNull();
        const slot0Pane = screen
          .getAllByTestId("chat-tile-pane")
          .find((p) => p.getAttribute("data-grid-slot") === "0");
        expect(slot0Pane?.getAttribute("data-scope-key")).toBe("channel:ch_4:default");
      });

      // Close tile at slot 0 -> empty slot reappears at slot 0; click + Add Tile Here -> fills slot 0
      const slot0PaneToClose = screen
        .getAllByTestId("chat-tile-pane")
        .find((p) => p.getAttribute("data-grid-slot") === "0")!;
      await user.click(within(slot0PaneToClose).getByRole("button", { name: /^Close /i }));
      await waitFor(() => {
        expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(3);
        expect(screen.getByTestId("tile-empty-slot")).toHaveAttribute("data-grid-slot", "0");
      });

      await user.click(within(screen.getByTestId("tile-empty-slot")).getByRole("button", { name: /Add Tile Here/i }));
      await waitFor(() => {
        expect(screen.getAllByTestId("chat-tile-pane")).toHaveLength(4);
        expect(screen.queryByTestId("tile-empty-slot")).toBeNull();
      });
    } finally {
      document.elementsFromPoint = origElementsFromPoint;
    }
  });
});
