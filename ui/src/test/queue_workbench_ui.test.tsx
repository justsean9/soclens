import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { invoke } from "@tauri-apps/api/core";
import { App } from "../App";
import { makeAlert, setupQueueOverhaulMock } from "./helpers/queueOverhaulFixture";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
}));

const mockInvoke = vi.mocked(invoke);

async function openQueueView(user: ReturnType<typeof userEvent.setup>, renderFn: () => void) {
  renderFn();
  await user.click(await screen.findByTestId("nav-tab-queue-chat"));
  await screen.findByTestId("queue-command-bar");
  await screen.findByTestId("queue-table");
}

describe("Queue Triage Workbench UI & Safety", () => {
  let fx: ReturnType<typeof setupQueueOverhaulMock>;

  beforeEach(() => {
    fx = setupQueueOverhaulMock(mockInvoke);
  });

  it("portals AppSidebarQueueTree (no stale Hunt highlight, no idle sources) and Topbar Queue controls", async () => {
    const user = userEvent.setup();
    await openQueueView(user, () => render(<App />));

    const sidebarSlot = screen.getByTestId("sidebar-view-slot");
    expect(within(sidebarSlot).getByTestId("app-sidebar-queue-tree")).toBeInTheDocument();
    expect(screen.queryByTestId("app-sidebar-hunt-tree")).toBeNull();

    // No idle/unconfigured 0-count sources like recorded_future or sentinel_one
    expect(within(sidebarSlot).queryByTestId("queue-sidebar-source-recorded_future")).toBeNull();
    expect(within(sidebarSlot).queryByTestId("queue-sidebar-source-sentinel_one")).toBeNull();
    expect(within(sidebarSlot).queryByText(/idle/i)).toBeNull();

    // Topbar portal renders Queue controls
    const topbarSlot = screen.getByTestId("topbar-view-slot");
    expect(within(topbarSlot).getByTestId("queue-topbar-controls")).toBeInTheDocument();
    expect(within(topbarSlot).getByTestId("queue-view-mode-table")).toHaveAttribute("aria-pressed", "true");
    expect(within(topbarSlot).getByTestId("queue-view-mode-split")).toHaveAttribute("aria-pressed", "false");
    expect(within(topbarSlot).queryByTestId("queue-copilot-toggle-btn")).toBeNull();
    expect(within(topbarSlot).getByTestId("queue-refresh-btn")).toBeInTheDocument();
  });

  it("supports Table + Slide-Over Drawer click/dismiss, Split Card Rail (v), Escape layering, persistent Action Dock, and Plane model picker", async () => {
    const user = userEvent.setup();
    await openQueueView(user, () => render(<App />));

    // Table Mode lands cleanly with no drawer open
    expect(screen.queryByTestId("queue-inspector-drawer")).toBeNull();

    // Click row -> opens Slide-Over Drawer with backdrop scrim
    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const drawer = await screen.findByTestId("queue-inspector-drawer");
    expect(within(drawer).getByTestId("sticky-closeout-footer")).toBeInTheDocument();

    // Persistent Action Dock stays pinned across Evidence, Graph, and AI Chat tabs
    await user.click(within(drawer).getByRole("tab", { name: /Evidence/i }));
    expect(within(drawer).getByTestId("sticky-closeout-footer")).toBeInTheDocument();
    await user.click(within(drawer).getByRole("tab", { name: /Graph/i }));
    expect(within(drawer).getByTestId("sticky-closeout-footer")).toBeInTheDocument();
    await user.click(within(drawer).getByRole("tab", { name: /AI Chat/i }));
    expect(within(drawer).getByTestId("sticky-closeout-footer")).toBeInTheDocument();

    // Plane composer model picker is present inside Queue AI Chat, with no multi-thread + Tab / Rename / Pop Out / Dock controls
    expect(within(drawer).getByRole("button", { name: /Model and reasoning settings/i })).toBeInTheDocument();
    expect(within(drawer).queryByRole("button", { name: "+ Tab" })).toBeNull();
    expect(within(drawer).queryByRole("button", { name: "Rename Queue Thread" })).toBeNull();
    expect(within(drawer).queryByRole("button", { name: /Pop Out/i })).toBeNull();
    expect(within(drawer).queryByRole("button", { name: /^Dock$/i })).toBeNull();
    expect(screen.queryByTestId("copilot-floating-window")).toBeNull();
    expect(screen.queryByTestId("copilot-docked-rail")).toBeNull();
    expect(within(drawer).getByText("AI Copilot")).toBeInTheDocument();
    expect(within(drawer).getByRole("button", { name: /Open in Tile Workspace/i })).toBeInTheDocument();

    // Pressing 'i' toggles to Details tab and back to embedded AI Chat; Escape closes the Slide-Over Drawer
    fireEvent.keyDown(window, { key: "i" });
    expect(within(drawer).getByRole("tab", { name: /Details/i })).toHaveAttribute("data-state", "active");
    fireEvent.keyDown(window, { key: "i" });
    expect(within(drawer).getByRole("tab", { name: /AI Chat/i })).toHaveAttribute("data-state", "active");
    expect(screen.queryByTestId("copilot-floating-window")).toBeNull();

    // Escape closes the Slide-Over Drawer
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByTestId("queue-inspector-drawer")).toBeNull();
    });

    // Clicking backdrop also dismisses Slide-Over Drawer
    await user.click(screen.getByText("Encoded PowerShell Staging"));
    expect(await screen.findByTestId("queue-inspector-drawer")).toBeInTheDocument();
    await user.click(screen.getByTestId("queue-drawer-backdrop"));
    await waitFor(() => {
      expect(screen.queryByTestId("queue-inspector-drawer")).toBeNull();
    });

    // Press 'v' to switch to Split Card Rail mode
    fireEvent.keyDown(window, { key: "v" });
    expect(await screen.findByTestId("queue-card-list")).toBeInTheDocument();
    expect(screen.getByTestId("queue-view-mode-split")).toHaveAttribute("aria-pressed", "true");
    // Auto-selects first alert in Split Mode
    expect(await screen.findByTestId("queue-inspector-drawer")).toBeInTheDocument();
  });

  it("NEGATIVE SAFETY: row Close Out button NEVER auto-closes, and multi-tenant selection blocks bulk closeout & group Review & Close FPs", async () => {
    const user = userEvent.setup();
    fx.setQueueItems([
      makeAlert({
        id: "a_t1_1",
        source: "splunk_es",
        external_id: "ES-T1-1",
        title: "Same Rule FP 1",
        tenant_id: "tenant-alpha",
        ai_triage: {
          status: "ready",
          verdict: "false_positive",
          confidence: 96,
          executive_summary: "Benign admin script",
          recommended_action_id: "close_false_positive",
          recommended_status: "closed",
          recommended_disposition: "disposition:3",
          draft_closeout_note: "Confirmed FP",
          reasoning_steps: [],
          recommended_actions: [],
          matched_memory_ids: [],
          similar_alert_ids: [],
          triaged_at: new Date().toISOString(),
        },
      }),
      makeAlert({
        id: "a_t2_1",
        source: "splunk_es",
        external_id: "ES-T2-1",
        title: "Same Rule FP 1",
        tenant_id: "tenant-beta",
        ai_triage: {
          status: "ready",
          verdict: "false_positive",
          confidence: 95,
          executive_summary: "Benign admin script",
          recommended_action_id: "close_false_positive",
          recommended_status: "closed",
          recommended_disposition: "disposition:3",
          draft_closeout_note: "Confirmed FP",
          reasoning_steps: [],
          recommended_actions: [],
          matched_memory_ids: [],
          similar_alert_ids: [],
          triaged_at: new Date().toISOString(),
        },
      }),
    ]);

    await openQueueView(user, () => render(<App />));

    // 1. Hover/focus Close Out... button on row -> opens QueueCloseoutDialog, NEVER calls execute_provider_action directly
    const closeOutBtn = screen.getByLabelText("Close Out ES-T1-1");
    await user.click(closeOutBtn);
    expect(await screen.findByTestId("queue-closeout-dialog")).toBeInTheDocument();
    const execCalls = mockInvoke.mock.calls.filter(([cmd]) => cmd === "execute_provider_action");
    expect(execCalls).toHaveLength(0);

    fireEvent.keyDown(window, { key: "Escape" });

    // 2. Group by Rule / Title -> mixed-tenant group hides Review & Close FPs and Correlate
    await user.click(screen.getByRole("button", { name: /Group alerts by/i }));
    await user.click(screen.getByRole("option", { name: "Rule / Title" }));
    const groupHeader = await screen.findByTestId("queue-table-group-same rule fp 1");
    expect(within(groupHeader).queryByRole("button", { name: /Review & Close FPs/i })).toBeNull();
    expect(within(groupHeader).queryByRole("button", { name: /Correlate/i })).toBeNull();

    // 3. Multi-tenant selection disables Bulk Approve AI Closeouts & AI Correlate in Copilot and shows warning
    await user.click(screen.getByLabelText("Select ES-T1-1"));
    await user.click(screen.getByLabelText("Select ES-T2-1"));
    const bulkBar = await screen.findByTestId("queue-bulk-bar");
    expect(within(bulkBar).getByTestId("bulk-multitenant-warning")).toHaveTextContent(
      /Multi-tenant selection: select 1 tenant to bulk close or correlate/i,
    );
    expect(within(bulkBar).getByRole("button", { name: /Bulk Approve AI Closeouts/i })).toBeDisabled();
    expect(within(bulkBar).getByRole("button", { name: /AI Correlate in Copilot/i })).toBeDisabled();
  });

  it("supports plain-click multi-source toggle, Off/All controls, excludes Recorded Future, and sidebar source right-click menu", async () => {
    const user = userEvent.setup();
    fx.setQueueItems([
      makeAlert({ id: "a_es", source: "splunk_es", external_id: "ES-1", title: "Splunk ES Finding" }),
      makeAlert({ id: "a_s1", source: "sentinel_one", external_id: "S1-1", title: "SentinelOne Threat" }),
      makeAlert({ id: "a_cs", source: "crowdstrike", external_id: "CS-1", title: "CrowdStrike Detection" }),
      makeAlert({ id: "a_rf", source: "recorded_future", external_id: "RF-1", title: "Recorded Future Risk" }),
    ]);
    await openQueueView(user, () => render(<App />));

    const sidebarSlot = screen.getByTestId("sidebar-view-slot");
    const esBtn = within(sidebarSlot).getByTestId("queue-sidebar-source-splunk_es");
    const s1Btn = within(sidebarSlot).getByTestId("queue-sidebar-source-sentinel_one");
    const csBtn = within(sidebarSlot).getByTestId("queue-sidebar-source-crowdstrike");
    expect(within(sidebarSlot).queryByTestId("queue-sidebar-source-recorded_future")).toBeNull();

    // Plain-click toggles individual sources off/on without needing Ctrl/Cmd
    await user.click(esBtn);
    expect(esBtn).toHaveAttribute("aria-pressed", "false");
    expect(s1Btn).toHaveAttribute("aria-pressed", "true");
    expect(csBtn).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByText("Splunk ES Finding")).toBeNull();
    expect(screen.getByText("SentinelOne Threat")).toBeInTheDocument();

    await user.click(s1Btn);
    expect(s1Btn).toHaveAttribute("aria-pressed", "false");
    expect(csBtn).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByText("SentinelOne Threat")).toBeNull();
    expect(screen.getByText("CrowdStrike Detection")).toBeInTheDocument();

    // Off turns all sources off; All turns all sources back on
    await user.click(within(sidebarSlot).getByTestId("queue-sidebar-sources-off"));
    expect(csBtn).toHaveAttribute("aria-pressed", "false");
    expect(screen.queryByText("CrowdStrike Detection")).toBeNull();

    await user.click(within(sidebarSlot).getByTestId("queue-sidebar-sources-all"));
    expect(esBtn).toHaveAttribute("aria-pressed", "true");
    expect(s1Btn).toHaveAttribute("aria-pressed", "true");
    expect(csBtn).toHaveAttribute("aria-pressed", "true");

    // Right-click on source -> Only this source
    fireEvent.contextMenu(s1Btn, { clientX: 80, clientY: 160 });
    const menu = await screen.findByRole("menu", { name: /SentinelOne source actions/i });
    await user.click(within(menu).getByRole("menuitem", { name: /Only this source/i }));
    expect(s1Btn).toHaveAttribute("aria-pressed", "true");
    expect(esBtn).toHaveAttribute("aria-pressed", "false");
    expect(csBtn).toHaveAttribute("aria-pressed", "false");
  });

  it("supports right-click context menus on Queue table rows and split cards (safe dialog closeout, note, filter, copy)", async () => {
    const user = userEvent.setup();
    fx.setQueueItems([
      makeAlert({
        id: "a_ctx_1",
        source: "sentinel_one",
        external_id: "S1-CTX-1",
        title: "Suspicious Script Execution",
        evidence: { ui_card_type: "endpoint", facts: [], observables: [], endpoint: { site_name: "mdr-acme" } },
      }),
    ]);
    await openQueueView(user, () => render(<App />));

    // Table row right-click -> Select alert
    const row = screen.getByTestId("queue-row-a_ctx_1");
    fireEvent.contextMenu(row, { clientX: 200, clientY: 180 });
    let menu = await screen.findByRole("menu", { name: "Queue alert actions" });
    await user.click(within(menu).getByRole("menuitem", { name: /Select alert/i }));
    expect(screen.getByLabelText("Select S1-CTX-1")).toBeChecked();

    // Table row right-click -> Close out... opens QueueCloseoutDialog, NEVER auto-closes
    fireEvent.contextMenu(row, { clientX: 200, clientY: 180 });
    menu = await screen.findByRole("menu", { name: "Queue alert actions" });
    await user.click(within(menu).getByRole("menuitem", { name: /Close out\.\.\./i }));
    expect(await screen.findByTestId("queue-closeout-dialog")).toBeInTheDocument();
    expect(mockInvoke.mock.calls.filter(([cmd]) => cmd === "execute_provider_action")).toHaveLength(0);
    fireEvent.keyDown(window, { key: "Escape" });

    // Table row right-click -> Filter by site updates search input
    fireEvent.contextMenu(row, { clientX: 200, clientY: 180 });
    menu = await screen.findByRole("menu", { name: "Queue alert actions" });
    await user.click(within(menu).getByRole("menuitem", { name: /Filter by site: mdr-acme/i }));
    expect(screen.getByRole("textbox", { name: "Filter queue alerts" })).toHaveValue("site:mdr-acme");

    // Switch to Split view -> right-click card opens Queue alert actions menu
    fireEvent.keyDown(window, { key: "v" });
    const card = await screen.findByTestId("queue-card-a_ctx_1");
    fireEvent.contextMenu(card, { clientX: 160, clientY: 220 });
    menu = await screen.findByRole("menu", { name: "Queue alert actions" });
    await user.click(within(menu).getByRole("menuitem", { name: /Add note\.\.\./i }));
    expect(await screen.findByTestId("queue-closeout-dialog")).toBeInTheDocument();
  });
});
