import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { invoke } from "@tauri-apps/api/core";
import { App } from "../App";
import { makeAlert, openQueueView, setupQueueOverhaulMock } from "./helpers/queueOverhaulFixture";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
}));

const mockInvoke = vi.mocked(invoke);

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
    expect(within(topbarSlot).getByTestId("queue-copilot-toggle-btn")).toBeInTheDocument();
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

    // Plane composer model picker is present inside Queue AI Chat
    expect(within(drawer).getByRole("button", { name: /Model and reasoning settings/i })).toBeInTheDocument();

    // Open floating Copilot via 'i', verify Escape closes floating Copilot BEFORE closing Drawer
    await user.click(within(drawer).getByRole("tab", { name: /Details/i }));
    fireEvent.keyDown(window, { key: "i" });
    expect(await screen.findByTestId("queue-copilot-shell")).toBeInTheDocument();

    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByTestId("queue-copilot-shell")).toBeNull();
    });
    expect(screen.getByTestId("queue-inspector-drawer")).toBeInTheDocument();

    // Second Escape closes the Slide-Over Drawer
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
});
