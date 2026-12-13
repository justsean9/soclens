import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import type { AlertQueueItem } from "../types";
import { makeAlert, openQueueView as openQueue, setupQueueOverhaulMock } from "./helpers/queueOverhaulFixture";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

describe("Queue Overhaul — Deep Links, Triage Concurrency & Filters", () => {
  let fx: ReturnType<typeof setupQueueOverhaulMock>;
  beforeEach(() => {
    fx = setupQueueOverhaulMock(mockInvoke);
  });

  async function openQueueView(user: ReturnType<typeof userEvent.setup>) {
    await openQueue(user, () => render(<App />));
  }

  it("opens verified end-system deep-link via Link to Event button and Finding Overview action", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });

    // Row 1 utility button: Link to Event
    const linkBtn = within(dialog).getByRole("button", { name: /Link to Event in Splunk ES/i });
    expect(linkBtn).toHaveAttribute("title", "Open this event in Splunk ES");
    await user.click(linkBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("open_alert_event_url", { alertId: "alert_es_1" });
    });
    expect(await screen.findByText(/Opened ES-NOTABLE-4821 in Splunk ES/i)).toBeInTheDocument();

    // Finding Overview header subtle button: Open in Splunk ES
    const overviewBtn = within(dialog).getByRole("button", { name: /Open in Splunk ES/i });
    await user.click(overviewBtn);
    await waitFor(() => {
      expect(mockInvoke.mock.calls.filter(([cmd]) => cmd === "open_alert_event_url")).toHaveLength(2);
    });
  });

  it("switches calmly between AI Chat tab and Pop-Out Copilot with a single active chat shell", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });

    // Open floating Copilot first
    await user.click(within(dialog).getByRole("button", { name: /^Copilot$/i }));
    expect(await screen.findByTestId("copilot-floating-window")).toBeInTheDocument();
    expect(screen.getAllByTestId("queue-copilot-shell")).toHaveLength(1);

    // Click AI Chat tab: floating closes cleanly, single embedded shell mounts, Pop Out button stays in place
    await user.click(within(dialog).getByRole("tab", { name: "AI Chat" }));
    expect(screen.queryByTestId("copilot-floating-window")).toBeNull();
    expect(screen.getAllByTestId("queue-copilot-shell")).toHaveLength(1);
    const popOutBtn = within(dialog).getByRole("button", { name: /Pop Out/i });
    expect(popOutBtn).toBeInTheDocument();

    // Clicking Pop Out smoothly returns to Details tab and opens hovering Copilot (still strictly 1 shell)
    await user.click(popOutBtn);
    expect(await screen.findByTestId("copilot-floating-window")).toBeInTheDocument();
    expect(screen.getAllByTestId("queue-copilot-shell")).toHaveLength(1);
    expect(within(dialog).getByRole("tab", { name: "Details" })).toHaveAttribute("data-state", "active");
  });

  it("tracks concurrent AI triage strictly per alert without locking other alerts or clobbering active notes", async () => {
    const user = userEvent.setup();
    const pendingResolvers: Record<string, (val: AlertQueueItem) => void> = {};
    const baseImpl = mockInvoke.getMockImplementation()!;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "run_alert_ai_triage") {
        const id = String(args?.alertId ?? "");
        return new Promise<AlertQueueItem>((resolve) => {
          pendingResolvers[id] = resolve;
        });
      }
      return baseImpl(cmd, args);
    });

    await openQueueView(user);

    // Start AI triage on Alert A (alert_es_1)
    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(dialog).getByRole("button", { name: /Run AI Triage/i }));

    expect(within(dialog).getByRole("button", { name: /Triaging\.\.\./i })).toBeDisabled();
    expect(screen.getByTestId("row-triaging-alert_es_1")).toBeInTheDocument();
    expect(screen.queryByTestId("row-triaging-alert_cp_1")).toBeNull();
    expect(screen.getByTestId("queue-triaging-count")).toHaveTextContent("1 Triaging");

    // Switch to Alert B (alert_cp_1) — MUST NOT appear triaging and MUST allow starting 2nd concurrent triage
    await user.click(screen.getByText("URGENT: Q4 Vendor Wire Instructions"));
    const reTriageB = within(dialog).getByRole("button", { name: /Re-Triage/i });
    expect(reTriageB).toBeEnabled();

    // Edit Alert B's note before launching concurrent triage on B
    await user.click(within(dialog).getByTestId("dock-add-note-btn"));
    const noteDialog = await screen.findByTestId("queue-closeout-dialog");
    const noteB = within(noteDialog).getByLabelText(/Analyst Note/i) as HTMLTextAreaElement;
    await user.clear(noteB);
    await user.type(noteB, "Analyst custom note for Alert B — do not clobber.");
    await user.click(within(noteDialog).getByRole("button", { name: /^Cancel$/i }));

    // Launch 2nd concurrent triage on Alert B while Alert A is still in-flight
    await user.click(reTriageB);
    expect(within(dialog).getByRole("button", { name: /Triaging\.\.\./i })).toBeDisabled();
    expect(screen.getByTestId("row-triaging-alert_es_1")).toBeInTheDocument();
    expect(screen.getByTestId("row-triaging-alert_cp_1")).toBeInTheDocument();
    expect(screen.getByTestId("queue-triaging-count")).toHaveTextContent("2 Triaging");

    // Resolve Alert A in background while viewing Alert B
    const alertA = fx.getQueueItems().find((q) => q.id === "alert_es_1")!;
    pendingResolvers.alert_es_1({
      ...alertA,
      ai_triage: {
        status: "ready", verdict: "true_positive", confidence: 91,
        executive_summary: "Encoded PowerShell C2 staging verified.",
        reasoning_steps: [], recommended_disposition: "disposition:1", recommended_status: "5",
        recommended_action_id: "close_true_positive", recommended_actions: ["close_true_positive"],
        draft_closeout_note: "Alert A drafted closeout note.",
        matched_memory_ids: [], similar_alert_ids: [], triaged_at: new Date().toISOString(),
      },
    });

    await waitFor(() => {
      expect(screen.queryByTestId("row-triaging-alert_es_1")).toBeNull();
    });
    // Alert B is STILL triaging and its note was NOT clobbered by Alert A finishing!
    expect(screen.getByTestId("row-triaging-alert_cp_1")).toBeInTheDocument();
    expect(screen.getByTestId("queue-triaging-count")).toHaveTextContent("1 Triaging");
    await user.click(within(dialog).getByTestId("dock-add-note-btn"));
    const noteDialogAfter = await screen.findByTestId("queue-closeout-dialog");
    expect((within(noteDialogAfter).getByLabelText(/Analyst Note/i) as HTMLTextAreaElement).value).toBe(
      "Analyst custom note for Alert B — do not clobber.",
    );
    await user.click(within(noteDialogAfter).getByRole("button", { name: /^Cancel$/i }));

    // Resolve Alert B cleanly
    const alertB = fx.getQueueItems().find((q) => q.id === "alert_cp_1")!;
    pendingResolvers.alert_cp_1({
      ...alertB,
      ai_triage: { ...alertB.ai_triage!, triaged_at: new Date(Date.now() + 1000).toISOString() },
    });
    await waitFor(() => {
      expect(screen.queryByTestId("row-triaging-alert_cp_1")).toBeNull();
      expect(screen.queryByTestId("queue-triaging-count")).toBeNull();
    });
  });

  it("Assign to Self updates owner immediately on success and surfaces backend errors clearly on failure", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });

    // 1. Success path: updates inspector Owner button immediately to returned Splunk ES owner
    await user.click(within(dialog).getByRole("button", { name: /Assign to Self/i }));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("assign_alert_to_self", { alertId: "alert_es_1" });
      expect(
        within(dialog).getByRole("button", { name: /Assign to Self \(Owner: daniel\.brooks\)/i }),
      ).toHaveTextContent("daniel.brooks");
    });

    // 2. Failure path: backend rejects (e.g. unconfigured Splunk ES owner) -> surfaces red alert toast cleanly
    const baseImpl = mockInvoke.getMockImplementation()!;
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "assign_alert_to_self") {
        throw new Error(
          "Configure your Splunk ES User Profile (Default Owner) in Settings before assigning or closing Splunk ES notables.",
        );
      }
      return baseImpl(cmd, args);
    });

    await user.click(within(dialog).getByRole("button", { name: /Assign to Self/i }));
    const errToast = await screen.findByRole("alert");
    expect(errToast).toHaveTextContent(/Configure your Splunk ES User Profile \(Default Owner\)/i);

    // 3. Closeout upstream writeback failure surfaces red alert toast instead of green success
    mockInvoke.mockImplementation(async (cmd: string, args?: Record<string, unknown>) => {
      if (cmd === "execute_provider_action") {
        const cur = fx.getQueueItems().find((q) => q.id === String(args?.alertId))!;
        return {
          alert: structuredClone({ ...cur, status: "closed" }),
          upstream_synced: false,
          upstream_message: "Saved locally; Splunk ES writeback failed: HTTP 400 invalid owner",
          learning_created: false,
        };
      }
      return baseImpl(cmd, args);
    });
    await user.click(within(dialog).getByTestId("dock-close-out-btn"));
    const closeDialog = await screen.findByTestId("queue-closeout-dialog");
    const noteBox = within(closeDialog).getByLabelText(/Pre-Drafted Closeout Note/i);
    await user.clear(noteBox);
    await user.type(noteBox, "Closing after triage verification.");
    await user.click(within(closeDialog).getByRole("button", { name: /Approve & Close in Splunk ES/i }));
    const closeErrToasts = await screen.findAllByText(/Splunk ES writeback failed/i);
    expect(closeErrToasts.length).toBeGreaterThanOrEqual(1);
  });

  it("scopes QueueHeaderBar to the left pane, provides compact Filters popover with removable chips, sticky Closeout footer, hotkeys, and unassigned pill", async () => {
    const user = userEvent.setup();
    fx.setQueueItems([
      ...fx.getQueueItems(),
      makeAlert({
        id: "alert_unassigned_1",
        source: "splunk_es",
        source_label: "Splunk ES",
        source_category: "siem",
        external_id: "ES-NOTABLE-5001",
        title: "Unassigned Credential Spray",
        severity: "critical",
        assignee: "",
        tenant_id: "contoso-prod",
        summary: "Multiple failed logins from external IP.",
      }),
    ]);
    await openQueueView(user);

    // 1. QueueHeaderBar is scoped inside queue-left-pane, NOT spanning above Alert Details dialog
    const leftPane = screen.getByTestId("queue-left-pane");
    expect(within(leftPane).getByTestId("queue-header-bar")).toBeInTheDocument();

    // 2. Unassigned alert renders distinct muted italic pill
    const unassignedRow = screen.getByText("Unassigned Credential Spray").closest("tr")!;
    const unassignedPill = within(unassignedRow).getByTestId("unassigned-pill");
    expect(unassignedPill).toHaveTextContent("unassigned");
    expect(unassignedPill.className).toContain("italic");

    // 3. Compact Filters popover opens, applies severity + tenant filters, shows count + removable chips
    await user.click(within(leftPane).getByRole("button", { name: /^Filters$/i }));
    const popover = screen.getByTestId("queue-filters-popover");
    await user.selectOptions(within(popover).getByLabelText("Severity"), "Critical");
    await user.selectOptions(within(popover).getByLabelText("Tenant / FI"), "contoso-prod");
    expect(within(leftPane).getByTestId("active-filter-count")).toHaveTextContent("2");
    const chips = within(leftPane).getByTestId("active-filter-chips");
    expect(chips).toHaveTextContent("Severity: Critical");
    expect(chips).toHaveTextContent("Tenant: contoso-prod");
    expect(within(leftPane).getByText("Unassigned Credential Spray")).toBeInTheDocument();
    expect(within(leftPane).queryByText("Encoded PowerShell Staging")).toBeNull();

    // Remove Severity chip -> Encoded PowerShell Staging reappears
    await user.click(within(chips).getByRole("button", { name: "Remove Severity filter" }));
    expect(within(leftPane).getByTestId("active-filter-count")).toHaveTextContent("1");
    expect(within(leftPane).getByText("Encoded PowerShell Staging")).toBeInTheDocument();

    // 4. Opening alert shows compact Action Dock (not popped up by default); hotkeys (/, e) work cleanly
    await user.click(within(leftPane).getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    expect(leftPane.contains(dialog)).toBe(false);
    const stickyFooter = within(dialog).getByTestId("sticky-closeout-footer");
    expect(within(stickyFooter).getByTestId("dock-close-out-btn")).toBeInTheDocument();
    expect(within(stickyFooter).getByTestId("dock-add-note-btn")).toBeInTheDocument();
    expect(within(stickyFooter).getByTestId("dock-ai-chat-btn")).toBeInTheDocument();
    expect(screen.queryByTestId("queue-closeout-dialog")).toBeNull();

    // Hotkey '/' focuses search input
    fireEvent.keyDown(window, { key: "/" });
    expect(document.activeElement).toBe(screen.getByLabelText("Search queue alerts"));
    (document.activeElement as HTMLElement).blur();

    // Hotkey 'e' pops up Add Note dialog and focuses note textarea
    fireEvent.keyDown(window, { key: "e" });
    const noteDialog = await screen.findByTestId("queue-closeout-dialog");
    await waitFor(() => {
      expect(document.activeElement).toBe(within(noteDialog).getByLabelText(/Analyst Note/i));
    });
  });
});
