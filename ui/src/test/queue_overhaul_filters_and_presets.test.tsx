import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { setupQueueOverhaulMock } from "./helpers/queueOverhaulFixture";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

describe("Queue Overhaul — Sources, Presets, Closeout & Notes", () => {
  beforeEach(() => {
    setupQueueOverhaulMock(mockInvoke);
  });

  async function openQueueView(user: ReturnType<typeof userEvent.setup>) {
    render(<App />);
    await user.click(await screen.findByTestId("nav-tab-queue-chat"));
    await screen.findByTestId("queue-command-bar");
    await screen.findByTestId("queue-table");
  }

  it("hides unconfigured 0-count providers from SOURCES bar, removes Quick Ingest from Queue, and supports presets", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    // Quick Ingest button removed from Queue header
    expect(screen.queryByRole("button", { name: /\+ Ingest \/ Sources/i })).toBeNull();

    // Unconfigured 0-count providers (SentinelOne, Recorded Future) MUST NOT clutter SOURCES bar
    expect(screen.queryByRole("button", { name: /SentinelOne/i })).toBeNull();
    expect(screen.queryByRole("button", { name: /Recorded Future/i })).toBeNull();

    // Configured / non-zero providers render cleanly in AppSidebarQueueTree
    const sourcesSection = screen.getByTestId("queue-sidebar-sources");
    expect(within(sourcesSection).getByTestId("queue-sidebar-source-splunk_es")).toHaveTextContent("2");
    expect(within(sourcesSection).getByTestId("queue-sidebar-source-checkpoint_harmony_email")).toHaveTextContent("1");
    expect(within(sourcesSection).getByTestId("queue-sidebar-source-knowbe4_phisher")).toHaveTextContent("1");
    expect(screen.getAllByText("ACM-MAI").length).toBeGreaterThan(0);

    // AI Verdict & Draft column renders verdict + summary (never assignee)
    const cpRow = screen.getByText("URGENT: Q4 Vendor Wire Instructions").closest("tr")!;
    const verdictCell = within(cpRow).getAllByRole("cell")[5];
    expect(verdictCell).toHaveTextContent("TP 94%");
    expect(verdictCell).not.toHaveTextContent("carol-soc");

    // Alt-click solo scopes to Check Point Harmony Email and filters out SIEM alerts
    fireEvent.click(within(sourcesSection).getByTestId("queue-sidebar-source-checkpoint_harmony_email"), { altKey: true });
    expect(screen.queryByText("Encoded PowerShell Staging")).toBeNull();
    expect(screen.getByText("URGENT: Q4 Vendor Wire Instructions")).toBeInTheDocument();
  });

  it("never shows AI Pick on Mark In Progress for already-closed alerts and hydrates live custom Splunk ES statuses/dispositions", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    await user.click(screen.getByTestId("queue-sidebar-bucket-closed"));
    await user.click(screen.getByText("Already Closed Lateral Scan Notable"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });

    // Closeout & Notes MUST NOT be popped up by default
    expect(screen.queryByTestId("queue-closeout-dialog")).toBeNull();

    // Closed alert badges show hydrated custom status & disposition labels on the Action Dock
    expect(within(dialog).getByTestId("closed-status-badge")).toHaveTextContent("CUSTOM - Closed (SOC Verified)");
    expect(within(dialog).getByTestId("closed-disposition-badge")).toHaveTextContent("CUSTOM - True Positive (Confirmed Malicious)");

    // Clicking Update Closeout pops up the Closeout dialog
    await user.click(within(dialog).getByTestId("dock-close-out-btn"));
    const closeDialog = await screen.findByTestId("queue-closeout-dialog");

    // Mark In Progress MUST NEVER carry AI Pick on an already-closed alert
    const mipBtn = within(closeDialog).getByRole("button", { name: /Mark In Progress/i });
    expect(mipBtn).not.toHaveTextContent("AI Pick");

    // Primary CTA says Update Closeout (not Approve & Close)
    expect(within(closeDialog).getByRole("button", { name: /Update Closeout in Splunk ES/i })).toBeInTheDocument();

    // Live custom ES statuses & dispositions populate dropdowns
    await user.click(within(closeDialog).getByRole("button", { name: /Customize status \/ disposition/i }));
    const statusSel = within(closeDialog).getByLabelText("Inline Closeout Status") as HTMLSelectElement;
    const dispSel = within(closeDialog).getByLabelText("Inline Closeout Disposition") as HTMLSelectElement;
    expect(statusSel.value).toBe("9");
    expect(dispSel.value).toBe("disposition:7");
    expect(within(statusSel).getByRole("option", { name: "CUSTOM - Escalated to Client (Malicious)" })).toBeInTheDocument();
    expect(within(dispSel).getByRole("option", { name: "CUSTOM - Known Noise / Tuning Needed" })).toBeInTheDocument();
  });

  it("lets analysts create, persist, apply, and delete per-analyst custom closure buttons", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(dialog).getByTestId("dock-close-out-btn"));
    const closeDialog = await screen.findByTestId("queue-closeout-dialog");

    await user.click(within(closeDialog).getByRole("button", { name: /Custom Button/i }));
    fireEvent.change(within(closeDialog).getByLabelText("Custom Button Label"), { target: { value: "Closed - Tune Needed" } });
    await user.selectOptions(within(closeDialog).getByLabelText("Custom Button Status"), "9");
    await user.selectOptions(within(closeDialog).getByLabelText("Custom Button Disposition"), "disposition:10");
    fireEvent.change(within(closeDialog).getByLabelText("Custom Button Default Note"), {
      target: { value: "Known scanner noise; filed detection tune ticket." },
    });
    await user.click(within(closeDialog).getByRole("button", { name: /Save Custom Button/i }));

    // Custom button rendered and persisted via save_queue_ui_prefs
    const customBtn = await within(closeDialog).findByRole("button", { name: "Closed - Tune Needed" });
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_queue_ui_prefs",
        expect.objectContaining({
          prefs: expect.objectContaining({
            customCloseButtons: expect.arrayContaining([
              expect.objectContaining({ label: "Closed - Tune Needed", status: "9", disposition: "disposition:10", providerId: "splunk_es" }),
            ]),
          }),
        }),
      );
    });

    // Clicking custom button fills defaultNote and updates status/disposition
    await user.click(customBtn);
    const noteBox = within(closeDialog).getByLabelText(/Pre-Drafted Closeout Note/i) as HTMLTextAreaElement;
    expect(noteBox.value).toBe("Known scanner noise; filed detection tune ticket.");

    // Delete custom button removes it cleanly
    await user.click(within(closeDialog).getByLabelText("Delete custom button Closed - Tune Needed"));
    expect(within(closeDialog).queryByRole("button", { name: "Closed - Tune Needed" })).toBeNull();
  });

  it("auto-fetches synced notes on selection and allows Add Note Only without changing status or destructive confirmation", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    await user.click(screen.getByText("URGENT: Q4 Vendor Wire Instructions"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("fetch_alert_notes", { alertId: "alert_cp_1" });
    });
    expect(await within(dialog).findByText(/Synced Notes & Comments \(1\)/i)).toBeInTheDocument();
    expect(within(dialog).getByText("Harmony Analyst Review")).toBeInTheDocument();
    expect(within(dialog).getByText(/registered 48h ago/i)).toBeInTheDocument();

    // Regression: selecting an alert MUST NOT trigger an infinite fetch_alert_notes loop on onAlertMutated re-renders
    await new Promise((resolve) => setTimeout(resolve, 60));
    const fetchCallsAfterSelect = mockInvoke.mock.calls.filter(([cmd]) => cmd === "fetch_alert_notes");
    expect(fetchCallsAfterSelect).toHaveLength(1);

    // Explicit Refresh synced notes triggers a 2nd fetch cleanly
    await user.click(within(dialog).getByRole("button", { name: "Refresh synced notes" }));
    await waitFor(() => {
      expect(mockInvoke.mock.calls.filter(([cmd]) => cmd === "fetch_alert_notes")).toHaveLength(2);
    });

    // Select destructive Restore action (which locks Approve & Close) — Add Note Only MUST stay enabled & bypass destructive gate
    await user.click(within(dialog).getByTestId("dock-close-out-btn"));
    const closeDialog = await screen.findByTestId("queue-closeout-dialog");
    await user.click(within(closeDialog).getByRole("button", { name: /Restore to Mailbox \(False Positive\)/i }));
    expect(within(closeDialog).getByRole("button", { name: /Approve & Close in Check Point Harmony Email/i })).toBeDisabled();

    // Switch to Add Note mode -> Add Note Only is enabled & bypasses destructive gate
    await user.click(within(closeDialog).getByRole("button", { name: /^Add Note$/i }));
    const noteBox = within(closeDialog).getByLabelText(/Analyst Note/i);
    await user.clear(noteBox);
    await user.type(noteBox, "Waiting for AP lead callback before releasing.");
    const addNoteBtn = within(closeDialog).getByRole("button", { name: /Add Note Only/i });
    expect(addNoteBtn).toBeEnabled();
    await user.click(addNoteBtn);

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("add_alert_note", {
        alertId: "alert_cp_1",
        note: "Waiting for AP lead callback before releasing.",
      });
    });
    expect(mockInvoke).not.toHaveBeenCalledWith("execute_provider_action", expect.anything());
    const notesSection = within(dialog).getByTestId("synced-notes-section");
    expect(await within(notesSection).findByText(/Synced Notes & Comments \(2\)/i)).toBeInTheDocument();
    expect(within(notesSection).getByText("Waiting for AP lead callback before releasing.")).toBeInTheDocument();
  });

});
