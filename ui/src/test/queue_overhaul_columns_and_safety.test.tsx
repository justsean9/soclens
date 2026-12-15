import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { DEFAULT_BUILT_IN_PROVIDERS } from "../lib/alertProviders";
import { openQueueView as openQueue, setupQueueOverhaulMock } from "./helpers/queueOverhaulFixture";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

describe("Queue Overhaul — Copilot Escalate, Columns & Safety", () => {
  beforeEach(() => {
    setupQueueOverhaulMock(mockInvoke);
  });

  async function openQueueView(user: ReturnType<typeof userEvent.setup>) {
    await openQueue(user, () => render(<App />));
  }

  it("rewires Escalate to open Queue AI Copilot for selected alert without switching to AI Threat Hunt", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    await user.click(screen.getByText("URGENT: Q4 Vendor Wire Instructions"));
    const firstDialog = await screen.findByRole("region", { name: "Alert Details" });

    // Open & pin Copilot to Check Point alert via AI Chat tab -> Pop Out, then switch to Splunk ES alert
    await user.click(within(firstDialog).getByRole("tab", { name: "AI Chat" }));
    await user.click(within(firstDialog).getByRole("button", { name: /Pop Out/i }));
    const floating = await screen.findByTestId("copilot-floating-window");
    await user.click(within(floating).getByRole("button", { name: /^Pin$/i }));

    await user.click(screen.getByText("Encoded PowerShell Staging"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    expect(within(floating).getByText("URGENT: Q4 Vendor Wire Instructions")).toBeInTheDocument();

    // Clicking Follow selected unpins Copilot to selected alert AND stays inside Queue (never jumps to AI Threat Hunt)
    expect(within(dialog).queryByTestId("dock-ai-chat-btn")).toBeNull();
    await user.click(within(floating).getByRole("button", { name: /Follow selected/i }));

    await waitFor(() => {
      expect(within(floating).getByText("Encoded PowerShell Staging")).toBeInTheDocument();
    });
    expect(screen.getByTestId("queue-command-bar")).toBeInTheDocument();
    expect(mockInvoke).not.toHaveBeenCalledWith("send_chat_message", expect.objectContaining({ scopeType: "channel" }));
  });

  it("supports movable/reorderable columns via Columns popover buttons and drag-and-drop headers with persistence", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    const getHeaderKeys = () =>
      Array.from(document.querySelectorAll("thead th[data-col-key]")).map((el) => el.getAttribute("data-col-key"));

    expect(getHeaderKeys().slice(0, 3)).toEqual(["source", "severity", "tenant"]);

    // Move SEV up via Display popover
    await user.click(screen.getByRole("button", { name: /Display/i }));
    await user.click(screen.getByLabelText("Move SEV up"));

    expect(getHeaderKeys().slice(0, 3)).toEqual(["severity", "source", "tenant"]);
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_queue_ui_prefs",
        expect.objectContaining({
          prefs: expect.objectContaining({
            columnOrder: expect.arrayContaining(["severity", "source"]),
          }),
        }),
      );
    });

    // HTML5 drag-and-drop TENANT onto first header (SEV)
    const tenantTh = document.querySelector('thead th[data-col-key="tenant"]')!;
    const sevTh = document.querySelector('thead th[data-col-key="severity"]')!;
    fireEvent.dragStart(tenantTh, { dataTransfer: { setData: vi.fn(), getData: () => "tenant" } });
    fireEvent.dragOver(sevTh);
    fireEvent.drop(sevTh, { dataTransfer: { getData: () => "tenant" } });
    fireEvent.dragEnd(tenantTh);

    expect(getHeaderKeys().slice(0, 3)).toEqual(["tenant", "severity", "source"]);

    // Reset restores default order
    await user.click(screen.getByRole("button", { name: /^Reset$/i }));
    expect(getHeaderKeys().slice(0, 3)).toEqual(["source", "severity", "tenant"]);
  });

  it("exposes minimal Pluggable Alert Sources under Admin Tab 5 and verifies SentinelOne has zero Isolate action", async () => {
    const user = userEvent.setup();

    // SentinelOne provider MUST NOT expose resolve_and_isolate or Isolate
    const s1 = DEFAULT_BUILT_IN_PROVIDERS.find((p) => p.id === "sentinel_one")!;
    expect(s1.actions.map((a) => a.id)).toEqual(["resolve_fp", "resolve_tp"]);
    expect(s1.actions.some((a) => /isolate/i.test(a.id) || /isolate/i.test(a.label))).toBe(false);

    render(<App />);
    await user.click(await screen.findByTitle("Settings (Alt+5)"));
    await user.click(await screen.findByTestId("settings-nav-admin_locks"));

    expect(await screen.findByText("Pluggable Alert Sources")).toBeInTheDocument();
    expect(screen.getByText("Splunk ES")).toBeInTheDocument();

    // Expand minimal custom source form, save Custom SIEM Feed, then delete it
    await user.click(screen.getByRole("button", { name: /Add Custom Source/i }));
    await user.type(screen.getByPlaceholderText("e.g. Custom SIEM Feed"), "Custom SIEM Feed");
    await user.type(screen.getByPlaceholderText("e.g. messagesBlocked"), "messagesBlocked");
    await user.click(screen.getByRole("button", { name: /Save Custom Source/i }));

    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "save_custom_provider",
        expect.objectContaining({
          config: expect.objectContaining({ id: "custom_siem_feed", display_name: "Custom SIEM Feed", items_path: "messagesBlocked" }),
        }),
      );
    });
    expect(await screen.findByText("Custom SIEM Feed")).toBeInTheDocument();

    await user.click(screen.getByLabelText("Delete custom source Custom SIEM Feed"));
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith("delete_custom_provider", { providerId: "custom_siem_feed" });
    });
  });

  it("enforces destructive safety gate, blocks cross-tenant correlation, and preserves AI Threat Hunt non-regression", async () => {
    const user = userEvent.setup();
    await openQueueView(user);

    // Cross-tenant correlation block + bulk closeout (CP-EVT-88412 is acme-corp, KB4-MSG-99204 is contoso-prod)
    await user.click(screen.getByLabelText("Select CP-EVT-88412"));
    await user.click(screen.getByLabelText("Select KB4-MSG-99204"));
    expect(screen.getByTestId("bulk-multitenant-warning")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /AI Correlate in Copilot/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Bulk Approve AI Closeouts/i })).toBeDisabled();

    // Destructive safety gate on Check Point Restore
    await user.click(screen.getByText("URGENT: Q4 Vendor Wire Instructions"));
    const dialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(dialog).getByTestId("dock-close-out-btn"));
    const closeDialog = await screen.findByTestId("queue-closeout-dialog");
    const approveBtn = within(closeDialog).getByRole("button", { name: /Approve & Close in Check Point Harmony Email/i });
    await user.click(within(closeDialog).getByRole("button", { name: /Restore to Mailbox \(False Positive\)/i }));
    expect(approveBtn).toBeDisabled();
    fireEvent.keyDown(window, { key: "Enter", ctrlKey: true });
    expect(mockInvoke).not.toHaveBeenCalledWith("execute_provider_action", expect.anything());
    await user.click(within(closeDialog).getByLabelText(/I have verified the evidence and confirm executing this action/i));
    expect(approveBtn).toBeEnabled();
    await user.click(approveBtn);
    await waitFor(() => {
      expect(mockInvoke).toHaveBeenCalledWith(
        "execute_provider_action",
        expect.objectContaining({ alertId: "alert_cp_1", actionId: "restore", extraParams: { confirm_destructive: true } }),
      );
    });

    // AI Threat Hunt non-regression via Open in Tile Workspace and Back to Queue
    await user.click(within(screen.getByTestId("queue-table")).getByText("Encoded PowerShell Staging"));
    const secondDialog = await screen.findByRole("region", { name: "Alert Details" });
    await user.click(within(secondDialog).getByRole("tab", { name: "AI Chat" }));
    await user.click(within(secondDialog).getByRole("button", { name: /Pop Out/i }));
    const floating = await screen.findByTestId("copilot-floating-window");
    await user.click(within(floating).getByRole("button", { name: /Open in Tile Workspace/i }));
    const topbarBackBtn = await within(screen.getByRole("banner")).findByRole("button", { name: /Back to Queue/i });
    expect(screen.getAllByText("general-hunt").length).toBeGreaterThan(0);

    await user.click(topbarBackBtn);
    await screen.findByTestId("queue-command-bar");
    const restoredDialog = await screen.findByRole("region", { name: "Alert Details" });
    expect(within(restoredDialog).getByRole("heading", { name: "Encoded PowerShell Staging" })).toBeInTheDocument();
  });

});
