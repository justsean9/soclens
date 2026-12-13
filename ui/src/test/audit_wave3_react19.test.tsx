import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ChatTimeline } from "../components/chat/DualChat";
import { DEFAULT_BUILT_IN_PROVIDERS } from "../lib/alertProviders";
import { DEFAULT_QUEUE_SLA_CONFIG } from "../lib/queueSla";
import type { AlertQueueItem, ChatMessage, ConnectorSettings, ForensicAuditLog } from "../types";
import { ForensicLogsView } from "../views/ForensicLogsView";
import { QueueCloseoutModals } from "../views/queue/QueueCloseoutModals";

const mockInvoke = vi.fn();

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (cmd: string, args?: unknown) => mockInvoke(cmd, args),
}));

function makeAlert(id: string): AlertQueueItem {
  return {
    id,
    workspace_id: "ws_default",
    source: "splunk",
    external_id: id,
    title: `Alert ${id}`,
    severity: "high",
    status: "open",
    disposition: "undetermined",
    assignee: "",
    tenant_id: "default",
    entities: [],
    summary: "",
    raw_json: {},
    occurred_at: "2026-04-10T10:00:00Z",
    updated_at: "2026-04-10T10:00:00Z",
    unread: false,
    notes: [],
  };
}

function makeLogs(count: number): ForensicAuditLog[] {
  return Array.from({ length: count }, (_, i) => ({
    id: `log_${String(i).padStart(3, "0")}`,
    actor: "analyst@contoso.example",
    action: `ai.query_${i}`,
    target: `host-${i}.contoso.example`,
    status: "ok",
    detail: `Event detail ${i}`,
    created_at: new Date(Date.UTC(2026, 3, 10, 14, 0, i)).toISOString(),
  }));
}

function makeMessages(count: number): ChatMessage[] {
  return Array.from({ length: count }, (_, i) => ({
    id: `msg_${i}`,
    scope_type: "channel",
    scope_id: "ch-1",
    sub_id: "",
    sender_id: i % 2 === 0 ? "analyst" : "assistant",
    sender_name: i % 2 === 0 ? "Analyst" : "SOCLens AI",
    author: i % 2 === 0 ? "Analyst" : "SOCLens AI",
    role: i % 2 === 0 ? "user" : "assistant",
    content: `Message content ${i}`,
    thinking: "",
    thinking_steps: [],
    tool_calls: [],
    matched_findings: [],
    created_at: new Date(Date.UTC(2026, 3, 10, 14, 0, i)).toISOString(),
  }));
}

describe("Wave 3 CodeRabbit & React 19 TDD", () => {
  beforeEach(() => {
    mockInvoke.mockReset();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("QueueCloseoutModals counts upstream_synced === false as failed in bulk closeout", async () => {
    const user = userEvent.setup();
    const onShowToast = vi.fn();
    const alerts = [makeAlert("a1"), makeAlert("a2")];
    const onBulkCloseout = vi.fn().mockResolvedValue([
      { alert: { ...alerts[0], status: "closed" }, upstream_synced: true, upstream_message: "ok", learning_created: false },
      { alert: { ...alerts[1], status: "closed" }, upstream_synced: false, upstream_message: "sync failed", learning_created: false },
    ]);

    render(
      <QueueCloseoutModals
        closeModalOpen
        onCloseModalOpenChange={vi.fn()}
        closeTargets={alerts}
        providers={DEFAULT_BUILT_IN_PROVIDERS}
        messages={[]}
        settings={{} as ConnectorSettings}
        onQueueMutated={vi.fn()}
        onBulkCloseout={onBulkCloseout}
        onCloseout={vi.fn()}
        onClearChecked={vi.fn()}
        onShowToast={onShowToast}
        shiftHandoffOpen={false}
        onShiftHandoffOpenChange={vi.fn()}
        items={alerts}
        slaConfig={DEFAULT_QUEUE_SLA_CONFIG}
        currentAnalystId="analyst1"
        onSaveSlaConfig={vi.fn()}
      />,
    );

    const confirmBtn = screen.getByRole("button", { name: /Bulk Approve AI Closeouts|Close Selected/i });
    await user.click(confirmBtn);

    await waitFor(() => {
      expect(onShowToast).toHaveBeenCalledWith("Closed 1 alert(s); 1 failed.", true);
    });
  });

  it("QueueCloseoutModals fallback loop counts per-alert errors without aborting remaining alerts", async () => {
    const user = userEvent.setup();
    const onShowToast = vi.fn();
    const alerts = [makeAlert("a1"), makeAlert("a2")];
    const onCloseout = vi
      .fn()
      .mockRejectedValueOnce(new Error("upstream error"))
      .mockResolvedValueOnce(undefined);

    render(
      <QueueCloseoutModals
        closeModalOpen
        onCloseModalOpenChange={vi.fn()}
        closeTargets={alerts}
        providers={DEFAULT_BUILT_IN_PROVIDERS}
        messages={[]}
        settings={{} as ConnectorSettings}
        onQueueMutated={vi.fn()}
        onCloseout={onCloseout}
        onClearChecked={vi.fn()}
        onShowToast={onShowToast}
        shiftHandoffOpen={false}
        onShiftHandoffOpenChange={vi.fn()}
        items={alerts}
        slaConfig={DEFAULT_QUEUE_SLA_CONFIG}
        currentAnalystId="analyst1"
        onSaveSlaConfig={vi.fn()}
      />,
    );

    const confirmBtn = screen.getByRole("button", { name: /Close Selected/i });
    await user.click(confirmBtn);

    await waitFor(() => {
      expect(onCloseout).toHaveBeenCalledTimes(2);
      expect(onShowToast).toHaveBeenCalledWith("Closed 1 alert(s); 1 failed.", true);
    });
  });

  it("ForensicLogsView attaches measureElement and navigates Home/End across virtualized rows", async () => {
    const observedTargets: Element[] = [];
    const OriginalRO = globalThis.ResizeObserver;
    globalThis.ResizeObserver = class MockRO {
      observe(target: Element) {
        observedTargets.push(target);
      }
      unobserve() {}
      disconnect() {}
    } as unknown as typeof ResizeObserver;

    try {
      const logs = makeLogs(60);
      mockInvoke.mockResolvedValue(logs);

      render(<ForensicLogsView timezone="UTC" />);

      await waitFor(() => {
        const stream = screen.getByRole("region", { name: "Forensic log event stream" });
        expect(within(stream).getByText("ai.query_0")).toBeInTheDocument();
      });

      // measureElement should have attached ResizeObserver to rendered TR rows
      const trObserved = observedTargets.some((el) => el.tagName === "TR");
      expect(trObserved).toBe(true);

      const stream = screen.getByRole("region", { name: "Forensic log event stream" });
      const firstRow = stream.querySelector("tbody tr[aria-selected]") as HTMLTableRowElement;
      expect(firstRow).toBeTruthy();
      firstRow.focus();

      // Press End -> should mount and focus the last row (ai.query_59)
      fireEvent.keyDown(firstRow, { key: "End" });

      await waitFor(() => {
        expect(within(stream).getByText("ai.query_59")).toBeInTheDocument();
        const selectedRows = Array.from(
          stream.querySelectorAll<HTMLTableRowElement>('tbody tr[aria-selected="true"]'),
        );
        expect(selectedRows).toHaveLength(1);
        expect(selectedRows[0].textContent).toContain("ai.query_59");
        expect(document.activeElement).toBe(selectedRows[0]);
      });

      // Press Home -> should mount and focus the first row (ai.query_0)
      const lastRow = document.activeElement as HTMLTableRowElement;
      fireEvent.keyDown(lastRow, { key: "Home" });

      await waitFor(() => {
        expect(within(stream).getByText("ai.query_0")).toBeInTheDocument();
        const selectedRows = Array.from(
          stream.querySelectorAll<HTMLTableRowElement>('tbody tr[aria-selected="true"]'),
        );
        expect(selectedRows).toHaveLength(1);
        expect(selectedRows[0].textContent).toContain("ai.query_0");
        expect(document.activeElement).toBe(selectedRows[0]);
      });
    } finally {
      globalThis.ResizeObserver = OriginalRO;
    }
  });

  it("DualChat accounts for flex gap in virtualized row height estimation", () => {
    const messages = makeMessages(30);
    render(
      <ChatTimeline
        messages={messages}
        liveStates={[]}
        showThinking={false}
        showTools={false}
        activeRuns={[]}
        compact={false}
        testId="dual-chat-scroll"
      />,
    );

    const scroller = screen.getByTestId("dual-chat-scroll");
    const spacers = scroller.querySelectorAll<HTMLDivElement>('div[aria-hidden="true"]');
    const bottomSpacer = spacers[spacers.length - 1];
    expect(bottomSpacer).toBeTruthy();
    const bottomHeight = parseFloat(bottomSpacer.style.height);
    // 30 items total, ~10 rendered (initialViewportHeight=600, overscan=6 -> 0..10 = 11 items).
    // Remaining 19 items * (140 + 20 gap) = 3040px (without gap it would be 19 * 140 = 2660px).
    expect(bottomHeight).toBeGreaterThan(2800);
  });
});
