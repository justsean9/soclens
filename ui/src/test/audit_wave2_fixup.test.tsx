import { render, screen, waitFor, fireEvent } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderHook } from "@testing-library/react";
import { useQueueKeyboardShortcuts } from "../hooks/useQueueKeyboardShortcuts";
import { useQueueActions } from "../hooks/useQueueActions";
import { QueueCloseoutModals } from "../views/queue/QueueCloseoutModals";
import { QueueTable } from "../views/queue/QueueTable";
import {
  DEFAULT_BUILT_IN_PROVIDERS,
  DEFAULT_QUEUE_COLUMN_ORDER,
  DEFAULT_VISIBLE_QUEUE_COLS,
} from "../lib/alertProviders";
import { DEFAULT_QUEUE_SLA_CONFIG } from "../lib/queueSla";
import type { AlertQueueItem, ConnectorSettings } from "../types";
import { soclensApi } from "../ipc/client";

function makeAlert(id: string, title = `Alert ${id}`): AlertQueueItem {
  return {
    id,
    workspace_id: "ws_default",
    external_id: `EXT-${id}`,
    source: "splunk_es",
    source_label: "Splunk ES",
    title,
    severity: "high",
    status: "new",
    disposition: "undetermined",
    assignee: "",
    tenant_id: "default",
    summary: "Suspicious activity",
    entities: [],
    raw_json: {},
    occurred_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    unread: true,
    notes: [],
    ai_triage: {
      status: "ready",
      verdict: "false_positive",
      confidence: 92,
      recommended_status: "closed",
      recommended_disposition: "false_positive",
      draft_closeout_note: "Benign activity verified.",
      executive_summary: "Benign activity.",
      recommended_actions: [],
      reasoning_steps: [],
      matched_memory_ids: [],
      similar_alert_ids: [],
    },
  };
}

describe("Wave 2 audit fixups", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("QueueCloseoutModals summarizes closed vs failed counts accurately when bulk closeout has errors", async () => {
    const user = userEvent.setup();
    const onShowToast = vi.fn();
    const onClearChecked = vi.fn();
    const alerts = [makeAlert("a1"), makeAlert("a2"), makeAlert("a3")];
    const onBulkCloseout = vi.fn().mockResolvedValue([
      { alert: { ...alerts[0], status: "closed" }, upstream_synced: true, upstream_message: "ok", learning_created: false },
      { alert: { ...alerts[1], status: "error" }, upstream_synced: false, upstream_message: "timeout", learning_created: false },
      { alert: { ...alerts[2], status: "not_found" }, upstream_synced: false, upstream_message: "missing", learning_created: false },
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
        onClearChecked={onClearChecked}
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
      expect(onShowToast).toHaveBeenCalledWith("Closed 1 alert(s); 2 failed.", true);
    });
  });

  it("useQueueActions.bulkCloseoutAlerts excludes error and not_found rows from closed count", async () => {
    const onStatus = vi.fn();
    vi.spyOn(soclensApi, "listAlertProviders").mockResolvedValue(DEFAULT_BUILT_IN_PROVIDERS);
    vi.spyOn(soclensApi, "bulkCloseoutAlerts").mockResolvedValue([
      { alert: { ...makeAlert("a1"), status: "closed" }, upstream_synced: true, upstream_message: "ok", learning_created: false },
      { alert: { ...makeAlert("a2"), status: "error" }, upstream_synced: false, upstream_message: "err", learning_created: false },
    ]);

    const { result } = renderHook(() => useQueueActions({ onStatus }));
    await result.current.bulkCloseoutAlerts({ alertIds: ["a1", "a2"] });

    expect(onStatus).toHaveBeenCalledWith("Closed 1 alert(s); 1 failed.");
  });

  it("useQueueKeyboardShortcuts ignores j/k navigation when closeoutDialogOpen is true", () => {
    const alerts = [makeAlert("a1"), makeAlert("a2")];
    const onSelectAlert = vi.fn();

    renderHook(() =>
      useQueueKeyboardShortcuts({
        filtered: alerts,
        selectedAlert: alerts[0],
        selectedProvider: DEFAULT_BUILT_IN_PROVIDERS[0],
        selectedMatchingCustomButtons: [],
        closeModalOpen: false,
        setCloseModalOpen: vi.fn(),
        closeoutDialogOpen: true,
        setCloseoutDialogOpen: vi.fn(),
        closeoutDialogMode: "closeout",
        setCloseoutDialogMode: vi.fn(),
        closeoutNote: "",
        setCloseoutNote: vi.fn(),
        effectiveCopilotOpen: false,
        effectiveCopilotMode: "docked",
        inspectorExpanded: false,
        setInspectorExpanded: vi.fn(),
        setDockTab: vi.fn(),
        setSelectedActionId: vi.fn(),
        setSelectedDisposition: vi.fn(),
        setSelectedStatus: vi.fn(),
        searchInputRef: { current: null },
        noteTextareaRef: { current: null },
        handleApproveAndClose: vi.fn().mockResolvedValue(true),
        handleAddNoteOnly: vi.fn().mockResolvedValue(true),
        handleSwitchCopilotMode: vi.fn(),
        handleToggleCopilot: vi.fn(),
        handleRunTriage: vi.fn().mockResolvedValue(undefined),
        toggleChecked: vi.fn(),
        onCloseDrawer: vi.fn(),
        onSelectAlert,
        handleAssignAlertToSelf: vi.fn().mockResolvedValue(undefined),
        markCopilotToggled: vi.fn(),
        updatePrefs: vi.fn(),
      }),
    );

    fireEvent.keyDown(window, { key: "j" });
    fireEvent.keyDown(window, { key: "k" });
    expect(onSelectAlert).not.toHaveBeenCalled();
  });

  it("QueueCloseoutModals hides useAiDrafts option when onBulkCloseout is omitted", () => {
    const alerts = [makeAlert("a1"), makeAlert("a2")];

    render(
      <QueueCloseoutModals
        closeModalOpen
        onCloseModalOpenChange={vi.fn()}
        closeTargets={alerts}
        providers={DEFAULT_BUILT_IN_PROVIDERS}
        messages={[]}
        settings={{} as ConnectorSettings}
        onQueueMutated={vi.fn()}
        onCloseout={vi.fn()}
        onClearChecked={vi.fn()}
        onShowToast={vi.fn()}
        shiftHandoffOpen={false}
        onShiftHandoffOpenChange={vi.fn()}
        items={alerts}
        slaConfig={DEFAULT_QUEUE_SLA_CONFIG}
        currentAnalystId="analyst1"
        onSaveSlaConfig={vi.fn()}
      />,
    );

    expect(screen.queryByText(/Approve each alert's pre-drafted AI verdict/i)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Close Selected \(2\)/i })).toBeInTheDocument();
  });

  it("QueueTable attaches measureElement ref to rendered TableRow elements", () => {
    const observedRows: Element[] = [];
    const OriginalRO = globalThis.ResizeObserver;
    globalThis.ResizeObserver = class MockResizeObserver {
      observe(target: Element) {
        observedRows.push(target);
      }
      unobserve() {}
      disconnect() {}
    } as unknown as typeof ResizeObserver;

    try {
      const alerts = [makeAlert("a1"), makeAlert("a2")];
      render(
        <QueueTable
          items={alerts}
          totalItemCount={2}
          selectedAlert={null}
          checkedIds={new Set()}
          checkedAlerts={[]}
          providers={DEFAULT_BUILT_IN_PROVIDERS}
          visibleCols={DEFAULT_VISIBLE_QUEUE_COLS}
          columnOrder={DEFAULT_QUEUE_COLUMN_ORDER}
          density="comfortable"
          sortKey="time"
          sortDir="desc"
          syncing={false}
          triagingAlertIds={new Set()}
          onSelectAlert={vi.fn()}
          onToggleChecked={vi.fn()}
          onToggleAllVisible={vi.fn()}
          onClearChecked={vi.fn()}
          onSort={vi.fn()}
          onReorderColumn={vi.fn()}
          onCorrelateSelected={vi.fn()}
          onOpenBulkCloseout={vi.fn()}
          onBulkAssignToSelf={vi.fn()}
          onRefreshQueue={vi.fn()}
          onOpenView={vi.fn()}
        />,
      );

      const row1 = screen.getByTestId("queue-row-a1");
      const row2 = screen.getByTestId("queue-row-a2");
      expect(observedRows).toContain(row1);
      expect(observedRows).toContain(row2);
    } finally {
      globalThis.ResizeObserver = OriginalRO;
    }
  });
});
