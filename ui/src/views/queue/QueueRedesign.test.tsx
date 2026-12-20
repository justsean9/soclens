// @vitest-environment jsdom
import { createRef } from "react";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_BUILT_IN_PROVIDERS,
  DEFAULT_QUEUE_PRESETS,
  DEFAULT_VISIBLE_QUEUE_COLS,
  isAlertProducingProvider,
  resolveProviderDescriptor,
} from "../../lib/alertProviders";
import { buildQueueGroups } from "../../lib/queueGrouping";
import { buildShiftHandoffDigest, computeAlertSla, DEFAULT_QUEUE_SLA_CONFIG } from "../../lib/queueSla";
import type { AlertQueueItem, SigmaLibraryEntry } from "../../types";
import { AppSidebarQueueTree } from "./AppSidebarQueueTree";
import { QueueAttackMatrixModal } from "./QueueAttackMatrixModal";
import { QueueCardList } from "./QueueCardList";
import { QueueHeaderBar } from "./QueueHeaderBar";
import { QueueInspectorSheet, type CopilotBaseProps } from "./QueueInspectorSheet";
import { QueueTable } from "./QueueTable";
import { QueueTopbarPortal } from "./QueueTopbarPortal";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async () => []),
}));

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

const NOW_ISO = "2026-12-19T20:52:00.000Z";
const EVENT_11M_AGO = "2026-12-19T20:41:00.000Z";

function makeAlert(id: string, overrides: Partial<AlertQueueItem> = {}): AlertQueueItem {
  return {
    id,
    workspace_id: "ws_default",
    source: "splunk_es",
    external_id: `ES-${id}`,
    title: `Alert ${id}`,
    severity: "critical",
    status: "new",
    disposition: "undetermined",
    assignee: "",
    tenant_id: "acme-corp",
    entities: ["T1059.001"],
    summary: "Suspicious PowerShell execution",
    raw_json: {},
    occurred_at: EVENT_11M_AGO,
    updated_at: EVENT_11M_AGO,
    unread: true,
    ...overrides,
  };
}

const DUMMY_COPILOT_BASE: CopilotBaseProps = {
  alert: makeAlert("stub"),
  selectedAlert: makeAlert("stub"),
  provider: resolveProviderDescriptor("splunk_es", DEFAULT_BUILT_IN_PROVIDERS),
  minimized: false,
  expanded: false,
  pinned: false,
  floatingRect: { x: 100, y: 100, width: 420, height: 520 },
  dockedWidth: 420,
  onOpen: vi.fn(),
  onToggleMinimized: vi.fn(),
  onToggleExpanded: vi.fn(),
  onTogglePinned: vi.fn(),
  onChangeFloatingRect: vi.fn(),
  onChangeDockedWidth: vi.fn(),
  threads: [],
  activeThreadId: "default",
  messages: [],
  liveStates: [],
  personas: [],
  currentUserId: "analyst",
  killSwitchEngaged: false,
  defaultProvider: "ollama",
  defaultModel: "llama3",
  availableModels: [],
  providerStatus: {},
  onSendMessage: vi.fn(async () => {}),
  onTyping: vi.fn(),
};

describe("Plan 2 Task 5 — Queue Redesign", () => {
  it("removes all SLA presets, calculations, badges, and SLA digest sections", () => {
    expect(DEFAULT_QUEUE_PRESETS.some((p) => p.id === "sla_at_risk" || /SLA/i.test(p.label))).toBe(false);

    const oldCrit = makeAlert("old-1", { occurred_at: "2026-12-19T00:00:00.000Z", severity: "critical" });
    const sla = computeAlertSla(oldCrit, DEFAULT_QUEUE_SLA_CONFIG, Date.parse(NOW_ISO));
    expect(sla.label).toBe("");
    expect(sla.status).not.toBe("breached");
    expect(sla.status).not.toBe("at_risk");

    const digest = buildShiftHandoffDigest({
      alerts: [oldCrit],
      slaConfig: DEFAULT_QUEUE_SLA_CONFIG,
      analystId: "analyst",
      nowMs: Date.parse(NOW_ISO),
    });
    expect(digest).not.toMatch(/\bSLA\b/i);

    render(
      <AppSidebarQueueTree
        queues={[
          { id: "all_open", label: "All Open", count: 1 },
          { id: "sla_at_risk", label: "SLA At Risk", count: 1, tone: "warn" },
        ]}
        aiTriageBuckets={[]}
        activePresetId="all_open"
        onSelectPreset={vi.fn()}
        sources={[]}
        allSourcesEnabled
        onToggleSource={vi.fn()}
        onEnableAllSources={vi.fn()}
        savedViews={[]}
        onSaveCurrentView={vi.fn()}
        onDeleteSavedView={vi.fn()}
      />,
    );
    expect(screen.queryByTestId("queue-sidebar-bucket-sla_at_risk")).toBeNull();
    expect(screen.queryByText(/SLA At Risk/i)).toBeNull();
    cleanup();

    const { container } = render(
      <QueueTable
        items={[oldCrit]}
        totalItemCount={1}
        selectedAlert={null}
        checkedIds={new Set()}
        checkedAlerts={[]}
        providers={DEFAULT_BUILT_IN_PROVIDERS}
        visibleCols={DEFAULT_VISIBLE_QUEUE_COLS}
        density="comfortable"
        sortKey="time"
        sortDir="desc"
        syncing={false}
        timezone="UTC"
        onSelectAlert={vi.fn()}
        onToggleChecked={vi.fn()}
        onToggleAllVisible={vi.fn()}
        onClearChecked={vi.fn()}
        onSort={vi.fn()}
        onCorrelateSelected={vi.fn()}
        onOpenBulkCloseout={vi.fn()}
        onBulkAssignToSelf={async () => {}}
        onRefreshQueue={vi.fn()}
        onOpenView={vi.fn()}
      />,
    );
    expect(container.textContent).not.toMatch(/\bSLA\b/i);
  });

  it("renders AGE / TIME column with both relative age and actual event date + time synced to SOC Clock timezone", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(NOW_ISO));

    const item = makeAlert("age-1", { occurred_at: EVENT_11M_AGO });
    const { unmount } = render(
      <QueueTable
        items={[item]}
        totalItemCount={1}
        selectedAlert={null}
        checkedIds={new Set()}
        checkedAlerts={[]}
        providers={DEFAULT_BUILT_IN_PROVIDERS}
        visibleCols={DEFAULT_VISIBLE_QUEUE_COLS}
        density="comfortable"
        sortKey="time"
        sortDir="desc"
        syncing={false}
        timezone="UTC"
        onSelectAlert={vi.fn()}
        onToggleChecked={vi.fn()}
        onToggleAllVisible={vi.fn()}
        onClearChecked={vi.fn()}
        onSort={vi.fn()}
        onCorrelateSelected={vi.fn()}
        onOpenBulkCloseout={vi.fn()}
        onBulkAssignToSelf={async () => {}}
        onRefreshQueue={vi.fn()}
        onOpenView={vi.fn()}
      />,
    );

    expect(screen.getByText("AGE / TIME")).toBeInTheDocument();
    expect(screen.getByText("11m ago")).toBeInTheDocument();
    expect(screen.getByText("Dec 19, 20:41 UTC")).toBeInTheDocument();
    unmount();

    render(
      <QueueCardList
        items={[item]}
        selectedAlert={null}
        checkedIds={new Set()}
        providers={DEFAULT_BUILT_IN_PROVIDERS}
        timezone="America/New_York"
        onSelectAlert={vi.fn()}
        onToggleChecked={vi.fn()}
        onOpenCloseout={vi.fn()}
      />,
    );
    expect(screen.getByText("11m ago")).toBeInTheDocument();
    expect(screen.getByText(/Dec 19, 15:41 EST/)).toBeInTheDocument();
  });

  it("renders 2-level Tenant-First -> IOC-First Auto-Clusters cleanly inside QueueTable", () => {
    const sha = "44d88612fea8a8f36de82e1278abb02f8b0c0a5c8a1f3f1d8c7b6a5e4d3c2b1a";
    const items = [
      makeAlert("c1", {
        tenant_id: "acme-corp",
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: sha }, facts: [], observables: [] },
      }),
      makeAlert("c2", {
        tenant_id: "acme-corp",
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: sha }, facts: [], observables: [] },
      }),
    ];
    const groups = buildQueueGroups(items, "clusters", { siteByAlertId: new Map() });

    render(
      <QueueTable
        items={items}
        groups={groups}
        totalItemCount={2}
        selectedAlert={null}
        checkedIds={new Set()}
        checkedAlerts={[]}
        providers={DEFAULT_BUILT_IN_PROVIDERS}
        visibleCols={DEFAULT_VISIBLE_QUEUE_COLS}
        density="comfortable"
        sortKey="time"
        sortDir="desc"
        syncing={false}
        onSelectAlert={vi.fn()}
        onToggleChecked={vi.fn()}
        onToggleAllVisible={vi.fn()}
        onClearChecked={vi.fn()}
        onSort={vi.fn()}
        onCorrelateSelected={vi.fn()}
        onOpenBulkCloseout={vi.fn()}
        onBulkAssignToSelf={async () => {}}
        onRefreshQueue={vi.fn()}
        onOpenView={vi.fn()}
      />,
    );

    expect(screen.getByTestId("queue-table-group-acme-corp")).toBeInTheDocument();
    const subKey = groups[0].subgroups?.[0]?.key;
    expect(subKey).toBeTruthy();
    expect(screen.getByTestId(`queue-table-subgroup-${subKey}`)).toHaveTextContent("Shared SHA256");
    const nestedRow = screen.getByTestId("queue-row-c1");
    expect(nestedRow).toHaveAttribute("data-alert-depth", "2");
    expect(nestedRow.firstElementChild?.className).toContain("pl-11");
  });

  it("nests alert rows and cards under dropdowns and hides children when collapsed", async () => {
    const user = userEvent.setup();
    const sha = "44d88612fea8a8f36de82e1278abb02f8b0c0a5c8a1f3f1d8c7b6a5e4d3c2b1a";
    const items = [
      makeAlert("n1", {
        tenant_id: "acme-corp",
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: sha }, facts: [], observables: [] },
      }),
      makeAlert("n2", {
        tenant_id: "acme-corp",
        evidence: { ui_card_type: "endpoint_process", endpoint: { sha256: sha }, facts: [], observables: [] },
      }),
    ];
    const groups = buildQueueGroups(items, "clusters", { siteByAlertId: new Map() });
    const subKey = groups[0].subgroups?.[0]?.key!;

    const { unmount } = render(
      <QueueTable
        items={items}
        groups={groups}
        totalItemCount={2}
        selectedAlert={null}
        checkedIds={new Set()}
        checkedAlerts={[]}
        providers={DEFAULT_BUILT_IN_PROVIDERS}
        visibleCols={DEFAULT_VISIBLE_QUEUE_COLS}
        density="comfortable"
        sortKey="time"
        sortDir="desc"
        syncing={false}
        onSelectAlert={vi.fn()}
        onToggleChecked={vi.fn()}
        onToggleAllVisible={vi.fn()}
        onClearChecked={vi.fn()}
        onSort={vi.fn()}
        onCorrelateSelected={vi.fn()}
        onOpenBulkCloseout={vi.fn()}
        onBulkAssignToSelf={async () => {}}
        onRefreshQueue={vi.fn()}
        onOpenView={vi.fn()}
      />,
    );
    expect(screen.getByTestId("queue-row-n1")).toHaveAttribute("data-alert-depth", "2");
    await user.click(within(screen.getByTestId(`queue-table-subgroup-${subKey}`)).getByRole("button", { expanded: true }));
    expect(screen.queryByTestId("queue-row-n1")).toBeNull();
    unmount();

    const cardGroups = groups.map((g) => ({
      key: g.key,
      label: g.label,
      items: g.alerts,
      singleTenant: g.singleTenant.ok,
      fpReadyIds: g.fpReviewAlertIds,
      isTenantContainer: g.isTenantContainer,
      subgroups: g.subgroups?.map((s) => ({
        key: s.key,
        label: s.label,
        reasonBadge: s.cluster?.reason,
        items: s.alerts,
        singleTenant: s.singleTenant.ok,
        fpReadyIds: s.fpReviewAlertIds,
      })),
    }));
    render(
      <QueueCardList
        items={items}
        groups={cardGroups}
        selectedAlert={null}
        checkedIds={new Set()}
        providers={DEFAULT_BUILT_IN_PROVIDERS}
        onSelectAlert={vi.fn()}
        onToggleChecked={vi.fn()}
        onOpenCloseout={vi.fn()}
      />,
    );
    const nestedCard = screen.getByTestId("queue-card-n1");
    expect(nestedCard).toHaveAttribute("data-alert-depth", "2");
    expect(nestedCard.className).toContain("ml-8");
    await user.click(within(screen.getByTestId(`queue-card-subgroup-${subKey}`)).getByRole("button", { expanded: true }));
    expect(screen.queryByTestId("queue-card-n1")).toBeNull();
  });

  it("renders QueueAttackMatrixModal as hovering Elevation 2 overlay above scrim, switches modes, inspects alert, and deep-links to Knowledge -> Sigma Studio", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const onInspectAlert = vi.fn();
    const onOpenSigmaStudio = vi.fn();
    const alert = makeAlert("1042", {
      external_id: "ES-1042",
      title: "PowerShell Beacon",
      evidence: {
        ui_card_type: "siem_notable",
        network: { mitre_techniques: ["T1059.001"] },
        facts: [],
        observables: [],
      },
    });
    const sigmaLibrary: SigmaLibraryEntry[] = [
      {
        id: "sig-1",
        title: "LSASS Dump Detection",
        level: "high",
        logsource: "windows/process_access",
        mitre_tags: ["attack.t1003.001"],
        source_path: "rules/lsass.yml",
        yaml: "title: LSASS Dump Detection",
      },
    ];

    render(
      <QueueAttackMatrixModal
        open
        onClose={onClose}
        queueItems={[alert]}
        sigmaLibrary={sigmaLibrary}
        onInspectAlert={onInspectAlert}
        onOpenSigmaStudio={onOpenSigmaStudio}
      />,
    );

    const scrim = screen.getByTestId("attack-matrix-scrim");
    const modal = screen.getByTestId("queue-attack-matrix-modal");
    expect(Number(modal.style.zIndex)).toBe(30);
    expect(Number(scrim.style.zIndex)).toBe(20);
    expect(Number(modal.style.zIndex)).toBeGreaterThan(Number(scrim.style.zIndex));
    expect(modal).toHaveAttribute("data-elevation", "2");
    expect(modal.className).not.toContain("inset-4");
    expect(within(modal).getByRole("button", { name: "Active Only" })).toHaveAttribute("aria-pressed", "true");
    // Defaults to active tactics only when hits exist, expanding to full matrix when toggled off
    expect(within(modal).queryByTestId("attack-matrix-cell-T1595")).toBeNull();
    await user.click(within(modal).getByRole("button", { name: "Active Only" }));
    expect(within(modal).getByTestId("attack-matrix-cell-T1595")).toBeInTheDocument();
    await user.click(within(modal).getByRole("button", { name: "Active Only" }));

    // Clicking card or technique cell must NOT close modal
    await user.click(modal);
    expect(onClose).not.toHaveBeenCalled();

    // Switch modes: Combined / Queue Alerts / Sigma Rules and verify cell badge updates
    await user.click(within(modal).getByRole("button", { name: "Queue Alerts" }));
    expect(within(modal).getByRole("button", { name: "Queue Alerts" })).toHaveAttribute("aria-pressed", "true");
    expect(within(modal).getByTestId("attack-matrix-cell-T1059.001")).toHaveTextContent("1A");
    expect(within(modal).getByTestId("attack-matrix-cell-T1003.001")).not.toHaveTextContent("1S");

    await user.click(within(modal).getByRole("button", { name: "Sigma Rules" }));
    expect(within(modal).getByRole("button", { name: "Sigma Rules" })).toHaveAttribute("aria-pressed", "true");
    expect(within(modal).getByTestId("attack-matrix-cell-T1003.001")).toHaveTextContent("1S");
    expect(within(modal).getByTestId("attack-matrix-cell-T1059.001")).not.toHaveTextContent("1A");

    await user.click(within(modal).getByRole("button", { name: "Combined" }));
    expect(within(modal).getByRole("button", { name: "Combined" })).toHaveAttribute("aria-pressed", "true");
    expect(within(modal).getByTestId("attack-matrix-cell-T1059.001")).toHaveTextContent("1A");
    expect(within(modal).getByTestId("attack-matrix-cell-T1003.001")).toHaveTextContent("1S");

    // Select T1059.001 cell -> Inspect ES-1042 -> opens alert inspector
    await user.click(within(modal).getByTestId("attack-matrix-cell-T1059.001"));
    const inspectBtn = within(modal).getByRole("button", { name: /Inspect ES-1042/i });
    await user.click(inspectBtn);
    expect(onInspectAlert).toHaveBeenCalledWith(alert);

    // Deep-link to Knowledge -> Sigma Studio
    await user.click(within(modal).getByRole("button", { name: /Knowledge.*Sigma Studio/i }));
    expect(onOpenSigmaStudio).toHaveBeenCalledWith("T1059.001");

    // Clicking scrim closes modal
    await user.click(scrim);
    expect(onClose).toHaveBeenCalledTimes(1);

    // Escape closes modal
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it("titles view Queue, excludes Recorded Future from operational Queue sources, and renders detached floating QueueInspectorSheet in Table mode with Split parity", async () => {
    const rfProvider = DEFAULT_BUILT_IN_PROVIDERS.find((p) => p.id === "recorded_future")!;
    expect(isAlertProducingProvider(rfProvider)).toBe(false);
    expect(rfProvider.supports_polling).toBe(false);

    const { unmount: unmountTop } = render(
      <QueueTopbarPortal
        topbarSlot={null}
        visibleCount={1}
        totalCount={1}
        triagingCount={0}
        viewMode="table"
        syncing={false}
        onOpenAttackMatrix={vi.fn()}
        onChangeViewMode={vi.fn()}
        onRefreshQueue={vi.fn()}
      />,
    );
    expect(within(screen.getByTestId("queue-topbar-controls")).getByText("Queue")).toBeInTheDocument();
    expect(screen.queryByText(/Queue & Closeout/i)).toBeNull();
    unmountTop();

    const { unmount: unmountHead } = render(
      <QueueHeaderBar
        visibleCount={1}
        totalCount={1}
        presets={[]}
        activePresetId="all_open"
        sources={[
          { id: "splunk_es", label: "Splunk ES", shortBadge: "SPLUNK", count: 1, enabled: true },
          { id: "recorded_future", label: "Recorded Future", shortBadge: "RF", count: 3, enabled: true },
        ]}
        allSourcesEnabled
        timeframe="any"
        customFrom=""
        customTo=""
        search=""
        tenantFilter="__all__"
        tenants={[]}
        severity="ALL"
        lifecycle="ALL"
        verdictFilter="__all__"
        syncing={false}
        visibleCols={DEFAULT_VISIBLE_QUEUE_COLS}
        density="comfortable"
        autoAdvance
        searchInputRef={createRef<HTMLInputElement | null>()}
        onSelectPreset={vi.fn()}
        onSaveCurrentPreset={vi.fn()}
        onDeleteCustomPreset={vi.fn()}
        onToggleSource={vi.fn()}
        onEnableAllSources={vi.fn()}
        onTimeframeChange={vi.fn()}
        onCustomFromChange={vi.fn()}
        onCustomToChange={vi.fn()}
        onSearchChange={vi.fn()}
        onTenantFilterChange={vi.fn()}
        onSeverityChange={vi.fn()}
        onLifecycleChange={vi.fn()}
        onVerdictFilterChange={vi.fn()}
        onToggleColumn={vi.fn()}
        onResetColumns={vi.fn()}
        onDensityChange={vi.fn()}
        onToggleAutoAdvance={vi.fn()}
        onRefreshQueue={vi.fn()}
        onResetFilters={vi.fn()}
      />,
    );
    expect(screen.queryByTitle(/Recorded Future/i)).toBeNull();
    expect(within(screen.getByTestId("queue-header-bar")).getByText("Queue")).toBeInTheDocument();
    unmountHead();

    const { unmount: unmountTree } = render(
      <AppSidebarQueueTree
        queues={[]}
        aiTriageBuckets={[]}
        activePresetId="all_open"
        onSelectPreset={vi.fn()}
        sources={[
          { id: "splunk_es", label: "Splunk ES", shortBadge: "SPLUNK", count: 2, enabled: true },
          { id: "recorded_future", label: "Recorded Future", shortBadge: "RF", count: 5, enabled: true },
        ]}
        allSourcesEnabled
        onToggleSource={vi.fn()}
        onEnableAllSources={vi.fn()}
        savedViews={[]}
        onSaveCurrentView={vi.fn()}
        onDeleteSavedView={vi.fn()}
      />,
    );
    expect(screen.getByTestId("queue-sidebar-source-splunk_es")).toBeInTheDocument();
    expect(screen.queryByTestId("queue-sidebar-source-recorded_future")).toBeNull();
    unmountTree();

    const alert = makeAlert("insp-1");
    const prov = resolveProviderDescriptor("splunk_es", DEFAULT_BUILT_IN_PROVIDERS);
    const baseInspectorProps = {
      alert,
      provider: prov,
      timezone: "UTC",
      similarAlerts: [],
      dockTab: "details" as const,
      expanded: false,
      triaging: false,
      submittingCloseout: false,
      closeoutNote: "",
      selectedActionId: "",
      selectedDisposition: "undetermined",
      selectedStatus: "new",
      teachKnowledge: false,
      safetyConfirmed: false,
      noteTextareaRef: createRef<HTMLTextAreaElement | null>(),
      embeddedCopilotProps: { ...DUMMY_COPILOT_BASE, alert, selectedAlert: alert, provider: prov },
      onDockTabChange: vi.fn(),
      onToggleExpanded: vi.fn(),
      onCloseDrawer: vi.fn(),
      onCloseoutNoteChange: vi.fn(),
      onSelectActionId: vi.fn(),
      onSelectDisposition: vi.fn(),
      onSelectStatus: vi.fn(),
      onToggleTeachKnowledge: vi.fn(),
      onSafetyConfirmedChange: vi.fn(),
      onRunAiTriage: vi.fn(async () => {}),
      onRefineNote: vi.fn(async () => {}),
      onApproveAndClose: vi.fn(async () => {}),
      onAssignToSelf: vi.fn(async () => {}),
      onPivotToHunt: vi.fn(async () => {}),
      onTeachFromAlert: vi.fn(async () => {}),
      onOpenView: vi.fn(),
      onSelectSimilarAlert: vi.fn(),
      onAskCopilot: vi.fn(),
    };

    const { container: drawerContainer, unmount: unmountDrawer } = render(
      <QueueInspectorSheet {...baseInspectorProps} isDrawer />,
    );
    const drawerShell = drawerContainer.firstElementChild as HTMLElement;
    expect(drawerShell).toHaveAttribute("data-drawer", "true");
    expect(drawerShell).toHaveAttribute("data-detached", "true");
    expect(drawerShell).toHaveAttribute("data-elevation", "2");
    expect(drawerShell.className).toContain("rounded-xl");
    expect(screen.getByTestId("inspector-tab-chat")).toBeInTheDocument();
    // Flush async drift lookup effect to keep test output warning-free
    await vi.waitFor(() => {
      expect(screen.getByTestId("inspector-key-highlights")).toBeInTheDocument();
    });
    unmountDrawer();

    const { container: splitContainer } = render(
      <QueueInspectorSheet {...baseInspectorProps} isDrawer={false} />,
    );
    const splitShell = splitContainer.firstElementChild as HTMLElement;
    expect(splitShell).not.toHaveAttribute("data-detached");
    expect(screen.getByTestId("inspector-tab-details")).toBeInTheDocument();
    expect(screen.getByTestId("inspector-tab-evidence")).toBeInTheDocument();
    expect(screen.getByTestId("inspector-tab-graph")).toBeInTheDocument();
    expect(screen.getByTestId("inspector-tab-chat")).toBeInTheDocument();
    expect(screen.getByTestId("inspector-tab-raw")).toBeInTheDocument();
  });
});
