import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2 } from "lucide-react";
import { createPortal } from "react-dom";
import { ChatContextMenu } from "../components/chat/ChatContextMenu";
import { setQueryToken } from "../lib/queueQueryParser";
import { useQueueFilteringAndSort } from "../hooks/useQueueFilteringAndSort";
import { useQueueKeyboardShortcuts } from "../hooks/useQueueKeyboardShortcuts";
import { useQueueTriageActions } from "../hooks/useQueueTriageActions";
import { useQueueViewDerived } from "../hooks/useQueueViewDerived";
import { useQueueViewState } from "../hooks/useQueueViewState";
import { useSafeTimeout } from "../hooks/useSafeTimeout";
import { formatIpcError } from "../ipc/client";
import {
  computeDefaultQueueUiPrefs, DEFAULT_BUILT_IN_PROVIDERS, DEFAULT_QUEUE_COLUMN_ORDER,
  isOperationalQueueSourceId, normalizeQueueColumnOrder, resolveProviderDescriptor,
} from "../lib/alertProviders";
import { buildQueueGroups, DEFAULT_GROUP_BY_TENANT, isSingleTenantSelection, type QueueAlertGroup } from "../lib/queueGrouping";
import { getHydratedAlertTitle } from "../lib/queueHydrate";
import { DEFAULT_QUEUE_SLA_CONFIG } from "../lib/queueSla";
import { cn } from "../lib/utils";
import type {
  AlertQueueItem, ChatSendOptions, CustomCloseButton, DiscoveredTenant, ProviderDescriptor,
  QueueCloseoutViewProps, QueueColKey, QueuePreset, QueueUiPrefs, QueueViewMode,
} from "../types";
import { Button } from "../components/ui/button";
import { buildQueueRowContextMenuSections } from "./queue/queueContextMenus";
import { AppSidebarQueueTree } from "./queue/AppSidebarQueueTree";
import { QueueAttackMatrixModal } from "./queue/QueueAttackMatrixModal";
import { QueueCardList, type QueueCardGroup } from "./queue/QueueCardList";
import { QueueCloseoutModals } from "./queue/QueueCloseoutModals";
import { QueueCommandBar } from "./queue/QueueCommandBar";
import { DEFAULT_VISIBLE_COLS } from "./queue/QueueHeaderBar";
import { QueueInspectorSheet, type InspectorTab } from "./queue/QueueInspectorSheet";
import { buildQueueCopilotProps } from "./queue/queueCopilotProps";
import { QueueTable } from "./queue/QueueTable";
import { QueueClusterBanner, QueueTopbarPortal } from "./queue/QueueTopbarPortal";
import { QueueVolumeSparkline } from "./queue/QueueVolumeSparkline";

export function QueueCloseoutView(
  props: QueueCloseoutViewProps & {
    uiZoom?: number;
    discoveredTenants?: DiscoveredTenant[];
    timezone?: string;
    onRefreshEsWorkflow?: (instanceId?: string) => Promise<ProviderDescriptor[]>;
    refreshingEsWorkflow?: boolean;
    onOpenSigmaStudio?: (techniqueId?: string) => void;
    onSendAlertMessage?: (alertId: string, threadId: string, prompt: string, opts?: ChatSendOptions) => void | Promise<void>;
  },
) {
  const {
    items, selectedAlert, threads, activeThreadId, messages, liveStates,
    showThinking, showTools, showMatchedFindings, killSwitchEngaged, settings,
    personas, chatSkills, activeRuns, availableTools, enabledIntegrations, configuredSecrets, toolConfigRevision, inlineError = null,
    currentAnalystId = "", providers: propProviders, queueUiPrefs: propPrefs, uiZoom,
    discoveredTenants, timezone, onRefreshEsWorkflow, refreshingEsWorkflow = false, onOpenSigmaStudio,
    onSendAlertMessage, onUpdateQueueUiPrefs, triagingAlertIds: propTriagingAlertIds, onRunAiTriage, onRefineCloseoutNote,
    onExecuteProviderAction, onBulkCloseout, onFindSimilarAlerts, onFetchAlertNotes,
    onAddAlertNote, onSelectAlert, onCloseDrawer, onSelectThread, onCreateThread,
    onDeleteThread, onSendMessage, onStopRun, onTyping, onToggleVisibility,
    onCloseout, onAssignToSelf, onPivotToHunt, onTeachFromAlert, onSynced, onStatus,
    onOpenInTileWorkspace, onOpenView, onEscalateToSwarm, onPivotToOsint,
    savedCommands, onRecordSavedCommandUse, onOpenSavedCommandsModal,
  } = props;

  const providers = useMemo(() => (propProviders?.length ? propProviders : DEFAULT_BUILT_IN_PROVIDERS), [propProviders]);
  const [localPrefs, setLocalPrefs] = useState<QueueUiPrefs>(() => computeDefaultQueueUiPrefs());
  const prefs = propPrefs ?? localPrefs;
  const updatePrefs = useCallback((patch: Partial<QueueUiPrefs>) => {
    if (onUpdateQueueUiPrefs) onUpdateQueueUiPrefs(patch); else setLocalPrefs((prev) => ({ ...prev, ...patch }));
  }, [onUpdateQueueUiPrefs]);

  const visibleCols = useMemo<Record<QueueColKey, boolean>>(() => ({ ...DEFAULT_VISIBLE_COLS, ...(prefs.visibleCols ?? {}) }) as Record<QueueColKey, boolean>, [prefs.visibleCols]);
  const columnOrder = useMemo<QueueColKey[]>(() => normalizeQueueColumnOrder(prefs.columnOrder), [prefs.columnOrder]);
  const customCloseButtons = useMemo<CustomCloseButton[]>(() => (Array.isArray(prefs.customCloseButtons) ? prefs.customCloseButtons : []), [prefs.customCloseButtons]);

  const {
    activePresetId, setActivePresetId, disabledSources, setDisabledSources,
    timeframe, setTimeframe, customFrom, setCustomFrom, customTo, setCustomTo,
    search, setSearch, tenantFilter, setTenantFilter, severity, setSeverity,
    lifecycle, setLifecycle, verdictFilter, setVerdictFilter, sortKey, setSortKey,
    sortDir, setSortDir, viewMode, setViewMode, groupBy, setGroupBy,
    collapsedGroups, toggleGroupCollapsed, expandAllGroups, collapseAllGroups,
    showSparkline, setShowSparkline, selectedHourStartMs, setSelectedHourStartMs,
    clusterBannerDismissed, setClusterBannerDismissed, checkedIds, setCheckedIds,
    dockTab, setDockTab, inspectorExpanded, setInspectorExpanded,
    containerWidth, draggingSplit, sidebarSlot, topbarSlot, workbenchRef, startSplitResize,
  } = useQueueViewState();
  const [closeModalOpen, setCloseModalOpen] = useState(false);
  const [modalTargetsOverride, setModalTargetsOverride] = useState<AlertQueueItem[] | null>(null);
  const [toastMsg, setToastMsg] = useState<{ text: string; isError?: boolean } | null>(null);
  const [shiftHandoffOpen, setShiftHandoffOpen] = useState(false);
  const [attackMatrixOpen, setAttackMatrixOpen] = useState(false);
  const [groupByTenant, setGroupByTenant] = useState<boolean>(DEFAULT_GROUP_BY_TENANT);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const noteTextareaRef = useRef<HTMLTextAreaElement | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => { mountedRef.current = true; return () => { mountedRef.current = false; }; }, []);

  const selectedProvider = useMemo(() => (selectedAlert ? resolveProviderDescriptor(selectedAlert.source, providers) : null), [selectedAlert, providers]);
  const selectedMatchingCustomButtons = useMemo(() => (selectedProvider ? customCloseButtons.filter((b) => b.providerId === selectedProvider.id || b.providerId === "*") : []), [customCloseButtons, selectedProvider]);
  const resolveProv = useCallback((src: string) => resolveProviderDescriptor(src, providers), [providers]);
  const deferredSearch = useDeferredValue(search);

  const {
    dynamicSources, allPresets, filtered, siteByAlertId, sitePrefixByAlertId,
    clusters, clusterByAlertId, groups,
  } = useQueueFilteringAndSort({
    items, providers, prefs, currentAnalystId, activePresetId, disabledSources,
    timeframe, customFrom, customTo, search: deferredSearch, tenantFilter, severity, lifecycle,
    verdictFilter, sortKey, sortDir, resolveProv, groupBy, enabledIntegrations,
    settings: settings as unknown as Record<string, unknown>, discoveredTenants,
  });

  const displayAlerts = useMemo(() => {
    if (selectedHourStartMs === null) return filtered;
    return filtered.filter((a) => { const ts = Date.parse(a.occurred_at); return Number.isFinite(ts) && ts >= selectedHourStartMs && ts < selectedHourStartMs + 3_600_000; });
  }, [filtered, selectedHourStartMs]);

  const scheduleTimeout = useSafeTimeout();
  const showToast = useCallback((text: string, isError = false) => {
    const entry = { text, isError }; setToastMsg(entry);
    scheduleTimeout(() => setToastMsg((curr) => (curr === entry ? null : curr)), 4500);
  }, [scheduleTimeout]);

  const triage = useQueueTriageActions({
    items, filtered: displayAlerts, selectedAlert, selectedProvider, prefs, propTriagingAlertIds, mountedRef,
    resolveProv, onSelectAlert, onAssignToSelf, onRunAiTriage, onRefineCloseoutNote,
    onExecuteProviderAction, onFindSimilarAlerts, onFetchAlertNotes, onAddAlertNote, onSynced, onStatus, showToast,
  });

  const handleChangeViewMode = useCallback((nextMode: QueueViewMode) => {
    setViewMode(nextMode);
    if (nextMode === "split" && !selectedAlert && displayAlerts.length > 0) onSelectAlert(displayAlerts[0]);
  }, [selectedAlert, displayAlerts, onSelectAlert, setViewMode]);

  const handleToggleViewMode = useCallback(() => handleChangeViewMode(viewMode === "table" ? "split" : "table"), [viewMode, handleChangeViewMode]);

  const handleApplyCopilotToCloseout = useCallback((content: string, mode: "replace" | "append") => {
    const clean = content.replace(/\*\*/g, "").replace(/`/g, "").trim();
    triage.setCloseoutNote((prev) => (mode === "append" && prev.trim() ? `${prev.trim()}\n\n${clean}` : clean));
    triage.setNoteDirty(true);
    showToast(mode === "append" ? "Appended AI response to Closeout Note." : "Applied AI response as Closeout Note.");
  }, [showToast, triage]);

  const handleDockTabChange = useCallback((nextTab: InspectorTab) => {
    setDockTab(nextTab);
  }, [setDockTab]);

  const handleToggleCopilot = useCallback(() => {
    if (dockTab === "chat") {
      setDockTab("details");
      return;
    }
    if (!selectedAlert && displayAlerts[0]) onSelectAlert(displayAlerts[0]);
    setDockTab("chat");
  }, [dockTab, selectedAlert, displayAlerts, onSelectAlert, setDockTab]);

  const handleEscalateOpenCopilot = useCallback(() => {
    setDockTab("chat");
    scheduleTimeout(() => { document.querySelector('[data-testid="queue-copilot-shell"]')?.querySelector<HTMLTextAreaElement | HTMLInputElement>("textarea, input")?.focus({ preventScroll: true }); }, 40);
  }, [scheduleTimeout, setDockTab]);

  const handleMoveColumn = useCallback((col: QueueColKey, direction: -1 | 1) => {
    const idx = columnOrder.indexOf(col); const target = idx + direction;
    if (idx < 0 || target < 0 || target >= columnOrder.length) return;
    const next = [...columnOrder]; const [moved] = next.splice(idx, 1); next.splice(target, 0, moved);
    updatePrefs({ columnOrder: next });
  }, [columnOrder, updatePrefs]);

  const handleReorderColumn = useCallback((fromKey: QueueColKey, toKey: QueueColKey) => {
    const fromIdx = columnOrder.indexOf(fromKey); const toIdx = columnOrder.indexOf(toKey);
    if (fromIdx < 0 || toIdx < 0 || fromIdx === toIdx) return;
    const next = [...columnOrder]; const [moved] = next.splice(fromIdx, 1); next.splice(toIdx, 0, moved);
    updatePrefs({ columnOrder: next });
  }, [columnOrder, updatePrefs]);

  const toggleChecked = useCallback((id: string) => setCheckedIds((prev) => { const n = new Set(prev); if (n.has(id)) n.delete(id); else n.add(id); return n; }), [setCheckedIds]);

  const toggleGroupSelection = useCallback((ids: string[]) => {
    setCheckedIds((prev) => {
      const next = new Set(prev);
      const allPresent = ids.length > 0 && ids.every((id) => next.has(id));
      if (allPresent) {
        for (const id of ids) next.delete(id);
      } else {
        for (const id of ids) next.add(id);
      }
      return next;
    });
  }, [setCheckedIds]);

  useQueueKeyboardShortcuts({
    filtered: displayAlerts, selectedAlert, selectedProvider, selectedMatchingCustomButtons,
    closeModalOpen, setCloseModalOpen, closeoutDialogOpen: triage.closeoutDialogOpen, setCloseoutDialogOpen: triage.setCloseoutDialogOpen,
    closeoutDialogMode: triage.closeoutDialogMode, setCloseoutDialogMode: triage.setCloseoutDialogMode,
    closeoutNote: triage.closeoutDialogMode === "note" ? triage.noteDraft : triage.closeoutNote,
    setCloseoutNote: triage.setCloseoutNote,
    inspectorExpanded, setInspectorExpanded,
    setDockTab, setSelectedActionId: triage.setSelectedActionId, setSelectedDisposition: triage.setSelectedDisposition, setSelectedStatus: triage.setSelectedStatus,
    searchInputRef, noteTextareaRef, handleApproveAndClose: triage.handleApproveAndClose, handleAddNoteOnly: triage.handleAddNoteOnly,
    handleToggleCopilot, handleToggleViewMode, handleRunTriage: triage.handleRunTriage, toggleChecked,
    onCloseDrawer, onSelectAlert, handleAssignAlertToSelf: triage.handleAssignAlertToSelf,
  });

  const checkedAlerts = useMemo(() => items.filter((i) => checkedIds.has(i.id)), [items, checkedIds]);
  const closeTargets = modalTargetsOverride ?? (checkedAlerts.length > 0 ? checkedAlerts : selectedAlert ? [selectedAlert] : []);
  const inspectorPct = Math.max(36, Math.min(68, prefs.inspectorWidthPct || 50));
  const inspectorStyleWidth = inspectorExpanded ? "100%" : `min(${inspectorPct}%, calc(100% - 300px))`;
  const queuePaneWidth = containerWidth > 0 ? Math.max(320, containerWidth) : 0;

  const sendToAlertChat = useCallback(async (targetAlert: AlertQueueItem | null, tid: string, prompt: string, opts?: ChatSendOptions) => {
    if (!targetAlert) return;
    if (onSendAlertMessage) {
      await onSendAlertMessage(targetAlert.id, tid || "default", prompt, opts);
    } else await onSendMessage(prompt, opts);
  }, [onSendAlertMessage, onSendMessage]);

  const correlateAlerts = useCallback((targets: AlertQueueItem[]) => {
    if (targets.length === 0) return;
    if (targets.length > 1 && !isSingleTenantSelection(targets).ok) { showToast("Blocked cross-tenant correlation: select alerts from a single tenant to preserve tenant isolation.", true); return; }
    const anchor = selectedAlert && targets.some((t) => t.id === selectedAlert.id) ? selectedAlert : targets[0];
    if (!selectedAlert) onSelectAlert(anchor);
    setDockTab("chat");
    const list = targets.map((a) => `${a.external_id} [${a.source}] (${a.severity}): ${getHydratedAlertTitle(a)}`).join("; ");
    void sendToAlertChat(anchor, activeThreadId, `Correlate and compare these ${targets.length} selected queue alerts for shared IOCs, root cause, and batch closeout recommendations: ${list}`);
  }, [selectedAlert, onSelectAlert, setDockTab, showToast, sendToAlertChat, activeThreadId]);

  const handleCorrelateSelected = useCallback(() => correlateAlerts(checkedAlerts.length >= 2 ? checkedAlerts : selectedAlert ? [selectedAlert] : []), [checkedAlerts, selectedAlert, correlateAlerts]);

  const handleSafeBulkCloseout = useMemo(() => {
    if (!onBulkCloseout) return undefined;
    return async (args: { alertIds: string[]; status: string; disposition: string; comment: string; useAiDrafts?: boolean }) => {
      const targetItems = items.filter((i) => args.alertIds.includes(i.id));
      if (targetItems.length > 1 && !isSingleTenantSelection(targetItems).ok) {
        showToast("Blocked cross-tenant bulk closeout: select alerts from a single tenant.", true);
        throw new Error("Cross-tenant bulk closeout blocked");
      }
      return onBulkCloseout(args);
    };
  }, [onBulkCloseout, items, showToast]);

  const openAlertDialogForMode = useCallback((alert: AlertQueueItem, mode: "closeout" | "note") => {
    if (triage.selectedAlertIdRef.current !== alert.id) triage.pendingOpenCloseoutDialogRef.current = true;
    onSelectAlert(alert); setDockTab("details"); triage.setCloseoutDialogMode(mode); triage.setCloseoutDialogOpen(true);
  }, [onSelectAlert, setDockTab, triage]);
  const handleOpenCloseoutDialogForAlert = useCallback((alert: AlertQueueItem) => openAlertDialogForMode(alert, "closeout"), [openAlertDialogForMode]);
  const [rowContextMenu, setRowContextMenu] = useState<{ alert: AlertQueueItem; x: number; y: number } | null>(null);
  const handleRowContextMenu = useCallback((alert: AlertQueueItem, x: number, y: number) => setRowContextMenu({ alert, x, y }), []);
  const savedViewQueryById = useMemo(() => new Map(allPresets.filter((p) => p.searchQuery).map((p) => [p.id, p.searchQuery as string])), [allPresets]);

  const handleOpenGroupCloseout = useCallback((alertIds: string[]) => {
    const targets = items.filter((a) => alertIds.includes(a.id));
    if (targets.length === 0) return;
    if (targets.length > 1 && !isSingleTenantSelection(targets).ok) { showToast("Blocked cross-tenant group closeout: alerts must share a single tenant.", true); return; }
    setModalTargetsOverride(targets); setCloseModalOpen(true);
  }, [items, showToast]);

  const handleStartGroupAlerts = useCallback(async (alertIds: string[]) => {
    const targets = items.filter((a) => alertIds.includes(a.id));
    await triage.handleBulkMarkInProgress(targets);
  }, [items, triage]);

  const handleResetFilters = () => {
    setActivePresetId("all_open"); setDisabledSources(new Set()); setSearch(""); setTenantFilter("__all__");
    setSeverity("ALL"); setLifecycle("ALL"); setVerdictFilter("__all__"); setTimeframe("any"); setGroupBy("none"); setSelectedHourStartMs(null);
  };

  const {
    selectedSeverities, selectedVerdicts, selectedSites, selectedTenants,
    availableSites, availableTenants, sidebarTenants,
    toggleQueryFacet, suggestions, sidebarQueues, sidebarAiBuckets, sidebarSavedViews,
    displayGroups, cardClustersByAlertId, selectedIndex, selectedClusterPeers,
  } = useQueueViewDerived({
    search, setSearch, items, providers, allPresets, siteByAlertId,
    clusterByAlertId, groups, selectedAlert, displayAlerts,
    groupBy, sitePrefixByAlertId, resolveProv, discoveredTenants,
  });

  const operationalSources = useMemo(
    () => dynamicSources.filter((src) => isOperationalQueueSourceId(src.id)),
    [dynamicSources],
  );

  const effectiveDisplayGroups = useMemo<QueueAlertGroup[]>(() => {
    if (groupBy !== "clusters") return displayGroups;
    return buildQueueGroups(displayAlerts, "clusters", {
      siteByAlertId,
      sitePrefixByAlertId,
      clusterByAlertId,
      resolveProv,
      discoveredTenants,
      groupByTenant,
    });
  }, [groupBy, displayGroups, displayAlerts, siteByAlertId, sitePrefixByAlertId, clusterByAlertId, resolveProv, discoveredTenants, groupByTenant]);

  const effectiveCardGroups = useMemo<QueueCardGroup[]>(() => {
    const mapGroup = (g: QueueAlertGroup): QueueCardGroup => ({
      key: g.key,
      label: g.label,
      reasonBadge: g.cluster?.reason,
      items: g.alerts,
      singleTenant: g.singleTenant.ok,
      fpReadyIds: g.fpReviewAlertIds,
      worstSeverity: g.worstSeverity,
      verdictSummary: g.verdictSummary,
      isTenantContainer: g.isTenantContainer,
      subgroups: g.subgroups?.map(mapGroup),
    });
    return effectiveDisplayGroups.map(mapGroup);
  }, [effectiveDisplayGroups]);

  const { embeddedCopilotProps } = buildQueueCopilotProps({
    selectedAlert, selectedProvider, uiZoom, prefs,
    checkedCount: checkedAlerts.length, threads, activeThreadId, messages, liveStates,
    personas, currentAnalystId, killSwitchEngaged, settings, availableTools, chatSkills, activeRuns,
    toolConfigRevision, inlineError, savedCommands, updatePrefs,
    onApplyToCloseoutNote: handleApplyCopilotToCloseout, onCorrelateSelected: handleCorrelateSelected,
    onSelectThread, onCreateThread, onDeleteThread, onStopRun, onTyping, showThinking, showTools,
    showMatchedFindings, onToggleVisibility, onOpenInTileWorkspace, onEscalateToSwarm, onOpenView,
    onTeachFromAlert, onRecordSavedCommandUse, onOpenSavedCommandsModal, sendToAlertChat,
  });

  const sidebarTree = (
    <AppSidebarQueueTree
      queues={sidebarQueues} aiTriageBuckets={sidebarAiBuckets} activePresetId={activePresetId}
      onSelectPreset={(id) => { setActivePresetId(id); setLifecycle("ALL"); setSeverity("ALL"); const f = allPresets.find((p) => p.id === id); if (f?.groupBy) setGroupBy(f.groupBy); }}
      tenants={sidebarTenants}
      activeTenantFilter={tenantFilter}
      onSelectTenant={setTenantFilter}
      sources={operationalSources} allSourcesEnabled={disabledSources.size === 0}
      noneSourcesEnabled={operationalSources.length > 0 && operationalSources.every((s) => disabledSources.has(s.id))}
      onToggleSource={(id) => {
        setDisabledSources((prev) => { const n = new Set(prev); if (n.has(id)) n.delete(id); else n.add(id); return n; });
      }}
      onSoloSource={(id) => setDisabledSources(new Set(operationalSources.filter((s) => s.id !== id).map((s) => s.id)))}
      onEnableAllSources={() => setDisabledSources(new Set())}
      onDisableAllSources={() => setDisabledSources(new Set(operationalSources.map((s) => s.id)))}
      onFilterSourceInQuery={(id) => setSearch((prev) => setQueryToken(prev, "source", [id]))}
      savedViews={sidebarSavedViews}
      savedViewQueryById={savedViewQueryById}
      onSaveCurrentView={(label) => {
        const custom: QueuePreset = { id: `custom_${Date.now()}`, label, builtin: false, searchQuery: search.trim() || undefined, groupBy: groupBy !== "none" ? groupBy : undefined, sources: disabledSources.size > 0 ? operationalSources.filter((s) => s.enabled).map((s) => s.id) : undefined };
        updatePrefs({ customPresets: [...(prefs.customPresets ?? []), custom] }); setActivePresetId(custom.id);
      }}
      onDeleteSavedView={(id) => { updatePrefs({ customPresets: (prefs.customPresets ?? []).filter((p) => p.id !== id) }); if (activePresetId === id) setActivePresetId("all_open"); }}
    />
  );

  const inspectorElement = selectedAlert && selectedProvider ? (
    <QueueInspectorSheet
      alert={selectedAlert} provider={selectedProvider} timezone={timezone} similarAlerts={triage.similarAlerts}
      dockTab={dockTab} expanded={inspectorExpanded} triaging={triage.activeTriagingIds.has(selectedAlert.id)}
      submittingCloseout={triage.submittingCloseout} quickActionBusy={triage.quickActionBusyId === selectedAlert.id}
      closeoutNote={triage.closeoutNote} noteDraft={triage.noteDraft}
      selectedActionId={triage.selectedActionId} selectedDisposition={triage.selectedDisposition}
      selectedStatus={triage.selectedStatus} teachKnowledge={triage.teachKnowledge} safetyConfirmed={triage.safetyConfirmed}
      noteTextareaRef={noteTextareaRef} embeddedCopilotProps={embeddedCopilotProps}
      notesLoading={triage.notesLoading} addingNote={triage.addingNote} customCloseButtons={customCloseButtons}
      onAddCustomCloseButton={(btn) => { updatePrefs({ customCloseButtons: [...customCloseButtons, btn] }); showToast(`Saved custom button "${btn.label}".`); }}
      onDeleteCustomCloseButton={(id) => { updatePrefs({ customCloseButtons: customCloseButtons.filter((b) => b.id !== id) }); if (triage.selectedActionId === `custom:${id}`) triage.setSelectedActionId(""); }}
      onRefreshNotes={() => triage.loadAlertNotes(selectedAlert.id)} onAddNoteOnly={triage.handleAddNoteOnly}
      onQuickStartInProgress={onExecuteProviderAction ? triage.handleQuickStartInProgress : undefined}
      onQuickReopen={onExecuteProviderAction ? triage.handleQuickReopenInProgress : undefined}
      onQuickClose={onExecuteProviderAction ? triage.handleQuickCloseAlert : undefined}
      onOpenCloseoutWithSeed={(seed) => triage.openCloseoutWithSeed(selectedAlert, seed)}
      onRefreshEsWorkflow={onRefreshEsWorkflow ? () => onRefreshEsWorkflow() : undefined}
      refreshingEsWorkflow={refreshingEsWorkflow}
      onDockTabChange={handleDockTabChange} onToggleExpanded={() => setInspectorExpanded((v) => !v)}
      onCloseDrawer={() => { setInspectorExpanded(false); onCloseDrawer(); }}
      onCloseoutNoteChange={(val) => { triage.setCloseoutNote(val); triage.setNoteDirty(true); }}
      onNoteDraftChange={triage.setNoteDraft}
      onSelectActionId={triage.setSelectedActionId} onSelectDisposition={triage.setSelectedDisposition} onSelectStatus={triage.setSelectedStatus}
      onToggleTeachKnowledge={triage.setTeachKnowledge} onSafetyConfirmedChange={triage.setSafetyConfirmed}
      onRunAiTriage={(force) => triage.handleRunTriage(selectedAlert.id, force)}
      onRefineNote={triage.handleRefineNote} onApproveAndClose={(confirmed) => triage.handleApproveAndClose(confirmed)}
      onAssignToSelf={triage.handleAssignAlertToSelf} assigning={triage.assigningAlertId === selectedAlert.id}
      onOpenInSource={triage.handleOpenInSource} openingEventLink={triage.openingEventLinkId === selectedAlert.id}
      onPivotToHunt={onPivotToHunt} onTeachFromAlert={onTeachFromAlert} onOpenView={onOpenView}
      onPivotToOsint={onPivotToOsint} onSelectSimilarAlert={onSelectAlert}
      onAskCopilot={(prompt) => {
        if (dockTab !== "chat") setDockTab("chat");
        void sendToAlertChat(selectedAlert, activeThreadId, prompt);
      }}
      onEscalateOpenCopilot={handleEscalateOpenCopilot} onQueueMutated={onSynced}
      enabledIntegrations={enabledIntegrations} configuredSecrets={configuredSecrets} settings={settings}
      closeoutDialogOpen={triage.closeoutDialogOpen} closeoutDialogMode={triage.closeoutDialogMode}
      onCloseoutDialogOpenChange={triage.setCloseoutDialogOpen} onCloseoutDialogModeChange={triage.setCloseoutDialogMode}
      alertIndex={selectedIndex} totalVisible={displayAlerts.length}
      onSelectPrevAlert={selectedIndex > 0 ? () => onSelectAlert(displayAlerts[selectedIndex - 1]) : undefined}
      onSelectNextAlert={selectedIndex >= 0 && selectedIndex < displayAlerts.length - 1 ? () => onSelectAlert(displayAlerts[selectedIndex + 1]) : undefined}
      clusterPeers={selectedClusterPeers} isDrawer={viewMode === "table"}
    />
  ) : null;

  return (
    <div data-testid="queue-view" className="sl-queue-shell relative flex h-full min-h-0 flex-col bg-background">
      <QueueTopbarPortal
        topbarSlot={topbarSlot} visibleCount={displayAlerts.length} totalCount={items.length}
        triagingCount={triage.activeTriagingIds.size} viewMode={viewMode}
        syncing={triage.syncing} groupByTenant={groupByTenant}
        onToggleGroupByTenant={() => {
          setGroupByTenant((prev) => {
            const next = !prev;
            if (next && groupBy === "none") setGroupBy("clusters");
            return next;
          });
        }}
        onOpenAttackMatrix={() => setAttackMatrixOpen(true)}
        onChangeViewMode={handleChangeViewMode}
        onRefreshQueue={() => void triage.handleRefreshQueue()}
      />
      {sidebarSlot ? createPortal(sidebarTree, sidebarSlot) : null}

      <div ref={workbenchRef} className="relative flex min-h-0 flex-1 overflow-hidden">
        {!sidebarSlot && <aside data-testid="queue-standalone-sidebar" className="flex w-[220px] shrink-0 flex-col border-r border-border bg-deep/40">{sidebarTree}</aside>}

        <div className="relative flex min-h-0 min-w-0 flex-1 overflow-hidden">
          {!inspectorExpanded && (
            <div data-testid="queue-left-pane" className="flex min-h-0 min-w-[320px] flex-1 flex-col overflow-hidden">
              <QueueCommandBar
                query={search} onQueryChange={setSearch} searchInputRef={searchInputRef} suggestions={suggestions}
                onSaveView={(label) => {
                  const custom: QueuePreset = { id: `custom_${Date.now()}`, label, builtin: false, searchQuery: search.trim() || undefined, groupBy: groupBy !== "none" ? groupBy : undefined };
                  updatePrefs({ customPresets: [...(prefs.customPresets ?? []), custom] }); setActivePresetId(custom.id);
                }}
                groupBy={groupBy} onGroupByChange={setGroupBy}
                onExpandAllGroups={expandAllGroups}
                onCollapseAllGroups={() => collapseAllGroups(effectiveDisplayGroups.flatMap((g) => [g.key, ...(g.subgroups?.map((s) => s.key) ?? [])]))}
                selectedSeverities={selectedSeverities} onToggleSeverity={(v) => toggleQueryFacet("sev", selectedSeverities, v)}
                selectedVerdicts={selectedVerdicts} onToggleVerdict={(v) => toggleQueryFacet("verdict", selectedVerdicts, v)}
                availableSites={availableSites} selectedSites={selectedSites} onToggleSite={(v) => toggleQueryFacet("site", selectedSites, v)}
                tenants={availableTenants} tenantFilter={tenantFilter} onTenantFilterChange={setTenantFilter}
                selectedTenants={selectedTenants}
                timeframe={timeframe} customFrom={customFrom} customTo={customTo}
                onTimeframeChange={setTimeframe} onCustomFromChange={setCustomFrom} onCustomToChange={setCustomTo}
                onResetFilters={handleResetFilters} viewMode={viewMode} visibleCols={visibleCols} columnOrder={columnOrder}
                onToggleColumn={(col) => updatePrefs({ visibleCols: { ...visibleCols, [col]: !visibleCols[col] } })}
                onMoveColumn={handleMoveColumn}
                onResetColumns={() => updatePrefs({ visibleCols: { ...DEFAULT_VISIBLE_COLS }, columnOrder: [...DEFAULT_QUEUE_COLUMN_ORDER] })}
                density={prefs.density} onDensityChange={(d) => updatePrefs({ density: d })}
                autoAdvance={prefs.autoAdvanceOnClose} onToggleAutoAdvance={() => updatePrefs({ autoAdvanceOnClose: !prefs.autoAdvanceOnClose })}
                showSparkline={showSparkline} onToggleSparkline={() => setShowSparkline((v) => !v)}
                onOpenShiftHandoff={() => setShiftHandoffOpen(true)}
              />
              {showSparkline && <QueueVolumeSparkline items={filtered} selectedHourStartMs={selectedHourStartMs} onToggleHour={setSelectedHourStartMs} />}
              {groupBy !== "clusters" && clusters.length > 0 && !clusterBannerDismissed && (
                <QueueClusterBanner clusters={clusters} onGroupByClusters={() => setGroupBy("clusters")} onDismiss={() => setClusterBannerDismissed(true)} />
              )}
              {triage.syncFeedback && (
                <div role={triage.syncFeedback.isError ? "alert" : "status"} className={cn("flex shrink-0 items-center justify-between gap-2 border-b px-3.5 py-1.5 text-xs", triage.syncFeedback.isError ? "border-destructive/60 bg-destructive-bg text-destructive-bright" : "border-border bg-bar text-foreground")}>
                  <span className="truncate">{triage.syncFeedback.text}</span>
                  <Button type="button" variant="ghost" size="xs" onClick={() => triage.setSyncFeedback(null)}>Dismiss</Button>
                </div>
              )}
              {viewMode === "table" ? (
                <QueueTable
                  items={displayAlerts}
                  groups={groupBy !== "none" ? effectiveDisplayGroups : undefined}
                  collapsedGroups={collapsedGroups}
                  onToggleGroupCollapsed={toggleGroupCollapsed}
                  totalItemCount={items.length}
                  selectedAlert={selectedAlert} checkedIds={checkedIds} checkedAlerts={checkedAlerts} providers={providers}
                  visibleCols={visibleCols} columnOrder={columnOrder} density={prefs.density} sortKey={sortKey} sortDir={sortDir}
                  syncing={triage.syncing} timezone={timezone} triagingAlertIds={triage.activeTriagingIds} paneWidth={queuePaneWidth}
                  siteByAlertId={siteByAlertId} clusterByAlertId={clusterByAlertId} currentAnalystId={currentAnalystId}
                  onSelectAlert={onSelectAlert} onToggleChecked={toggleChecked}
                  onToggleAllVisible={() => setCheckedIds(displayAlerts.every((f) => checkedIds.has(f.id)) ? new Set() : new Set(displayAlerts.map((f) => f.id)))}
                  onClearChecked={() => setCheckedIds(new Set())}
                  onSort={(k) => { if (sortKey === k) setSortDir((d) => (d === "asc" ? "desc" : "asc")); else { setSortKey(k); setSortDir("desc"); } }}
                  onReorderColumn={handleReorderColumn} onCorrelateSelected={handleCorrelateSelected}
                  onOpenBulkCloseout={() => { setModalTargetsOverride(null); setCloseModalOpen(true); }}
                  onBulkAssignToSelf={async () => {
                    let ok = 0; let lastErr = "";
                    for (const a of checkedAlerts) { try { await onAssignToSelf(a.id); ok += 1; } catch (err) { lastErr = formatIpcError(err); } }
                    showToast(lastErr ? `Assigned ${ok}/${checkedAlerts.length} alert(s); error: ${lastErr}` : `Assigned ${ok} alert(s) to you.`, Boolean(lastErr));
                  }}
                  onBulkMarkInProgress={onExecuteProviderAction ? triage.handleBulkMarkInProgress : undefined}
                  onAssignToSelf={(a) => triage.handleAssignAlertToSelf(a.id)}
                  onOpenCloseoutDialog={handleOpenCloseoutDialogForAlert}
                  onQuickStartInProgress={onExecuteProviderAction ? triage.handleQuickStartInProgress : undefined}
                  onQuickReopen={onExecuteProviderAction ? triage.handleQuickReopenInProgress : undefined}
                  onSelectGroupAlerts={toggleGroupSelection}
                  onStartGroupAlerts={onExecuteProviderAction ? handleStartGroupAlerts : undefined}
                  onCloseGroupAlerts={handleOpenGroupCloseout}
                  onReviewGroupFps={handleOpenGroupCloseout}
                  onCorrelateGroup={(ids) => correlateAlerts(items.filter((a) => ids.includes(a.id)))}
                  onRefreshQueue={() => void triage.handleRefreshQueue()} onResetFilters={handleResetFilters} onOpenView={onOpenView}
                  onRowContextMenu={handleRowContextMenu}
                />
              ) : (
                <QueueCardList
                  items={displayAlerts}
                  groups={groupBy !== "none" ? effectiveCardGroups : undefined}
                  collapsedGroups={collapsedGroups}
                  onToggleGroupCollapsed={toggleGroupCollapsed}
                  selectedAlert={selectedAlert} checkedIds={checkedIds} providers={providers} density={prefs.density}
                  timezone={timezone} currentAnalystId={currentAnalystId} triagingAlertIds={triage.activeTriagingIds}
                  resolvedSitesById={siteByAlertId} clustersByAlertId={cardClustersByAlertId}
                  onSelectAlert={onSelectAlert} onToggleChecked={toggleChecked}
                  onAssignToSelf={(a) => triage.handleAssignAlertToSelf(a.id)}
                  onOpenCloseout={handleOpenCloseoutDialogForAlert}
                  onQuickStartInProgress={onExecuteProviderAction ? triage.handleQuickStartInProgress : undefined}
                  onQuickReopen={onExecuteProviderAction ? triage.handleQuickReopenInProgress : undefined}
                  onSelectGroupAlerts={toggleGroupSelection}
                  onStartGroupAlerts={onExecuteProviderAction ? handleStartGroupAlerts : undefined}
                  onCloseGroupAlerts={handleOpenGroupCloseout}
                  onReviewGroupFps={handleOpenGroupCloseout}
                  onCorrelateGroup={(ids) => correlateAlerts(items.filter((a) => ids.includes(a.id)))}
                  onRowContextMenu={handleRowContextMenu}
                />
              )}
            </div>
          )}

          {viewMode === "split" && selectedAlert && !inspectorExpanded && (
            <div
              role="separator" aria-orientation="vertical" aria-label="Resize Alert Inspector"
              aria-valuenow={inspectorPct} aria-valuemin={36} aria-valuemax={68} tabIndex={0}
              data-dragging={draggingSplit ? "true" : undefined} onPointerDown={(e) => startSplitResize(e, false, "embedded", prefs.copilotDockWidth, updatePrefs)}
              onKeyDown={(e) => {
                if (e.key === "ArrowLeft") { e.preventDefault(); updatePrefs({ inspectorWidthPct: Math.min(68, inspectorPct + 2) }); }
                else if (e.key === "ArrowRight") { e.preventDefault(); updatePrefs({ inspectorWidthPct: Math.max(36, inspectorPct - 2) }); }
              }}
              className="sl-resize-gutter"
            />
          )}

          {viewMode === "table" && inspectorElement && !inspectorExpanded && (
            <div data-testid="queue-drawer-backdrop" onClick={() => { if (!triage.noteDirty && !triage.closeoutDialogOpen && !triage.submittingCloseout) { setInspectorExpanded(false); onCloseDrawer(); } }} className="absolute inset-0 z-20 bg-background/50 backdrop-blur-[2px]" />
          )}

          {inspectorElement && (
            <aside
              data-testid="queue-inspector-drawer" role="region" aria-label="Alert Details"
              data-floating={viewMode === "table" ? "true" : undefined}
              data-elevation={viewMode === "table" ? "2" : undefined}
              style={viewMode === "table" ? { width: inspectorExpanded ? "calc(100% - 16px)" : "clamp(520px, 56%, 1020px)" } : { width: inspectorStyleWidth }}
              className={cn(
                "min-w-[440px] shrink-0 overflow-hidden",
                viewMode === "table"
                  ? "absolute inset-y-3 right-3 z-30 rounded-xl bg-transparent"
                  : inspectorExpanded ? "flex-1 bg-background" : "max-w-[1800px] bg-background",
              )}
            >
              {inspectorElement}
            </aside>
          )}
        </div>
      </div>

      {toastMsg && (
        <div role={toastMsg.isError ? "alert" : "status"} className={cn("fixed bottom-9 left-4 z-50 flex max-w-[calc(100vw-2rem)] items-center gap-2 rounded-lg border bg-popover px-3.5 py-2 text-xs font-medium shadow-2xl", toastMsg.isError ? "border-destructive/60 text-destructive-bright" : "border-ok/60 text-bright")}>
          {toastMsg.isError ? <AlertTriangle className="h-4 w-4 shrink-0 text-destructive-bright" /> : <CheckCircle2 className="h-4 w-4 shrink-0 text-ok-bright" />}
          <span>{toastMsg.text}</span>
        </div>
      )}

      <QueueCloseoutModals
        closeModalOpen={closeModalOpen} onCloseModalOpenChange={(open) => { setCloseModalOpen(open); if (!open) setModalTargetsOverride(null); }}
        closeTargets={closeTargets} providers={providers} messages={messages}
        enabledIntegrations={enabledIntegrations} configuredSecrets={configuredSecrets} settings={settings}
        onQueueMutated={onSynced}
        onExecuteProviderAction={onExecuteProviderAction}
        onBulkCloseout={handleSafeBulkCloseout} onCloseout={onCloseout}
        onClearChecked={() => setCheckedIds(new Set())} onShowToast={showToast}
        shiftHandoffOpen={shiftHandoffOpen} onShiftHandoffOpenChange={setShiftHandoffOpen}
        items={items}
        // Deprecated no-op props required by unowned QueueCloseoutModals.
        slaConfig={DEFAULT_QUEUE_SLA_CONFIG} currentAnalystId={currentAnalystId}
        onSaveSlaConfig={() => {}}
      />

      <QueueAttackMatrixModal
        open={attackMatrixOpen}
        onClose={() => setAttackMatrixOpen(false)}
        queueItems={displayAlerts}
        onInspectAlert={(alert) => {
          setAttackMatrixOpen(false);
          onSelectAlert(alert);
        }}
        onOpenSigmaStudio={(techniqueId) => {
          setAttackMatrixOpen(false);
          if (onOpenSigmaStudio) onOpenSigmaStudio(techniqueId);
          else onOpenView("knowledge");
        }}
      />

      <ChatContextMenu
        open={rowContextMenu !== null}
        x={rowContextMenu?.x ?? 0}
        y={rowContextMenu?.y ?? 0}
        ariaLabel="Queue alert actions"
        sections={rowContextMenu ? buildQueueRowContextMenuSections({
          alert: rowContextMenu.alert,
          provider: resolveProviderDescriptor(rowContextMenu.alert.source, providers),
          displayAlerts, siteByAlertId, checkedIds,
          sourceLabel: resolveProviderDescriptor(rowContextMenu.alert.source, providers)?.display_name ?? rowContextMenu.alert.source,
          cluster: clusterByAlertId.get(rowContextMenu.alert.id),
          onOpenInspector: onSelectAlert, onToggleChecked: toggleChecked,
          onSelectAlertIds: (ids) => setCheckedIds((prev) => { const n = new Set(prev); for (const id of ids) n.add(id); return n; }),
          onAssignToSelf: (a) => void triage.handleAssignAlertToSelf(a.id),
          onQuickStartInProgress: onExecuteProviderAction ? (a) => void triage.handleQuickStartInProgress(a) : undefined,
          onQuickReopen: onExecuteProviderAction ? (a) => void triage.handleQuickReopenInProgress(a) : undefined,
          onAddNote: (a) => openAlertDialogForMode(a, "note"), onOpenCloseout: (a) => openAlertDialogForMode(a, "closeout"),
          onRunAiTriage: onRunAiTriage ? (a) => void triage.handleRunTriage(a.id, false) : undefined,
          onCorrelateCluster: (ids) => correlateAlerts(items.filter((a) => ids.includes(a.id))),
          onFilterBySite: (s) => setSearch((prev) => setQueryToken(prev, "site", [s])),
          onFilterBySource: (src) => setSearch((prev) => setQueryToken(prev, "source", [src])),
        }) : []}
        onClose={() => setRowContextMenu(null)}
      />
    </div>
  );
}
