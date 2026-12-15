import { useCallback, useDeferredValue, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2 } from "lucide-react";
import { Button } from "../components/ui/button";
import { useQueueFilteringAndSort } from "../hooks/useQueueFilteringAndSort";
import { useQueueKeyboardShortcuts } from "../hooks/useQueueKeyboardShortcuts";
import { useQueuePinnedCopilot } from "../hooks/useQueuePinnedCopilot";
import { useSafeTimeout } from "../hooks/useSafeTimeout";
import { formatIpcError, soclensApi } from "../ipc/client";
import {
  computeDefaultQueueUiPrefs, DEFAULT_BUILT_IN_PROVIDERS, DEFAULT_QUEUE_COLUMN_ORDER,
  isAlertClosed, isStatusClosed, matchProviderDispositionValue,
  matchProviderStatusValue, normalizeQueueColumnOrder, resolveProviderDescriptor,
} from "../lib/alertProviders";
import { DEFAULT_QUEUE_SLA_CONFIG, type QueueSlaConfig } from "../lib/queueSla";
import { formatSyncReportSummary } from "../lib/settingsUtils";
import { cn } from "../lib/utils";
import {
  getEphemeralUiState,
  loadWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  updateEphemeralUiState,
} from "../lib/workspaceUiState";
import type {
  AlertQueueItem, ChatSendOptions, CustomCloseButton,
  QueueCloseoutViewProps, QueueColKey, QueueCopilotMode, QueuePreset, QueueUiPrefs,
} from "../types";
import type { RefineStyle } from "./queue/AiTriageCloseoutCard";
import type { CloseoutDialogMode } from "./queue/QueueCloseoutDialog";
import { QueueCloseoutModals } from "./queue/QueueCloseoutModals";
import { QueueCopilotShell } from "./queue/QueueCopilotShell";
import { DEFAULT_VISIBLE_COLS, QueueHeaderBar } from "./queue/QueueHeaderBar";
import { QueueInspectorSheet, type CopilotBaseProps, type InspectorTab } from "./queue/QueueInspectorSheet";
import { QueueTable, type QueueSortKey } from "./queue/QueueTable";

export function QueueCloseoutView(
  props: QueueCloseoutViewProps & {
    uiZoom?: number;
    onSendAlertMessage?: (alertId: string, threadId: string, prompt: string, opts?: ChatSendOptions) => void | Promise<void>;
  },
) {
  const {
    items, selectedAlert, threads, activeThreadId, messages, liveStates,
    showThinking, showTools, showMatchedFindings, killSwitchEngaged, settings,
    personas, chatSkills, activeRuns, availableTools, enabledIntegrations, configuredSecrets, toolConfigRevision, inlineError = null,
    currentAnalystId = "", providers: propProviders, queueUiPrefs: propPrefs, uiZoom,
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

  const visibleCols = useMemo<Record<QueueColKey, boolean>>(
    () => ({ ...DEFAULT_VISIBLE_COLS, ...(prefs.visibleCols ?? {}) }) as Record<QueueColKey, boolean>,
    [prefs.visibleCols],
  );
  const columnOrder = useMemo<QueueColKey[]>(() => normalizeQueueColumnOrder(prefs.columnOrder), [prefs.columnOrder]);
  const customCloseButtons = useMemo<CustomCloseButton[]>(
    () => (Array.isArray(prefs.customCloseButtons) ? prefs.customCloseButtons : []),
    [prefs.customCloseButtons],
  );

  const savedQueueRef = useRef(loadWorkspaceUiState().queue);
  const [activePresetId, setActivePresetId] = useState(() => savedQueueRef.current.activePresetId);
  const [disabledSources, setDisabledSources] = useState<Set<string>>(() => new Set(savedQueueRef.current.disabledSources));
  const [timeframe, setTimeframe] = useState(() => savedQueueRef.current.timeframe);
  const [customFrom, setCustomFrom] = useState(() => savedQueueRef.current.customFrom);
  const [customTo, setCustomTo] = useState(() => savedQueueRef.current.customTo);
  const [search, setSearch] = useState(() => getEphemeralUiState().queueSearch);
  const [tenantFilter, setTenantFilter] = useState(() => savedQueueRef.current.tenantFilter);
  const [severity, setSeverity] = useState(() => savedQueueRef.current.severity);
  const [lifecycle, setLifecycle] = useState(() => savedQueueRef.current.lifecycle);
  const [verdictFilter, setVerdictFilter] = useState(() => savedQueueRef.current.verdictFilter);
  const [sortKey, setSortKey] = useState<QueueSortKey>(() => savedQueueRef.current.sortKey);
  const [sortDir, setSortDir] = useState<"asc" | "desc">(() => savedQueueRef.current.sortDir);
  const [checkedIds, setCheckedIds] = useState<Set<string>>(() => new Set(getEphemeralUiState().queueCheckedIds));

  const [dockTab, setDockTab] = useState<InspectorTab>(() => savedQueueRef.current.dockTab);
  const [closeoutDialogOpen, setCloseoutDialogOpen] = useState(false);
  const [closeoutDialogMode, setCloseoutDialogMode] = useState<CloseoutDialogMode>("closeout");
  const [inspectorExpanded, setInspectorExpanded] = useState(() => savedQueueRef.current.inspectorExpanded);
  const [closeModalOpen, setCloseModalOpen] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [syncFeedback, setSyncFeedback] = useState<{ text: string; isError: boolean } | null>(null);
  const [toastMsg, setToastMsg] = useState<{ text: string; isError?: boolean } | null>(null);
  const [assigningAlertId, setAssigningAlertId] = useState<string | null>(null);

  const workbenchRef = useRef<HTMLDivElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const noteTextareaRef = useRef<HTMLTextAreaElement | null>(null);
  const userToggledCopilotRef = useRef(savedQueueRef.current.copilotUserToggled);
  const markCopilotToggled = useCallback(() => {
    if (!userToggledCopilotRef.current) {
      userToggledCopilotRef.current = true;
      saveWorkspaceUiStatePatch("queue", { copilotUserToggled: true });
    }
  }, []);
  const lastAutoFetchedNotesIdRef = useRef<string | null>(null);
  const localInFlightTriageRef = useRef<Set<string>>(new Set());
  const selectedAlertIdRef = useRef<string | null>(selectedAlert?.id ?? null);
  useLayoutEffect(() => {
    selectedAlertIdRef.current = selectedAlert?.id ?? null;
  }, [selectedAlert?.id]);
  const splitDragCleanupRef = useRef<(() => void) | null>(null);
  useEffect(() => () => splitDragCleanupRef.current?.(), []);
  const [containerWidth, setContainerWidth] = useState(0);
  const [draggingSplit, setDraggingSplit] = useState(false);

  const [closeoutNote, setCloseoutNote] = useState("");
  const [selectedActionId, setSelectedActionId] = useState("");
  const [selectedDisposition, setSelectedDisposition] = useState("undetermined");
  const [selectedStatus, setSelectedStatus] = useState("closed");
  const [teachKnowledge, setTeachKnowledge] = useState(false);
  const [safetyConfirmed, setSafetyConfirmed] = useState(false);
  const [localTriagingIds, setLocalTriagingIds] = useState<Set<string>>(() => new Set());
  const [openingEventLinkId, setOpeningEventLinkId] = useState<string | null>(null);
  const [submittingCloseout, setSubmittingCloseout] = useState(false);
  const [notesLoading, setNotesLoading] = useState(false);
  const [addingNote, setAddingNote] = useState(false);
  const [similarAlerts, setSimilarAlerts] = useState<AlertQueueItem[]>([]);
  const [shiftHandoffOpen, setShiftHandoffOpen] = useState(false);
  const [slaConfig, setSlaConfig] = useState<QueueSlaConfig>(() => {
    try {
      const raw = typeof localStorage !== "undefined" ? localStorage.getItem("soclens.queue.slaConfig") : null;
      return raw ? { ...DEFAULT_QUEUE_SLA_CONFIG, ...JSON.parse(raw) } : DEFAULT_QUEUE_SLA_CONFIG;
    } catch {
      return DEFAULT_QUEUE_SLA_CONFIG;
    }
  });

  const mountedRef = useRef(true);
  const notesSeqRef = useRef(0);
  const splitCleanupRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      splitCleanupRef.current?.();
      splitCleanupRef.current = null;
    };
  }, []);

  useEffect(() => {
    const el = workbenchRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver((entries) => {
      const w = entries[0]?.contentRect?.width ?? 0;
      if (w > 0) setContainerWidth(w);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const {
    pinnedAlert,
    pinnedThreads,
    setPinnedThreads,
    pinnedThreadId,
    setPinnedThreadId,
    pinnedMessages,
    pinnedLiveStates,
    copilotAlert,
    copilotProvider,
    isPinnedDifferent,
    refreshPinnedChat,
  } = useQueuePinnedCopilot({
    mountedRef,
    items,
    selectedAlert,
    providers,
    copilotPinned: prefs.copilotPinned,
    initialPinnedAlertId: savedQueueRef.current.pinnedAlertId,
    initialPinnedThreadId: savedQueueRef.current.pinnedThreadId,
    onStatus,
  });

  const queueStateMountedRef = useRef(false);
  useEffect(() => {
    if (!queueStateMountedRef.current) { queueStateMountedRef.current = true; return; }
    saveWorkspaceUiStatePatch("queue", {
      activePresetId, disabledSources: Array.from(disabledSources), timeframe, customFrom, customTo,
      tenantFilter, severity, lifecycle, verdictFilter, sortKey, sortDir, dockTab, inspectorExpanded,
      pinnedAlertId: pinnedAlert?.id ?? null, pinnedThreadId,
    });
  }, [
    activePresetId, disabledSources, timeframe, customFrom, customTo, tenantFilter, severity,
    lifecycle, verdictFilter, sortKey, sortDir, dockTab, inspectorExpanded, pinnedAlert?.id, pinnedThreadId,
  ]);
  useEffect(() => { updateEphemeralUiState({ queueSearch: search, queueCheckedIds: Array.from(checkedIds) }); }, [search, checkedIds]);

  const isUltrawide = containerWidth >= 1960;
  const effectiveCopilotMode: QueueCopilotMode = userToggledCopilotRef.current ? prefs.copilotMode : isUltrawide ? "docked" : "floating";
  const effectiveCopilotOpen = userToggledCopilotRef.current ? prefs.copilotOpen : isUltrawide && Boolean(selectedAlert);
  const selectedProvider = useMemo(() => (selectedAlert ? resolveProviderDescriptor(selectedAlert.source, providers) : null), [selectedAlert, providers]);
  const selectedMatchingCustomButtons = useMemo(
    () => (selectedProvider ? customCloseButtons.filter((b) => b.providerId === selectedProvider.id || b.providerId === "*") : []),
    [customCloseButtons, selectedProvider],
  );
  const resolveProv = useCallback((src: string) => resolveProviderDescriptor(src, providers), [providers]);

  const deferredSearch = useDeferredValue(search);

  const { dynamicSources, allPresets, distinctTenants, filtered } = useQueueFilteringAndSort({
    items, providers, prefs, currentAnalystId, activePresetId, disabledSources,
    timeframe, customFrom, customTo, search: deferredSearch, tenantFilter, severity, lifecycle,
    verdictFilter, sortKey, sortDir, resolveProv,
  });

  const loadAlertNotes = useCallback(async (alertId: string) => {
    const seq = ++notesSeqRef.current;
    setNotesLoading(true);
    try {
      await onFetchAlertNotes?.(alertId);
    } catch (err) {
      if (mountedRef.current && seq === notesSeqRef.current) onStatus?.(`Failed to load alert notes: ${formatIpcError(err)}`);
    } finally {
      if (mountedRef.current && seq === notesSeqRef.current) setNotesLoading(false);
    }
  }, [onFetchAlertNotes, onStatus]);

  useEffect(() => {
    if (!selectedAlert || !selectedProvider) { setSimilarAlerts([]); return; }
    const ai = selectedAlert.ai_triage;
    if (isAlertClosed(selectedAlert, selectedProvider)) {
      const aiAct = selectedProvider.actions.find((a) => a.id === ai?.recommended_action_id);
      const safeClosedAiAct = aiAct && isStatusClosed(aiAct.default_status, selectedProvider) ? aiAct : undefined;
      const matchingClosedAct = safeClosedAiAct ?? selectedProvider.actions.find(
        (a) => isStatusClosed(a.default_status, selectedProvider) &&
          matchProviderDispositionValue(a.default_disposition, selectedProvider) === matchProviderDispositionValue(selectedAlert.disposition, selectedProvider),
      );
      setSelectedActionId(matchingClosedAct?.id ?? "");
      setSelectedStatus(matchProviderStatusValue(selectedAlert.status, selectedProvider, selectedAlert.status || "closed"));
      setSelectedDisposition(matchProviderDispositionValue(selectedAlert.disposition, selectedProvider, selectedAlert.disposition || "undetermined"));
    } else {
      const recAct = selectedProvider.actions.find((a) => a.id === ai?.recommended_action_id) ?? selectedProvider.actions[0];
      setSelectedActionId(recAct?.id ?? "");
      setSelectedDisposition(matchProviderDispositionValue(ai?.recommended_disposition || recAct?.default_disposition || selectedAlert.disposition || "undetermined", selectedProvider));
      setSelectedStatus(matchProviderStatusValue(ai?.recommended_status || recAct?.default_status || "closed", selectedProvider));
    }
    setCloseoutNote(selectedAlert.closeout_note || ai?.draft_closeout_note || (selectedAlert.summary ? `Verified ${selectedAlert.external_id}: ${selectedAlert.summary}` : ""));
    setTeachKnowledge(false);
    setCloseoutDialogOpen(false);
    let cancelled = false;
    if (onFindSimilarAlerts) {
      void onFindSimilarAlerts(selectedAlert.id)
        .then((list) => { if (!cancelled && mountedRef.current) setSimilarAlerts(list); })
        .catch((err) => { if (!cancelled && mountedRef.current) onStatus?.(`Failed to load similar alerts: ${formatIpcError(err)}`); });
    }
    return () => { cancelled = true; };
  }, [selectedAlert?.id, selectedAlert?.ai_triage?.triaged_at, selectedProvider?.id, onFindSimilarAlerts, onStatus]);

  useEffect(() => {
    const alertId = selectedAlert?.id ?? null;
    if (!alertId) { lastAutoFetchedNotesIdRef.current = null; return; }
    if (lastAutoFetchedNotesIdRef.current === alertId) return;
    lastAutoFetchedNotesIdRef.current = alertId;
    void loadAlertNotes(alertId);
  }, [selectedAlert?.id, loadAlertNotes]);

  useEffect(() => { setSafetyConfirmed(false); }, [selectedAlert?.id, selectedActionId]);

  const selectedAction = useMemo(() => selectedProvider?.actions.find((a) => a.id === selectedActionId), [selectedProvider, selectedActionId]);
  const safetyGateRequired = Boolean(
    selectedAction?.requires_confirmation || selectedAction?.risk_level === "destructive" ||
    (selectedAlert?.ai_triage?.status === "ready" && Math.round(selectedAlert.ai_triage.confidence) < 80),
  );

  const activeTriagingIds = useMemo<ReadonlySet<string>>(() => {
    if (!propTriagingAlertIds || propTriagingAlertIds.size === 0) return localTriagingIds;
    if (localTriagingIds.size === 0) return propTriagingAlertIds;
    const merged = new Set<string>(propTriagingAlertIds);
    for (const id of localTriagingIds) merged.add(id);
    return merged;
  }, [propTriagingAlertIds, localTriagingIds]);

  const scheduleTimeout = useSafeTimeout();

  const showToast = useCallback((text: string, isError = false) => {
    const entry = { text, isError };
    setToastMsg(entry);
    scheduleTimeout(() => setToastMsg((curr) => (curr === entry ? null : curr)), 4500);
  }, [scheduleTimeout]);

  const handleOpenInSource = useCallback(async (alertId: string) => {
    const target = items.find((i) => i.id === alertId) ?? selectedAlert;
    const prov = target ? resolveProv(target.source) : null;
    setOpeningEventLinkId(alertId);
    try {
      await soclensApi.openAlertEventUrl(alertId);
      showToast(`Opened ${target?.external_id || alertId} in ${prov?.display_name || "source system"}.`);
    } catch (err) {
      showToast(`Unable to open event link: ${formatIpcError(err)}`, true);
    } finally {
      setOpeningEventLinkId((curr) => (curr === alertId ? null : curr));
    }
  }, [items, selectedAlert, resolveProv, showToast]);

  const handleAssignAlertToSelf = useCallback(async (alertId: string) => {
    if (!alertId || assigningAlertId === alertId) return;
    const target = items.find((i) => i.id === alertId) ?? selectedAlert;
    setAssigningAlertId(alertId);
    try {
      await onAssignToSelf(alertId);
      showToast(`Assigned ${target?.external_id || alertId} to self.`);
    } catch (err) {
      showToast(formatIpcError(err), true);
    } finally {
      setAssigningAlertId((curr) => (curr === alertId ? null : curr));
    }
  }, [assigningAlertId, items, selectedAlert, onAssignToSelf, showToast]);

  const handleRunTriage = useCallback(async (alertId: string, force = true) => {
    if (!alertId || localInFlightTriageRef.current.has(alertId) || propTriagingAlertIds?.has(alertId)) return;
    localInFlightTriageRef.current.add(alertId);
    setLocalTriagingIds((prev) => new Set(prev).add(alertId));
    try {
      if (onRunAiTriage) {
        const u = await onRunAiTriage(alertId, force);
        if (selectedAlertIdRef.current === alertId && u?.ai_triage?.draft_closeout_note) setCloseoutNote(u.ai_triage.draft_closeout_note);
      }
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), true);
    } finally {
      localInFlightTriageRef.current.delete(alertId);
      setLocalTriagingIds((prev) => { if (!prev.has(alertId)) return prev; const n = new Set(prev); n.delete(alertId); return n; });
    }
  }, [onRunAiTriage, propTriagingAlertIds]);

  const handleRefineNote = useCallback(async (style: RefineStyle) => {
    if (!selectedAlert || !onRefineCloseoutNote) return;
    setCloseoutNote(await onRefineCloseoutNote(selectedAlert.id, closeoutNote, style, selectedDisposition));
  }, [selectedAlert, onRefineCloseoutNote, closeoutNote, selectedDisposition]);

  const handleAddNoteOnly = useCallback(async (noteText: string): Promise<boolean> => {
    if (!selectedAlert || !selectedProvider || !noteText.trim() || !onAddAlertNote) return false;
    setAddingNote(true);
    try {
      const res = await onAddAlertNote(selectedAlert.id, noteText.trim());
      if (res && res.upstream_synced === false && /failed/i.test(res.upstream_message)) { showToast(res.upstream_message, true); return false; }
      setCloseoutNote("");
      showToast(res?.upstream_message || `Added note to ${selectedAlert.external_id} in ${selectedProvider.display_name}`);
      return true;
    } catch (err) {
      showToast(formatIpcError(err), true);
      return false;
    } finally { setAddingNote(false); }
  }, [selectedAlert, selectedProvider, onAddAlertNote, showToast]);

  const handleApproveAndClose = useCallback(async (explicitConfirmed?: boolean): Promise<boolean> => {
    if (!selectedAlert || !selectedProvider) return false;
    const isConfirmed = explicitConfirmed ?? safetyConfirmed;
    if (safetyGateRequired && !isConfirmed) {
      showToast("Confirmation required before executing this action — check the confirmation box first.");
      return false;
    }
    setSubmittingCloseout(true);
    const wasClosed = isAlertClosed(selectedAlert, selectedProvider);
    const nextOpen = prefs.autoAdvanceOnClose && !wasClosed
      ? filtered.find((a) => a.id !== selectedAlert.id && !isAlertClosed(a, resolveProv(a.source)))
      : undefined;
    try {
      if (!onExecuteProviderAction) return false;
      const res = await onExecuteProviderAction({
        alertId: selectedAlert.id, actionId: selectedActionId || selectedProvider.actions[0]?.id || "close",
        status: selectedStatus, disposition: selectedDisposition, comment: closeoutNote.trim(), teachKnowledge,
        extraParams: isConfirmed ? { confirm_destructive: true } : undefined,
      });
      if (res && !res.upstream_synced && /failed/i.test(res.upstream_message)) { setSafetyConfirmed(false); showToast(res.upstream_message, true); return false; }
      setSafetyConfirmed(false);
      const verb = wasClosed ? "Updated" : "Closed";
      if (nextOpen) { onSelectAlert(nextOpen); showToast(`${verb} ${selectedAlert.external_id} in ${selectedProvider.display_name} · Loaded ${nextOpen.external_id}`); }
      else showToast(`${verb} ${selectedAlert.external_id} in ${selectedProvider.display_name}`);
      return true;
    } catch (err) {
      showToast(formatIpcError(err), true);
      return false;
    } finally { setSubmittingCloseout(false); }
  }, [selectedAlert, selectedProvider, safetyGateRequired, safetyConfirmed, prefs.autoAdvanceOnClose, filtered, resolveProv, onExecuteProviderAction, selectedActionId, selectedStatus, selectedDisposition, closeoutNote, teachKnowledge, onSelectAlert, showToast]);

  const handleApplyCopilotToCloseout = useCallback((content: string, mode: "replace" | "append") => {
    const clean = content.replace(/\*\*/g, "").replace(/`/g, "").trim();
    setCloseoutNote((prev) => (mode === "append" && prev.trim() ? `${prev.trim()}\n\n${clean}` : clean));
    showToast(mode === "append" ? "Appended AI response to Closeout Note." : "Applied AI response as Closeout Note.");
  }, [showToast]);

  const handleDockTabChange = useCallback((nextTab: InspectorTab) => {
    setDockTab(nextTab);
    if (nextTab === "chat" && effectiveCopilotOpen) { markCopilotToggled(); updatePrefs({ copilotOpen: false, copilotMinimized: false }); }
  }, [effectiveCopilotOpen, markCopilotToggled, updatePrefs]);

  const handleToggleCopilot = useCallback(() => {
    markCopilotToggled();
    if (dockTab === "chat") {
      setDockTab("details");
      if (!selectedAlert && filtered[0]) onSelectAlert(filtered[0]);
      updatePrefs({ copilotOpen: true, copilotMinimized: false, copilotMode: effectiveCopilotMode });
      return;
    }
    const nextOpen = !effectiveCopilotOpen;
    if (nextOpen && !selectedAlert && filtered[0]) onSelectAlert(filtered[0]);
    updatePrefs({ copilotOpen: nextOpen, copilotMinimized: false, copilotMode: effectiveCopilotMode });
  }, [dockTab, effectiveCopilotOpen, effectiveCopilotMode, selectedAlert, filtered, onSelectAlert, markCopilotToggled, updatePrefs]);

  const handleSwitchCopilotMode = useCallback((mode: QueueCopilotMode) => {
    markCopilotToggled();
    updatePrefs({ copilotMode: mode, copilotOpen: true, copilotMinimized: false });
  }, [markCopilotToggled, updatePrefs]);

  const handleEscalateOpenCopilot = useCallback(() => {
    markCopilotToggled();
    if (dockTab === "chat") setDockTab("details");
    updatePrefs({ copilotOpen: true, copilotMinimized: false, copilotPinned: false });
    scheduleTimeout(() => {
      const shell = document.querySelector('[data-testid="queue-copilot-shell"]');
      shell?.querySelector<HTMLTextAreaElement | HTMLInputElement>("textarea, input")?.focus({ preventScroll: true });
    }, 40);
  }, [dockTab, markCopilotToggled, scheduleTimeout, updatePrefs]);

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

  const handleAddCustomCloseButton = useCallback((btn: CustomCloseButton) => {
    updatePrefs({ customCloseButtons: [...customCloseButtons, btn] });
    showToast(`Saved custom button "${btn.label}".`);
  }, [customCloseButtons, updatePrefs, showToast]);

  const handleDeleteCustomCloseButton = useCallback((id: string) => {
    updatePrefs({ customCloseButtons: customCloseButtons.filter((b) => b.id !== id) });
    if (selectedActionId === `custom:${id}`) setSelectedActionId("");
  }, [customCloseButtons, selectedActionId, updatePrefs]);

  const toggleChecked = useCallback((id: string) => {
    setCheckedIds((prev) => { const next = new Set(prev); if (next.has(id)) next.delete(id); else next.add(id); return next; });
  }, []);

  useQueueKeyboardShortcuts({
    filtered, selectedAlert, selectedProvider, selectedMatchingCustomButtons,
    closeModalOpen, setCloseModalOpen, closeoutDialogOpen, setCloseoutDialogOpen,
    closeoutDialogMode, setCloseoutDialogMode, closeoutNote, setCloseoutNote,
    effectiveCopilotOpen, effectiveCopilotMode, inspectorExpanded, setInspectorExpanded,
    setDockTab, setSelectedActionId, setSelectedDisposition, setSelectedStatus,
    searchInputRef, noteTextareaRef, handleApproveAndClose, handleAddNoteOnly,
    handleSwitchCopilotMode, handleToggleCopilot, handleRunTriage, toggleChecked,
    onCloseDrawer, onSelectAlert, handleAssignAlertToSelf, markCopilotToggled, updatePrefs,
  });

  async function handleRefreshQueue() {
    setSyncing(true); setSyncFeedback(null);
    try {
      const detailed = await soclensApi.syncConnectorsDetailed();
      if (detailed && typeof detailed === "object" && "total_synced" in detailed) {
        const { summary, hasErrors } = formatSyncReportSummary(detailed);
        setSyncFeedback({ text: summary, isError: hasErrors }); onStatus?.(summary);
      } else {
        const count = await soclensApi.syncConnectorsNow();
        const msg = `Synced ${typeof count === "number" ? count : 0} queue item(s).`;
        setSyncFeedback({ text: msg, isError: false }); onStatus?.(msg);
      }
      await onSynced();
    } catch (err) {
      const msg = `Queue sync failed: ${formatIpcError(err)}`;
      setSyncFeedback({ text: msg, isError: true }); onStatus?.(msg);
    } finally { setSyncing(false); }
  }

  function startSplitResize(e: React.PointerEvent<HTMLDivElement>) {
    e.preventDefault();
    splitCleanupRef.current?.();
    setDraggingSplit(true);
    const totalW = workbenchRef.current?.getBoundingClientRect().width || window.innerWidth;
    const dockedPx = effectiveCopilotOpen && effectiveCopilotMode === "docked" && dockTab !== "chat" ? prefs.copilotDockWidth : 0;
    const availW = Math.max(760, totalW - dockedPx);
    const onMove = (ev: PointerEvent) => {
      const rect = workbenchRef.current?.getBoundingClientRect();
      if (!rect) return;
      const inspPx = Math.max(440, Math.min(availW - 320, rect.right - dockedPx - ev.clientX));
      updatePrefs({ inspectorWidthPct: Math.round((inspPx / availW) * 100) });
    };
    const cleanupSplit = () => {
      setDraggingSplit(false);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", cleanupSplit);
      window.removeEventListener("pointercancel", cleanupSplit);
      splitCleanupRef.current = null;
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", cleanupSplit);
    window.addEventListener("pointercancel", cleanupSplit);
    splitCleanupRef.current = cleanupSplit;
  }

  const checkedAlerts = useMemo(() => items.filter((i) => checkedIds.has(i.id)), [items, checkedIds]);
  const closeTargets = checkedAlerts.length > 0 ? checkedAlerts : selectedAlert ? [selectedAlert] : [];
  const externalCopilotVisible = Boolean(copilotAlert) && effectiveCopilotOpen && dockTab !== "chat";
  const showDockedCopilot = externalCopilotVisible && effectiveCopilotMode === "docked";
  const showFloatingCopilot = Boolean(copilotAlert) && effectiveCopilotMode === "floating" && dockTab !== "chat";
  const inspectorPct = Math.max(36, Math.min(68, prefs.inspectorWidthPct || 50));
  const inspectorStyleWidth = inspectorExpanded ? "100%" : `min(${inspectorPct}%, calc(100% - 320px))`;
  const dockedRailPx = showDockedCopilot ? prefs.copilotDockWidth : 0;
  const inspectorPx = selectedAlert ? Math.min(1800, Math.max(440, Math.round((containerWidth * inspectorPct) / 100))) : 0;
  const queuePaneWidth = containerWidth > 0 ? Math.max(320, containerWidth - dockedRailPx - inspectorPx) : 0;

  const sendToAlertChat = useCallback(async (targetAlert: AlertQueueItem | null, tid: string, prompt: string, opts?: ChatSendOptions) => {
    if (!targetAlert) return;
    if (onSendAlertMessage) {
      await onSendAlertMessage(targetAlert.id, tid || "default", prompt, opts);
      if (isPinnedDifferent && targetAlert.id === copilotAlert?.id) await refreshPinnedChat(targetAlert.id, tid || "default");
    } else {
      await onSendMessage(prompt, opts);
    }
  }, [onSendAlertMessage, onSendMessage, isPinnedDifferent, copilotAlert?.id, refreshPinnedChat]);

  const handleCorrelateSelected = useCallback(() => {
    const targets = checkedAlerts.length >= 2 ? checkedAlerts : selectedAlert ? [selectedAlert] : [];
    if (targets.length === 0) return;
    const distinctTenantsInSelection = new Set(targets.map((a) => (a.tenant_id || "").trim().toLowerCase()).filter(Boolean));
    if (distinctTenantsInSelection.size > 1) {
      showToast("Blocked cross-tenant correlation: select alerts from a single tenant to preserve tenant isolation.");
      return;
    }
    const anchor = selectedAlert && targets.some((t) => t.id === selectedAlert.id) ? selectedAlert : targets[0];
    if (!selectedAlert) onSelectAlert(anchor);
    markCopilotToggled();
    updatePrefs({ copilotOpen: true, copilotMinimized: false, copilotPinned: false });
    const list = targets.map((a) => `${a.external_id} [${a.source}] (${a.severity}): ${a.title}`).join("; ");
    void sendToAlertChat(anchor, activeThreadId, `Correlate and compare these ${targets.length} selected queue alerts for shared IOCs, root cause, and batch closeout recommendations: ${list}`);
  }, [checkedAlerts, selectedAlert, onSelectAlert, markCopilotToggled, updatePrefs, showToast, sendToAlertChat, activeThreadId]);

  const embeddedCopilotProps: CopilotBaseProps = {
    alert: selectedAlert, selectedAlert, provider: selectedProvider, uiZoom,
    minimized: prefs.copilotMinimized, expanded: prefs.copilotExpanded, pinned: prefs.copilotPinned,
    floatingRect: prefs.floatingRect, dockedWidth: prefs.copilotDockWidth, selectedAlertCount: checkedAlerts.length,
    onOpen: () => { markCopilotToggled(); updatePrefs({ copilotOpen: true, copilotMinimized: false }); },
    onToggleMinimized: () => updatePrefs({ copilotMinimized: !prefs.copilotMinimized }),
    onToggleExpanded: () => updatePrefs({ copilotExpanded: !prefs.copilotExpanded }),
    onTogglePinned: () => updatePrefs({ copilotPinned: !prefs.copilotPinned }),
    onChangeFloatingRect: (floatingRect) => updatePrefs({ floatingRect }),
    onChangeDockedWidth: (copilotDockWidth) => updatePrefs({ copilotDockWidth }),
    onApplyToCloseoutNote: handleApplyCopilotToCloseout, onCorrelateSelected: handleCorrelateSelected,
    threads, activeThreadId, messages, liveStates, personas, currentUserId: currentAnalystId,
    killSwitchEngaged, defaultProvider: settings.llm_provider || "ollama", defaultModel: settings.llm_model || "",
    availableModels: [], providerStatus: {}, onSelectThread, onCreateThread: () => onCreateThread(),
    onDeleteThread, onSendMessage: (p, o) => sendToAlertChat(selectedAlert, o?.threadId || activeThreadId, p, o),
    onStopRun, onTyping, showThinking, showTools, showMatchedFindings, onToggleVisibility, chatSkills,
    activeRuns, toolConfigRevision, inlineError, llmBaseUrl: settings.llm_base_url || undefined,
    onOpenInTileWorkspace: onOpenInTileWorkspace ? (aid, tid, title) => onOpenInTileWorkspace(aid, tid, title) : undefined,
    onEscalateToSwarm: (alert) => {
      if (onEscalateToSwarm) {
        onEscalateToSwarm({
          scopeType: "queue",
          scopeId: alert.id,
          scopeLabel: alert.title || alert.external_id,
          tenantId: alert.tenant_id,
        });
      } else {
        onOpenView("swarm");
      }
    },
    onTeachKnowledge: (a) => void onTeachFromAlert({ tenantId: a.tenant_id || "global", title: `Triage Pattern: ${a.title}`, lesson: `${a.ai_triage?.executive_summary || a.summary || a.title}` }),
    savedCommands,
    onRecordSavedCommandUse,
    onOpenSavedCommandsModal,
  };

  const copilotBaseProps: CopilotBaseProps = {
    ...embeddedCopilotProps, toolCatalog: availableTools, alert: copilotAlert, provider: copilotProvider,
    threads: isPinnedDifferent ? pinnedThreads : threads, activeThreadId: isPinnedDifferent ? pinnedThreadId : activeThreadId,
    messages: isPinnedDifferent ? pinnedMessages : messages, liveStates: isPinnedDifferent ? pinnedLiveStates : liveStates,
    onSelectThread: isPinnedDifferent ? setPinnedThreadId : onSelectThread,
    onCreateThread: isPinnedDifferent && copilotAlert
      ? () => { void soclensApi.createAlertThread(copilotAlert.id, "Follow-up Triage").then((t) => { if (t?.id) { setPinnedThreads((prev) => [...prev, t]); setPinnedThreadId(t.id); } }).catch(() => {}); }
      : () => onCreateThread(),
    onTyping: isPinnedDifferent && copilotAlert
      ? (active) => { void soclensApi.updateTypingPresence("queue", copilotAlert.id, pinnedThreadId, active); }
      : onTyping,
    onSendMessage: (p, o) => sendToAlertChat(copilotAlert, o?.threadId || (isPinnedDifferent ? pinnedThreadId : activeThreadId), p, o),
  };

  const handleResetFilters = () => {
    setActivePresetId("");
    setDisabledSources(new Set());
    setSearch("");
    setTenantFilter("__all__");
    setSeverity("ALL");
    setLifecycle("ALL");
    setVerdictFilter("__all__");
    setTimeframe("any");
  };

  return (
    <div data-testid="queue-view" className="sl-queue-shell relative flex h-full min-h-0 flex-col bg-background">
      <div ref={workbenchRef} className="relative flex min-h-0 flex-1 overflow-hidden">
        {!inspectorExpanded && (
          <div data-testid="queue-left-pane" className="flex min-h-0 min-w-[320px] flex-1 flex-col overflow-hidden">
            <QueueHeaderBar
              visibleCount={filtered.length} totalCount={items.length} presets={allPresets} activePresetId={activePresetId}
              sources={dynamicSources} allSourcesEnabled={disabledSources.size === 0} timeframe={timeframe}
              customFrom={customFrom} customTo={customTo} search={search} tenantFilter={tenantFilter}
              tenants={distinctTenants} severity={severity} lifecycle={lifecycle} verdictFilter={verdictFilter}
              syncing={syncing} triagingCount={activeTriagingIds.size} visibleCols={visibleCols} columnOrder={columnOrder} density={prefs.density}
              autoAdvance={prefs.autoAdvanceOnClose} copilotOpen={externalCopilotVisible} copilotMode={effectiveCopilotMode}
              searchInputRef={searchInputRef}
              onSelectPreset={(id) => { setActivePresetId((c) => (c === id ? "" : id)); setLifecycle("ALL"); setSeverity("ALL"); }}
              onSaveCurrentPreset={(label) => {
                const custom: QueuePreset = {
                  id: `custom_${Date.now()}`, label, builtin: false,
                  severities: severity !== "ALL" ? [severity.toLowerCase()] : undefined,
                  statuses: lifecycle === "OPEN" ? ["new", "in_progress", "pending"] : lifecycle === "CLOSED" ? ["closed", "resolved"] : undefined,
                  sources: disabledSources.size > 0 ? dynamicSources.filter((s) => s.enabled).map((s) => s.id) : undefined,
                };
                updatePrefs({ customPresets: [...(prefs.customPresets ?? []), custom] }); setActivePresetId(custom.id);
              }}
              onDeleteCustomPreset={(id) => {
                updatePrefs({ customPresets: (prefs.customPresets ?? []).filter((p) => p.id !== id) });
                if (activePresetId === id) setActivePresetId("");
              }}
              onToggleSource={(id) => setDisabledSources((prev) => { const n = new Set(prev); if (n.has(id)) n.delete(id); else n.add(id); return n; })}
              onEnableAllSources={() => setDisabledSources(new Set())}
              onTimeframeChange={setTimeframe} onCustomFromChange={setCustomFrom} onCustomToChange={setCustomTo}
              onSearchChange={setSearch} onTenantFilterChange={setTenantFilter}
              onSeverityChange={(v) => { setSeverity(v); setActivePresetId(""); }}
              onLifecycleChange={(v) => { setLifecycle(v); setActivePresetId(""); }}
              onVerdictFilterChange={setVerdictFilter}
              onToggleColumn={(col) => updatePrefs({ visibleCols: { ...visibleCols, [col]: !visibleCols[col] } })}
              onMoveColumn={handleMoveColumn}
              onResetColumns={() => updatePrefs({ visibleCols: { ...DEFAULT_VISIBLE_COLS }, columnOrder: [...DEFAULT_QUEUE_COLUMN_ORDER] })}
              onDensityChange={(d) => updatePrefs({ density: d })}
              onToggleAutoAdvance={() => updatePrefs({ autoAdvanceOnClose: !prefs.autoAdvanceOnClose })}
              onToggleCopilot={handleToggleCopilot}
              onRefreshQueue={() => void handleRefreshQueue()}
              onResetFilters={handleResetFilters}
              onOpenShiftHandoff={() => setShiftHandoffOpen(true)}
            />

            {syncFeedback && (
              <div role={syncFeedback.isError ? "alert" : "status"}
                className={cn("flex shrink-0 items-center justify-between gap-2 border-b px-3.5 py-1.5 text-xs", syncFeedback.isError ? "border-destructive/60 bg-destructive-bg text-destructive-bright" : "border-border bg-bar text-foreground")}>
                <span className="truncate">{syncFeedback.text}</span>
                <Button type="button" variant="ghost" size="xs" onClick={() => setSyncFeedback(null)}>Dismiss</Button>
              </div>
            )}

            <QueueTable
              items={filtered} totalItemCount={items.length} selectedAlert={selectedAlert}
              checkedIds={checkedIds} checkedAlerts={checkedAlerts} providers={providers}
              visibleCols={visibleCols} columnOrder={columnOrder} density={prefs.density}
              sortKey={sortKey} sortDir={sortDir} syncing={syncing} triagingAlertIds={activeTriagingIds} paneWidth={queuePaneWidth}
              slaConfig={slaConfig} onSelectAlert={onSelectAlert} onToggleChecked={toggleChecked}
              onToggleAllVisible={() => setCheckedIds(filtered.every((f) => checkedIds.has(f.id)) ? new Set() : new Set(filtered.map((f) => f.id)))}
              onClearChecked={() => setCheckedIds(new Set())}
              onSort={(k) => { if (sortKey === k) setSortDir((d) => (d === "asc" ? "desc" : "asc")); else { setSortKey(k); setSortDir("desc"); } }}
              onReorderColumn={handleReorderColumn} onCorrelateSelected={handleCorrelateSelected} onOpenBulkCloseout={() => setCloseModalOpen(true)}
              onBulkAssignToSelf={async () => {
                let ok = 0; let lastErr = "";
                for (const a of checkedAlerts) {
                  try { await onAssignToSelf(a.id); ok += 1; } catch (err) { lastErr = formatIpcError(err); }
                }
                if (lastErr) showToast(`Assigned ${ok}/${checkedAlerts.length} alert(s); error: ${lastErr}`, true);
                else showToast(`Assigned ${ok} alert(s) to you.`);
              }}
              onRefreshQueue={() => void handleRefreshQueue()} onResetFilters={handleResetFilters} onOpenView={onOpenView}
            />
          </div>
        )}

        {selectedAlert && !inspectorExpanded && (
          <div
            role="separator" aria-orientation="vertical" aria-label="Resize Alert Inspector"
            aria-valuenow={inspectorPct} aria-valuemin={36} aria-valuemax={68} tabIndex={0}
            data-dragging={draggingSplit ? "true" : undefined} onPointerDown={startSplitResize}
            onKeyDown={(e) => {
              if (e.key === "ArrowLeft") { e.preventDefault(); updatePrefs({ inspectorWidthPct: Math.min(68, inspectorPct + 2) }); }
              else if (e.key === "ArrowRight") { e.preventDefault(); updatePrefs({ inspectorWidthPct: Math.max(36, inspectorPct - 2) }); }
            }}
            className="sl-resize-gutter"
          />
        )}

        {selectedAlert && selectedProvider && (
          <aside data-testid="queue-inspector-drawer" role="region" aria-label="Alert Details" style={{ width: inspectorStyleWidth }}
            className={cn("min-w-[440px] shrink-0 overflow-hidden", inspectorExpanded ? "flex-1" : "max-w-[1800px]")}>
            <QueueInspectorSheet
              alert={selectedAlert} provider={selectedProvider} similarAlerts={similarAlerts}
              dockTab={dockTab} expanded={inspectorExpanded} triaging={activeTriagingIds.has(selectedAlert.id)} submittingCloseout={submittingCloseout}
              closeoutNote={closeoutNote} selectedActionId={selectedActionId} selectedDisposition={selectedDisposition}
              selectedStatus={selectedStatus} teachKnowledge={teachKnowledge} safetyConfirmed={safetyConfirmed}
              noteTextareaRef={noteTextareaRef} copilotOpen={externalCopilotVisible}
              copilotBaseProps={copilotBaseProps} embeddedCopilotProps={embeddedCopilotProps}
              notesLoading={notesLoading} addingNote={addingNote} customCloseButtons={customCloseButtons}
              onAddCustomCloseButton={handleAddCustomCloseButton} onDeleteCustomCloseButton={handleDeleteCustomCloseButton}
              onRefreshNotes={() => loadAlertNotes(selectedAlert.id)} onAddNoteOnly={handleAddNoteOnly}
              onDockTabChange={handleDockTabChange} onToggleExpanded={() => setInspectorExpanded((v) => !v)}
              onCloseDrawer={() => { setInspectorExpanded(false); onCloseDrawer(); }}
              onCloseoutNoteChange={setCloseoutNote} onSelectActionId={setSelectedActionId}
              onSelectDisposition={setSelectedDisposition} onSelectStatus={setSelectedStatus}
              onToggleTeachKnowledge={setTeachKnowledge} onSafetyConfirmedChange={setSafetyConfirmed}
              onRunAiTriage={(force) => handleRunTriage(selectedAlert.id, force)}
              onRefineNote={handleRefineNote} onApproveAndClose={(confirmed) => handleApproveAndClose(confirmed)}
              onAssignToSelf={handleAssignAlertToSelf} assigning={assigningAlertId === selectedAlert.id}
              onOpenInSource={handleOpenInSource} openingEventLink={openingEventLinkId === selectedAlert.id}
              onPivotToHunt={onPivotToHunt} onTeachFromAlert={onTeachFromAlert} onOpenView={onOpenView}
              onPivotToOsint={onPivotToOsint} onSelectSimilarAlert={onSelectAlert}
              onAskCopilot={(prompt) => {
                if (dockTab !== "chat") { markCopilotToggled(); updatePrefs({ copilotOpen: true, copilotMinimized: false, copilotPinned: false }); }
                void sendToAlertChat(selectedAlert, activeThreadId, prompt);
              }}
              onSwitchCopilotMode={handleSwitchCopilotMode}
              onCloseCopilot={() => { markCopilotToggled(); updatePrefs({ copilotOpen: false }); }}
              onOpenCopilot={() => { markCopilotToggled(); updatePrefs({ copilotOpen: true, copilotMinimized: false }); }}
              onEscalateOpenCopilot={handleEscalateOpenCopilot} onQueueMutated={onSynced}
              enabledIntegrations={enabledIntegrations} configuredSecrets={configuredSecrets} settings={settings}
              closeoutDialogOpen={closeoutDialogOpen} closeoutDialogMode={closeoutDialogMode}
              onCloseoutDialogOpenChange={setCloseoutDialogOpen} onCloseoutDialogModeChange={setCloseoutDialogMode}
            />
          </aside>
        )}

        {(showDockedCopilot || showFloatingCopilot) && copilotAlert && (
          <QueueCopilotShell
            {...copilotBaseProps}
            mode={showDockedCopilot ? "docked" : "floating"}
            open={effectiveCopilotOpen}
            onChangeMode={handleSwitchCopilotMode}
            onClose={() => { markCopilotToggled(); updatePrefs({ copilotOpen: false, copilotMinimized: false }); }}
          />
        )}
      </div>

      {toastMsg && (
        <div
          role={toastMsg.isError ? "alert" : "status"}
          className={cn(
            "fixed bottom-9 left-4 z-50 flex max-w-[calc(100vw-2rem)] items-center gap-2 rounded-lg border bg-popover px-3.5 py-2 text-xs font-medium shadow-2xl",
            toastMsg.isError ? "border-destructive/60 text-destructive-bright" : "border-ok/60 text-bright",
          )}
        >
          {toastMsg.isError ? <AlertTriangle className="h-4 w-4 shrink-0 text-destructive-bright" /> : <CheckCircle2 className="h-4 w-4 shrink-0 text-ok-bright" />}
          <span>{toastMsg.text}</span>
        </div>
      )}

      <QueueCloseoutModals
        closeModalOpen={closeModalOpen} onCloseModalOpenChange={setCloseModalOpen}
        closeTargets={closeTargets} providers={providers} messages={messages}
        enabledIntegrations={enabledIntegrations} configuredSecrets={configuredSecrets} settings={settings}
        onQueueMutated={onSynced} onBulkCloseout={onBulkCloseout} onCloseout={onCloseout}
        onClearChecked={() => setCheckedIds(new Set())} onShowToast={showToast}
        shiftHandoffOpen={shiftHandoffOpen} onShiftHandoffOpenChange={setShiftHandoffOpen}
        items={items} slaConfig={slaConfig} currentAnalystId={currentAnalystId}
        onSaveSlaConfig={(next) => {
          setSlaConfig(next);
          try { localStorage.setItem("soclens.queue.slaConfig", JSON.stringify(next)); } catch { /* ignore */ }
        }}
      />
    </div>
  );
}
