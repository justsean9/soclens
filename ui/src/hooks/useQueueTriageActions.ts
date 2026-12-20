import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { formatIpcError, soclensApi } from "../ipc/client";
import {
  isAlertClosed,
  isStatusClosed,
  matchProviderDispositionValue,
  matchProviderStatusValue,
} from "../lib/alertProviders";
import {
  canQuickReopenInProgress,
  canQuickStartInProgress,
  dispositionValuesEqual,
  findInProgressStatusOption,
  getAllowedTargetStatuses,
  getDispositionValidationError,
  isAlertClosedByWorkflow,
  isDispositionValidForTarget,
  isInProgressStatus,
  isTransitionAllowed,
  statusValuesEqual,
} from "../lib/esWorkflow/workflow";
import { formatCompactExternalId } from "../lib/queueFormatters";
import { getHydratedAlertDescription } from "../lib/queueHydrate";
import { formatSyncReportSummary } from "../lib/settingsUtils";
import type { AlertQueueItem, ProviderDescriptor, QueueUiPrefs } from "../types";
import type { RefineStyle } from "../views/queue/AiTriageCloseoutCard";
import type { CloseoutDialogMode } from "../views/queue/QueueCloseoutDialog";

export interface CloseoutSeed {
  status?: string;
  disposition?: string;
  note?: string;
  actionId?: string;
}

export interface QuickCloseArgs {
  status: string;
  disposition: string;
  comment: string;
  actionId?: string;
}

export interface UseQueueTriageActionsOptions {
  items: AlertQueueItem[];
  filtered: AlertQueueItem[];
  selectedAlert: AlertQueueItem | null;
  selectedProvider: ProviderDescriptor | null;
  prefs: QueueUiPrefs;
  propTriagingAlertIds?: ReadonlySet<string>;
  mountedRef: React.MutableRefObject<boolean>;
  resolveProv: (src: string) => ProviderDescriptor;
  onSelectAlert: (alert: AlertQueueItem) => void;
  onAssignToSelf: (alertId: string) => Promise<void>;
  onRunAiTriage?: (alertId: string, force?: boolean) => Promise<AlertQueueItem | null | undefined>;
  onRefineCloseoutNote?: (alertId: string, note: string, style: RefineStyle, disposition: string) => Promise<string>;
  onExecuteProviderAction?: (args: {
    alertId: string;
    actionId: string;
    status: string;
    disposition: string;
    comment: string;
    teachKnowledge: boolean;
    extraParams?: Record<string, unknown>;
  }) => Promise<{ upstream_synced?: boolean; upstream_message: string } | null | undefined>;
  onFindSimilarAlerts?: (alertId: string) => Promise<AlertQueueItem[]>;
  onFetchAlertNotes?: (alertId: string) => Promise<unknown>;
  onAddAlertNote?: (alertId: string, note: string) => Promise<{ upstream_synced?: boolean; upstream_message: string } | null | undefined>;
  onSynced: () => Promise<void> | void;
  onStatus?: (msg: string) => void;
  showToast: (text: string, isError?: boolean) => void;
}

function resolveActionIdForTarget(
  provider: ProviderDescriptor,
  targetStatus: string,
  targetDisposition: string,
  wasClosed: boolean,
  explicitActionId?: string,
): string {
  if (explicitActionId && explicitActionId.trim()) return explicitActionId.trim();
  const targetIsClosed = isStatusClosed(targetStatus, provider);
  if (wasClosed && !targetIsClosed) {
    return provider.actions.find((a) => a.id === "reopen_in_progress")?.id ?? "reopen_in_progress";
  }
  if (!wasClosed && isInProgressStatus(targetStatus, provider)) {
    return provider.actions.find((a) => a.id === "mark_in_progress")?.id ?? "mark_in_progress";
  }
  const byCustomCode = provider.actions.find((a) => a.id === `close_es_status_${targetStatus.trim()}`);
  if (byCustomCode) return byCustomCode.id;
  const byExact = provider.actions.find(
    (a) =>
      statusValuesEqual(a.default_status, targetStatus, provider) &&
      dispositionValuesEqual(a.default_disposition, targetDisposition, provider),
  );
  if (byExact) return byExact.id;
  const byStatus = provider.actions.find((a) => statusValuesEqual(a.default_status, targetStatus, provider));
  return byStatus?.id ?? provider.actions[0]?.id ?? "close";
}

export function useQueueTriageActions({
  items, filtered, selectedAlert, selectedProvider, prefs, propTriagingAlertIds,
  mountedRef, resolveProv, onSelectAlert, onAssignToSelf, onRunAiTriage,
  onRefineCloseoutNote, onExecuteProviderAction, onFindSimilarAlerts,
  onFetchAlertNotes, onAddAlertNote, onSynced, onStatus, showToast,
}: UseQueueTriageActionsOptions) {
  const [closeoutDialogOpen, setCloseoutDialogOpen] = useState(false);
  const [closeoutDialogMode, setCloseoutDialogMode] = useState<CloseoutDialogMode>("closeout");
  const [closeoutNote, setCloseoutNote] = useState("");
  const [noteDraft, setNoteDraft] = useState("");
  const [noteDirty, setNoteDirty] = useState(false);
  const [selectedActionId, setSelectedActionId] = useState("");
  const [selectedDisposition, setSelectedDisposition] = useState("undetermined");
  const [selectedStatus, setSelectedStatus] = useState("closed");
  const [teachKnowledge, setTeachKnowledge] = useState(false);
  const [safetyConfirmed, setSafetyConfirmed] = useState(false);
  const [localTriagingIds, setLocalTriagingIds] = useState<Set<string>>(() => new Set());
  const [openingEventLinkId, setOpeningEventLinkId] = useState<string | null>(null);
  const [submittingCloseout, setSubmittingCloseout] = useState(false);
  const [quickActionBusyId, setQuickActionBusyId] = useState<string | null>(null);
  const [notesLoading, setNotesLoading] = useState(false);
  const [addingNote, setAddingNote] = useState(false);
  const [similarAlerts, setSimilarAlerts] = useState<AlertQueueItem[]>([]);
  const [assigningAlertId, setAssigningAlertId] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);

  const lastAutoFetchedNotesIdRef = useRef<string | null>(null);
  const localInFlightTriageRef = useRef<Set<string>>(new Set());
  const pendingOpenCloseoutDialogRef = useRef(false);
  const pendingSeedRef = useRef<CloseoutSeed | null>(null);
  const selectedAlertIdRef = useRef<string | null>(selectedAlert?.id ?? null);
  useLayoutEffect(() => { selectedAlertIdRef.current = selectedAlert?.id ?? null; }, [selectedAlert?.id]);
  const notesSeqRef = useRef(0);

  const loadAlertNotes = useCallback(async (alertId: string) => {
    const seq = ++notesSeqRef.current;
    setNotesLoading(true);
    try { await onFetchAlertNotes?.(alertId); }
    catch (err) { if (mountedRef.current && seq === notesSeqRef.current) onStatus?.(`Failed to load alert notes: ${formatIpcError(err)}`); }
    finally { if (mountedRef.current && seq === notesSeqRef.current) setNotesLoading(false); }
  }, [onFetchAlertNotes, onStatus, mountedRef]);

  // Reset standalone Add Note composer strictly when switching alerts (never clobbered by AI triage updates).
  useEffect(() => {
    setNoteDraft("");
  }, [selectedAlert?.id]);

  useEffect(() => {
    if (!selectedAlert || !selectedProvider) { setSimilarAlerts([]); return; }
    const ai = selectedAlert.ai_triage;
    const allowedTargets = getAllowedTargetStatuses(selectedAlert.status, selectedProvider);
    const enforced = Boolean(selectedProvider.workflow_enforced);

    if (pendingSeedRef.current) {
      const seed = pendingSeedRef.current;
      pendingSeedRef.current = null;
      if (seed.status !== undefined) setSelectedStatus(seed.status);
      if (seed.disposition !== undefined) setSelectedDisposition(seed.disposition);
      if (seed.actionId !== undefined) setSelectedActionId(seed.actionId);
      if (seed.note !== undefined) setCloseoutNote(seed.note);
    } else if (isAlertClosed(selectedAlert, selectedProvider)) {
      if (enforced && allowedTargets.length > 0 && !isTransitionAllowed(selectedAlert.status, selectedAlert.status, selectedProvider)) {
        const reopenTarget = allowedTargets[0];
        const reopenAct = selectedProvider.actions.find((a) => a.id === "reopen_in_progress");
        setSelectedActionId(reopenAct?.id ?? "reopen_in_progress");
        setSelectedStatus(reopenTarget.value);
        setSelectedDisposition(matchProviderDispositionValue(selectedAlert.disposition, selectedProvider, ""));
      } else {
        const aiAct = selectedProvider.actions.find((a) => a.id === ai?.recommended_action_id);
        const safeClosedAiAct = aiAct && isStatusClosed(aiAct.default_status, selectedProvider) ? aiAct : undefined;
        const matchingClosedAct = safeClosedAiAct ?? selectedProvider.actions.find(
          (a) =>
            isStatusClosed(a.default_status, selectedProvider) &&
            matchProviderDispositionValue(a.default_disposition, selectedProvider) ===
              matchProviderDispositionValue(selectedAlert.disposition, selectedProvider),
        );
        setSelectedActionId(matchingClosedAct?.id ?? "");
        setSelectedStatus(matchProviderStatusValue(selectedAlert.status, selectedProvider, selectedAlert.status || "closed"));
        setSelectedDisposition(matchProviderDispositionValue(selectedAlert.disposition, selectedProvider, selectedAlert.disposition || "undetermined"));
      }
      const hydratedSummary = getHydratedAlertDescription(selectedAlert);
      setCloseoutNote(selectedAlert.closeout_note || ai?.draft_closeout_note || (hydratedSummary ? `Verified ${formatCompactExternalId(selectedAlert.external_id)}: ${hydratedSummary}` : ""));
    } else {
      const allowedActions = enforced
        ? selectedProvider.actions.filter((a) => isTransitionAllowed(selectedAlert.status, a.default_status, selectedProvider))
        : selectedProvider.actions;
      const aiAct = allowedActions.find((a) => a.id === ai?.recommended_action_id);
      const recAct = aiAct ?? allowedActions[0] ?? selectedProvider.actions[0];
      const rawTargetStatus = ai?.recommended_status || recAct?.default_status || "closed";
      const matchedTargetStatus = matchProviderStatusValue(rawTargetStatus, selectedProvider);
      const effectiveStatus =
        enforced && allowedTargets.length > 0 && !isTransitionAllowed(selectedAlert.status, matchedTargetStatus, selectedProvider)
          ? allowedTargets[0].value
          : matchedTargetStatus;
      const candidateDisp = matchProviderDispositionValue(
        ai?.recommended_disposition || recAct?.default_disposition || selectedAlert.disposition || "undetermined",
        selectedProvider,
      );
      setSelectedActionId(recAct?.id ?? "");
      setSelectedStatus(effectiveStatus);
      setSelectedDisposition(
        enforced && isStatusClosed(effectiveStatus, selectedProvider) && !isDispositionValidForTarget(effectiveStatus, candidateDisp, selectedProvider)
          ? ""
          : candidateDisp,
      );
      const hydratedSummary = getHydratedAlertDescription(selectedAlert);
      setCloseoutNote(selectedAlert.closeout_note || ai?.draft_closeout_note || (hydratedSummary ? `Verified ${formatCompactExternalId(selectedAlert.external_id)}: ${hydratedSummary}` : ""));
    }

    setNoteDirty(false);
    setTeachKnowledge(false);
    if (pendingOpenCloseoutDialogRef.current) pendingOpenCloseoutDialogRef.current = false;
    else setCloseoutDialogOpen(false);
    let cancelled = false;
    if (onFindSimilarAlerts) {
      void onFindSimilarAlerts(selectedAlert.id)
        .then((list) => { if (!cancelled && mountedRef.current) setSimilarAlerts(list); })
        .catch((err) => { if (!cancelled && mountedRef.current) onStatus?.(`Failed to load similar alerts: ${formatIpcError(err)}`); });
    }
    return () => { cancelled = true; };
  }, [selectedAlert?.id, selectedAlert?.status, selectedAlert?.ai_triage?.triaged_at, selectedProvider?.id, selectedProvider?.workflow_enforced, onFindSimilarAlerts, onStatus, mountedRef]);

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

  const openCloseoutWithSeed = useCallback((alert: AlertQueueItem, seed: CloseoutSeed) => {
    if (selectedAlertIdRef.current !== alert.id) {
      pendingOpenCloseoutDialogRef.current = true;
      pendingSeedRef.current = seed;
      onSelectAlert(alert);
    } else {
      if (seed.status !== undefined) setSelectedStatus(seed.status);
      if (seed.disposition !== undefined) setSelectedDisposition(seed.disposition);
      if (seed.actionId !== undefined) setSelectedActionId(seed.actionId);
      if (seed.note !== undefined && seed.note.trim()) setCloseoutNote(seed.note);
    }
    setCloseoutDialogMode("closeout");
    setCloseoutDialogOpen(true);
  }, [onSelectAlert]);

  const handleOpenInSource = useCallback(async (alertId: string) => {
    const target = items.find((i) => i.id === alertId) ?? selectedAlert;
    const prov = target ? resolveProv(target.source) : null;
    setOpeningEventLinkId(alertId);
    try {
      await soclensApi.openAlertEventUrl(alertId);
      showToast(`Opened ${target?.external_id || alertId} in ${prov?.display_name || "source system"}.`);
    } catch (err) { showToast(`Unable to open event link: ${formatIpcError(err)}`, true); }
    finally { setOpeningEventLinkId((curr) => (curr === alertId ? null : curr)); }
  }, [items, selectedAlert, resolveProv, showToast]);

  const handleAssignAlertToSelf = useCallback(async (alertId: string) => {
    if (!alertId || assigningAlertId === alertId) return;
    const target = items.find((i) => i.id === alertId) ?? selectedAlert;
    setAssigningAlertId(alertId);
    try { await onAssignToSelf(alertId); showToast(`Assigned ${target?.external_id || alertId} to self.`); }
    catch (err) { showToast(formatIpcError(err), true); }
    finally { setAssigningAlertId((curr) => (curr === alertId ? null : curr)); }
  }, [assigningAlertId, items, selectedAlert, onAssignToSelf, showToast]);

  const handleRunTriage = useCallback(async (alertId: string, force = true) => {
    if (!alertId || localInFlightTriageRef.current.has(alertId) || propTriagingAlertIds?.has(alertId)) return;
    localInFlightTriageRef.current.add(alertId);
    setLocalTriagingIds((prev) => new Set(prev).add(alertId));
    try {
      if (onRunAiTriage) {
        const u = await onRunAiTriage(alertId, force);
        if (selectedAlertIdRef.current === alertId && u?.ai_triage?.draft_closeout_note) {
          setCloseoutNote(u.ai_triage.draft_closeout_note); setNoteDirty(false);
        }
      }
    } catch (err) { showToast(err instanceof Error ? err.message : String(err), true); }
    finally {
      localInFlightTriageRef.current.delete(alertId);
      setLocalTriagingIds((prev) => { if (!prev.has(alertId)) return prev; const n = new Set(prev); n.delete(alertId); return n; });
    }
  }, [onRunAiTriage, propTriagingAlertIds, showToast]);

  const handleRefineNote = useCallback(async (style: RefineStyle) => {
    if (!selectedAlert || !onRefineCloseoutNote) return;
    setCloseoutNote(await onRefineCloseoutNote(selectedAlert.id, closeoutNote, style, selectedDisposition));
    setNoteDirty(true);
  }, [selectedAlert, onRefineCloseoutNote, closeoutNote, selectedDisposition]);

  const handleAddNoteOnly = useCallback(async (noteText: string): Promise<boolean> => {
    if (!selectedAlert || !selectedProvider || !noteText.trim() || !onAddAlertNote) return false;
    setAddingNote(true);
    try {
      const res = await onAddAlertNote(selectedAlert.id, noteText.trim());
      if (res && res.upstream_synced === false && /failed/i.test(res.upstream_message)) { showToast(res.upstream_message, true); return false; }
      setNoteDraft("");
      showToast(res?.upstream_message || `Added note to ${selectedAlert.external_id} in ${selectedProvider.display_name}`);
      return true;
    } catch (err) { showToast(formatIpcError(err), true); return false; }
    finally { setAddingNote(false); }
  }, [selectedAlert, selectedProvider, onAddAlertNote, showToast]);

  const handleQuickStartInProgress = useCallback(async (alert: AlertQueueItem): Promise<boolean> => {
    if (!onExecuteProviderAction) return false;
    const prov = resolveProv(alert.source);
    if (!canQuickStartInProgress(alert, prov)) {
      showToast(`Cannot transition ${formatCompactExternalId(alert.external_id)} to In-progress.`, true);
      return false;
    }
    const inProgOpt = findInProgressStatusOption(prov);
    const targetStatus = inProgOpt?.value ?? "in_progress";
    const actionId = prov.actions.find((a) => a.id === "mark_in_progress")?.id ?? "mark_in_progress";
    setQuickActionBusyId(alert.id);
    try {
      const res = await onExecuteProviderAction({
        alertId: alert.id,
        actionId,
        status: targetStatus,
        disposition: "",
        comment: "",
        teachKnowledge: false,
      });
      if (res && res.upstream_synced === false && /failed/i.test(res.upstream_message)) {
        showToast(res.upstream_message, true);
        return false;
      }
      showToast(`Moved ${formatCompactExternalId(alert.external_id)} to In-progress in ${prov.display_name}.`);
      return true;
    } catch (err) {
      showToast(formatIpcError(err), true);
      return false;
    } finally {
      setQuickActionBusyId((curr) => (curr === alert.id ? null : curr));
    }
  }, [onExecuteProviderAction, resolveProv, showToast]);

  const handleQuickReopenInProgress = useCallback(async (alert: AlertQueueItem): Promise<boolean> => {
    if (!onExecuteProviderAction) return false;
    const prov = resolveProv(alert.source);
    if (!isAlertClosedByWorkflow(alert, prov) || !canQuickReopenInProgress(alert, prov)) {
      showToast(`Cannot reopen ${formatCompactExternalId(alert.external_id)} in ${prov.display_name}.`, true);
      return false;
    }
    const inProgOpt = findInProgressStatusOption(prov);
    const targetStatus = inProgOpt?.value ?? "in_progress";
    const actionId = prov.actions.find((a) => a.id === "reopen_in_progress")?.id ?? "reopen_in_progress";
    setQuickActionBusyId(alert.id);
    try {
      const res = await onExecuteProviderAction({
        alertId: alert.id,
        actionId,
        status: targetStatus,
        disposition: "",
        comment: "",
        teachKnowledge: false,
      });
      if (res && res.upstream_synced === false && /failed/i.test(res.upstream_message)) {
        showToast(res.upstream_message, true);
        return false;
      }
      showToast(`Reopened ${formatCompactExternalId(alert.external_id)} to In-progress in ${prov.display_name}.`);
      return true;
    } catch (err) {
      showToast(formatIpcError(err), true);
      return false;
    } finally {
      setQuickActionBusyId((curr) => (curr === alert.id ? null : curr));
    }
  }, [onExecuteProviderAction, resolveProv, showToast]);

  const handleQuickCloseAlert = useCallback(async (alert: AlertQueueItem, args: QuickCloseArgs): Promise<boolean> => {
    if (!onExecuteProviderAction) return false;
    const prov = resolveProv(alert.source);
    if (prov.workflow_enforced && !isTransitionAllowed(alert.status, args.status, prov)) {
      showToast(`Transition to "${args.status}" is blocked by ${prov.display_name} workflow.`, true);
      return false;
    }
    const dispErr = getDispositionValidationError(args.status, args.disposition, prov);
    if (dispErr) {
      showToast(dispErr, true);
      return false;
    }
    const wasClosed = isAlertClosed(alert, prov);
    const nextOpen = prefs.autoAdvanceOnClose && !wasClosed && selectedAlert?.id === alert.id
      ? filtered.find((a) => a.id !== alert.id && !isAlertClosed(a, resolveProv(a.source)))
      : undefined;
    const actionId = resolveActionIdForTarget(prov, args.status, args.disposition, wasClosed, args.actionId);
    setQuickActionBusyId(alert.id);
    try {
      const res = await onExecuteProviderAction({
        alertId: alert.id,
        actionId,
        status: args.status,
        disposition: args.disposition,
        comment: args.comment.trim(),
        teachKnowledge: false,
      });
      if (res && res.upstream_synced === false && /failed/i.test(res.upstream_message)) {
        showToast(res.upstream_message, true);
        return false;
      }
      if (nextOpen) {
        onSelectAlert(nextOpen);
        showToast(`Closed ${formatCompactExternalId(alert.external_id)} · Loaded ${formatCompactExternalId(nextOpen.external_id)}`);
      } else {
        showToast(`Closed ${formatCompactExternalId(alert.external_id)} in ${prov.display_name}.`);
      }
      return true;
    } catch (err) {
      showToast(formatIpcError(err), true);
      return false;
    } finally {
      setQuickActionBusyId((curr) => (curr === alert.id ? null : curr));
    }
  }, [onExecuteProviderAction, resolveProv, showToast, prefs.autoAdvanceOnClose, selectedAlert?.id, filtered, onSelectAlert]);

  const handleBulkMarkInProgress = useCallback(async (targets: AlertQueueItem[]): Promise<void> => {
    if (!onExecuteProviderAction || targets.length === 0) return;
    const eligible = targets.filter((a) => canQuickStartInProgress(a, resolveProv(a.source)));
    if (eligible.length === 0) {
      showToast("No selected alerts can transition to In-progress.");
      return;
    }
    let ok = 0;
    let lastErr = "";
    for (const alert of eligible) {
      const prov = resolveProv(alert.source);
      const inProgOpt = findInProgressStatusOption(prov);
      try {
        await onExecuteProviderAction({
          alertId: alert.id,
          actionId: prov.actions.find((a) => a.id === "mark_in_progress")?.id ?? "mark_in_progress",
          status: inProgOpt?.value ?? "in_progress",
          disposition: "",
          comment: "",
          teachKnowledge: false,
        });
        ok += 1;
      } catch (err) {
        lastErr = formatIpcError(err);
      }
    }
    showToast(
      lastErr
        ? `Moved ${ok}/${eligible.length} alert(s) to In-progress; error: ${lastErr}`
        : `Moved ${ok} alert(s) to In-progress.`,
      Boolean(lastErr),
    );
  }, [onExecuteProviderAction, resolveProv, showToast]);

  const handleApproveAndClose = useCallback(async (explicitConfirmed?: boolean): Promise<boolean> => {
    if (!selectedAlert || !selectedProvider) return false;
    const isConfirmed = explicitConfirmed ?? safetyConfirmed;
    if (safetyGateRequired && !isConfirmed) {
      showToast("Confirmation required before executing this action — check the confirmation box first.");
      return false;
    }
    if (selectedProvider.workflow_enforced && !isTransitionAllowed(selectedAlert.status, selectedStatus, selectedProvider)) {
      showToast(`Transition to "${selectedStatus}" is blocked by ${selectedProvider.display_name} workflow.`, true);
      return false;
    }
    const dispErr = getDispositionValidationError(selectedStatus, selectedDisposition, selectedProvider);
    if (dispErr) {
      showToast(dispErr, true);
      return false;
    }
    setSubmittingCloseout(true);
    const wasClosed = isAlertClosed(selectedAlert, selectedProvider);
    const targetIsClosed = isStatusClosed(selectedStatus, selectedProvider);
    const nextOpen = prefs.autoAdvanceOnClose && !wasClosed && targetIsClosed
      ? filtered.find((a) => a.id !== selectedAlert.id && !isAlertClosed(a, resolveProv(a.source)))
      : undefined;
    const effectiveActionId = resolveActionIdForTarget(
      selectedProvider,
      selectedStatus,
      selectedDisposition,
      wasClosed,
      selectedActionId,
    );
    const effectiveDisposition =
      !targetIsClosed && (effectiveActionId === "mark_in_progress" || effectiveActionId === "reopen_in_progress")
        ? ""
        : selectedDisposition;
    try {
      if (!onExecuteProviderAction) return false;
      const res = await onExecuteProviderAction({
        alertId: selectedAlert.id,
        actionId: effectiveActionId,
        status: selectedStatus,
        disposition: effectiveDisposition,
        comment: closeoutNote.trim(),
        teachKnowledge,
        extraParams: isConfirmed ? { confirm_destructive: true } : undefined,
      });
      if (res && !res.upstream_synced && /failed/i.test(res.upstream_message)) { setSafetyConfirmed(false); showToast(res.upstream_message, true); return false; }
      setSafetyConfirmed(false); setNoteDirty(false);
      const verb = wasClosed && !targetIsClosed ? "Reopened" : !targetIsClosed ? "Updated" : wasClosed ? "Updated" : "Closed";
      if (nextOpen) { onSelectAlert(nextOpen); showToast(`${verb} ${selectedAlert.external_id} in ${selectedProvider.display_name} · Loaded ${nextOpen.external_id}`); }
      else showToast(`${verb} ${selectedAlert.external_id} in ${selectedProvider.display_name}`);
      return true;
    } catch (err) { showToast(formatIpcError(err), true); return false; }
    finally { setSubmittingCloseout(false); }
  }, [selectedAlert, selectedProvider, safetyGateRequired, safetyConfirmed, prefs.autoAdvanceOnClose, filtered, resolveProv, onExecuteProviderAction, selectedActionId, selectedStatus, selectedDisposition, closeoutNote, teachKnowledge, onSelectAlert, showToast]);

  const handleRefreshQueue = useCallback(async () => {
    setSyncing(true);
    try {
      const detailed = await soclensApi.syncConnectorsDetailed();
      if (!mountedRef.current) return;
      if (detailed && typeof detailed === "object" && "total_synced" in detailed) {
        const { summary, hasErrors } = formatSyncReportSummary(detailed);
        if (onStatus) onStatus(summary);
        else showToast(summary, hasErrors);
      } else {
        const count = await soclensApi.syncConnectorsNow();
        if (!mountedRef.current) return;
        const msg = `Synced ${typeof count === "number" ? count : 0} queue item(s).`;
        if (onStatus) onStatus(msg);
        else showToast(msg, false);
      }
      await onSynced();
    } catch (err) {
      if (!mountedRef.current) return;
      const msg = `Queue sync failed: ${formatIpcError(err)}`;
      if (onStatus) onStatus(msg);
      else showToast(msg, true);
    } finally {
      if (mountedRef.current) setSyncing(false);
    }
  }, [mountedRef, onSynced, onStatus, showToast]);

  return {
    closeoutDialogOpen, setCloseoutDialogOpen, closeoutDialogMode, setCloseoutDialogMode,
    closeoutNote, setCloseoutNote, noteDraft, setNoteDraft, noteDirty, setNoteDirty,
    selectedActionId, setSelectedActionId, selectedDisposition, setSelectedDisposition,
    selectedStatus, setSelectedStatus, teachKnowledge, setTeachKnowledge,
    safetyConfirmed, setSafetyConfirmed, activeTriagingIds,
    openingEventLinkId, submittingCloseout, quickActionBusyId, notesLoading, addingNote, similarAlerts,
    assigningAlertId, syncing,
    pendingOpenCloseoutDialogRef, selectedAlertIdRef,
    openCloseoutWithSeed, loadAlertNotes, handleOpenInSource, handleAssignAlertToSelf,
    handleRunTriage, handleRefineNote, handleAddNoteOnly, handleApproveAndClose,
    handleQuickStartInProgress, handleQuickReopenInProgress, handleQuickCloseAlert,
    handleBulkMarkInProgress, handleRefreshQueue,
  };
}
