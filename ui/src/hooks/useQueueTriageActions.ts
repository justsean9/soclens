import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { formatIpcError, soclensApi } from "../ipc/client";
import { isAlertClosed, isStatusClosed, matchProviderDispositionValue, matchProviderStatusValue } from "../lib/alertProviders";
import { formatSyncReportSummary } from "../lib/settingsUtils";
import type { AlertQueueItem, ProviderDescriptor, QueueUiPrefs } from "../types";
import type { RefineStyle } from "../views/queue/AiTriageCloseoutCard";
import type { CloseoutDialogMode } from "../views/queue/QueueCloseoutDialog";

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
    alertId: string; actionId: string; status: string; disposition: string;
    comment: string; teachKnowledge: boolean; extraParams?: Record<string, unknown>;
  }) => Promise<{ upstream_synced?: boolean; upstream_message: string } | null | undefined>;
  onFindSimilarAlerts?: (alertId: string) => Promise<AlertQueueItem[]>;
  onFetchAlertNotes?: (alertId: string) => Promise<unknown>;
  onAddAlertNote?: (alertId: string, note: string) => Promise<{ upstream_synced?: boolean; upstream_message: string } | null | undefined>;
  onSynced: () => Promise<void> | void;
  onStatus?: (msg: string) => void;
  showToast: (text: string, isError?: boolean) => void;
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
  const [noteDirty, setNoteDirty] = useState(false);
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
  const [assigningAlertId, setAssigningAlertId] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncFeedback, setSyncFeedback] = useState<{ text: string; isError: boolean } | null>(null);

  const lastAutoFetchedNotesIdRef = useRef<string | null>(null);
  const localInFlightTriageRef = useRef<Set<string>>(new Set());
  const pendingOpenCloseoutDialogRef = useRef(false);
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
  }, [selectedAlert?.id, selectedAlert?.ai_triage?.triaged_at, selectedProvider?.id, onFindSimilarAlerts, onStatus, mountedRef]);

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
      setCloseoutNote(""); setNoteDirty(false);
      showToast(res?.upstream_message || `Added note to ${selectedAlert.external_id} in ${selectedProvider.display_name}`);
      return true;
    } catch (err) { showToast(formatIpcError(err), true); return false; }
    finally { setAddingNote(false); }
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
      setSafetyConfirmed(false); setNoteDirty(false);
      const verb = wasClosed ? "Updated" : "Closed";
      if (nextOpen) { onSelectAlert(nextOpen); showToast(`${verb} ${selectedAlert.external_id} in ${selectedProvider.display_name} · Loaded ${nextOpen.external_id}`); }
      else showToast(`${verb} ${selectedAlert.external_id} in ${selectedProvider.display_name}`);
      return true;
    } catch (err) { showToast(formatIpcError(err), true); return false; }
    finally { setSubmittingCloseout(false); }
  }, [selectedAlert, selectedProvider, safetyGateRequired, safetyConfirmed, prefs.autoAdvanceOnClose, filtered, resolveProv, onExecuteProviderAction, selectedActionId, selectedStatus, selectedDisposition, closeoutNote, teachKnowledge, onSelectAlert, showToast]);

  const handleRefreshQueue = useCallback(async () => {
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
  }, [onSynced, onStatus]);

  return {
    closeoutDialogOpen, setCloseoutDialogOpen, closeoutDialogMode, setCloseoutDialogMode,
    closeoutNote, setCloseoutNote, noteDirty, setNoteDirty,
    selectedActionId, setSelectedActionId, selectedDisposition, setSelectedDisposition,
    selectedStatus, setSelectedStatus, teachKnowledge, setTeachKnowledge,
    safetyConfirmed, setSafetyConfirmed, activeTriagingIds,
    openingEventLinkId, submittingCloseout, notesLoading, addingNote, similarAlerts,
    assigningAlertId, syncing, syncFeedback, setSyncFeedback,
    pendingOpenCloseoutDialogRef, selectedAlertIdRef,
    loadAlertNotes, handleOpenInSource, handleAssignAlertToSelf,
    handleRunTriage, handleRefineNote, handleAddNoteOnly, handleApproveAndClose, handleRefreshQueue,
  };
}
