import { type Dispatch, type MutableRefObject, type SetStateAction, useCallback, useMemo, useRef, useState } from "react";
import { soclensApi } from "../../ipc/client";
import { isAlertClosed } from "../../lib/alertProviders";
import type {
  AlertQueueItem,
  CloseoutActionResult,
  ProviderDescriptor,
  QueueUiPrefs,
} from "../../types";
import type { RefineStyle } from "./AiTriageCloseoutCard";
import type { InspectorTab } from "./QueueInspectorSheet";

interface UseQueueCloseoutActionsParams {
  items: AlertQueueItem[];
  filtered: AlertQueueItem[];
  selectedAlert: AlertQueueItem | null;
  selectedProvider: ProviderDescriptor | null;
  selectedActionId: string;
  selectedStatus: string;
  selectedDisposition: string;
  closeoutNote: string;
  teachKnowledge: boolean;
  safetyConfirmed: boolean;
  safetyGateRequired: boolean;
  prefs: QueueUiPrefs;
  propTriagingAlertIds?: ReadonlySet<string>;
  selectedAlertIdRef: MutableRefObject<string | null>;
  resolveProv: (src: string) => ProviderDescriptor;
  showToast: (text: string, isError?: boolean) => void;
  setCloseoutNote: Dispatch<SetStateAction<string>>;
  setSafetyConfirmed: Dispatch<SetStateAction<boolean>>;
  setDockTab: Dispatch<SetStateAction<InspectorTab>>;
  onSelectAlert: (alert: AlertQueueItem) => void;
  onAssignToSelf: (alertId: string) => Promise<void> | void;
  onRunAiTriage?: (alertId: string, force?: boolean) => Promise<AlertQueueItem | null | undefined>;
  onRefineCloseoutNote?: (
    alertId: string,
    note: string,
    style: RefineStyle,
    disposition: string,
  ) => Promise<string>;
  onAddAlertNote?: (alertId: string, note: string) => Promise<CloseoutActionResult | null | undefined>;
  onExecuteProviderAction?: (params: {
    alertId: string;
    actionId: string;
    status: string;
    disposition: string;
    comment: string;
    teachKnowledge: boolean;
    extraParams?: Record<string, unknown>;
  }) => Promise<CloseoutActionResult | null | undefined>;
  onCloseout: (
    alertId: string,
    status: string,
    disposition: string,
    comment: string,
  ) => Promise<void> | void;
  onTeachFromAlert: (params: {
    tenantId: string;
    title: string;
    lesson: string;
  }) => Promise<void> | void;
  onSendMessage: (prompt: string) => Promise<void> | void;
}

export function useQueueCloseoutActions({
  items,
  filtered,
  selectedAlert,
  selectedProvider,
  selectedActionId,
  selectedStatus,
  selectedDisposition,
  closeoutNote,
  teachKnowledge,
  safetyConfirmed,
  safetyGateRequired,
  prefs,
  propTriagingAlertIds,
  selectedAlertIdRef,
  resolveProv,
  showToast,
  setCloseoutNote,
  setSafetyConfirmed,
  setDockTab,
  onSelectAlert,
  onAssignToSelf,
  onRunAiTriage,
  onRefineCloseoutNote,
  onAddAlertNote,
  onExecuteProviderAction,
  onCloseout,
  onTeachFromAlert,
  onSendMessage,
}: UseQueueCloseoutActionsParams) {
  const [localTriagingIds, setLocalTriagingIds] = useState<Set<string>>(() => new Set());
  const [openingEventLinkId, setOpeningEventLinkId] = useState<string | null>(null);
  const [submittingCloseout, setSubmittingCloseout] = useState(false);
  const [addingNote, setAddingNote] = useState(false);
  const [assigningAlertId, setAssigningAlertId] = useState<string | null>(null);
  const localInFlightTriageRef = useRef<Set<string>>(new Set());

  const activeTriagingIds = useMemo<ReadonlySet<string>>(() => {
    if (!propTriagingAlertIds || propTriagingAlertIds.size === 0) return localTriagingIds;
    if (localTriagingIds.size === 0) return propTriagingAlertIds;
    const merged = new Set<string>(propTriagingAlertIds);
    for (const id of localTriagingIds) merged.add(id);
    return merged;
  }, [propTriagingAlertIds, localTriagingIds]);

  const handleOpenInSource = useCallback(
    async (alertId: string) => {
      const target = items.find((i) => i.id === alertId) ?? selectedAlert;
      const prov = target ? resolveProv(target.source) : null;
      setOpeningEventLinkId(alertId);
      try {
        await soclensApi.openAlertEventUrl(alertId);
        showToast(
          `Opened ${target?.external_id || alertId} in ${prov?.display_name || "source system"}.`,
        );
      } catch (err) {
        showToast(`Unable to open event link: ${String(err)}`, true);
      } finally {
        setOpeningEventLinkId((curr) => (curr === alertId ? null : curr));
      }
    },
    [items, selectedAlert, resolveProv, showToast],
  );

  const handleAssignAlertToSelf = useCallback(
    async (alertId: string) => {
      if (!alertId || assigningAlertId === alertId) return;
      const target = items.find((i) => i.id === alertId) ?? selectedAlert;
      setAssigningAlertId(alertId);
      try {
        await onAssignToSelf(alertId);
        showToast(`Assigned ${target?.external_id || alertId} to self.`);
      } catch (err) {
        showToast(String(err), true);
      } finally {
        setAssigningAlertId((curr) => (curr === alertId ? null : curr));
      }
    },
    [assigningAlertId, items, selectedAlert, onAssignToSelf, showToast],
  );

  const handleRunTriage = useCallback(
    async (alertId: string, force = true) => {
      if (
        !alertId ||
        localInFlightTriageRef.current.has(alertId) ||
        propTriagingAlertIds?.has(alertId)
      ) {
        return;
      }
      localInFlightTriageRef.current.add(alertId);
      setLocalTriagingIds((prev) => {
        const next = new Set(prev);
        next.add(alertId);
        return next;
      });
      try {
        if (onRunAiTriage) {
          const u = await onRunAiTriage(alertId, force);
          if (selectedAlertIdRef.current === alertId && u?.ai_triage?.draft_closeout_note) {
            setCloseoutNote(u.ai_triage.draft_closeout_note);
          }
        } else {
          setDockTab("chat");
          await onSendMessage(`Triage alert ${alertId} and draft a concise closeout note.`);
        }
      } finally {
        localInFlightTriageRef.current.delete(alertId);
        setLocalTriagingIds((prev) => {
          if (!prev.has(alertId)) return prev;
          const next = new Set(prev);
          next.delete(alertId);
          return next;
        });
      }
    },
    [onRunAiTriage, onSendMessage, propTriagingAlertIds, selectedAlertIdRef, setCloseoutNote, setDockTab],
  );

  const handleRefineNote = useCallback(
    async (style: RefineStyle) => {
      if (!selectedAlert) return;
      if (onRefineCloseoutNote) {
        setCloseoutNote(
          await onRefineCloseoutNote(selectedAlert.id, closeoutNote, style, selectedDisposition),
        );
      } else if (style === "shorten") {
        setCloseoutNote((prev) => prev.split("\n").slice(0, 2).join(" ").slice(0, 240));
      }
    },
    [selectedAlert, onRefineCloseoutNote, closeoutNote, selectedDisposition, setCloseoutNote],
  );

  const handleAddNoteOnly = useCallback(
    async (noteText: string): Promise<boolean> => {
      if (!selectedAlert || !selectedProvider || !noteText.trim()) return false;
      setAddingNote(true);
      try {
        const res = onAddAlertNote
          ? await onAddAlertNote(selectedAlert.id, noteText.trim())
          : await soclensApi.addAlertNote(selectedAlert.id, noteText.trim());
        if (res && res.upstream_synced === false && /failed/i.test(res.upstream_message)) {
          showToast(res.upstream_message, true);
          return false;
        }
        setCloseoutNote("");
        showToast(
          res?.upstream_message ||
            `Added note to ${selectedAlert.external_id} in ${selectedProvider.display_name}`,
        );
        return true;
      } catch (err) {
        showToast(err instanceof Error ? err.message : String(err), true);
        return false;
      } finally {
        setAddingNote(false);
      }
    },
    [selectedAlert, selectedProvider, onAddAlertNote, showToast, setCloseoutNote],
  );

  const handleApproveAndClose = useCallback(
    async (explicitConfirmed?: boolean): Promise<boolean> => {
      if (!selectedAlert || !selectedProvider) return false;
      const isConfirmed = explicitConfirmed ?? safetyConfirmed;
      if (safetyGateRequired && !isConfirmed) {
        showToast("Confirmation required before executing this action — check the confirmation box first.");
        return false;
      }
      setSubmittingCloseout(true);
      const wasClosed = isAlertClosed(selectedAlert, selectedProvider);
      const nextOpen =
        prefs.autoAdvanceOnClose && !wasClosed
          ? filtered.find((a) => a.id !== selectedAlert.id && !isAlertClosed(a, resolveProv(a.source)))
          : undefined;
      try {
        if (onExecuteProviderAction) {
          const res = await onExecuteProviderAction({
            alertId: selectedAlert.id,
            actionId: selectedActionId || selectedProvider.actions[0]?.id || "close",
            status: selectedStatus,
            disposition: selectedDisposition,
            comment: closeoutNote.trim(),
            teachKnowledge,
            extraParams: isConfirmed ? { confirm_destructive: true } : undefined,
          });
          if (res && !res.upstream_synced && /failed/i.test(res.upstream_message)) {
            setSafetyConfirmed(false);
            showToast(res.upstream_message, true);
            return false;
          }
        } else {
          await onCloseout(selectedAlert.id, selectedStatus, selectedDisposition, closeoutNote.trim());
          if (teachKnowledge) {
            await onTeachFromAlert({
              tenantId: selectedAlert.tenant_id || "global",
              title: `Closeout: ${selectedAlert.title}`,
              lesson: closeoutNote.trim() || selectedAlert.summary,
            });
          }
        }
        setSafetyConfirmed(false);
        const verb = wasClosed ? "Updated" : "Closed";
        if (nextOpen) {
          onSelectAlert(nextOpen);
          showToast(
            `${verb} ${selectedAlert.external_id} in ${selectedProvider.display_name} · Loaded ${nextOpen.external_id}`,
          );
        } else {
          showToast(`${verb} ${selectedAlert.external_id} in ${selectedProvider.display_name}`);
        }
        return true;
      } catch (err) {
        showToast(String(err), true);
        return false;
      } finally {
        setSubmittingCloseout(false);
      }
    },
    [
      selectedAlert,
      selectedProvider,
      safetyGateRequired,
      safetyConfirmed,
      prefs.autoAdvanceOnClose,
      filtered,
      resolveProv,
      onExecuteProviderAction,
      selectedActionId,
      selectedStatus,
      selectedDisposition,
      closeoutNote,
      teachKnowledge,
      onCloseout,
      onTeachFromAlert,
      onSelectAlert,
      showToast,
      setSafetyConfirmed,
    ],
  );

  return {
    activeTriagingIds,
    openingEventLinkId,
    submittingCloseout,
    addingNote,
    assigningAlertId,
    handleOpenInSource,
    handleAssignAlertToSelf,
    handleRunTriage,
    handleRefineNote,
    handleAddNoteOnly,
    handleApproveAndClose,
  };
}
