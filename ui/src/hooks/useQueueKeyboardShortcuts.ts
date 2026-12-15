import { useEffect, type RefObject } from "react";
import { matchProviderDispositionValue, matchProviderStatusValue } from "../lib/alertProviders";
import { useSafeTimeout } from "./useSafeTimeout";
import type {
  AlertQueueItem,
  CustomCloseButton,
  ProviderDescriptor,
  QueueCopilotMode,
  QueueUiPrefs,
} from "../types";
import type { CloseoutDialogMode } from "../views/queue/QueueCloseoutDialog";
import type { InspectorTab } from "../views/queue/QueueInspectorSheet";

export interface UseQueueKeyboardShortcutsOptions {
  filtered: AlertQueueItem[];
  selectedAlert: AlertQueueItem | null;
  selectedProvider: ProviderDescriptor | null;
  selectedMatchingCustomButtons: CustomCloseButton[];
  closeModalOpen: boolean;
  setCloseModalOpen: (open: boolean) => void;
  closeoutDialogOpen: boolean;
  setCloseoutDialogOpen: (open: boolean) => void;
  closeoutDialogMode: CloseoutDialogMode;
  setCloseoutDialogMode: (mode: CloseoutDialogMode) => void;
  closeoutNote: string;
  setCloseoutNote: (note: string) => void;
  effectiveCopilotOpen: boolean;
  effectiveCopilotMode: QueueCopilotMode;
  inspectorExpanded: boolean;
  setInspectorExpanded: (expanded: boolean) => void;
  setDockTab: (tab: InspectorTab) => void;
  setSelectedActionId: (id: string) => void;
  setSelectedDisposition: (disp: string) => void;
  setSelectedStatus: (status: string) => void;
  searchInputRef: RefObject<HTMLInputElement | null>;
  noteTextareaRef: RefObject<HTMLTextAreaElement | null>;
  handleApproveAndClose: () => Promise<boolean>;
  handleAddNoteOnly: (noteText: string) => Promise<boolean>;
  handleSwitchCopilotMode: (mode: QueueCopilotMode) => void;
  handleToggleCopilot: () => void;
  handleToggleViewMode?: () => void;
  handleRunTriage: (alertId: string, force?: boolean) => Promise<void>;
  toggleChecked: (id: string) => void;
  onCloseDrawer: () => void;
  onSelectAlert: (alert: AlertQueueItem) => void;
  handleAssignAlertToSelf: (alertId: string) => Promise<void>;
  markCopilotToggled: () => void;
  updatePrefs: (patch: Partial<QueueUiPrefs>) => void;
}

export function useQueueKeyboardShortcuts({
  filtered,
  selectedAlert,
  selectedProvider,
  selectedMatchingCustomButtons,
  closeModalOpen,
  setCloseModalOpen,
  closeoutDialogOpen,
  setCloseoutDialogOpen,
  closeoutDialogMode,
  setCloseoutDialogMode,
  closeoutNote,
  setCloseoutNote,
  effectiveCopilotOpen,
  effectiveCopilotMode,
  inspectorExpanded,
  setInspectorExpanded,
  setDockTab,
  setSelectedActionId,
  setSelectedDisposition,
  setSelectedStatus,
  searchInputRef,
  noteTextareaRef,
  handleApproveAndClose,
  handleAddNoteOnly,
  handleSwitchCopilotMode,
  handleToggleCopilot,
  handleToggleViewMode,
  handleRunTriage,
  toggleChecked,
  onCloseDrawer,
  onSelectAlert,
  handleAssignAlertToSelf,
  markCopilotToggled,
  updatePrefs,
}: UseQueueKeyboardShortcutsOptions) {
  const scheduleTimeout = useSafeTimeout();
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName?.toLowerCase();
      const inEdit = tag === "input" || tag === "textarea" || tag === "select" || target?.isContentEditable;
      if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && selectedAlert && !closeModalOpen) {
        e.preventDefault();
        if (closeoutDialogOpen && closeoutDialogMode === "note") {
          if (closeoutNote.trim()) {
            void handleAddNoteOnly(closeoutNote.trim()).then((ok) => {
              if (ok) setCloseoutDialogOpen(false);
            });
          }
        } else {
          void handleApproveAndClose().then((ok) => {
            if (ok) setCloseoutDialogOpen(false);
          });
        }
        return;
      }
      if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === "d") {
        e.preventDefault();
        handleSwitchCopilotMode(effectiveCopilotMode === "docked" ? "floating" : "docked");
        return;
      }
      if (e.key === "Escape") {
        if (inEdit) { target?.blur(); return; }
        if (closeoutDialogOpen) { setCloseoutDialogOpen(false); return; }
        if (closeModalOpen) { setCloseModalOpen(false); return; }
        if (effectiveCopilotOpen && effectiveCopilotMode === "floating") {
          markCopilotToggled();
          updatePrefs({ copilotOpen: false });
          return;
        }
        if (inspectorExpanded) { setInspectorExpanded(false); return; }
        if (selectedAlert) { e.preventDefault(); onCloseDrawer(); return; }
      }
      if (inEdit || e.metaKey || e.ctrlKey || e.altKey) return;
      if (closeModalOpen || closeoutDialogOpen) return;
      const k = e.key.toLowerCase();
      if (e.key === "/") { e.preventDefault(); searchInputRef.current?.focus(); return; }
      if (k === "i") { e.preventDefault(); handleToggleCopilot(); return; }
      if (k === "v" && handleToggleViewMode) { e.preventDefault(); handleToggleViewMode(); return; }
      if (filtered.length === 0) return;
      const idx = selectedAlert ? filtered.findIndex((x) => x.id === selectedAlert.id) : -1;
      if (k === "j") { e.preventDefault(); const n = filtered[Math.min(filtered.length - 1, idx + 1)]; if (n) onSelectAlert(n); }
      else if (k === "k") { e.preventDefault(); const p = filtered[Math.max(0, idx <= 0 ? 0 : idx - 1)]; if (p) onSelectAlert(p); }
      else if (k === "x" && selectedAlert) { e.preventDefault(); toggleChecked(selectedAlert.id); }
      else if (k === "a" && selectedAlert) { e.preventDefault(); void handleAssignAlertToSelf(selectedAlert.id); }
      else if (k === "r" && selectedAlert) { e.preventDefault(); void handleRunTriage(selectedAlert.id, true); }
      else if ((k === "e" || k === "n") && selectedAlert) {
        e.preventDefault();
        setDockTab("details");
        setCloseoutDialogMode("note");
        setCloseoutDialogOpen(true);
        scheduleTimeout(() => noteTextareaRef.current?.focus(), 40);
      } else if (k === "c" && selectedAlert) {
        e.preventDefault();
        setDockTab("details");
        setCloseoutDialogMode("closeout");
        setCloseoutDialogOpen(true);
      } else if (/^[1-9]$/.test(k) && selectedProvider) {
        const slot = Number(k) - 1;
        const builtinAct = selectedProvider.actions[slot];
        if (builtinAct) {
          e.preventDefault();
          setSelectedActionId(builtinAct.id);
          setSelectedDisposition(matchProviderDispositionValue(builtinAct.default_disposition, selectedProvider, builtinAct.default_disposition));
          setSelectedStatus(matchProviderStatusValue(builtinAct.default_status, selectedProvider, builtinAct.default_status));
        } else {
          const customBtn = selectedMatchingCustomButtons[slot - selectedProvider.actions.length];
          if (customBtn) {
            e.preventDefault();
            setSelectedActionId(`custom:${customBtn.id}`);
            setSelectedStatus(customBtn.status);
            setSelectedDisposition(customBtn.disposition);
            if (customBtn.defaultNote?.trim()) setCloseoutNote(customBtn.defaultNote.trim());
          }
        }
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    filtered, selectedAlert, selectedProvider, selectedMatchingCustomButtons,
    closeModalOpen, setCloseModalOpen, closeoutDialogOpen, setCloseoutDialogOpen,
    closeoutDialogMode, setCloseoutDialogMode, closeoutNote, setCloseoutNote,
    effectiveCopilotOpen, effectiveCopilotMode, inspectorExpanded, setInspectorExpanded,
    setDockTab, setSelectedActionId, setSelectedDisposition, setSelectedStatus,
    searchInputRef, noteTextareaRef, handleApproveAndClose, handleAddNoteOnly,
    handleSwitchCopilotMode, handleToggleCopilot, handleToggleViewMode, handleRunTriage, toggleChecked,
    onCloseDrawer, onSelectAlert, handleAssignAlertToSelf, markCopilotToggled, updatePrefs,
  ]);
}
