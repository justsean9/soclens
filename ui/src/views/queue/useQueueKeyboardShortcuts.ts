import { type Dispatch, type RefObject, type SetStateAction, useEffect } from "react";
import {
  matchProviderDispositionValue,
  matchProviderStatusValue,
} from "../../lib/alertProviders";
import type {
  AlertQueueItem,
  CustomCloseButton,
  ProviderDescriptor,
  QueueCopilotMode,
  QueueUiPrefs,
} from "../../types";
import type { CloseoutDialogMode } from "./QueueCloseoutDialog";
import type { InspectorTab } from "./QueueInspectorSheet";

interface UseQueueKeyboardShortcutsParams {
  filtered: AlertQueueItem[];
  selectedAlert: AlertQueueItem | null;
  selectedProvider: ProviderDescriptor | null;
  selectedMatchingCustomButtons: CustomCloseButton[];
  closeModalOpen: boolean;
  closeoutDialogOpen: boolean;
  closeoutDialogMode: CloseoutDialogMode;
  closeoutNote: string;
  effectiveCopilotOpen: boolean;
  effectiveCopilotMode: QueueCopilotMode;
  inspectorExpanded: boolean;
  searchInputRef: RefObject<HTMLInputElement | null>;
  noteTextareaRef: RefObject<HTMLTextAreaElement | null>;
  setCloseModalOpen: Dispatch<SetStateAction<boolean>>;
  setCloseoutDialogOpen: Dispatch<SetStateAction<boolean>>;
  setCloseoutDialogMode: Dispatch<SetStateAction<CloseoutDialogMode>>;
  setInspectorExpanded: Dispatch<SetStateAction<boolean>>;
  setDockTab: Dispatch<SetStateAction<InspectorTab>>;
  setSelectedActionId: Dispatch<SetStateAction<string>>;
  setSelectedDisposition: Dispatch<SetStateAction<string>>;
  setSelectedStatus: Dispatch<SetStateAction<string>>;
  setCloseoutNote: Dispatch<SetStateAction<string>>;
  markCopilotToggled: () => void;
  updatePrefs: (patch: Partial<QueueUiPrefs>) => void;
  handleApproveAndClose: (explicitConfirmed?: boolean) => Promise<boolean>;
  handleAddNoteOnly: (noteText: string) => Promise<boolean>;
  handleSwitchCopilotMode: (mode: QueueCopilotMode) => void;
  handleToggleCopilot: () => void;
  handleRunTriage: (alertId: string, force?: boolean) => Promise<void>;
  handleAssignAlertToSelf: (alertId: string) => Promise<void>;
  toggleChecked: (id: string) => void;
  onCloseDrawer: () => void;
  onSelectAlert: (alert: AlertQueueItem) => void;
}

export function useQueueKeyboardShortcuts({
  filtered,
  selectedAlert,
  selectedProvider,
  selectedMatchingCustomButtons,
  closeModalOpen,
  closeoutDialogOpen,
  closeoutDialogMode,
  closeoutNote,
  effectiveCopilotOpen,
  effectiveCopilotMode,
  inspectorExpanded,
  searchInputRef,
  noteTextareaRef,
  setCloseModalOpen,
  setCloseoutDialogOpen,
  setCloseoutDialogMode,
  setInspectorExpanded,
  setDockTab,
  setSelectedActionId,
  setSelectedDisposition,
  setSelectedStatus,
  setCloseoutNote,
  markCopilotToggled,
  updatePrefs,
  handleApproveAndClose,
  handleAddNoteOnly,
  handleSwitchCopilotMode,
  handleToggleCopilot,
  handleRunTriage,
  handleAssignAlertToSelf,
  toggleChecked,
  onCloseDrawer,
  onSelectAlert,
}: UseQueueKeyboardShortcutsParams) {
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.defaultPrevented) return;
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName?.toLowerCase();
      const inEdit =
        tag === "input" ||
        tag === "textarea" ||
        tag === "select" ||
        target?.isContentEditable;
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
        if (document.querySelector('[role="dialog"][data-state="open"]')) return;
        if (inEdit) {
          target?.blur();
          return;
        }
        if (closeoutDialogOpen) {
          setCloseoutDialogOpen(false);
          return;
        }
        if (closeModalOpen) {
          setCloseModalOpen(false);
          return;
        }
        if (effectiveCopilotOpen && effectiveCopilotMode === "floating") {
          markCopilotToggled();
          updatePrefs({ copilotOpen: false });
          return;
        }
        if (inspectorExpanded) {
          setInspectorExpanded(false);
          return;
        }
        if (selectedAlert) {
          e.preventDefault();
          onCloseDrawer();
          return;
        }
      }
      if (inEdit || e.metaKey || e.ctrlKey || e.altKey) return;
      const k = e.key.toLowerCase();
      if (e.key === "/") {
        e.preventDefault();
        searchInputRef.current?.focus();
        return;
      }
      if (k === "i") {
        e.preventDefault();
        handleToggleCopilot();
        return;
      }
      if (filtered.length === 0) return;
      const idx = selectedAlert ? filtered.findIndex((x) => x.id === selectedAlert.id) : -1;
      if (k === "j") {
        e.preventDefault();
        const n = filtered[Math.min(filtered.length - 1, idx + 1)];
        if (n) onSelectAlert(n);
      } else if (k === "k") {
        e.preventDefault();
        const p = filtered[Math.max(0, idx <= 0 ? 0 : idx - 1)];
        if (p) onSelectAlert(p);
      } else if (k === "x" && selectedAlert) {
        e.preventDefault();
        toggleChecked(selectedAlert.id);
      } else if (k === "a" && selectedAlert) {
        e.preventDefault();
        void handleAssignAlertToSelf(selectedAlert.id);
      } else if (k === "r" && selectedAlert) {
        e.preventDefault();
        void handleRunTriage(selectedAlert.id, true);
      } else if ((k === "e" || k === "n") && selectedAlert) {
        e.preventDefault();
        setDockTab("details");
        setCloseoutDialogMode("note");
        setCloseoutDialogOpen(true);
        setTimeout(() => noteTextareaRef.current?.focus(), 40);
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
          setSelectedDisposition(
            matchProviderDispositionValue(
              builtinAct.default_disposition,
              selectedProvider,
              builtinAct.default_disposition,
            ),
          );
          setSelectedStatus(
            matchProviderStatusValue(
              builtinAct.default_status,
              selectedProvider,
              builtinAct.default_status,
            ),
          );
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
    filtered,
    selectedAlert,
    selectedProvider,
    selectedMatchingCustomButtons,
    closeModalOpen,
    closeoutDialogOpen,
    closeoutDialogMode,
    closeoutNote,
    effectiveCopilotOpen,
    effectiveCopilotMode,
    inspectorExpanded,
    searchInputRef,
    noteTextareaRef,
    setCloseModalOpen,
    setCloseoutDialogOpen,
    setCloseoutDialogMode,
    setInspectorExpanded,
    setDockTab,
    setSelectedActionId,
    setSelectedDisposition,
    setSelectedStatus,
    setCloseoutNote,
    markCopilotToggled,
    updatePrefs,
    handleApproveAndClose,
    handleAddNoteOnly,
    handleSwitchCopilotMode,
    handleToggleCopilot,
    handleRunTriage,
    toggleChecked,
    onCloseDrawer,
    onSelectAlert,
    handleAssignAlertToSelf,
  ]);
}
