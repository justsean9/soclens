import { useState, type RefObject } from "react";
import type {
  AlertQueueItem,
  ConnectorSettings,
  CustomCloseButton,
  ProviderDescriptor,
} from "../../types";
import type { RefineStyle } from "./AiTriageCloseoutCard";
import { QueueActionDock } from "./QueueActionDock";
import { QueueCloseoutDialog, type CloseoutDialogMode } from "./QueueCloseoutDialog";

export interface QueueCloseoutFooterProps {
  alert: AlertQueueItem;
  provider: ProviderDescriptor;
  closeoutNote: string;
  onCloseoutNoteChange: (note: string) => void;
  selectedActionId: string;
  onSelectActionId: (actionId: string) => void;
  selectedDisposition: string;
  onSelectDisposition: (disposition: string) => void;
  selectedStatus: string;
  onSelectStatus: (status: string) => void;
  teachKnowledge: boolean;
  onToggleTeachKnowledge: (next: boolean) => void;
  safetyConfirmed?: boolean;
  onSafetyConfirmedChange?: (confirmed: boolean) => void;
  noteTextareaRef?: RefObject<HTMLTextAreaElement | null>;
  submitting: boolean;
  addingNote?: boolean;
  customCloseButtons?: CustomCloseButton[];
  onAddCustomCloseButton?: (btn: CustomCloseButton) => void;
  onDeleteCustomCloseButton?: (id: string) => void;
  onAddNoteOnly?: (note: string) => Promise<boolean | void>;
  onRefineNote: (style: RefineStyle) => Promise<void>;
  onApproveAndClose: (confirmedDestructive: boolean) => Promise<boolean | void>;
  onEscalateToCopilot?: () => void;
  onEscalateToHunt?: () => void;
  enabledIntegrations?: readonly string[];
  configuredSecrets?: readonly string[];
  settings?: ConnectorSettings;
  onQueueMutated?: () => void | Promise<void>;
  dialogOpen?: boolean;
  dialogMode?: CloseoutDialogMode;
  onDialogOpenChange?: (open: boolean) => void;
  onDialogModeChange?: (mode: CloseoutDialogMode) => void;
}

export function QueueCloseoutFooter({
  alert,
  provider,
  closeoutNote,
  onCloseoutNoteChange,
  selectedActionId,
  onSelectActionId,
  selectedDisposition,
  onSelectDisposition,
  selectedStatus,
  onSelectStatus,
  teachKnowledge,
  onToggleTeachKnowledge,
  safetyConfirmed,
  onSafetyConfirmedChange,
  noteTextareaRef,
  submitting,
  addingNote = false,
  customCloseButtons = [],
  onAddCustomCloseButton,
  onDeleteCustomCloseButton,
  onAddNoteOnly,
  onRefineNote,
  onApproveAndClose,
  onEscalateToCopilot,
  onEscalateToHunt,
  enabledIntegrations,
  configuredSecrets,
  settings,
  onQueueMutated,
  dialogOpen: controlledOpen,
  dialogMode: controlledMode,
  onDialogOpenChange,
  onDialogModeChange,
}: QueueCloseoutFooterProps) {
  const [localOpen, setLocalOpen] = useState(false);
  const [localMode, setLocalMode] = useState<CloseoutDialogMode>("closeout");

  const open = controlledOpen ?? localOpen;
  const mode = controlledMode ?? localMode;
  const setOpen = onDialogOpenChange ?? setLocalOpen;
  const setMode = onDialogModeChange ?? setLocalMode;

  function openDialog(nextMode: CloseoutDialogMode) {
    setMode(nextMode);
    setOpen(true);
  }

  return (
    <>
      <QueueActionDock
        alert={alert}
        provider={provider}
        closeoutNote={closeoutNote}
        onAppendNote={(line) =>
          onCloseoutNoteChange(closeoutNote.trim() ? `${closeoutNote.trim()}\n${line}` : line)
        }
        enabledIntegrations={enabledIntegrations}
        configuredSecrets={configuredSecrets}
        settings={settings}
        hasAddNote={Boolean(onAddNoteOnly)}
        onOpenCloseoutDialog={openDialog}
        onOpenAiChat={() => (onEscalateToCopilot ?? onEscalateToHunt)?.()}
        onQueueMutated={onQueueMutated}
      />

      <QueueCloseoutDialog
        open={open}
        mode={mode}
        onModeChange={setMode}
        onOpenChange={setOpen}
        alert={alert}
        provider={provider}
        closeoutNote={closeoutNote}
        onCloseoutNoteChange={onCloseoutNoteChange}
        selectedActionId={selectedActionId}
        onSelectActionId={onSelectActionId}
        selectedDisposition={selectedDisposition}
        onSelectDisposition={onSelectDisposition}
        selectedStatus={selectedStatus}
        onSelectStatus={onSelectStatus}
        teachKnowledge={teachKnowledge}
        onToggleTeachKnowledge={onToggleTeachKnowledge}
        safetyConfirmed={safetyConfirmed}
        onSafetyConfirmedChange={onSafetyConfirmedChange}
        noteTextareaRef={noteTextareaRef}
        submitting={submitting}
        addingNote={addingNote}
        customCloseButtons={customCloseButtons}
        onAddCustomCloseButton={onAddCustomCloseButton}
        onDeleteCustomCloseButton={onDeleteCustomCloseButton}
        onAddNoteOnly={onAddNoteOnly}
        onRefineNote={onRefineNote}
        onApproveAndClose={onApproveAndClose}
      />
    </>
  );
}
