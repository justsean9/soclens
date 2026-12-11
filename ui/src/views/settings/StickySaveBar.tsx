import { AlertTriangle, RotateCcw, Save } from "lucide-react";
import { Button } from "../../components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../../components/ui/dialog";

interface StickySaveBarProps {
  dirtyCount: number;
  saving: boolean;
  label?: string;
  onDiscard: () => void;
  onSave: () => void;
}

export function StickySaveBar({
  dirtyCount,
  saving,
  label = "Save Changes",
  onDiscard,
  onSave,
}: StickySaveBarProps) {
  if (dirtyCount <= 0) return null;

  return (
    <div
      role="status"
      aria-live="polite"
      data-testid="sticky-save-bar"
      className="sticky bottom-3 z-20 mx-auto mt-4 flex max-w-3xl items-center justify-between gap-3 rounded-lg border border-accent-brand/60 bg-popover/95 px-4 py-2.5 shadow-xl backdrop-blur"
    >
      <div className="flex items-center gap-2 text-xs">
        <span className="h-2 w-2 rounded-full bg-warn-bright" aria-hidden="true" />
        <span className="font-semibold text-bright">
          {dirtyCount} unsaved change{dirtyCount === 1 ? "" : "s"}
        </span>
      </div>
      <div className="flex items-center gap-2">
        <Button
          type="button"
          variant="ghost"
          size="xs"
          disabled={saving}
          onClick={onDiscard}
        >
          <RotateCcw className="h-3 w-3" aria-hidden="true" />
          Discard
        </Button>
        <Button type="button" size="xs" disabled={saving} onClick={onSave}>
          <Save className="h-3 w-3" aria-hidden="true" />
          {saving ? "Saving..." : label}
        </Button>
      </div>
    </div>
  );
}

interface UnsavedChangesDialogProps {
  open: boolean;
  dirtyCount: number;
  onCancel: () => void;
  onDiscardAndContinue: () => void;
  onSaveAndContinue: () => void;
}

export function UnsavedChangesDialog({
  open,
  dirtyCount,
  onCancel,
  onDiscardAndContinue,
  onSaveAndContinue,
}: UnsavedChangesDialogProps) {
  return (
    <Dialog open={open} onOpenChange={(next) => !next && onCancel()}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-sm">
            <AlertTriangle className="h-4 w-4 text-warn-bright" aria-hidden="true" />
            Unsaved Settings Changes
          </DialogTitle>
          <DialogDescription className="text-xs">
            You have {dirtyCount} unsaved change{dirtyCount === 1 ? "" : "s"}. Save or discard them
            before switching sections.
          </DialogDescription>
        </DialogHeader>
        <DialogFooter className="gap-2">
          <Button type="button" variant="ghost" size="xs" onClick={onCancel}>
            Stay Here
          </Button>
          <Button
            type="button"
            variant="destructive"
            size="xs"
            onClick={onDiscardAndContinue}
          >
            Discard Changes
          </Button>
          <Button type="button" size="xs" onClick={onSaveAndContinue}>
            Save &amp; Continue
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
