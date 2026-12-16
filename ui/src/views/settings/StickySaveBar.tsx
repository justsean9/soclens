import { AlertCircle, AlertTriangle, CheckCircle2, RotateCcw, Save, X } from "lucide-react";
import { Button } from "../../components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../../components/ui/dialog";
import { cn } from "../../lib/utils";

interface StickySaveBarProps {
  dirtyCount: number;
  saving: boolean;
  label?: string;
  error?: string | null;
  savedMessage?: string | null;
  wide?: boolean;
  onDismissError?: () => void;
  onDiscard: () => void;
  onSave: () => void;
}

export function StickySaveBar({
  dirtyCount,
  saving,
  label = "Save Changes",
  error,
  savedMessage,
  wide = false,
  onDismissError,
  onDiscard,
  onSave,
}: StickySaveBarProps) {
  const widthCls = wide ? "max-w-5xl" : "max-w-3xl";

  if (error) {
    return (
      <div
        role="alert"
        aria-live="assertive"
        data-testid="sticky-save-bar"
        className={cn(
          "sticky bottom-3 z-20 mx-auto mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-destructive/75 bg-destructive-bg/95 px-4 py-2.5 shadow-xl backdrop-blur",
          widthCls,
        )}
      >
        <div className="flex min-w-0 flex-1 items-center gap-2 text-xs text-destructive-bright">
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span className="break-words font-medium">{error}</span>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {dirtyCount > 0 && (
            <Button type="button" variant="ghost" size="xs" disabled={saving} onClick={onDiscard}>
              <RotateCcw className="h-3 w-3" aria-hidden="true" />
              Discard
            </Button>
          )}
          <Button type="button" size="xs" disabled={saving} onClick={onSave}>
            <Save className="h-3 w-3" aria-hidden="true" />
            {saving ? "Retrying..." : "Retry Save"}
          </Button>
          {onDismissError && (
            <button
              type="button"
              aria-label="Dismiss save error"
              onClick={onDismissError}
              className="rounded p-1 text-destructive-bright/80 hover:bg-destructive/20 hover:text-destructive-bright"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      </div>
    );
  }

  if (dirtyCount <= 0) {
    if (!savedMessage) return null;
    return (
      <div
        role="status"
        aria-live="polite"
        data-testid="sticky-saved-pill"
        className={cn(
          "sticky bottom-3 z-20 mx-auto mt-4 flex items-center justify-between gap-2 rounded-lg border border-ok/45 bg-ok-bg/90 px-4 py-2 text-xs text-ok-bright shadow-lg backdrop-blur",
          widthCls,
        )}
      >
        <span className="flex items-center gap-2 font-medium">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>{savedMessage}</span>
        </span>
      </div>
    );
  }

  return (
    <div
      role="status"
      aria-live="polite"
      data-testid="sticky-save-bar"
      className={cn(
        "sticky bottom-3 z-20 mx-auto mt-4 flex items-center justify-between gap-3 rounded-lg border border-accent-brand/60 bg-popover/95 px-4 py-2.5 shadow-xl backdrop-blur",
        widthCls,
      )}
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
