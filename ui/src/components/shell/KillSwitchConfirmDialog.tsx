import { ShieldAlert } from "lucide-react";
import { Button } from "../ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../ui/dialog";

interface KillSwitchConfirmDialogProps {
  targetEngaged: boolean | null;
  submitting?: boolean;
  onClose: () => void;
  onConfirm: () => void | Promise<void>;
}

export function KillSwitchConfirmDialog({
  targetEngaged,
  submitting = false,
  onClose,
  onConfirm,
}: KillSwitchConfirmDialogProps) {
  const open = targetEngaged !== null;
  const releasing = targetEngaged === false;

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next && !submitting) onClose();
      }}
    >
      <DialogContent
        className="max-w-md"
        onEscapeKeyDown={(e) => {
          if (submitting) e.preventDefault();
        }}
        onPointerDownOutside={(e) => {
          if (submitting) e.preventDefault();
        }}
        onInteractOutside={(e) => {
          if (submitting) e.preventDefault();
        }}
      >
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ShieldAlert
              aria-hidden="true"
              className={
                releasing ? "h-4 w-4 text-accent-bright" : "h-4 w-4 text-destructive-bright"
              }
            />
            <span>
              {releasing ? "Release Global AI Kill Switch?" : "Engage Global AI Kill Switch?"}
            </span>
          </DialogTitle>
          <DialogDescription>
            {releasing
              ? "Outbound LLM calls and AI triage will resume for this workspace."
              : "Active AI runs will be canceled immediately and all outbound LLM calls will be blocked until released by an administrator."}
          </DialogDescription>
        </DialogHeader>

        <DialogFooter>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            autoFocus
            disabled={submitting}
            onClick={onClose}
          >
            Cancel
          </Button>
          <Button
            type="button"
            variant={releasing ? "default" : "destructive"}
            size="sm"
            className={releasing ? "sl-btn-primary" : "sl-btn-danger"}
            disabled={submitting}
            onClick={() => void onConfirm()}
          >
            {releasing
              ? submitting
                ? "Releasing..."
                : "Release Kill Switch"
              : submitting
                ? "Engaging..."
                : "Engage Kill Switch"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
