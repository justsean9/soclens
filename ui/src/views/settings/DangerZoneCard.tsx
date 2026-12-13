import { useState } from "react";
import { AlertTriangle, Trash2 } from "lucide-react";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../../components/ui/dialog";

export interface DangerActionItem {
  id: string;
  title: string;
  description: string;
  buttonLabel: string;
  confirmTitle: string;
  confirmBody: string;
  disabled?: boolean;
  onConfirm: () => Promise<void> | void;
}

interface DangerZoneCardProps {
  actions: DangerActionItem[];
}

export function DangerZoneCard({ actions }: DangerZoneCardProps) {
  const [pendingAction, setPendingAction] = useState<DangerActionItem | null>(null);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  if (actions.length === 0) return null;

  async function executeAction() {
    if (!pendingAction) return;
    setBusy(true);
    setActionError(null);
    try {
      await pendingAction.onConfirm();
      setPendingAction(null);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Card
        data-testid="settings-danger-zone"
        className="space-y-3 border-destructive/60 bg-destructive-bg/20 p-4"
      >
        <div className="flex items-center gap-2 border-b border-destructive/35 pb-2">
          <AlertTriangle className="h-4 w-4 text-destructive-bright" aria-hidden="true" />
          <div>
            <h4 className="text-xs font-bold text-destructive-bright">Danger Zone</h4>
            <p className="text-[0.6875rem] text-muted-foreground">
              Destructive local setting resets require explicit confirmation.
            </p>
          </div>
        </div>

        <div className="divide-y divide-destructive/25">
          {actions.map((action) => (
            <div
              key={action.id}
              className="flex flex-wrap items-center justify-between gap-3 py-2.5 first:pt-0 last:pb-0"
            >
              <div className="min-w-0 flex-1">
                <div className="text-xs font-semibold text-bright">{action.title}</div>
                <p className="text-[0.6875rem] text-muted-foreground">{action.description}</p>
              </div>
              <Button
                type="button"
                variant="destructive"
                size="xs"
                disabled={action.disabled || busy}
                onClick={() => {
                  setActionError(null);
                  setPendingAction(action);
                }}
              >
                <Trash2 className="h-3 w-3" aria-hidden="true" />
                {action.buttonLabel}
              </Button>
            </div>
          ))}
        </div>
      </Card>

      <Dialog open={pendingAction !== null} onOpenChange={(next) => !next && !busy && setPendingAction(null)}>
        <DialogContent className="max-w-md border-destructive/60">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-sm text-destructive-bright">
              <AlertTriangle className="h-4 w-4" aria-hidden="true" />
              {pendingAction?.confirmTitle}
            </DialogTitle>
            <DialogDescription className="text-xs">
              {pendingAction?.confirmBody}
            </DialogDescription>
          </DialogHeader>
          {actionError && (
            <div role="alert" className="rounded border border-destructive/60 bg-destructive-bg/30 px-2.5 py-1.5 text-xs text-destructive-bright">
              {actionError}
            </div>
          )}
          <DialogFooter className="gap-2">
            <Button
              type="button"
              variant="ghost"
              size="xs"
              disabled={busy}
              onClick={() => setPendingAction(null)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              size="xs"
              disabled={busy}
              onClick={() => void executeAction()}
            >
              {busy ? "Working..." : pendingAction?.buttonLabel ?? "Confirm"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
