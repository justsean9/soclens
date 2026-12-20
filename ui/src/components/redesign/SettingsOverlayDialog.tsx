import { useEffect, useRef, type ReactNode } from "react";
import { Settings, X } from "lucide-react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { cn } from "../../lib/utils";

export type SettingsOverlayOrigin = "bottom" | "top" | "center";

export interface SettingsOverlayDialogProps {
  open: boolean;
  origin?: SettingsOverlayOrigin;
  activeSectionLabel?: string;
  onClose: () => void;
  children: ReactNode;
  className?: string;
}

const ORIGIN_CLASS: Record<SettingsOverlayOrigin, string> = {
  bottom: "origin-bottom-left",
  top: "origin-top-right",
  center: "origin-center",
};

/**
 * Directional floating `<dialog>` hosting Settings above the 5-view workspace.
 * Falls back cleanly to the `open` attribute when `showModal` is unavailable (e.g. jsdom).
 */
export function SettingsOverlayDialog({
  open,
  origin = "center",
  activeSectionLabel,
  onClose,
  children,
  className,
}: SettingsOverlayDialogProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open) {
      if (document.activeElement instanceof HTMLElement) {
        previousFocusRef.current = document.activeElement;
      }
      if (!dialog.open) {
        if (typeof dialog.showModal === "function") {
          try {
            dialog.showModal();
          } catch {
            dialog.setAttribute("open", "");
          }
        } else {
          dialog.setAttribute("open", "");
        }
      }
      return;
    }

    if (dialog.open) {
      if (typeof dialog.close === "function") {
        try {
          dialog.close();
        } catch {
          dialog.removeAttribute("open");
        }
      } else {
        dialog.removeAttribute("open");
      }
    }
    previousFocusRef.current?.focus?.();
    previousFocusRef.current = null;
  }, [open]);

  if (!open) return null;

  return (
    <dialog
      ref={dialogRef}
      data-testid="settings-overlay-dialog"
      data-origin={origin}
      aria-label="Settings"
      aria-modal="true"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      onClick={(e) => {
        if (e.target === dialogRef.current) onClose();
      }}
      className={cn(
        "fixed inset-0 z-50 m-auto flex h-[min(86vh,820px)] w-[min(92vw,1160px)] max-w-none flex-col overflow-hidden rounded-xl border border-border-hairline-strong bg-elev-drawer p-0 text-foreground shadow-[var(--elev-drawer-shadow)] backdrop:bg-black/60 backdrop:backdrop-blur-xs",
        ORIGIN_CLASS[origin],
        className,
      )}
    >
      <div className="flex h-10 shrink-0 items-center justify-between gap-2 border-b border-border-hairline bg-header/90 px-4">
        <div className="flex min-w-0 items-center gap-2">
          <Settings className="h-3.5 w-3.5 shrink-0 text-accent-bright" aria-hidden="true" />
          <span className="text-xs font-semibold text-bright">Settings</span>
          {activeSectionLabel && (
            <Badge variant="secondary" className="truncate text-[0.625rem]">
              {activeSectionLabel}
            </Badge>
          )}
        </div>
        <Button
          type="button"
          variant="ghost"
          size="xs"
          aria-label="Close Settings"
          onClick={onClose}
          className="h-7 w-7 p-0"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </div>
      <div className="min-h-0 flex-1 overflow-hidden">{children}</div>
    </dialog>
  );
}
