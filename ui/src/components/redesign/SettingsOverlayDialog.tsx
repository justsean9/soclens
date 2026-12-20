import { useEffect, useRef, type ReactNode } from "react";
import { X } from "lucide-react";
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
 * Single-container Elevation 2 floating `<dialog>` hosting Settings above the workspace.
 * Eliminates duplicate outer headers — `SettingsSidebar` and `SettingsView` render directly inside.
 */
export function SettingsOverlayDialog({
  open,
  origin = "center",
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
        "sl-hover-drawer fixed inset-0 z-50 m-auto flex h-[min(86vh,680px)] w-[min(92vw,960px)] max-w-none flex-col overflow-hidden rounded-2xl p-0 text-foreground backdrop:bg-black/60 backdrop:backdrop-blur-[3px]",
        ORIGIN_CLASS[origin],
        className,
      )}
    >
      <div className="pointer-events-none absolute right-4 top-3 z-20 flex items-center gap-2">
        <span className="hidden rounded-full bg-accent-brand/15 px-2 py-0.5 font-mono text-[0.625rem] font-medium text-accent-bright sm:inline-flex">
          Origin: {origin === "bottom" ? "Status Bar" : origin === "top" ? "Topbar" : "Command"}
        </span>
        <button
          type="button"
          aria-label="Close Settings"
          onClick={onClose}
          className="pointer-events-auto inline-flex h-7 items-center gap-1 rounded-full bg-surface/85 px-2.5 text-[0.6875rem] font-medium text-muted-foreground ring-1 ring-inset ring-border-hairline transition-colors hover:bg-hover hover:text-bright"
        >
          <span className="font-mono text-[0.625rem] text-dim">Esc</span>
          <X className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </div>
      <div className="min-h-0 flex-1 overflow-hidden">{children}</div>
    </dialog>
  );
}
