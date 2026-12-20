import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import { cn } from "../../lib/utils";
import { dismissToast, useToasts, type ToastTone } from "./toastStore";

export interface ToastStackOverlayProps {
  bottomOffsetPx?: number;
  className?: string;
}

const TONE_ICON_CLASS: Record<ToastTone, string> = {
  info: "text-accent-brand",
  success: "text-ok-bright",
  warning: "text-warn-bright",
  error: "text-destructive-bright",
};

function ToastIcon({ tone }: { tone: ToastTone }) {
  const iconClass = cn("mt-0.5 h-4 w-4 shrink-0", TONE_ICON_CLASS[tone]);
  if (tone === "success") return <CheckCircle2 className={iconClass} aria-hidden="true" />;
  if (tone === "warning") return <AlertTriangle className={iconClass} aria-hidden="true" />;
  if (tone === "error") return <AlertCircle className={iconClass} aria-hidden="true" />;
  return <Info className={iconClass} aria-hidden="true" />;
}

/**
 * Floating bottom-right toast stack anchored above the tool dock (`bottom: 80px` by default).
 * Uses Adaline Elevation 2 drawer styling and strictly redacted `toastStore` entries.
 */
export function ToastStackOverlay({ bottomOffsetPx = 80, className }: ToastStackOverlayProps) {
  const { toasts } = useToasts();
  if (toasts.length === 0) return null;

  const safeOffset = Number.isFinite(bottomOffsetPx) ? Math.max(0, Math.round(bottomOffsetPx)) : 80;

  return (
    <div
      data-testid="toast-stack-overlay"
      role="region"
      aria-label="Notifications"
      className={cn("sl-toast-stack", className)}
      style={{ bottom: `${safeOffset}px` }}
    >
      {toasts.map((toast) => {
        const isError = toast.tone === "error";
        return (
          <div
            key={toast.id}
            data-testid={`toast-item-${toast.id}`}
            role={isError ? "alert" : "status"}
            aria-live={isError ? "assertive" : "polite"}
            className="sl-toast-card flex items-start gap-2.5 px-3 py-2.5 text-xs"
          >
            <ToastIcon tone={toast.tone} />
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="font-semibold leading-snug text-bright break-words">
                {toast.title}
              </div>
              {toast.message ? (
                <p className="leading-snug text-muted-foreground break-words">
                  {toast.message}
                </p>
              ) : null}
              {toast.action ? (
                <button
                  type="button"
                  onClick={() => {
                    toast.action?.onClick();
                  }}
                  className="mt-1 inline-flex items-center rounded px-1.5 py-0.5 text-[11px] font-medium text-accent-bright hover:bg-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {toast.action.label}
                </button>
              ) : null}
            </div>
            <button
              type="button"
              aria-label="Dismiss notification"
              onClick={() => dismissToast(toast.id)}
              className="rounded p-0.5 text-muted-foreground hover:bg-hover hover:text-bright focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
