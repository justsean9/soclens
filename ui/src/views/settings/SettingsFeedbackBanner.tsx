import { AlertCircle, CheckCircle2, X } from "lucide-react";
import { cn } from "../../lib/utils";

interface SettingsFeedbackBannerProps {
  error?: string | null;
  success?: string | null;
  onDismissError?: () => void;
  onDismissSuccess?: () => void;
  className?: string;
}

export function SettingsFeedbackBanner({
  error,
  success,
  onDismissError,
  onDismissSuccess,
  className,
}: SettingsFeedbackBannerProps) {
  if (!error && !success) return null;

  return (
    <div className={cn("space-y-2", className)}>
      {error && (
        <div
          role="alert"
          className="flex items-start justify-between gap-2 rounded-md border border-destructive/60 bg-destructive-bg/50 px-3 py-2 text-xs text-destructive-bright"
        >
          <div className="flex min-w-0 items-start gap-2">
            <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="break-words">{error}</span>
          </div>
          {onDismissError && (
            <button
              type="button"
              aria-label="Dismiss error"
              onClick={onDismissError}
              className="shrink-0 rounded p-0.5 text-destructive-bright/80 hover:bg-destructive/20 hover:text-destructive-bright"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      )}

      {success && !error && (
        <div
          role="status"
          className="flex items-start justify-between gap-2 rounded-md border border-ok/45 bg-ok-bg/45 px-3 py-2 text-xs text-ok-bright"
        >
          <div className="flex min-w-0 items-start gap-2">
            <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span className="break-words">{success}</span>
          </div>
          {onDismissSuccess && (
            <button
              type="button"
              aria-label="Dismiss notice"
              onClick={onDismissSuccess}
              className="shrink-0 rounded p-0.5 text-ok-bright/80 hover:bg-ok/20 hover:text-ok-bright"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      )}
    </div>
  );
}
