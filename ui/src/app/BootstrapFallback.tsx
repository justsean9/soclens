import { Button } from "../components/ui/button";
import { soclensApi } from "../ipc/client";

interface BootstrapFallbackProps {
  bootstrapError: string;
  onRetryBootstrap: () => void;
  onSetBootstrapError: (err: string) => void;
}

export function BootstrapFallback({
  bootstrapError,
  onRetryBootstrap,
  onSetBootstrapError,
}: BootstrapFallbackProps) {
  const isStandaloneBrowser =
    typeof window !== "undefined" &&
    !("__TAURI_INTERNALS__" in window) &&
    /Cannot read properties of undefined|__TAURI_INTERNALS__/i.test(bootstrapError);

  return (
    <div className="flex h-full w-full flex-col items-center justify-center gap-3 bg-background p-6 text-xs text-muted-foreground">
      {bootstrapError ? (
        <div className="max-w-lg space-y-3 rounded-lg border border-destructive/60 bg-card p-4 text-foreground shadow-lg">
          <div className="font-semibold text-destructive-bright">
            {isStandaloneBrowser
              ? "SOCLens Native Desktop Runtime Required"
              : "Failed to initialize SOCLens Desktop"}
          </div>
          <div className="break-words font-mono text-[11px] text-muted-foreground">
            {isStandaloneBrowser
              ? "Tauri desktop IPC is unavailable in a standalone browser. Launch the SOCLens desktop application to connect to the local vault and backend."
              : bootstrapError}
          </div>
          <div className="flex flex-wrap gap-2">
            {isStandaloneBrowser && import.meta.env.DEV && (
              <Button size="sm" onClick={() => { window.location.search = "?preview=1"; }}>
                Open Browser Preview
              </Button>
            )}
            <Button
              size="sm"
              variant={isStandaloneBrowser ? "outline" : "default"}
              onClick={onRetryBootstrap}
            >
              Retry Bootstrap
            </Button>
            {!isStandaloneBrowser && (
              <Button
                variant="outline"
                size="sm"
                onClick={() =>
                  void soclensApi
                    .configureDatabaseBackend(undefined)
                    .then(() => onRetryBootstrap())
                    .catch((e) => onSetBootstrapError(String(e)))
                }
              >
                Fallback to Local SQLite
              </Button>
            )}
          </div>
        </div>
      ) : (
        <span>Loading SOCLens Native Desktop...</span>
      )}
    </div>
  );
}

function isErrorBannerMessage(msg: string): boolean {
  return /^(failed|error|could not|invalid|cannot)\b/i.test(msg.trim()) || /\b(failed|error):/i.test(msg);
}

interface AppBannersProps {
  killSwitchEngaged: boolean;
  isAdmin: boolean;
  statusBanner: string;
  onReleaseKillSwitch: () => void;
  onDismissStatus: () => void;
}

export function AppBanners({
  killSwitchEngaged,
  isAdmin,
  statusBanner,
  onReleaseKillSwitch,
  onDismissStatus,
}: AppBannersProps) {
  return (
    <>
      {killSwitchEngaged && (
        <div id="killSwitchBanner" data-testid="kill-switch-banner" role="alert" className="flex items-center justify-between border-b border-destructive bg-destructive-bg px-4 py-1.5 text-xs text-destructive-bright">
          <strong>Global AI Kill Switch Engaged — all outbound LLM calls are blocked.</strong>
          {isAdmin ? (
            <Button variant="outline" size="xs" onClick={onReleaseKillSwitch}>
              Release Kill Switch
            </Button>
          ) : (
            <span className="text-[11px] font-medium">Contact an administrator to release.</span>
          )}
        </div>
      )}

      {statusBanner && (
        <div
          role="status"
          className={
            isErrorBannerMessage(statusBanner)
              ? "flex items-center justify-between border-b border-destructive/60 bg-destructive-bg/40 px-4 py-1.5 text-xs text-destructive-bright"
              : "flex items-center justify-between border-b border-border bg-bar px-4 py-1.5 text-xs text-foreground"
          }
        >
          <span>{statusBanner}</span>
          <Button variant="ghost" size="xs" onClick={onDismissStatus}>Dismiss</Button>
        </div>
      )}
    </>
  );
}
