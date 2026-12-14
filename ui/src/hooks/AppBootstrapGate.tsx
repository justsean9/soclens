import { Button } from "../components/ui/button";
import { formatIpcError, soclensApi } from "../ipc/client";

export interface AppBootstrapGateProps {
  bootstrapError: string;
  onRetry: () => Promise<void>;
  onError: (msg: string) => void;
}

export function AppBootstrapGate({
  bootstrapError,
  onRetry,
  onError,
}: AppBootstrapGateProps) {
  const isStandaloneBrowser =
    typeof window !== "undefined" &&
    !("__TAURI_INTERNALS__" in window) &&
    /Cannot read properties of undefined|__TAURI_INTERNALS__/i.test(bootstrapError);

  return (
    <div className="flex h-full w-full flex-col items-center justify-center gap-3 bg-background p-6 text-xs text-muted-foreground">
      {bootstrapError ? (
        <div role="alert" className="max-w-lg space-y-3 rounded-lg border border-destructive/60 bg-card p-4 text-foreground shadow-lg">
          <div className="font-semibold text-destructive-bright">
            {isStandaloneBrowser
              ? "SOCLens Native Desktop Runtime Required"
              : "Failed to initialize SOCLens Desktop"}
          </div>
          <div className="break-words font-mono text-[0.6875rem] text-muted-foreground">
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
            <Button size="sm" variant={isStandaloneBrowser ? "outline" : "default"} onClick={() => void onRetry()}>
              Retry Bootstrap
            </Button>
            {!isStandaloneBrowser && (
              <Button
                variant="outline"
                size="sm"
                onClick={() =>
                  void soclensApi
                    .configureDatabaseBackend(undefined)
                    .then(() => onRetry())
                    .catch((e) => onError(formatIpcError(e)))
                }
              >
                Fallback to Local SQLite
              </Button>
            )}
          </div>
        </div>
      ) : (
        <span role="status" aria-live="polite">Loading SOCLens Native Desktop...</span>
      )}
    </div>
  );
}
