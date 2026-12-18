import { useId, useRef, useState } from "react";
import { Check, Copy, Eye, EyeOff, KeyRound, Lock, RefreshCw, ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import { formatIpcError, soclensApi } from "../../ipc/client";
import type { AuthStatusPayload, BootstrapState, OsAuthMethod } from "../../types";

export interface LockScreenProps {
  authStatus: AuthStatusPayload;
  onUnlocked: (bootstrap: BootstrapState) => void;
  onAuthStatusUpdated: (next: AuthStatusPayload) => void;
}

const OS_AUTH_LABELS: Record<OsAuthMethod, string> = {
  macos_local_auth: "macOS Touch ID / System Password",
  windows_hello_or_ad: "Windows Hello / AD Password",
  linux_polkit: "Linux System Password (Polkit)",
  unavailable: "System Auth Unavailable",
};

export function LockScreen({
  authStatus,
  onUnlocked,
  onAuthStatusUpdated,
}: LockScreenProps) {
  const headingId = useId();
  const passphraseInputId = useId();
  const hintId = useId();
  const errorId = useId();

  const passphraseRef = useRef<HTMLInputElement | null>(null);
  const [passphrase, setPassphrase] = useState("");
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [passphraseInvalid, setPassphraseInvalid] = useState(false);
  const [busy, setBusy] = useState(false);
  const [rechecking, setRechecking] = useState(false);
  const [copiedHint, setCopiedHint] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const osMethodLabel = OS_AUTH_LABELS[authStatus.os_auth.method] ?? "System Auth";
  const isPostgres = authStatus.backend_kind === "postgres";
  const canUseOsAuth = authStatus.unlock_mode === "os_native" && authStatus.os_auth.available;
  const showInstallHint = !authStatus.os_auth.available && Boolean(authStatus.os_auth.install_hint);
  const showPassphraseForm =
    authStatus.unlock_mode === "master_passphrase" || !authStatus.os_auth.available;
  const settingsLoadError = authStatus.settings_load_error?.trim() || null;

  async function handleOsUnlock() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const bootstrap = await soclensApi.unlockWorkspace();
      onUnlocked(bootstrap);
    } catch (err) {
      setErrorMsg(formatIpcError(err));
    } finally {
      setBusy(false);
    }
  }

  async function handlePassphraseSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const trimmed = passphrase.trim();
    if (!trimmed) {
      setPassphraseInvalid(true);
      setErrorMsg("Enter your master passphrase to unlock the workspace.");
      passphraseRef.current?.focus();
      return;
    }

    setBusy(true);
    setErrorMsg(null);
    setPassphraseInvalid(false);
    try {
      const bootstrap = await soclensApi.unlockWorkspace(trimmed);
      setPassphrase("");
      onUnlocked(bootstrap);
    } catch (err) {
      setPassphraseInvalid(true);
      setErrorMsg(formatIpcError(err));
      passphraseRef.current?.focus();
    } finally {
      setBusy(false);
    }
  }

  async function handleRecheckOsAuth() {
    setRechecking(true);
    setErrorMsg(null);
    try {
      const next = await soclensApi.getAuthStatus();
      onAuthStatusUpdated(next);
    } catch (err) {
      setErrorMsg(formatIpcError(err));
    } finally {
      setRechecking(false);
    }
  }

  async function handleCopyInstallHint() {
    const hint = authStatus.os_auth.install_hint;
    if (!hint) return;
    try {
      await navigator.clipboard?.writeText(hint);
      setCopiedHint(true);
      window.setTimeout(() => setCopiedHint(false), 2000);
    } catch {
      setErrorMsg("Unable to copy command to clipboard.");
    }
  }

  const describedBy = [hintId, passphraseInvalid && errorMsg ? errorId : null]
    .filter(Boolean)
    .join(" ");

  return (
    <main
      data-testid="lock-screen"
      className="flex h-full w-full items-center justify-center overflow-y-auto bg-background p-4 text-foreground"
    >
      <Card className="sl-card my-auto w-full max-w-md space-y-5 border-border-strong bg-card p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <span className="sl-btn-primary flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-primary-border bg-primary text-sm font-bold text-primary-foreground">
              SL
            </span>
            <div>
              <h1 id={headingId} className="text-base font-bold tracking-tight text-bright">
                SOCLens Workspace Locked
              </h1>
              <p className="text-xs text-muted-foreground">
                Authenticate to decrypt your local vault and resume triage.
              </p>
            </div>
          </div>
          <Lock className="h-5 w-5 shrink-0 text-cyan-bright" aria-hidden="true" />
        </div>

        <div className="space-y-2 rounded-md border border-border/70 bg-surface/60 p-3 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">Detected OS Identity</span>
            <code className="font-mono font-semibold text-bright" data-testid="lock-os-identity">
              {authStatus.os_identity}
            </code>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">Workspace Backend</span>
            <Badge variant={isPostgres ? "cyan" : "ok"} data-testid="lock-backend-badge">
              {isPostgres ? "Team PostgreSQL" : "Local SQLite"}
            </Badge>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground">System Auth Method</span>
            <span className="font-medium text-foreground" data-testid="lock-os-auth-method">
              {osMethodLabel}
            </span>
          </div>
        </div>

        {settingsLoadError && (
          <div
            role="alert"
            data-testid="lock-settings-load-error-banner"
            className="space-y-1 rounded-md border border-destructive/60 bg-destructive-bg/50 px-3 py-2.5 text-xs text-destructive-bright"
          >
            <div className="font-semibold">Settings could not be loaded</div>
            <p className="break-words">{settingsLoadError}</p>
            <p className="text-[0.6875rem] text-destructive-bright/90">
              Close any application locking <code>settings.json</code> and restart SOCLens to
              recover, or restore your settings file and retry.
            </p>
          </div>
        )}

        <div aria-live="polite" className="min-h-0">
          {errorMsg && (
            <div
              id={errorId}
              role="alert"
              data-testid="lock-error-banner"
              className="rounded-md border border-destructive/60 bg-destructive-bg/50 px-3 py-2 text-xs text-destructive-bright"
            >
              {errorMsg}
            </div>
          )}
        </div>

        {canUseOsAuth && (
          <div className="space-y-2">
            <Button
              type="button"
              variant="default"
              size="default"
              className="w-full gap-2"
              disabled={busy}
              data-testid="lock-os-unlock-btn"
              onClick={() => void handleOsUnlock()}
            >
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
              {busy ? "Verifying System Auth..." : "Unlock with System Auth"}
            </Button>
            {authStatus.os_auth.detail && (
              <p className="text-center text-[0.6875rem] text-muted-foreground">
                {authStatus.os_auth.detail}
              </p>
            )}
          </div>
        )}

        {showInstallHint && authStatus.os_auth.install_hint && (
          <div
            data-testid="lock-install-hint"
            className="space-y-2 rounded-md border border-warn/50 bg-warn-bg/25 p-3 text-xs"
          >
            <div className="font-semibold text-warn-bright">
              Native OS authentication helper not available
            </div>
            {authStatus.os_auth.detail && (
              <p className="text-[0.6875rem] text-muted-foreground">{authStatus.os_auth.detail}</p>
            )}
            <div className="flex items-center gap-1.5 rounded border border-border/70 bg-deep px-2.5 py-1.5">
              <code className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap font-mono text-[0.6875rem] text-bright">
                {authStatus.os_auth.install_hint}
              </code>
              <Button
                type="button"
                variant="ghost"
                size="xs"
                aria-label="Copy install command"
                onClick={() => void handleCopyInstallHint()}
              >
                {copiedHint ? (
                  <Check className="h-3.5 w-3.5 text-ok-bright" aria-hidden="true" />
                ) : (
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                )}
              </Button>
            </div>
            <div className="flex justify-end">
              <Button
                type="button"
                variant="outline"
                size="xs"
                disabled={rechecking}
                data-testid="lock-recheck-os-auth-btn"
                onClick={() => void handleRecheckOsAuth()}
              >
                <RefreshCw
                  className={rechecking ? "h-3 w-3 animate-spin" : "h-3 w-3"}
                  aria-hidden="true"
                />
                {rechecking ? "Checking..." : "Re-check"}
              </Button>
            </div>
          </div>
        )}

        {showPassphraseForm && (
          <form
            onSubmit={(e) => void handlePassphraseSubmit(e)}
            className="space-y-3 border-t border-border/50 pt-3"
            noValidate
          >
            <div className="space-y-1.5">
              <label
                htmlFor={passphraseInputId}
                className="block text-xs font-semibold text-bright"
              >
                Master Passphrase
              </label>
              <p id={hintId} className="text-[0.6875rem] text-muted-foreground">
                {authStatus.unlock_mode === "master_passphrase"
                  ? "Enter your workspace master passphrase to unlock local secrets."
                  : "Fallback: enter your master passphrase while system auth is unavailable."}
              </p>
              <div className="relative flex items-center gap-1.5">
                <Input
                  ref={passphraseRef}
                  id={passphraseInputId}
                  name="masterPassphrase"
                  type={showPassphrase ? "text" : "password"}
                  autoComplete="current-password"
                  required
                  spellCheck={false}
                  autoCorrect="off"
                  autoCapitalize="none"
                  aria-invalid={passphraseInvalid ? "true" : "false"}
                  aria-describedby={describedBy}
                  value={passphrase}
                  onChange={(e) => {
                    setPassphrase(e.target.value);
                    if (passphraseInvalid) setPassphraseInvalid(false);
                    if (errorMsg) setErrorMsg(null);
                  }}
                  onBlur={() => {
                    const el = passphraseRef.current;
                    if (!el) return;
                    let invalid = !el.checkValidity();
                    try {
                      if (el.matches(":user-invalid")) invalid = true;
                    } catch {
                      /* jsdom nwsapi does not support :user-invalid */
                    }
                    if (invalid) setPassphraseInvalid(true);
                  }}
                  placeholder="Enter master passphrase..."
                  className="pr-10 font-mono text-xs user-invalid:border-destructive"
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  aria-pressed={showPassphrase}
                  aria-label={showPassphrase ? "Hide passphrase" : "Show passphrase"}
                  className="shrink-0"
                  onClick={() => setShowPassphrase((prev) => !prev)}
                >
                  {showPassphrase ? (
                    <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                </Button>
              </div>
            </div>

            <Button
              type="submit"
              variant={canUseOsAuth ? "outline" : "default"}
              size="default"
              className="w-full gap-2"
              disabled={busy}
              data-testid="lock-passphrase-unlock-btn"
            >
              <KeyRound className="h-4 w-4" aria-hidden="true" />
              {busy ? "Unlocking..." : "Unlock with Passphrase"}
            </Button>
          </form>
        )}
      </Card>
    </main>
  );
}
