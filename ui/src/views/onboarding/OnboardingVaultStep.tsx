import { useState } from "react";
import {
  AlertTriangle,
  Check,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  RefreshCw,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { cn } from "../../lib/utils";
import type { AuthStatusPayload, OsAuthMethod, UnlockMode } from "../../types";

function formatOsAuthMethod(method: OsAuthMethod): string {
  switch (method) {
    case "macos_local_auth":
      return "macOS Touch ID / Password";
    case "windows_hello_or_ad":
      return "Windows Hello / AD Password";
    case "linux_polkit":
      return "Linux Polkit";
    default:
      return "Native OS Auth Unavailable";
  }
}

export interface OnboardingVaultStepProps {
  authStatus: AuthStatusPayload;
  unlockMode: UnlockMode;
  masterPassphrase: string;
  passphraseError: string | null;
  rechecking: boolean;
  onSelectUnlockMode: (mode: UnlockMode) => void;
  onChangeMasterPassphrase: (value: string) => void;
  onBlurMasterPassphrase: () => void;
  onRecheckOsAuth: () => void;
}

export function OnboardingVaultStep({
  authStatus,
  unlockMode,
  masterPassphrase,
  passphraseError,
  rechecking,
  onSelectUnlockMode,
  onChangeMasterPassphrase,
  onBlurMasterPassphrase,
  onRecheckOsAuth,
}: OnboardingVaultStepProps) {
  const [showPassphrase, setShowPassphrase] = useState(false);
  const osAvailable = authStatus.os_auth.available;
  const methodLabel = formatOsAuthMethod(authStatus.os_auth.method);

  const describedBy = passphraseError
    ? "master-passphrase-req master-passphrase-err"
    : "master-passphrase-req";

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-border bg-surface-subtle p-3.5 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Fingerprint
              className={cn(
                "h-4 w-4",
                osAvailable ? "text-ok-bright" : "text-warn-bright",
              )}
              aria-hidden="true"
            />
            <span className="text-xs font-semibold text-bright">
              {methodLabel}
            </span>
          </div>
          <Badge variant={osAvailable ? "ok" : "warn"}>
            {osAvailable ? "Available" : "Unavailable"}
          </Badge>
        </div>

        <p className="text-xs text-muted-foreground">
          {authStatus.os_auth.detail}
        </p>

        {!osAvailable && (
          <div className="rounded-md border border-warn/50 bg-warn-bg p-2.5 space-y-2">
            <div className="flex items-start gap-2 text-xs text-warn-bright">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <div>
                <p className="font-semibold">Native OS authentication is not ready</p>
                {authStatus.os_auth.install_hint && (
                  <p className="mt-0.5 text-foreground">
                    {authStatus.os_auth.install_hint}
                  </p>
                )}
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={onRecheckOsAuth}
                disabled={rechecking}
              >
                <RefreshCw
                  className={cn("h-3.5 w-3.5", rechecking && "animate-spin")}
                  aria-hidden="true"
                />
                {rechecking ? "Re-checking..." : "Re-check"}
              </Button>
              <span className="text-[0.6875rem] text-muted-foreground">
                Or select Local Master Passphrase below to continue immediately.
              </span>
            </div>
          </div>
        )}
      </div>

      <fieldset className="space-y-2.5">
        <legend className="text-xs font-semibold text-bright">
          Vault Unlock Method
        </legend>
        <div
          role="radiogroup"
          aria-label="Choose workspace unlock method"
          className="grid gap-3"
        >
        <button
          type="button"
          role="radio"
          aria-checked={unlockMode === "os_native"}
          aria-disabled={!osAvailable}
          onClick={() => {
            if (osAvailable) onSelectUnlockMode("os_native");
          }}
          className={cn(
            "flex min-h-[24px] w-full items-start gap-3 rounded-lg border p-3.5 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background",
            !osAvailable && "cursor-not-allowed opacity-55",
            unlockMode === "os_native"
              ? "border-2 border-primary-border bg-active/50"
              : "border-border bg-card hover:bg-hover/60",
          )}
        >
          <Fingerprint className="mt-0.5 h-4 w-4 shrink-0 text-accent" aria-hidden="true" />
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-semibold text-bright">
                Native OS Unlock ({methodLabel})
              </span>
              {osAvailable && <Badge variant="ok">Recommended</Badge>}
              {unlockMode === "os_native" && (
                <span className="inline-flex items-center gap-1 text-[0.6875rem] font-semibold text-ok-bright">
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  Selected
                </span>
              )}
            </div>
            <p className="text-xs text-muted-foreground">
              Unlock your local encrypted vault seamlessly using your OS session
              biometrics or system password.
            </p>
          </div>
        </button>

        <button
          type="button"
          role="radio"
          aria-checked={unlockMode === "master_passphrase"}
          onClick={() => onSelectUnlockMode("master_passphrase")}
          className={cn(
            "flex min-h-[24px] w-full items-start gap-3 rounded-lg border p-3.5 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background",
            unlockMode === "master_passphrase"
              ? "border-2 border-primary-border bg-active/50"
              : "border-border bg-card hover:bg-hover/60",
          )}
        >
          <KeyRound className="mt-0.5 h-4 w-4 shrink-0 text-accent" aria-hidden="true" />
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-semibold text-bright">
                Local Master Passphrase
              </span>
              {unlockMode === "master_passphrase" && (
                <span className="inline-flex items-center gap-1 text-[0.6875rem] font-semibold text-ok-bright">
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  Selected
                </span>
              )}
            </div>
            <p className="text-xs text-muted-foreground">
              Protect the local Argon2id + AES-256-GCM-SIV vault with a dedicated
              12+ character passphrase.
            </p>
          </div>
        </button>
        </div>
      </fieldset>

      {unlockMode === "master_passphrase" && (
        <fieldset className="rounded-lg border border-border bg-card p-3.5 space-y-2">
          <legend className="px-1 text-xs font-semibold text-bright">
            Local Vault Passphrase
          </legend>
          <label
            htmlFor="master-passphrase"
            className="block text-xs font-semibold text-bright"
          >
            Master Passphrase
          </label>
          <p
            id="master-passphrase-req"
            className="text-[0.6875rem] text-muted-foreground"
          >
            Requirements: at least 12 characters. Stored only as an Argon2id key
            derivation in your local vault.
          </p>
          <div className="relative flex items-center gap-2">
            <Input
              id="master-passphrase"
              name="masterPassphrase"
              type={showPassphrase ? "text" : "password"}
              autoComplete="new-password"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              required
              minLength={12}
              value={masterPassphrase}
              onChange={(e) => onChangeMasterPassphrase(e.target.value)}
              onBlur={onBlurMasterPassphrase}
              aria-invalid={passphraseError ? "true" : "false"}
              aria-describedby={describedBy}
              className={cn(
                "pr-9 font-mono",
                passphraseError && "border-destructive",
              )}
            />
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-pressed={showPassphrase}
              aria-label={
                showPassphrase
                  ? "Hide master passphrase"
                  : "Show master passphrase"
              }
              onClick={() => setShowPassphrase((v) => !v)}
              className="shrink-0"
            >
              {showPassphrase ? (
                <EyeOff className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Eye className="h-4 w-4" aria-hidden="true" />
              )}
            </Button>
          </div>
          {passphraseError && (
            <p
              id="master-passphrase-err"
              className="flex items-center gap-1.5 text-xs text-destructive-bright"
            >
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{passphraseError}</span>
            </p>
          )}
        </fieldset>
      )}
    </div>
  );
}
