import { useEffect, useId, useRef, useState } from "react";
import { ChevronDown, Eye, EyeOff, KeyRound, ShieldAlert, X } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { formatIpcError, soclensApi } from "../../ipc/client";
import type {
  AuthStatusPayload,
  RoleElevationPolicySummary,
  RoleElevationStatusPayload,
} from "../../types";

export interface RoleElevationModalProps {
  open: boolean;
  initialTargetRole?: "tier2" | "admin";
  authStatus: AuthStatusPayload;
  onClose: () => void;
  onElevated: (status: RoleElevationStatusPayload) => Promise<void> | void;
}

const ROLE_LABELS: Record<"tier2" | "admin", string> = {
  tier2: "Tier 2 Analyst",
  admin: "SOC Administrator",
};

export function RoleElevationModal({
  open,
  initialTargetRole = "tier2",
  authStatus,
  onClose,
  onElevated,
}: RoleElevationModalProps) {
  const titleId = useId();
  const passphraseId = useId();
  const hintId = useId();
  const errorId = useId();
  const pgUserId = useId();
  const pgPassId = useId();

  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const passphraseRef = useRef<HTMLInputElement | null>(null);

  const [roleStatus, setRoleStatus] = useState<RoleElevationStatusPayload | null>(null);
  const [loadingStatus, setLoadingStatus] = useState(false);
  const [targetRole, setTargetRole] = useState<"tier2" | "admin">(initialTargetRole);
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [passwordInvalid, setPasswordInvalid] = useState(false);
  const [pgCredentialsOpen, setPgCredentialsOpen] = useState(false);
  const [pgPermissionDenied, setPgPermissionDenied] = useState(false);
  const [pgUsername, setPgUsername] = useState("");
  const [pgPassword, setPgPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      dlg.returnValue = "";
      dlg.showModal();
    } else if (!open && dlg.open) {
      dlg.close();
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    setTargetRole(initialTargetRole);
    setPassword("");
    setShowPassword(false);
    setPasswordInvalid(false);
    setPgUsername("");
    setPgPassword("");
    setPgPermissionDenied(false);
    setPgCredentialsOpen(false);
    setErrorMsg(null);

    let cancelled = false;
    setLoadingStatus(true);
    void soclensApi
      .getRoleElevationStatus()
      .then((status) => {
        if (cancelled) return;
        setRoleStatus(status);
        const enabled = status.policies.filter((p) => p.enabled && p.configured);
        if (enabled.length > 0 && !enabled.some((p) => p.role_name === initialTargetRole)) {
          const first = enabled[0].role_name;
          if (first === "tier2" || first === "admin") {
            setTargetRole(first);
          }
        }
      })
      .catch((err) => {
        if (!cancelled) setErrorMsg(formatIpcError(err));
      })
      .finally(() => {
        if (!cancelled) setLoadingStatus(false);
      });

    return () => {
      cancelled = true;
    };
  }, [open, initialTargetRole]);

  const enabledPolicies: RoleElevationPolicySummary[] = (roleStatus?.policies ?? []).filter(
    (p) => p.enabled && p.configured,
  );
  const activePolicy = enabledPolicies.find((p) => p.role_name === targetRole) ?? null;

  const needsPgGrantPrompt =
    targetRole === "admin" &&
    (authStatus.role_elevation.can_write_admin_settings === false ||
      roleStatus?.can_write_admin_settings === false ||
      pgPermissionDenied);

  function handleDialogClose() {
    const dlg = dialogRef.current;
    if (dlg) dlg.returnValue = "";
    onClose();
  }

  async function handleSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!password.trim()) {
      setPasswordInvalid(true);
      setErrorMsg("Enter the role elevation passphrase.");
      passphraseRef.current?.focus();
      return;
    }

    setBusy(true);
    setErrorMsg(null);
    setPasswordInvalid(false);
    try {
      const next = await soclensApi.elevateSessionRole({
        targetRole,
        password,
        optionalPgUsername:
          needsPgGrantPrompt && pgUsername.trim() ? pgUsername.trim() : undefined,
        optionalPgPassword:
          needsPgGrantPrompt && pgPassword ? pgPassword : undefined,
      });
      setPassword("");
      setPgPassword("");
      await onElevated(next);
      dialogRef.current?.close();
    } catch (err) {
      const msg = formatIpcError(err);
      setPasswordInvalid(true);
      setErrorMsg(msg);
      if (/permission denied|insufficient privilege|grant/i.test(msg)) {
        setPgPermissionDenied(true);
        setPgCredentialsOpen(true);
      }
      passphraseRef.current?.focus();
    } finally {
      setBusy(false);
    }
  }

  const describedBy = [hintId, passwordInvalid && errorMsg ? errorId : null]
    .filter(Boolean)
    .join(" ");

  return (
    <dialog
      ref={dialogRef}
      aria-labelledby={titleId}
      onClose={handleDialogClose}
      data-testid="role-elevation-dialog"
      style={{ overscrollBehavior: "contain" }}
      className="sl-native-dialog w-full max-w-md rounded-lg border border-border-strong bg-card p-5 text-foreground shadow-2xl"
    >
      <div className="space-y-4">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-cyan-bright" aria-hidden="true" />
            <h1 id={titleId} className="text-sm font-bold text-bright">
              Elevate Session Role
            </h1>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="xs"
            aria-label="Close role elevation dialog"
            onClick={() => dialogRef.current?.close()}
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </Button>
        </div>

        <div aria-live="polite" className="min-h-0">
          {errorMsg && (
            <div
              id={errorId}
              role="alert"
              data-testid="role-elevation-error"
              className="rounded-md border border-destructive/60 bg-destructive-bg/50 px-3 py-2 text-xs text-destructive-bright"
            >
              {errorMsg}
            </div>
          )}
        </div>

        {loadingStatus ? (
          <p className="py-4 text-center text-xs text-muted-foreground">
            Loading role elevation policies...
          </p>
        ) : enabledPolicies.length === 0 ? (
          <div className="space-y-3 rounded-md border border-border/60 bg-surface/60 p-3 text-xs text-muted-foreground">
            <p>
              No role elevation passphrases are enabled for this workspace. Ask a SOC Administrator
              to configure Tier 2 or Admin elevation passphrases in Settings → Role Access.
            </p>
            <div className="flex justify-end">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => dialogRef.current?.close()}
              >
                Close
              </Button>
            </div>
          </div>
        ) : (
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4" noValidate>
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-bright">Target Role</span>
                {activePolicy && (
                  <Badge variant="cyan" data-testid="role-elevation-ttl-badge">
                    Session TTL: {activePolicy.session_ttl_minutes}m
                  </Badge>
                )}
              </div>
              <div className="grid grid-cols-2 gap-2">
                {enabledPolicies.map((policy) => {
                  const roleKey = policy.role_name as "tier2" | "admin";
                  const selected = targetRole === roleKey;
                  return (
                    <button
                      key={policy.role_name}
                      type="button"
                      data-testid={`role-option-${roleKey}`}
                      aria-pressed={selected}
                      onClick={() => {
                        setTargetRole(roleKey);
                        setErrorMsg(null);
                      }}
                      className={
                        selected
                          ? "rounded-md border border-cyan-bright/70 bg-cyan-bg/35 px-3 py-2 text-left text-xs font-semibold text-bright"
                          : "rounded-md border border-border/70 bg-surface/60 px-3 py-2 text-left text-xs text-muted-foreground hover:bg-hover hover:text-bright"
                      }
                    >
                      <div>{ROLE_LABELS[roleKey] ?? policy.role_name}</div>
                      <div className="text-[0.65625rem] font-normal text-dim">
                        {policy.session_ttl_minutes} min window
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor={passphraseId} className="block text-xs font-semibold text-bright">
                {ROLE_LABELS[targetRole]} Passphrase
              </label>
              <p id={hintId} className="text-[0.6875rem] text-muted-foreground">
                Elevation is time-bounded and audited in the workspace forensic log.
              </p>
              <div className="flex items-center gap-1.5">
                <Input
                  ref={passphraseRef}
                  id={passphraseId}
                  name="rolePassphrase"
                  type={showPassword ? "text" : "password"}
                  autoComplete="current-password"
                  autoFocus
                  required
                  spellCheck={false}
                  autoCorrect="off"
                  autoCapitalize="none"
                  aria-invalid={passwordInvalid ? "true" : "false"}
                  aria-describedby={describedBy}
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (passwordInvalid) setPasswordInvalid(false);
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
                    if (invalid) setPasswordInvalid(true);
                  }}
                  placeholder="Enter role passphrase..."
                  className="font-mono text-xs user-invalid:border-destructive"
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  aria-pressed={showPassword}
                  aria-label={showPassword ? "Hide passphrase" : "Show passphrase"}
                  onClick={() => setShowPassword((prev) => !prev)}
                >
                  {showPassword ? (
                    <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                </Button>
              </div>
            </div>

            {needsPgGrantPrompt && (
              <div
                data-testid="session-pg-admin-credentials"
                className="rounded-md border border-border/70 bg-surface/50 p-3"
              >
                <button
                  type="button"
                  aria-expanded={pgCredentialsOpen}
                  onClick={() => setPgCredentialsOpen((prev) => !prev)}
                  className="flex w-full items-center justify-between text-left text-xs font-semibold text-bright"
                >
                  <span>Session Admin DB Credentials (Optional)</span>
                  <ChevronDown
                    className={
                      pgCredentialsOpen
                        ? "h-3.5 w-3.5 rotate-180 transition-transform"
                        : "h-3.5 w-3.5 transition-transform"
                    }
                    aria-hidden="true"
                  />
                </button>
                <p className="mt-1 text-[0.6875rem] text-muted-foreground">
                  Your current PostgreSQL user lacks write GRANTs on admin settings. Provide a
                  privileged DB role for this elevated session only.
                </p>
                {pgCredentialsOpen && (
                  <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                    <div className="space-y-1">
                      <label htmlFor={pgUserId} className="block text-[0.6875rem] font-semibold text-bright">
                        PostgreSQL Username
                      </label>
                      <Input
                        id={pgUserId}
                        name="pgUsername"
                        type="text"
                        autoComplete="username"
                        spellCheck={false}
                        autoCorrect="off"
                        autoCapitalize="none"
                        value={pgUsername}
                        onChange={(e) => setPgUsername(e.target.value)}
                        placeholder="soclens_admin"
                        className="font-mono text-xs"
                      />
                    </div>
                    <div className="space-y-1">
                      <label htmlFor={pgPassId} className="block text-[0.6875rem] font-semibold text-bright">
                        PostgreSQL Password
                      </label>
                      <Input
                        id={pgPassId}
                        name="pgPassword"
                        type="password"
                        autoComplete="current-password"
                        value={pgPassword}
                        onChange={(e) => setPgPassword(e.target.value)}
                        placeholder="DB password"
                        className="font-mono text-xs"
                      />
                    </div>
                  </div>
                )}
              </div>
            )}

            <div className="flex justify-end gap-2 pt-1">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => dialogRef.current?.close()}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="cyan"
                size="sm"
                disabled={busy}
                data-testid="role-elevation-submit-btn"
                className="gap-1.5"
              >
                <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                {busy ? "Elevating..." : `Unlock ${ROLE_LABELS[targetRole]}`}
              </Button>
            </div>
          </form>
        )}
      </div>
    </dialog>
  );
}
