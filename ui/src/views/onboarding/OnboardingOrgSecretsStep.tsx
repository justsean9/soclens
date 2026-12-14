import { useState } from "react";
import { AlertTriangle, Eye, EyeOff, KeyRound, ShieldAlert } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { cn } from "../../lib/utils";
import type { PostgresOnboardingProbe } from "../../types";
import type { SetupMode } from "./OnboardingModeStep";

export interface OnboardingOrgSecretsStepProps {
  setupMode: SetupMode;
  probeResult: PostgresOnboardingProbe | null;
  initialTier2Password: string;
  initialAdminPassword: string;
  roleSessionTtlMinutes: string;
  tier2Error: string | null;
  adminError: string | null;
  adminSettingsKeyB64: string;
  pamToken: string;
  onChangeTier2Password: (value: string) => void;
  onBlurTier2Password: () => void;
  onChangeAdminPassword: (value: string) => void;
  onBlurAdminPassword: () => void;
  onChangeRoleSessionTtl: (value: string) => void;
  onChangeAdminSettingsKey: (value: string) => void;
  onChangePamToken: (value: string) => void;
}

export function OnboardingOrgSecretsStep({
  setupMode,
  probeResult,
  initialTier2Password,
  initialAdminPassword,
  roleSessionTtlMinutes,
  tier2Error,
  adminError,
  adminSettingsKeyB64,
  pamToken,
  onChangeTier2Password,
  onBlurTier2Password,
  onChangeAdminPassword,
  onBlurAdminPassword,
  onChangeRoleSessionTtl,
  onChangeAdminSettingsKey,
  onChangePamToken,
}: OnboardingOrgSecretsStepProps) {
  const [showTier2, setShowTier2] = useState(false);
  const [showAdmin, setShowAdmin] = useState(false);
  const [showOrgKey, setShowOrgKey] = useState(false);
  const [showPamToken, setShowPamToken] = useState(false);

  if (setupMode === "team_admin") {
    return (
      <div className="space-y-4">
        <div className="rounded-lg border border-border bg-card p-3.5 space-y-2">
          <label
            htmlFor="tier2-elevation-password"
            className="block text-xs font-semibold text-bright"
          >
            Initial Tier 2 Analyst Elevation Passphrase
          </label>
          <p
            id="tier2-password-req"
            className="text-[0.6875rem] text-muted-foreground"
          >
            Requirements: at least 12 characters if configured. Used by analysts
            to elevate into Tier 2 response actions.
          </p>
          <div className="flex items-center gap-1.5">
            <Input
              id="tier2-elevation-password"
              name="initialTier2Password"
              type={showTier2 ? "text" : "password"}
              autoComplete="new-password"
              minLength={12}
              value={initialTier2Password}
              onChange={(e) => onChangeTier2Password(e.target.value)}
              onBlur={onBlurTier2Password}
              aria-invalid={tier2Error ? "true" : "false"}
              aria-describedby={
                tier2Error
                  ? "tier2-password-req tier2-password-err"
                  : "tier2-password-req"
              }
              className={cn("font-mono", tier2Error && "border-destructive")}
            />
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-pressed={showTier2}
              aria-label={
                showTier2 ? "Hide Tier 2 passphrase" : "Show Tier 2 passphrase"
              }
              onClick={() => setShowTier2((v) => !v)}
            >
              {showTier2 ? (
                <EyeOff className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Eye className="h-4 w-4" aria-hidden="true" />
              )}
            </Button>
          </div>
          {tier2Error && (
            <p
              id="tier2-password-err"
              className="flex items-center gap-1.5 text-xs text-destructive-bright"
            >
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{tier2Error}</span>
            </p>
          )}
        </div>

        <div className="rounded-lg border border-border bg-card p-3.5 space-y-2">
          <label
            htmlFor="admin-elevation-password"
            className="block text-xs font-semibold text-bright"
          >
            Initial Admin Elevation Passphrase
          </label>
          <p
            id="admin-password-req"
            className="text-[0.6875rem] text-muted-foreground"
          >
            Requirements: at least 12 characters if configured. Protects
            org-wide settings, AI policy, and role elevation controls.
          </p>
          <div className="flex items-center gap-1.5">
            <Input
              id="admin-elevation-password"
              name="initialAdminPassword"
              type={showAdmin ? "text" : "password"}
              autoComplete="new-password"
              minLength={12}
              value={initialAdminPassword}
              onChange={(e) => onChangeAdminPassword(e.target.value)}
              onBlur={onBlurAdminPassword}
              aria-invalid={adminError ? "true" : "false"}
              aria-describedby={
                adminError
                  ? "admin-password-req admin-password-err"
                  : "admin-password-req"
              }
              className={cn("font-mono", adminError && "border-destructive")}
            />
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-pressed={showAdmin}
              aria-label={
                showAdmin ? "Hide Admin passphrase" : "Show Admin passphrase"
              }
              onClick={() => setShowAdmin((v) => !v)}
            >
              {showAdmin ? (
                <EyeOff className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Eye className="h-4 w-4" aria-hidden="true" />
              )}
            </Button>
          </div>
          {adminError && (
            <p
              id="admin-password-err"
              className="flex items-center gap-1.5 text-xs text-destructive-bright"
            >
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{adminError}</span>
            </p>
          )}
        </div>

        <div className="rounded-lg border border-border bg-card p-3.5 space-y-2">
          <label
            htmlFor="role-session-ttl"
            className="block text-xs font-semibold text-bright"
          >
            Elevated Session TTL (Minutes)
          </label>
          <Input
            id="role-session-ttl"
            name="roleSessionTtlMinutes"
            type="number"
            min={5}
            max={480}
            value={roleSessionTtlMinutes}
            onChange={(e) => onChangeRoleSessionTtl(e.target.value)}
            className="max-w-[160px] font-mono"
          />
          <p className="text-[0.6875rem] text-muted-foreground">
            Starter AI provider keys and org-wide connector secrets can be
            configured in Admin Settings after launch.
          </p>
        </div>
      </div>
    );
  }

  const hasEncryptedSecrets = Boolean(probeResult?.has_encrypted_admin_secrets);
  const usesPam = Boolean(probeResult?.uses_pam_references);

  return (
    <div className="space-y-4">
      {hasEncryptedSecrets && (
        <div className="rounded-lg border border-border bg-card p-3.5 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <label
              htmlFor="org-encryption-key"
              className="block text-xs font-semibold text-bright"
            >
              Org Encryption Key (AdminSettingsKey) — Optional
            </label>
            <Badge variant="meta">Base64</Badge>
          </div>
          <p
            id="org-encryption-key-hint"
            className="text-[0.6875rem] text-muted-foreground"
          >
            This workspace stores encrypted admin secrets. Ask your SOC Admin
            for the shared Org Encryption Key (<code className="font-mono">AdminSettingsKey</code>)
            if you need to decrypt org-shared credentials locally.
          </p>
          <div className="flex items-center gap-1.5">
            <Input
              id="org-encryption-key"
              name="adminSettingsKeyB64"
              type={showOrgKey ? "text" : "password"}
              autoComplete="new-password"
              spellCheck={false}
              autoCorrect="off"
              autoCapitalize="none"
              value={adminSettingsKeyB64}
              onChange={(e) => onChangeAdminSettingsKey(e.target.value)}
              aria-describedby="org-encryption-key-hint"
              className="font-mono"
            />
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-pressed={showOrgKey}
              aria-label={
                showOrgKey
                  ? "Hide Org Encryption Key"
                  : "Show Org Encryption Key"
              }
              onClick={() => setShowOrgKey((v) => !v)}
            >
              {showOrgKey ? (
                <EyeOff className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Eye className="h-4 w-4" aria-hidden="true" />
              )}
            </Button>
          </div>
        </div>
      )}

      {usesPam && (
        <div className="rounded-lg border border-border bg-card p-3.5 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-accent" aria-hidden="true" />
              <span className="text-xs font-semibold text-bright">
                PAM Integration Detected
              </span>
            </div>
            <Badge variant="cyan">
              {probeResult?.pam_provider || "PAM"}
            </Badge>
          </div>
          {probeResult?.pam_url && (
            <p className="text-xs text-muted-foreground">
              PAM Endpoint:{" "}
              <code className="font-mono text-bright">{probeResult.pam_url}</code>
            </p>
          )}
          <div className="space-y-1.5">
            <label
              htmlFor="personal-pam-token"
              className="block text-xs font-semibold text-bright"
            >
              Personal PAM Token (Optional)
            </label>
            <p
              id="personal-pam-token-hint"
              className="text-[0.6875rem] text-muted-foreground"
            >
              Provide your personal PAM token if your workspace uses per-analyst
              secret resolution. You can also configure this later in Settings.
            </p>
            <div className="flex items-center gap-1.5">
              <Input
                id="personal-pam-token"
                name="pamToken"
                type={showPamToken ? "text" : "password"}
                autoComplete="new-password"
                value={pamToken}
                onChange={(e) => onChangePamToken(e.target.value)}
                aria-describedby="personal-pam-token-hint"
                className="font-mono"
              />
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-pressed={showPamToken}
                aria-label={
                  showPamToken ? "Hide PAM token" : "Show PAM token"
                }
                onClick={() => setShowPamToken((v) => !v)}
              >
                {showPamToken ? (
                  <EyeOff className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <Eye className="h-4 w-4" aria-hidden="true" />
                )}
              </Button>
            </div>
          </div>
        </div>
      )}

      {!hasEncryptedSecrets && !usesPam && (
        <div className="rounded-lg border border-border bg-surface-subtle p-4 flex items-start gap-2.5">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-accent" aria-hidden="true" />
          <div className="space-y-1 text-xs">
            <p className="font-semibold text-bright">
              No additional org secrets required
            </p>
            <p className="text-muted-foreground">
              {probeResult
                ? "This team workspace does not require an Org Encryption Key or PAM token during onboarding."
                : "Test & inspect your workspace on the previous step if you want to detect encrypted admin secrets or PAM references, or continue directly."}
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
