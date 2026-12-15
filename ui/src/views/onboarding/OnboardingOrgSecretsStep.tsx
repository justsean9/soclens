import { useState } from "react";
import {
  AlertTriangle,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  ShieldCheck,
} from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Input } from "../../components/ui/input";
import { cn } from "../../lib/utils";
import type { PostgresOnboardingProbe } from "../../types";
import type { SetupMode } from "./OnboardingModeStep";
import type { OnboardingNetworkDraft, OnboardingPamDraft } from "./onboardingState";

export interface OnboardingOrgSecretsStepProps {
  setupMode: SetupMode;
  probeResult: PostgresOnboardingProbe | null;
  initialTier2Password: string;
  initialAdminPassword: string;
  roleSessionTtlMinutes: string;
  tier2Error: string | null;
  adminError: string | null;
  adminSettingsKeyB64: string;
  networkDraft: OnboardingNetworkDraft;
  proxyError: string | null;
  pamDraft: OnboardingPamDraft;
  onChangeTier2Password: (value: string) => void;
  onBlurTier2Password: () => void;
  onChangeAdminPassword: (value: string) => void;
  onBlurAdminPassword: () => void;
  onChangeRoleSessionTtl: (value: string) => void;
  onChangeAdminSettingsKey: (value: string) => void;
  onChangeNetworkDraft: (patch: Partial<OnboardingNetworkDraft>) => void;
  onBlurHttpsProxy: () => void;
  onChangePamDraft: (patch: Partial<OnboardingPamDraft>) => void;
}

const PAM_PROVIDERS = [
  { value: "none", label: "None (Local Encrypted Vault Only)" },
  { value: "hashicorp_vault", label: "HashiCorp Vault" },
  { value: "onepassword_connect", label: "1Password Connect" },
  { value: "bitwarden", label: "Bitwarden" },
  { value: "secret_server", label: "Delinea Secret Server" },
  { value: "akeyless", label: "Akeyless PAM" },
];

export function OnboardingOrgSecretsStep({
  setupMode,
  probeResult,
  initialTier2Password,
  initialAdminPassword,
  roleSessionTtlMinutes,
  tier2Error,
  adminError,
  adminSettingsKeyB64,
  networkDraft,
  proxyError,
  pamDraft,
  onChangeTier2Password,
  onBlurTier2Password,
  onChangeAdminPassword,
  onBlurAdminPassword,
  onChangeRoleSessionTtl,
  onChangeAdminSettingsKey,
  onChangeNetworkDraft,
  onBlurHttpsProxy,
  onChangePamDraft,
}: OnboardingOrgSecretsStepProps) {
  const [showTier2, setShowTier2] = useState(false);
  const [showAdmin, setShowAdmin] = useState(false);
  const [showOrgKey, setShowOrgKey] = useState(false);
  const [showPamToken, setShowPamToken] = useState(false);

  const hasEncryptedSecrets = Boolean(probeResult?.has_encrypted_admin_secrets);
  const usesPam = Boolean(probeResult?.uses_pam_references);
  const pamSelected = pamDraft.secretProvider && pamDraft.secretProvider !== "none";

  return (
    <div className="space-y-4">
      {setupMode === "team_admin" && (
        <fieldset className="space-y-3 rounded-lg border border-border bg-card p-3.5">
          <legend className="px-1 text-xs font-semibold text-bright">
            Team Role Elevation Passphrases
          </legend>

          <div className="space-y-1.5">
            <label
              htmlFor="tier2-elevation-password"
              className="block text-xs font-semibold text-bright"
            >
              Initial Tier 2 Analyst Elevation Passphrase
            </label>
            <p id="tier2-password-req" className="text-[0.6875rem] text-muted-foreground">
              At least 12 characters if configured. Used by analysts to elevate into Tier 2 response actions.
            </p>
            <div className="flex items-center gap-1.5">
              <Input
                id="tier2-elevation-password"
                name="initialTier2Password"
                type={showTier2 ? "text" : "password"}
                autoComplete="new-password"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                minLength={12}
                value={initialTier2Password}
                onChange={(e) => onChangeTier2Password(e.target.value)}
                onBlur={onBlurTier2Password}
                aria-invalid={tier2Error ? "true" : "false"}
                aria-describedby={
                  tier2Error ? "tier2-password-req tier2-password-err" : "tier2-password-req"
                }
                className={cn("font-mono", tier2Error && "border-destructive")}
              />
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-pressed={showTier2}
                aria-label={showTier2 ? "Hide Tier 2 passphrase" : "Show Tier 2 passphrase"}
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

          <div className="space-y-1.5">
            <label
              htmlFor="admin-elevation-password"
              className="block text-xs font-semibold text-bright"
            >
              Initial Admin Elevation Passphrase
            </label>
            <p id="admin-password-req" className="text-[0.6875rem] text-muted-foreground">
              At least 12 characters if configured. Protects org-wide settings, AI policy, and role elevation controls.
            </p>
            <div className="flex items-center gap-1.5">
              <Input
                id="admin-elevation-password"
                name="initialAdminPassword"
                type={showAdmin ? "text" : "password"}
                autoComplete="new-password"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                minLength={12}
                value={initialAdminPassword}
                onChange={(e) => onChangeAdminPassword(e.target.value)}
                onBlur={onBlurAdminPassword}
                aria-invalid={adminError ? "true" : "false"}
                aria-describedby={
                  adminError ? "admin-password-req admin-password-err" : "admin-password-req"
                }
                className={cn("font-mono", adminError && "border-destructive")}
              />
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-pressed={showAdmin}
                aria-label={showAdmin ? "Hide Admin passphrase" : "Show Admin passphrase"}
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

          <div className="space-y-1">
            <label htmlFor="role-session-ttl" className="block text-xs font-semibold text-bright">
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
          </div>
        </fieldset>
      )}

      {setupMode === "team_join" && hasEncryptedSecrets && (
        <fieldset className="space-y-2 rounded-lg border border-border bg-card p-3.5">
          <legend className="px-1 text-xs font-semibold text-bright">
            Workspace Encryption Key
          </legend>
          <div className="flex items-center justify-between gap-2">
            <label htmlFor="org-encryption-key" className="block text-xs font-semibold text-bright">
              Org Encryption Key (AdminSettingsKey) — Optional
            </label>
            <Badge variant="meta">Base64</Badge>
          </div>
          <p id="org-encryption-key-hint" className="text-[0.6875rem] text-muted-foreground">
            This workspace stores encrypted admin secrets. Paste the shared Org Encryption Key (
            <code className="font-mono">AdminSettingsKey</code>) from your SOC Admin to decrypt shared credentials locally.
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
              aria-label={showOrgKey ? "Hide Org Encryption Key" : "Show Org Encryption Key"}
              onClick={() => setShowOrgKey((v) => !v)}
            >
              {showOrgKey ? (
                <EyeOff className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Eye className="h-4 w-4" aria-hidden="true" />
              )}
            </Button>
          </div>
        </fieldset>
      )}

      {/* Enterprise Network & PKI (Available in ALL modes so TLS/proxy works before Step 5 tests) */}
      <fieldset className="space-y-3 rounded-lg border border-border bg-card p-3.5">
        <legend className="flex items-center gap-1.5 px-1 text-xs font-semibold text-bright">
          <Globe className="h-3.5 w-3.5 text-accent-bright" aria-hidden="true" />
          <span>Enterprise Network &amp; PKI (Optional)</span>
        </legend>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <label htmlFor="onboarding-ca-bundle" className="block text-xs font-semibold text-bright">
              Custom CA Bundle Path
            </label>
            <Input
              id="onboarding-ca-bundle"
              name="caBundle"
              type="text"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={networkDraft.caBundle}
              onChange={(e) => onChangeNetworkDraft({ caBundle: e.target.value })}
              placeholder="/etc/ssl/certs/corp-root-ca.pem"
              className="font-mono text-xs"
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="onboarding-https-proxy" className="block text-xs font-semibold text-bright">
              HTTPS Proxy URL
            </label>
            <Input
              id="onboarding-https-proxy"
              name="httpsProxy"
              type="url"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={networkDraft.httpsProxy}
              onChange={(e) => onChangeNetworkDraft({ httpsProxy: e.target.value })}
              onBlur={onBlurHttpsProxy}
              aria-invalid={proxyError ? "true" : "false"}
              aria-describedby={proxyError ? "onboarding-https-proxy-err" : undefined}
              placeholder="https://proxy.example.com:8443"
              className={cn("font-mono text-xs", proxyError && "border-destructive")}
            />
            {proxyError && (
              <p
                id="onboarding-https-proxy-err"
                className="flex items-center gap-1 text-[0.6875rem] text-destructive-bright"
              >
                <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
                <span>{proxyError}</span>
              </p>
            )}
          </div>
        </div>

        <div className="flex items-center gap-1.5 text-[0.6875rem] text-muted-foreground">
          <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-ok-bright" aria-hidden="true" />
          <span>TLS 1.2+ certificate verification is always enforced across all outbound probes.</span>
        </div>
      </fieldset>

      {/* PAM / External Secret Manager (Available in ALL modes) */}
      <fieldset className="space-y-3 rounded-lg border border-border bg-card p-3.5">
        <legend className="flex items-center gap-1.5 px-1 text-xs font-semibold text-bright">
          <KeyRound className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
          <span>PAM / Secret Manager (Optional)</span>
        </legend>

        {usesPam && probeResult?.pam_url && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-cyan/35 bg-cyan-bg/25 px-2.5 py-1.5 text-xs">
            <span className="text-muted-foreground">
              Workspace PAM detected:{" "}
              <code className="font-mono text-bright">{probeResult.pam_url}</code>
            </span>
            <Badge variant="cyan">{probeResult.pam_provider || "PAM"}</Badge>
          </div>
        )}

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <label htmlFor="onboarding-pam-provider" className="block text-xs font-semibold text-bright">
              Secret Provider
            </label>
            <select
              id="onboarding-pam-provider"
              name="pamProvider"
              value={pamDraft.secretProvider}
              onChange={(e) => onChangePamDraft({ secretProvider: e.target.value })}
              className="flex h-8 w-full rounded-md border border-input bg-deep px-2.5 py-1 text-xs text-foreground shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background"
            >
              {PAM_PROVIDERS.map((p) => (
                <option key={p.value} value={p.value}>
                  {p.label}
                </option>
              ))}
            </select>
          </div>

          {(pamSelected || usesPam) && (
            <div className="space-y-1">
              <label htmlFor="onboarding-pam-url" className="block text-xs font-semibold text-bright">
                PAM Server URL
              </label>
              <Input
                id="onboarding-pam-url"
                name="pamUrl"
                type="url"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={pamDraft.url}
                onChange={(e) => onChangePamDraft({ url: e.target.value })}
                placeholder={probeResult?.pam_url || "https://vault.example.com:8200"}
                className="font-mono text-xs"
              />
            </div>
          )}
        </div>

        {(pamSelected || usesPam) && (
          <div className="space-y-1">
            <label htmlFor="personal-pam-token" className="block text-xs font-semibold text-bright">
              {setupMode === "team_join" ? "Personal PAM Token (Optional)" : "PAM Auth Token (Optional)"}
            </label>
            <div className="flex items-center gap-1.5">
              <Input
                id="personal-pam-token"
                name="pamToken"
                type={showPamToken ? "text" : "password"}
                autoComplete="new-password"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={pamDraft.token}
                onChange={(e) => onChangePamDraft({ token: e.target.value })}
                placeholder="Stored locally in encrypted vault (never synced to shared DB)"
                className="font-mono text-xs"
              />
              <Button
                type="button"
                variant="ghost"
                size="icon"
                aria-pressed={showPamToken}
                aria-label={showPamToken ? "Hide PAM token" : "Show PAM token"}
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
        )}
      </fieldset>
    </div>
  );
}
