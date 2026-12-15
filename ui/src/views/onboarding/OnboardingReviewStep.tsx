import { AlertTriangle, CheckCircle2, Loader2, Rocket } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import type { PostgresOnboardingProbe, UnlockMode } from "../../types";
import type { PgConnectionFields } from "./OnboardingDatabaseStep";
import type { SetupMode } from "./OnboardingModeStep";

function formatModeLabel(mode: SetupMode): string {
  switch (mode) {
    case "team_join":
      return "Join Existing Team PostgreSQL";
    case "team_admin":
      return "Initialize New Team PostgreSQL (Admin)";
    case "local_sqlite":
      return "Standalone Local Workstation (SQLite)";
  }
}

export interface OnboardingReviewStepProps {
  setupMode: SetupMode;
  unlockMode: UnlockMode;
  osIdentity: string;
  pgFields: PgConnectionFields;
  seedDemoAlerts: boolean;
  allowInsecureCerts: boolean;
  probeResult: PostgresOnboardingProbe | null;
  hasAdminKey: boolean;
  hasTier2Password: boolean;
  hasAdminPassword: boolean;
  displayName: string;
  timezone: string;
  completing: boolean;
  submitError: string | null;
  onCompleteSetup: () => void;
}

export function OnboardingReviewStep({
  setupMode,
  unlockMode,
  osIdentity,
  pgFields,
  seedDemoAlerts,
  allowInsecureCerts,
  probeResult,
  hasAdminKey,
  hasTier2Password,
  hasAdminPassword,
  displayName,
  timezone,
  completing,
  submitError,
  onCompleteSetup,
}: OnboardingReviewStepProps) {
  const dbSummary =
    setupMode === "local_sqlite"
      ? `Encrypted Local SQLite${seedDemoAlerts ? " (with sample demo alerts)" : ""}`
      : pgFields.inputMode === "raw"
        ? "PostgreSQL (Custom URI)"
        : `PostgreSQL (${pgFields.host || "localhost"}:${pgFields.port || "5432"}/${pgFields.database || "soclens"}, TLS ${pgFields.tlsMode})`;

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-border bg-surface-subtle p-4 space-y-3">
        <div className="flex items-center gap-2 text-xs font-semibold text-bright">
          <CheckCircle2 className="h-4 w-4 text-ok-bright" aria-hidden="true" />
          <span>Configuration Summary</span>
        </div>

        <dl className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
          <div className="rounded-md border border-border bg-card p-2.5">
            <dt className="text-[0.6875rem] text-muted-foreground">Deployment Mode</dt>
            <dd className="mt-0.5 font-semibold text-bright">
              {formatModeLabel(setupMode)}
            </dd>
          </div>

          <div className="rounded-md border border-border bg-card p-2.5">
            <dt className="text-[0.6875rem] text-muted-foreground">Unlock Method</dt>
            <dd className="mt-0.5 flex items-center gap-2 font-semibold text-bright">
              <span>
                {unlockMode === "os_native"
                  ? "Native OS Unlock"
                  : "Local Master Passphrase"}
              </span>
              <Badge variant="ok">Vault Ready</Badge>
            </dd>
          </div>

          <div className="rounded-md border border-border bg-card p-2.5">
            <dt className="text-[0.6875rem] text-muted-foreground">Database Backend</dt>
            <dd className="mt-0.5 font-semibold text-bright">{dbSummary}</dd>
            {probeResult?.workspace_name && (
              <dd className="mt-0.5 text-[0.6875rem] text-accent-soft">
                Workspace: {probeResult.workspace_name}
              </dd>
            )}
          </div>

          <div className="rounded-md border border-border bg-card p-2.5">
            <dt className="text-[0.6875rem] text-muted-foreground">Analyst Profile</dt>
            <dd className="mt-0.5 font-semibold text-bright">
              {displayName.trim() || osIdentity || "local-analyst"}
            </dd>
            <dd className="mt-0.5 text-[0.6875rem] text-muted-foreground">
              Timezone: {timezone}
            </dd>
          </div>

          <div className="rounded-md border border-border bg-card p-2.5 sm:col-span-2">
            <dt className="text-[0.6875rem] text-muted-foreground">Global TLS Verification</dt>
            <dd className="mt-0.5 flex items-center gap-2 font-semibold text-bright">
              {allowInsecureCerts ? (
                <Badge variant="warn">Insecure Certs Allowed (Global)</Badge>
              ) : (
                <Badge variant="ok">Verified (TLS 1.2+)</Badge>
              )}
            </dd>
          </div>
        </dl>

        {setupMode !== "local_sqlite" && (
          <div className="rounded-md border border-border bg-card p-2.5 text-xs">
            <span className="text-[0.6875rem] text-muted-foreground">
              Role & Org Secrets:{" "}
            </span>
            {setupMode === "team_admin" ? (
              <span className="font-semibold text-bright">
                Tier 2 ({hasTier2Password ? "configured" : "skipped"}), Admin (
                {hasAdminPassword ? "configured" : "skipped"})
              </span>
            ) : (
              <span className="font-semibold text-bright">
                Org Encryption Key ({hasAdminKey ? "provided" : "not provided"})
              </span>
            )}
          </div>
        )}
      </div>

      {submitError && (
        <div
          role="alert"
          className="rounded-md border border-destructive/60 bg-destructive-bg p-3 text-xs text-destructive-bright flex items-start gap-2"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{submitError}</span>
        </div>
      )}

      <div className="flex justify-end">
        <Button
          type="button"
          variant="default"
          onClick={onCompleteSetup}
          disabled={completing}
        >
          {completing ? (
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
          ) : (
            <Rocket className="h-4 w-4" aria-hidden="true" />
          )}
          {completing ? "Completing Setup..." : "Complete Setup & Unlock"}
        </Button>
      </div>
    </div>
  );
}
