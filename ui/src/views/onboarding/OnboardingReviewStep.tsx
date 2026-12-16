import { AlertTriangle, CheckCircle2, Loader2, Rocket, Server, Sparkles } from "lucide-react";
import type { InstanceTestState } from "../../components/integrations/IntegrationInstancesEditor";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import {
  getInstanceEndpointSummary,
  getIntegrationFieldSpecs,
} from "../../lib/integrationFields";
import type { PostgresOnboardingProbe, UnlockMode } from "../../types";
import { INTEGRATION_CATALOG_BY_ID } from "../settings/integrationCatalog";
import type { PgConnectionFields } from "./OnboardingDatabaseStep";
import type { SetupMode } from "./OnboardingModeStep";
import {
  isAiDraftConfigured,
  type ConfiguredIntegrationSummary,
  type OnboardingAiDraft,
  type OnboardingNetworkDraft,
  type OnboardingPamDraft,
  type OnboardingPersonalOverridesDraft,
} from "./onboardingState";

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
  networkDraft: OnboardingNetworkDraft;
  pamDraft: OnboardingPamDraft;
  configuredIntegrations: ConfiguredIntegrationSummary[];
  instanceTestStates: Record<string, InstanceTestState>;
  aiDraft: OnboardingAiDraft;
  displayName: string;
  timezone: string;
  personalOverrides: OnboardingPersonalOverridesDraft;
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
  networkDraft,
  pamDraft,
  configuredIntegrations,
  instanceTestStates,
  aiDraft,
  displayName,
  timezone,
  personalOverrides,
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

  const hasNetwork = Boolean(networkDraft.caBundle.trim() || networkDraft.httpsProxy.trim());
  const hasPam =
    Boolean(pamDraft.secretProvider && pamDraft.secretProvider !== "none") ||
    Boolean(pamDraft.token.trim());
  const aiConfigured = setupMode !== "team_join" && isAiDraftConfigured(aiDraft);
  const overrideCount = [
    personalOverrides.splunkToken,
    personalOverrides.s1ApiToken,
    personalOverrides.rfApiToken,
  ].filter((v) => v.trim().length > 0).length;

  return (
    <div className="space-y-4">
      <div className="space-y-3 rounded-lg border border-border bg-surface-subtle p-4">
        <div className="flex items-center gap-2 text-xs font-semibold text-bright">
          <CheckCircle2 className="h-4 w-4 text-ok-bright" aria-hidden="true" />
          <span>Configuration Summary</span>
        </div>

        <dl className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
          <div className="rounded-md border border-border bg-card p-2.5">
            <dt className="text-[0.6875rem] text-muted-foreground">Deployment Mode</dt>
            <dd className="mt-0.5 font-semibold text-bright">{formatModeLabel(setupMode)}</dd>
          </div>

          <div className="rounded-md border border-border bg-card p-2.5">
            <dt className="text-[0.6875rem] text-muted-foreground">Unlock Method</dt>
            <dd className="mt-0.5 flex items-center gap-2 font-semibold text-bright">
              <span>
                {unlockMode === "os_native" ? "Native OS Unlock" : "Local Master Passphrase"}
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
              {setupMode === "team_join" && overrideCount > 0
                ? ` · ${overrideCount} personal token override(s)`
                : ""}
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

        {/* Network, PAM & Team Role/Org Secrets */}
        <div className="rounded-md border border-border bg-card p-2.5 space-y-1 text-xs">
          <div className="text-[0.6875rem] font-semibold text-muted-foreground">
            Security, PAM &amp; Network
          </div>
          {setupMode === "team_admin" && (
            <div className="text-bright">
              Role Passphrases: Tier 2 ({hasTier2Password ? "configured" : "skipped"}), Admin (
              {hasAdminPassword ? "configured" : "skipped"})
            </div>
          )}
          {setupMode === "team_join" && (
            <div className="text-bright">
              Org Encryption Key: {hasAdminKey ? "provided" : "not provided"}
            </div>
          )}
          <div className="text-muted-foreground">
            Network PKI / Proxy:{" "}
            <span className="text-bright">
              {hasNetwork
                ? [
                    networkDraft.caBundle.trim() ? `CA Bundle (${networkDraft.caBundle.trim()})` : null,
                    networkDraft.httpsProxy.trim() ? `Proxy (${networkDraft.httpsProxy.trim()})` : null,
                  ]
                    .filter(Boolean)
                    .join(" · ")
                : "Default OS trust store (TLS enforced)"}
            </span>
          </div>
          <div className="text-muted-foreground">
            PAM / Secret Manager:{" "}
            <span className="text-bright">
              {hasPam
                ? `${pamDraft.secretProvider || "hashicorp_vault"}${pamDraft.url.trim() ? ` (${pamDraft.url.trim()})` : ""}`
                : "Local Encrypted Vault only"}
            </span>
          </div>
        </div>

        {/* Configured Integrations & Instances */}
        {setupMode !== "team_join" && (
          <div
            data-testid="review-integrations-summary"
            className="rounded-md border border-border bg-card p-2.5 space-y-2 text-xs"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold text-bright">
                <Server className="h-3.5 w-3.5 text-accent" aria-hidden="true" />
                <span>Configured Integrations</span>
              </div>
              <Badge variant={configuredIntegrations.length > 0 ? "ok" : "secondary"}>
                {configuredIntegrations.reduce((sum, item) => sum + item.configuredCount, 0)} instance(s)
              </Badge>
            </div>

            {configuredIntegrations.length === 0 ? (
              <p className="text-[0.6875rem] text-muted-foreground">
                No integrations configured yet — you can add them anytime in Settings → Integrations.
              </p>
            ) : (
              <div className="space-y-2">
                {configuredIntegrations.map((entry) => {
                  const desc = INTEGRATION_CATALOG_BY_ID.get(entry.integrationId);
                  const specs = getIntegrationFieldSpecs(entry.integrationId);
                  return (
                    <div
                      key={entry.integrationId}
                      className="rounded border border-border/60 bg-surface-subtle/60 p-2 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-bright">
                          {desc?.label ?? entry.integrationId}
                        </span>
                        <Badge variant="cyan" className="text-[0.59375rem]">
                          {entry.configuredCount} instance{entry.configuredCount === 1 ? "" : "s"}
                        </Badge>
                      </div>
                      <ul className="space-y-1">
                        {entry.instances.map((inst) => {
                          const testSt = instanceTestStates[inst.rowKey];
                          return (
                            <li
                              key={inst.rowKey}
                              className="flex flex-wrap items-center justify-between gap-1.5 text-[0.6875rem]"
                            >
                              <div className="flex min-w-0 items-center gap-1.5">
                                <span className="font-medium text-foreground">
                                  {inst.isPrimary ? "Primary" : inst.name || inst.id}
                                </span>
                                <code className="rounded bg-deep px-1 font-mono text-[0.625rem] text-muted-foreground">
                                  {inst.isPrimary ? "default" : inst.id}
                                </code>
                                <span className="truncate font-mono text-[0.625rem] text-dim">
                                  {getInstanceEndpointSummary(inst, specs)}
                                </span>
                              </div>
                              <Badge
                                variant={
                                  testSt?.status === "ok"
                                    ? "ok"
                                    : testSt?.status === "error"
                                      ? "destructive"
                                      : "secondary"
                                }
                                className="h-4 px-1.5 text-[0.5625rem]"
                              >
                                {testSt?.status === "ok"
                                  ? typeof testSt.latencyMs === "number"
                                    ? `Connected · ${testSt.latencyMs}ms`
                                    : "Connected"
                                  : testSt?.status === "error"
                                    ? "Test Failed"
                                    : "Untested"}
                              </Badge>
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* AI & Copilot Summary */}
        {setupMode !== "team_join" && (
          <div className="rounded-md border border-border bg-card p-2.5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold text-bright">
                <Sparkles className="h-3.5 w-3.5 text-accent-bright" aria-hidden="true" />
                <span>AI &amp; Copilot</span>
              </div>
              <Badge variant={aiConfigured ? "ok" : "secondary"}>
                {aiConfigured ? aiDraft.provider : "Skipped"}
              </Badge>
            </div>
            <p className="mt-1 text-[0.6875rem] text-muted-foreground">
              {aiConfigured
                ? `Provider: ${aiDraft.provider}${aiDraft.model.trim() ? ` · Model: ${aiDraft.model.trim()}` : ""}${aiDraft.baseUrl.trim() ? ` · URL: ${aiDraft.baseUrl.trim()}` : ""}`
                : "Configure an AI provider later in Settings → AI & Models."}
            </p>
          </div>
        )}
      </div>

      {submitError && (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-md border border-destructive/60 bg-destructive-bg p-3 text-xs text-destructive-bright"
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
