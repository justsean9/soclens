import { Check, Circle, Lock, ShieldCheck } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { cn } from "../../lib/utils";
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
  type StepId,
} from "./onboardingState";

export interface OnboardingChecklistRailProps {
  activeStepId: StepId;
  setupMode: SetupMode;
  unlockMode: UnlockMode;
  osIdentity: string;
  pgFields: PgConnectionFields;
  seedDemoAlerts: boolean;
  probeResult: PostgresOnboardingProbe | null;
  hasAdminKey: boolean;
  hasTier2Password: boolean;
  hasAdminPassword: boolean;
  networkDraft: OnboardingNetworkDraft;
  pamDraft: OnboardingPamDraft;
  configuredIntegrations: ConfiguredIntegrationSummary[];
  aiDraft: OnboardingAiDraft;
  displayName: string;
  timezone: string;
  skippedSteps: ReadonlySet<StepId>;
}

const STEP_TIPS: Record<StepId, string> = {
  mode: "Solo SQLite keeps everything encrypted locally; Team PostgreSQL syncs channels, queue state, and policies.",
  vault: "Secrets are sealed with Argon2id + AES-256-GCM-SIV and never written to plaintext files.",
  database: "Team workspaces enforce TLS verification by default. Use Test & Inspect to auto-detect PAM and org secrets.",
  org_secrets: "Configure enterprise CA bundles or HTTPS proxies here so Step 5 & 6 live connection tests use your PKI.",
  integrations: "You can add multiple named consoles per platform (e.g. Prod + MSSP) and test each before launch.",
  ai: "All outbound prompts and tool results are redacted by StreamingSecretRedactor before reaching any LLM.",
  profile: "Your display name and timezone apply to alert timestamps, audit trails, and shift handoffs.",
  review: "Every configured integration, AI provider, network setting, and profile preference is persisted atomically on unlock.",
};

function shortModeLabel(mode: SetupMode): string {
  if (mode === "team_admin") return "Team Admin (PG)";
  if (mode === "team_join") return "Team Join (PG)";
  return "Solo Local (SQLite)";
}

function shortIntegrationLabel(id: string): string {
  const desc = INTEGRATION_CATALOG_BY_ID.get(id);
  if (!desc) return id;
  if (id === "sentinelone") return "SentinelOne";
  if (id === "splunk") return "Splunk";
  if (id === "recorded_future") return "Recorded Future";
  return desc.label;
}

export function OnboardingChecklistRail({
  activeStepId,
  setupMode,
  unlockMode,
  osIdentity,
  pgFields,
  seedDemoAlerts,
  probeResult,
  hasAdminKey,
  hasTier2Password,
  hasAdminPassword,
  networkDraft,
  pamDraft,
  configuredIntegrations,
  aiDraft,
  displayName,
  timezone,
  skippedSteps,
}: OnboardingChecklistRailProps) {
  const hasNetwork = Boolean(networkDraft.caBundle.trim() || networkDraft.httpsProxy.trim());
  const hasPam =
    Boolean(pamDraft.secretProvider && pamDraft.secretProvider !== "none") ||
    Boolean(pamDraft.token.trim());
  const aiConfigured = isAiDraftConfigured(aiDraft);

  const dbDetail =
    setupMode === "local_sqlite"
      ? `Local SQLite${seedDemoAlerts ? " · demo alerts" : ""}`
      : probeResult?.workspace_name
        ? `${probeResult.workspace_name} (verified)`
        : pgFields.inputMode === "raw"
          ? pgFields.rawUri.trim()
            ? "Custom PG URI"
            : "PostgreSQL URI pending"
          : `${pgFields.host || "localhost"}:${pgFields.port || "5432"}/${pgFields.database || "soclens"}`;

  const securityParts: string[] = [];
  if (hasTier2Password || hasAdminPassword) securityParts.push("Role passphrases");
  if (hasAdminKey) securityParts.push("Org key");
  if (hasNetwork) securityParts.push("CA/Proxy");
  if (hasPam) securityParts.push(`PAM (${pamDraft.secretProvider || "vault"})`);

  const rows: Array<{
    id: StepId;
    title: string;
    detail: string;
    ready: boolean;
    skipped?: boolean;
    hidden?: boolean;
    badges?: string[];
  }> = [
    {
      id: "mode",
      title: "Deployment Mode",
      detail: shortModeLabel(setupMode),
      ready: true,
    },
    {
      id: "vault",
      title: "Vault & Auth",
      detail: unlockMode === "os_native" ? "Native OS Unlock" : "Master Passphrase",
      ready: true,
    },
    {
      id: "database",
      title: "Database",
      detail: dbDetail,
      ready: setupMode === "local_sqlite" || Boolean(probeResult || pgFields.host.trim() || pgFields.rawUri.trim()),
    },
    {
      id: "org_secrets",
      title: "Security, PAM & Network",
      detail:
        securityParts.length > 0
          ? securityParts.join(" · ")
          : skippedSteps.has("org_secrets")
            ? "Skipped (defaults)"
            : "Optional defaults",
      ready: securityParts.length > 0,
      skipped: skippedSteps.has("org_secrets"),
    },
    {
      id: "integrations",
      title: "Integrations",
      detail:
        configuredIntegrations.length > 0
          ? `${configuredIntegrations.reduce((sum, item) => sum + item.configuredCount, 0)} instance(s) ready`
          : skippedSteps.has("integrations")
            ? "Skipped for now"
            : "None configured yet",
      ready: configuredIntegrations.length > 0,
      skipped: skippedSteps.has("integrations"),
      hidden: setupMode === "team_join",
      badges: configuredIntegrations.map(
        (item) => `${shortIntegrationLabel(item.integrationId)} (${item.configuredCount})`,
      ),
    },
    {
      id: "ai",
      title: "AI & Copilot",
      detail: aiConfigured
        ? `${aiDraft.provider}${aiDraft.model.trim() ? ` · ${aiDraft.model.trim()}` : ""}`
        : skippedSteps.has("ai")
          ? "Skipped for now"
          : "Not configured yet",
      ready: aiConfigured,
      skipped: skippedSteps.has("ai"),
      hidden: setupMode === "team_join",
    },
    {
      id: "profile",
      title: "Analyst Profile",
      detail: `${displayName.trim() || osIdentity || "local-analyst"} · ${timezone}`,
      ready: Boolean(displayName.trim() || osIdentity),
    },
  ];

  return (
    <aside
      aria-label="Live setup checklist"
      data-testid="onboarding-checklist-rail"
      className="sl-onboarding-rail space-y-4 rounded-xl border border-border bg-surface-subtle/90 p-4"
    >
      <div className="flex items-center justify-between gap-2 border-b border-border/60 pb-2.5">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-accent-bright" aria-hidden="true" />
          <h2 className="text-xs font-semibold tracking-tight text-bright">
            Setup Checklist
          </h2>
        </div>
        <Badge variant="meta" className="font-mono text-[0.625rem]">
          {shortModeLabel(setupMode)}
        </Badge>
      </div>

      <ul className="space-y-2.5">
        {rows
          .filter((row) => !row.hidden)
          .map((row) => {
            const isCurrent = row.id === activeStepId;
            return (
              <li
                key={row.id}
                className={cn(
                  "rounded-lg border px-2.5 py-2 transition-colors",
                  isCurrent
                    ? "border-primary-border/80 bg-active/35"
                    : "border-border/50 bg-card/60",
                )}
              >
                <div className="flex items-start gap-2">
                  <span
                    className={cn(
                      "mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border",
                      row.ready
                        ? "border-ok/60 bg-ok-bg text-ok-bright"
                        : isCurrent
                          ? "border-primary-border bg-primary/20 text-accent-bright"
                          : "border-border bg-deep text-dim",
                    )}
                    aria-hidden="true"
                  >
                    {row.ready ? (
                      <Check className="h-2.5 w-2.5" />
                    ) : (
                      <Circle className="h-2 w-2" />
                    )}
                  </span>

                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex items-center justify-between gap-1.5">
                      <span className="text-[0.71875rem] font-semibold text-bright">
                        {row.title}
                      </span>
                      {row.skipped && !row.ready && (
                        <Badge variant="secondary" className="h-4 px-1.5 text-[0.5625rem]">
                          Skipped
                        </Badge>
                      )}
                    </div>
                    <p className="truncate text-[0.6875rem] text-muted-foreground">
                      {row.detail}
                    </p>
                    {row.badges && row.badges.length > 0 && (
                      <div className="flex flex-wrap gap-1 pt-1">
                        {row.badges.map((b) => (
                          <Badge key={b} variant="cyan" className="h-4 px-1.5 text-[0.59375rem]">
                            {b}
                          </Badge>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </li>
            );
          })}
      </ul>

      <div className="rounded-lg border border-border/60 bg-deep/60 p-3 text-[0.6875rem] text-muted-foreground">
        <div className="mb-1 flex items-center gap-1.5 font-semibold text-bright">
          <Lock className="h-3 w-3 text-ok-bright" aria-hidden="true" />
          <span>Readiness Note</span>
        </div>
        <p className="leading-relaxed">{STEP_TIPS[activeStepId]}</p>
      </div>
    </aside>
  );
}
