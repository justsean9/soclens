import type { InstanceTestState } from "../../components/integrations/IntegrationInstancesEditor";
import {
  createPrimaryInstance,
  getIntegrationFieldSpecs,
  isInstanceConfigured,
  validateInstanceSlug,
  type EditableIntegrationInstance,
} from "../../lib/integrationFields";
import type {
  CompleteOnboardingPayload,
  OnboardingAiConfig,
  OnboardingIntegrationEntry,
  OnboardingNetworkConfig,
  OnboardingPamConfig,
  UnlockMode,
} from "../../types";
import { buildPostgresUrl, type PgConnectionFields } from "./OnboardingDatabaseStep";
import type { SetupMode } from "./OnboardingModeStep";

export type StepId =
  | "mode"
  | "vault"
  | "database"
  | "org_secrets"
  | "integrations"
  | "ai"
  | "profile"
  | "review";

export interface StepMeta {
  id: StepId;
  label: string;
  heading: string;
  description: string;
  optional?: boolean;
}

export interface OnboardingNetworkDraft {
  caBundle: string;
  httpsProxy: string;
}

export interface OnboardingPamDraft {
  secretProvider: string;
  url: string;
  token: string;
}

export interface OnboardingAiDraft {
  enabled: boolean;
  provider: string;
  model: string;
  baseUrl: string;
  apiKey: string;
  reasoningEffort: string;
  copilotAuthMode: string;
  copilotTenantId: string;
  copilotClientId: string;
  copilotClientSecret: string;
}

export interface OnboardingPersonalOverridesDraft {
  splunkToken: string;
  s1ApiToken: string;
  rfApiToken: string;
}

export const PINNED_INTEGRATION_IDS = [
  "sentinelone",
  "splunk",
  "recorded_future",
] as const;

export function createInitialIntegrationsDraft(): Record<string, EditableIntegrationInstance[]> {
  return {
    sentinelone: [createPrimaryInstance("sentinelone")],
    splunk: [createPrimaryInstance("splunk")],
    recorded_future: [createPrimaryInstance("recorded_future")],
  };
}

export function createInitialAiDraft(): OnboardingAiDraft {
  return {
    enabled: false,
    provider: "openai",
    model: "",
    baseUrl: "",
    apiKey: "",
    reasoningEffort: "",
    copilotAuthMode: "entra_device_code",
    copilotTenantId: "",
    copilotClientId: "",
    copilotClientSecret: "",
  };
}

export function getVisibleSteps(setupMode: SetupMode): StepMeta[] {
  const isSolo = setupMode === "local_sqlite";
  const isTeamJoin = setupMode === "team_join";

  const steps: StepMeta[] = [
    {
      id: "mode",
      label: "Welcome & Mode",
      heading: "Welcome to SOCLens",
      description: "Choose how this workstation stores investigations and connects to your SOC.",
    },
    {
      id: "vault",
      label: "System Auth & Vault",
      heading: "System Auth & Local Vault",
      description: "Protect your encrypted local vault with OS biometrics or a master passphrase.",
    },
    {
      id: "database",
      label: "Database Connection",
      heading: "Database Connection",
      description: isSolo
        ? "Configure your encrypted local SQLite store."
        : "Connect and verify your shared Team PostgreSQL workspace.",
    },
    {
      id: "org_secrets",
      label: isSolo ? "Security, PAM & Network" : "Role, Org Secrets & Network",
      heading: isSolo ? "Security, PAM & Network" : "Role, Org Secrets & Network",
      description: isSolo
        ? "Optional enterprise CA bundle, HTTPS proxy, or PAM secret manager before testing integrations."
        : "Configure team role passphrases or org keys plus optional CA bundle, proxy, and PAM.",
      optional: setupMode !== "team_admin",
    },
  ];

  if (!isTeamJoin) {
    steps.push(
      {
        id: "integrations",
        label: "Integrations",
        heading: "Connect Your SOC Integrations",
        description:
          "Configure one or more named instances of SentinelOne, Splunk, Recorded Future, or any catalog platform.",
        optional: true,
      },
      {
        id: "ai",
        label: "AI & Copilot",
        heading: "AI & Copilot Provider",
        description:
          "Choose your LLM or Microsoft Copilot transport for Threat Hunt and Alert Triage.",
        optional: true,
      },
    );
  }

  steps.push(
    {
      id: "profile",
      label: "Analyst Profile",
      heading: "Analyst Profile & Preferences",
      description: isTeamJoin
        ? "Set your display name, timezone, and optional personal primary token overrides."
        : "Set your analyst display name and display timezone.",
    },
    {
      id: "review",
      label: "Review & Launch",
      heading: "Review & Launch SOCLens",
      description: "Verify your full workspace configuration and unlock SOCLens.",
    },
  );

  return steps;
}

export function validatePassphrase(value: string, required: boolean): string | null {
  const trimmed = value.trim();
  if (!trimmed) {
    return required ? "Master passphrase must be at least 12 characters." : null;
  }
  if (trimmed.length < 12) {
    return "Passphrase must be at least 12 characters.";
  }
  return null;
}

export function validatePostgresDsn(dsn: string): string | null {
  const trimmed = dsn.trim();
  if (!trimmed.startsWith("postgres://") && !trimmed.startsWith("postgresql://")) {
    return "PostgreSQL DSN must start with postgres:// or postgresql://.";
  }
  return null;
}

export function validateHttpsProxyUrl(proxy: string): string | null {
  const trimmed = proxy.trim();
  if (!trimmed) return null;
  if (!/^https?:\/\/\S+$/i.test(trimmed)) {
    return "Proxy URL must use an http or https scheme.";
  }
  return null;
}

export function validateIntegrationsDraft(
  integrationsDraft: Record<string, EditableIntegrationInstance[]>,
): string | null {
  for (const [integrationId, instances] of Object.entries(integrationsDraft)) {
    const allSlugs = instances.map((i) => i.id);
    for (let idx = 0; idx < instances.length; idx += 1) {
      const inst = instances[idx];
      if (!inst || inst.isPrimary) continue;
      const err = validateInstanceSlug(inst.id, allSlugs, idx);
      if (err) {
        return `${integrationId}: ${err}`;
      }
    }
  }
  return null;
}

export interface ConfiguredIntegrationSummary {
  integrationId: string;
  configuredCount: number;
  totalInstances: number;
  instances: EditableIntegrationInstance[];
}

export function summarizeConfiguredIntegrations(
  integrationsDraft: Record<string, EditableIntegrationInstance[]>,
): ConfiguredIntegrationSummary[] {
  const out: ConfiguredIntegrationSummary[] = [];
  for (const [integrationId, instances] of Object.entries(integrationsDraft)) {
    const specs = getIntegrationFieldSpecs(integrationId);
    const configured = instances.filter((inst) => isInstanceConfigured(inst, specs));
    if (configured.length > 0) {
      out.push({
        integrationId,
        configuredCount: configured.length,
        totalInstances: instances.length,
        instances: configured,
      });
    }
  }
  return out;
}

export function buildNetworkConfig(draft: OnboardingNetworkDraft): OnboardingNetworkConfig | null {
  const caBundle = draft.caBundle.trim();
  const httpsProxy = draft.httpsProxy.trim();
  if (!caBundle && !httpsProxy) return null;
  return {
    caBundle: caBundle || null,
    httpsProxy: httpsProxy || null,
    verifySsl: true,
  };
}

export function isAiDraftConfigured(ai: OnboardingAiDraft): boolean {
  if (!ai.enabled) {
    return Boolean(
      ai.apiKey.trim() ||
        ai.model.trim() ||
        ai.baseUrl.trim() ||
        ai.copilotTenantId.trim() ||
        ai.copilotClientId.trim() ||
        ai.copilotClientSecret.trim(),
    );
  }
  return true;
}

export interface BuildPayloadArgs {
  setupMode: SetupMode;
  unlockMode: UnlockMode;
  masterPassphrase: string;
  pgFields: PgConnectionFields;
  seedDemoAlerts: boolean;
  allowInsecureCerts: boolean;
  adminSettingsKeyB64: string;
  initialAdminPassword: string;
  initialTier2Password: string;
  roleSessionTtlMinutes: string;
  networkDraft: OnboardingNetworkDraft;
  pamDraft: OnboardingPamDraft;
  integrationsDraft: Record<string, EditableIntegrationInstance[]>;
  aiDraft: OnboardingAiDraft;
  displayName: string;
  timezone: string;
  personalOverrides: OnboardingPersonalOverridesDraft;
  instanceTestStates?: Record<string, InstanceTestState>;
}

export function buildCompleteOnboardingPayload(args: BuildPayloadArgs): CompleteOnboardingPayload {
  const parsedTtl = Number.parseInt(args.roleSessionTtlMinutes, 10);
  const network = buildNetworkConfig(args.networkDraft);

  let pam: OnboardingPamConfig | null = null;
  if (
    (args.pamDraft.secretProvider && args.pamDraft.secretProvider !== "none") ||
    args.pamDraft.token.trim()
  ) {
    pam = {
      secretProvider:
        args.pamDraft.secretProvider && args.pamDraft.secretProvider !== "none"
          ? args.pamDraft.secretProvider
          : "hashicorp_vault",
      url: args.pamDraft.url.trim() || null,
      token: args.pamDraft.token.trim() || null,
    };
  }

  const integrations: OnboardingIntegrationEntry[] = [];
  if (args.setupMode !== "team_join") {
    for (const [integrationId, rawInstances] of Object.entries(args.integrationsDraft)) {
      const specs = getIntegrationFieldSpecs(integrationId);
      const activeInstances = rawInstances.filter((inst) => isInstanceConfigured(inst, specs));
      if (activeInstances.length === 0) continue;
      integrations.push({
        integrationId,
        enabled: true,
        instances: activeInstances.map((inst) => {
          const cleanSettings: Record<string, string> = {};
          for (const [k, v] of Object.entries(inst.settings)) {
            if (v.trim() !== "") cleanSettings[k] = v.trim();
          }
          const cleanSecrets: Record<string, string> = {};
          for (const [k, v] of Object.entries(inst.secrets)) {
            if (v.trim() !== "") cleanSecrets[k] = v.trim();
          }
          return {
            id: inst.isPrimary ? "default" : inst.id.trim(),
            name: inst.isPrimary ? "Primary" : inst.name.trim() || inst.id.trim(),
            enabled: inst.enabled,
            settings: cleanSettings,
            secrets: cleanSecrets,
          };
        }),
      });
    }
  }

  let ai: OnboardingAiConfig | null = null;
  if (args.setupMode !== "team_join" && isAiDraftConfigured(args.aiDraft)) {
    ai = {
      provider: args.aiDraft.provider || "openai",
      model: args.aiDraft.model.trim() || null,
      baseUrl: args.aiDraft.baseUrl.trim() || null,
      apiKey: args.aiDraft.apiKey.trim() || null,
      reasoningEffort: args.aiDraft.reasoningEffort.trim() || null,
      copilotAuthMode: args.aiDraft.provider.includes("copilot")
        ? args.aiDraft.copilotAuthMode.trim() || null
        : null,
      copilotTenantId: args.aiDraft.copilotTenantId.trim() || null,
      copilotClientId: args.aiDraft.copilotClientId.trim() || null,
      copilotClientSecret: args.aiDraft.copilotClientSecret.trim() || null,
    };
  }

  const personalOverrides: Record<string, string> = {};
  if (args.setupMode === "team_join") {
    if (args.personalOverrides.splunkToken.trim()) {
      personalOverrides.splunk_token = args.personalOverrides.splunkToken.trim();
    }
    if (args.personalOverrides.s1ApiToken.trim()) {
      personalOverrides.s1_api_token = args.personalOverrides.s1ApiToken.trim();
    }
    if (args.personalOverrides.rfApiToken.trim()) {
      personalOverrides.rf_api_token = args.personalOverrides.rfApiToken.trim();
    }
  }

  return {
    setupMode: args.setupMode,
    unlockMode: args.unlockMode,
    masterPassphrase:
      args.unlockMode === "master_passphrase" ? args.masterPassphrase.trim() : null,
    postgresUrl: args.setupMode === "local_sqlite" ? null : buildPostgresUrl(args.pgFields),
    seedDemoAlerts: args.setupMode === "local_sqlite" ? args.seedDemoAlerts : false,
    allowInsecureCerts: args.allowInsecureCerts,
    adminSettingsKeyB64:
      args.setupMode === "team_join" && args.adminSettingsKeyB64.trim()
        ? args.adminSettingsKeyB64.trim()
        : null,
    initialAdminPassword:
      args.setupMode === "team_admin" && args.initialAdminPassword.trim()
        ? args.initialAdminPassword.trim()
        : null,
    initialTier2Password:
      args.setupMode === "team_admin" && args.initialTier2Password.trim()
        ? args.initialTier2Password.trim()
        : null,
    roleSessionTtlMinutes:
      args.setupMode === "team_admin" && Number.isFinite(parsedTtl) ? parsedTtl : null,
    displayName: args.displayName.trim() || null,
    timezone: args.timezone.trim() || null,
    network,
    pam,
    integrations: integrations.length > 0 ? integrations : undefined,
    ai,
    personalOverrides: Object.keys(personalOverrides).length > 0 ? personalOverrides : undefined,
  };
}
