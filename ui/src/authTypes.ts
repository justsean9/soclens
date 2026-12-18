export type AuthPhase = "onboarding_required" | "locked" | "unlocked";

export type UnlockMode = "os_native" | "master_passphrase";

export type OsAuthMethod =
  | "macos_local_auth"
  | "windows_hello_or_ad"
  | "linux_polkit"
  | "unavailable";

export interface OsAuthAvailability {
  available: boolean;
  method: OsAuthMethod;
  detail: string;
  install_hint?: string | null;
}

export interface RoleElevationSummary {
  base_role: string;
  effective_role: string;
  elevated_until_epoch_ms: number | null;
  can_write_admin_settings: boolean;
}

export interface AuthStatusPayload {
  phase: AuthPhase;
  os_auth: OsAuthAvailability;
  unlock_mode: UnlockMode;
  idle_auto_lock_minutes: number;
  os_identity: string;
  backend_kind: string;
  role_elevation: RoleElevationSummary;
  admin_settings_key_present: boolean;
  db_connection_error: string | null;
  settings_load_error?: string | null;
}

export interface UpdateAuthPreferencesPayload {
  unlockMode: UnlockMode;
  currentPassphrase?: string | null;
  newMasterPassphrase?: string | null;
}

export interface RoleElevationPolicySummary {
  role_name: string;
  configured: boolean;
  enabled: boolean;
  session_ttl_minutes: number;
  updated_by: string;
  updated_at: string;
}

export interface RoleElevationStatusPayload {
  base_role: string;
  effective_role: string;
  elevated_until_epoch_ms: number | null;
  can_write_admin_settings: boolean;
  is_shared_db: boolean;
  policies: RoleElevationPolicySummary[];
}

export interface PostgresOnboardingProbe {
  tls_verified: boolean;
  schema_initialized: boolean;
  schema_version: number | null;
  workspace_name: string | null;
  pg_session_user: string;
  can_write_admin_settings: boolean;
  db_role_is_admin: boolean;
  db_role_is_tier2: boolean;
  admin_settings_count: number;
  enabled_integrations: string[];
  pam_provider: string | null;
  pam_url: string | null;
  uses_pam_references: boolean;
  has_encrypted_admin_secrets: boolean;
  tier2_password_configured: boolean;
  admin_password_configured: boolean;
  locked_personal_keys: string[];
}

export interface OnboardingNetworkConfig {
  caBundle?: string | null;
  httpsProxy?: string | null;
  verifySsl?: boolean | null;
  allowInsecureCerts?: boolean | null;
}

export interface OnboardingPamConfig {
  secretProvider: string;
  url?: string | null;
  token?: string | null;
}

export interface OnboardingIntegrationInstanceInput {
  id: string;
  name: string;
  enabled: boolean;
  settings: Record<string, string>;
  secrets: Record<string, string>;
}

export interface OnboardingIntegrationEntry {
  integrationId: string;
  enabled: boolean;
  instances: OnboardingIntegrationInstanceInput[];
}

export interface OnboardingAiConfig {
  provider: string;
  model?: string | null;
  baseUrl?: string | null;
  apiKey?: string | null;
  reasoningEffort?: string | null;
  copilotAuthMode?: string | null;
  copilotTenantId?: string | null;
  copilotClientId?: string | null;
  copilotClientSecret?: string | null;
}

export interface CompleteOnboardingPayload {
  setupMode: "team_join" | "team_admin" | "local_sqlite" | string;
  unlockMode: UnlockMode;
  masterPassphrase?: string | null;
  postgresUrl?: string | null;
  seedDemoAlerts?: boolean;
  adminSettingsKeyB64?: string | null;
  initialAdminPassword?: string | null;
  initialTier2Password?: string | null;
  roleSessionTtlMinutes?: number | null;
  allowInsecureCerts?: boolean;
  displayName?: string | null;
  timezone?: string | null;
  network?: OnboardingNetworkConfig | null;
  pam?: OnboardingPamConfig | null;
  integrations?: OnboardingIntegrationEntry[];
  ai?: OnboardingAiConfig | null;
  personalOverrides?: Record<string, string>;
}

export interface TestOnboardingIntegrationPayload {
  integrationId: string;
  instanceId?: string | null;
  instanceName?: string | null;
  settings: Record<string, string>;
  secrets: Record<string, string>;
  network?: OnboardingNetworkConfig | null;
}

export interface TestOnboardingAiPayload {
  provider: string;
  model?: string | null;
  baseUrl?: string | null;
  apiKey?: string | null;
  reasoningEffort?: string | null;
  copilotAuthMode?: string | null;
  copilotTenantId?: string | null;
  copilotClientId?: string | null;
  copilotClientSecret?: string | null;
  network?: OnboardingNetworkConfig | null;
}

export interface OnboardingConnectionTestResult {
  ok: boolean;
  latency_ms?: number | null;
  detail: string;
  error?: string | null;
  models?: string[];
}
