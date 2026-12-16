import type {
  AuthPhase,
  AuthStatusPayload,
  BootstrapState,
  CompleteOnboardingPayload,
  OnboardingConnectionTestResult,
  PostgresOnboardingProbe,
  RoleElevationPolicySummary,
  RoleElevationStatusPayload,
  TestOnboardingAiPayload,
  TestOnboardingIntegrationPayload,
  UnlockMode,
  UpdateAuthPreferencesPayload,
} from "../types";

export interface DevPreviewAuthDeps {
  bootstrap: BootstrapState;
  isPostgresPreview: boolean;
  isAnalystRolePreview: boolean;
  emitWindowEvent: (eventName: string, payload?: unknown) => void;
}

function readInitialAuthPhase(): AuthPhase {
  if (typeof window === "undefined") return "unlocked";
  const raw = new URLSearchParams(window.location.search)
    .get("auth_phase")
    ?.trim()
    .toLowerCase();
  if (raw === "locked") return "locked";
  if (raw === "onboarding" || raw === "onboarding_required") {
    return "onboarding_required";
  }
  return "unlocked";
}

function readInitialUnlockMode(): UnlockMode {
  if (typeof window === "undefined") return "os_native";
  const raw = new URLSearchParams(window.location.search)
    .get("unlock_mode")
    ?.trim()
    .toLowerCase();
  return raw === "master_passphrase" ? "master_passphrase" : "os_native";
}

function normalizeTargetRole(raw: string): "tier2" | "admin" {
  const clean = raw.trim().toLowerCase();
  if (clean === "tier2" || clean === "tier2_analyst") return "tier2";
  if (clean === "admin") return "admin";
  throw new Error("Invalid target role; expected 'tier2' or 'admin'.");
}

function callerRoleForPolicyRole(role: string | null, baseRole: string): string {
  if (role === "admin") return "admin";
  if (role === "tier2") return "tier2_analyst";
  return baseRole;
}

export function buildAuthDevPreviewHandlers(
  deps: DevPreviewAuthDeps,
): Record<string, (a: Record<string, unknown>) => unknown> {
  const { bootstrap, isPostgresPreview, isAnalystRolePreview, emitWindowEvent } = deps;
  let phase: AuthPhase = readInitialAuthPhase();
  let unlockMode: UnlockMode = readInitialUnlockMode();
  let backendKind: "sqlite" | "postgres" = isPostgresPreview ? "postgres" : "sqlite";
  let elevatedRole: "tier2" | "admin" | null = null;
  let elevatedUntilEpochMs: number | null = null;
  let adminSettingsKeyPresent = !(isPostgresPreview && isAnalystRolePreview);
  let storedPassphrase = "preview-passphrase-1234";
  const configuredPasswords = new Map<string, string>([
    ["tier2", "password1234"],
    ["admin", "password1234"],
  ]);

  const policies: RoleElevationPolicySummary[] = [
    {
      role_name: "tier2",
      configured: true,
      enabled: true,
      session_ttl_minutes: 60,
      updated_by: "admin.preview",
      updated_at: "2026-12-06T14:00:00Z",
    },
    {
      role_name: "admin",
      configured: true,
      enabled: true,
      session_ttl_minutes: 30,
      updated_by: "admin.preview",
      updated_at: "2026-12-06T14:00:00Z",
    },
  ];

  const getBaseRole = (): string => {
    if (backendKind === "postgres") {
      const adminEnforced = policies.some((p) => p.role_name === "admin" && p.configured && p.enabled);
      const tier2Enforced = policies.some((p) => p.role_name === "tier2" && p.configured && p.enabled);
      if (isAnalystRolePreview || adminEnforced || tier2Enforced) return "analyst";
      return "admin";
    }
    return isAnalystRolePreview ? "analyst" : "admin";
  };

  const effectiveRole = (): string => callerRoleForPolicyRole(elevatedRole, getBaseRole());
  const canWriteAdmin = (): boolean => backendKind === "sqlite" || effectiveRole() === "admin";
  const idleMinutes = (): number => {
    const raw = bootstrap.settings.custom_fields?.idle_auto_lock_minutes;
    const parsed = raw ? Number.parseInt(raw, 10) : Number.NaN;
    return Number.isFinite(parsed) && parsed >= 0 ? Math.min(parsed, 480) : 15;
  };

  const syncBootstrapRole = () => {
    const eff = effectiveRole();
    bootstrap.caller_role = eff as BootstrapState["caller_role"];
    bootstrap.is_admin = eff === "admin";
  };
  syncBootstrapRole();

  const buildAuthStatus = (): AuthStatusPayload => ({
    phase,
    os_auth: {
      available: true,
      method: "linux_polkit",
      detail: "Linux Polkit desktop authentication is available (Preview).",
    },
    unlock_mode: unlockMode,
    idle_auto_lock_minutes: idleMinutes(),
    os_identity: bootstrap.identity.analyst_id,
    backend_kind: backendKind,
    role_elevation: {
      base_role: getBaseRole(),
      effective_role: effectiveRole(),
      elevated_until_epoch_ms: elevatedUntilEpochMs,
      can_write_admin_settings: canWriteAdmin(),
    },
    admin_settings_key_present: adminSettingsKeyPresent,
    db_connection_error: null,
  });

  const buildRoleStatus = (): RoleElevationStatusPayload => ({
    base_role: getBaseRole(),
    effective_role: effectiveRole(),
    elevated_until_epoch_ms: elevatedUntilEpochMs,
    can_write_admin_settings: canWriteAdmin(),
    is_shared_db: backendKind === "postgres",
    policies: structuredClone(policies),
  });

  const requireUnlocked = () => {
    if (phase !== "unlocked") {
      throw new Error("Permission denied: workspace is locked.");
    }
  };

  const requireAdmin = () => {
    requireUnlocked();
    if (effectiveRole() !== "admin") {
      throw new Error("Permission denied: administrator role required.");
    }
  };

  return {
    get_auth_status: () => buildAuthStatus(),
    unlock_workspace: (a) => {
      if (phase === "onboarding_required") {
        throw new Error("Onboarding is required before unlocking the workspace.");
      }
      if (unlockMode === "master_passphrase") {
        const pw = typeof a.passphrase === "string" ? a.passphrase : "";
        if (!pw || pw === "wrong") {
          throw new Error("Unlock failed: master passphrase is incorrect or missing.");
        }
      }
      phase = "unlocked";
      emitWindowEvent("auth:state_changed", {});
      return structuredClone(bootstrap);
    },
    lock_workspace: () => {
      phase = "locked";
      elevatedRole = null;
      elevatedUntilEpochMs = null;
      syncBootstrapRole();
      emitWindowEvent("auth:state_changed", {});
      return null;
    },
    update_auth_preferences: (a) => {
      requireUnlocked();
      const payload = (a.payload ?? {}) as Partial<UpdateAuthPreferencesPayload>;
      const nextMode = payload.unlockMode === "master_passphrase" ? "master_passphrase" : "os_native";
      if (unlockMode === "master_passphrase" && nextMode === "master_passphrase") {
        if (!payload.currentPassphrase || payload.currentPassphrase !== storedPassphrase) {
          throw new Error("Permission denied: current master passphrase is incorrect.");
        }
      }
      if (nextMode === "master_passphrase") {
        const nextPw = payload.newMasterPassphrase?.trim() ?? "";
        if (nextPw.length < 12) {
          throw new Error("New master passphrase must be at least 12 characters.");
        }
        storedPassphrase = nextPw;
      }
      unlockMode = nextMode;
      emitWindowEvent("auth:state_changed", {});
      return buildAuthStatus();
    },
    set_admin_settings_key: (a) => {
      requireUnlocked();
      const key = typeof a.keyBase64 === "string" ? a.keyBase64.trim() : "";
      if (!key) {
        throw new Error("Validation error: AdminSettingsKey must not be empty.");
      }
      adminSettingsKeyPresent = true;
      emitWindowEvent("auth:state_changed", {});
      return null;
    },
    export_admin_settings_key: () => {
      requireAdmin();
      if (!adminSettingsKeyPresent) {
        throw new Error("AdminSettingsKey is not present in memory.");
      }
      return "cHJldmlldy1hZG1pbi1zZXR0aW5ncy1rZXktMzJieXRlcw==";
    },
    get_role_elevation_status: () => buildRoleStatus(),
    configure_role_password: (a) => {
      requireAdmin();
      const cleanRole = normalizeTargetRole(String(a.roleName ?? ""));
      const pw = String(a.password ?? "");
      if (pw.length < 10) {
        throw new Error("Role password must be at least 10 characters.");
      }
      const ttl = Math.max(1, Math.min(1440, Number(a.sessionTtlMinutes ?? 60)));
      configuredPasswords.set(cleanRole, pw);
      const summary: RoleElevationPolicySummary = {
        role_name: cleanRole,
        configured: true,
        enabled: true,
        session_ttl_minutes: ttl,
        updated_by: bootstrap.identity.analyst_id,
        updated_at: new Date().toISOString(),
      };
      const idx = policies.findIndex((p) => p.role_name === cleanRole);
      if (idx >= 0) policies[idx] = summary;
      else policies.push(summary);
      return structuredClone(summary);
    },
    disable_role_password: (a) => {
      requireAdmin();
      const cleanRole = normalizeTargetRole(String(a.roleName ?? ""));
      const existing = policies.find((p) => p.role_name === cleanRole);
      if (!existing) return false;
      existing.enabled = false;
      existing.updated_by = bootstrap.identity.analyst_id;
      existing.updated_at = new Date().toISOString();
      return true;
    },
    elevate_session_role: (a) => {
      requireUnlocked();
      const cleanRole = normalizeTargetRole(String(a.targetRole ?? ""));
      const policy = policies.find((p) => p.role_name === cleanRole && p.enabled && p.configured);
      if (!policy) {
        throw new Error(`Role elevation policy for \`${cleanRole}\` is not configured or disabled.`);
      }
      const pw = String(a.password ?? "");
      const expected = configuredPasswords.get(cleanRole);
      if (!pw || pw === "wrong" || (expected && pw !== expected)) {
        throw new Error("Permission denied: invalid role elevation password.");
      }
      elevatedRole = cleanRole;
      elevatedUntilEpochMs = Date.now() + policy.session_ttl_minutes * 60_000;
      syncBootstrapRole();
      emitWindowEvent("auth:state_changed", {});
      return buildRoleStatus();
    },
    drop_elevated_role: () => {
      requireUnlocked();
      elevatedRole = null;
      elevatedUntilEpochMs = null;
      syncBootstrapRole();
      emitWindowEvent("auth:state_changed", {});
      return buildRoleStatus();
    },
    probe_onboarding_database: (a): PostgresOnboardingProbe => {
      const url = String(a.postgresUrl ?? "").trim();
      if (!url.startsWith("postgres://") && !url.startsWith("postgresql://")) {
        throw new Error("Validation error: PostgreSQL DSN must start with postgres:// or postgresql://.");
      }
      return {
        tls_verified: !Boolean(a.allowInsecureCerts),
        schema_initialized: true,
        schema_version: 14,
        workspace_name: "SOCLens Team (Preview)",
        pg_session_user: "analyst_pg",
        can_write_admin_settings: !isAnalystRolePreview,
        db_role_is_admin: !isAnalystRolePreview,
        db_role_is_tier2: true,
        admin_settings_count: 6,
        enabled_integrations: bootstrap.enabled_integrations ?? ["splunk", "sentinelone", "recorded_future"],
        pam_provider: "vault",
        pam_url: "vault.example.com:8200",
        uses_pam_references: true,
        has_encrypted_admin_secrets: true,
        tier2_password_configured: true,
        admin_password_configured: true,
        locked_personal_keys: ["splunk_base_url", "s1_base_url"],
      };
    },
    test_onboarding_integration_connection: (a): OnboardingConnectionTestResult => {
      if (phase !== "onboarding_required" && phase !== "unlocked") {
        throw new Error("Permission denied: workspace must be unlocked or in onboarding.");
      }
      const payload = (a.payload ?? {}) as Partial<TestOnboardingIntegrationPayload>;
      const id = String(payload.integrationId ?? "").trim();
      if (!id) {
        return {
          ok: false,
          latency_ms: 12,
          detail: "Missing integration ID.",
          error: "Select an integration before testing.",
        };
      }
      const hasUrlOrSecret =
        Object.values(payload.settings ?? {}).some((v) => String(v).trim().length > 0) ||
        Object.values(payload.secrets ?? {}).some((v) => String(v).trim().length > 0);
      if (!hasUrlOrSecret && id !== "osint") {
        return {
          ok: false,
          latency_ms: 18,
          detail: `${id} endpoint or credentials are empty.`,
          error: "Enter an endpoint URL or API token before testing.",
        };
      }
      return {
        ok: true,
        latency_ms: 42,
        detail: `Connected to ${payload.instanceName || payload.instanceId || id} (Preview).`,
        error: null,
      };
    },
    test_onboarding_ai_connection: (a): OnboardingConnectionTestResult => {
      if (phase !== "onboarding_required" && phase !== "unlocked") {
        throw new Error("Permission denied: workspace must be unlocked or in onboarding.");
      }
      const payload = (a.payload ?? {}) as Partial<TestOnboardingAiPayload>;
      const provider = String(payload.provider ?? "openai").trim().toLowerCase();
      if (provider !== "ollama" && !payload.apiKey?.trim() && !payload.copilotClientId?.trim()) {
        return {
          ok: false,
          latency_ms: 15,
          detail: `${provider} credentials are missing.`,
          error: "Provide an API key or Copilot credentials before testing.",
        };
      }
      const sampleModelsByProvider: Record<string, string[]> = {
        openai: ["gpt-4.1", "gpt-4o-mini", "o4-mini"],
        anthropic: ["claude-sonnet-4-20250514", "claude-3-5-haiku-latest"],
        gemini: ["gemini-2.5-flash", "gemini-2.5-pro"],
        ollama: ["llama3.1:8b", "qwen2.5:14b"],
        m365_copilot: ["m365-copilot"],
        copilot_studio: ["copilot-studio"],
        copilot_directline: ["copilot-directline"],
        security_copilot: ["security-copilot"],
      };
      return {
        ok: true,
        latency_ms: 64,
        detail: `Verified ${provider} AI endpoint (Preview).`,
        error: null,
        models: sampleModelsByProvider[provider] ?? ["default-model"],
      };
    },
    complete_onboarding: (a) => {
      if (phase !== "onboarding_required") {
        throw new Error("Onboarding has already been completed.");
      }
      const payload = (a.payload ?? {}) as Partial<CompleteOnboardingPayload>;
      const setupMode = String(payload.setupMode ?? "local_sqlite").trim().toLowerCase();
      unlockMode = payload.unlockMode === "master_passphrase" ? "master_passphrase" : "os_native";
      if (unlockMode === "master_passphrase") {
        const pw = payload.masterPassphrase?.trim() ?? "";
        if (pw.length < 12) {
          throw new Error("Master passphrase must be at least 12 characters.");
        }
        storedPassphrase = pw;
      }
      if (setupMode === "local_sqlite") {
        backendKind = "sqlite";
        adminSettingsKeyPresent = true;
      } else {
        const url = payload.postgresUrl?.trim() ?? "";
        if (!url.startsWith("postgres://") && !url.startsWith("postgresql://")) {
          throw new Error("PostgreSQL DSN is required for team onboarding.");
        }
        backendKind = "postgres";
        adminSettingsKeyPresent = setupMode === "team_admin" || Boolean(payload.adminSettingsKeyB64?.trim());
      }
      if (payload.displayName?.trim()) {
        bootstrap.identity.display_name = payload.displayName.trim();
        bootstrap.preferences.manual_analyst_id = payload.displayName.trim();
      }
      if (payload.timezone?.trim()) {
        bootstrap.preferences.timezone = payload.timezone.trim();
      }
      if (payload.ai?.provider?.trim()) {
        bootstrap.settings.llm_provider = payload.ai.provider.trim();
        if (payload.ai.model?.trim()) bootstrap.settings.llm_model = payload.ai.model.trim();
        if (payload.ai.baseUrl?.trim()) bootstrap.settings.llm_base_url = payload.ai.baseUrl.trim();
      }
      if (Array.isArray(payload.integrations) && payload.integrations.length > 0) {
        const enabledIds = new Set(bootstrap.enabled_integrations ?? []);
        for (const entry of payload.integrations) {
          if (entry.enabled) enabledIds.add(entry.integrationId);
        }
        bootstrap.enabled_integrations = Array.from(enabledIds);
      }
      phase = "unlocked";
      emitWindowEvent("auth:state_changed", {});
      return structuredClone(bootstrap);
    },
    configure_database_backend: (a) => {
      requireUnlocked();
      const url = typeof a.postgresUrl === "string" ? a.postgresUrl.trim() : "";
      if (!url) {
        backendKind = "sqlite";
        emitWindowEvent("auth:state_changed", {});
        return "Switched to local SQLite (Preview).";
      }
      if (!url.startsWith("postgres://") && !url.startsWith("postgresql://")) {
        throw new Error("Validation error: PostgreSQL DSN must start with postgres:// or postgresql://.");
      }
      backendKind = "postgres";
      emitWindowEvent("auth:state_changed", {});
      return "Connected to PostgreSQL (Preview).";
    },
  };
}
