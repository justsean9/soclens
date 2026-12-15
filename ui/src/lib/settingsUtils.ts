import type {
  BootstrapState,
  SanitizedSettingItem,
  SyncConnectorsReport,
} from "../types";

const MASKED_PLACEHOLDER_RE = /^[*•]{3,}$/;

export function resolveGlobalAllowInsecureCerts(
  draft: Record<string, string>,
  dataSettings: readonly SanitizedSettingItem[],
  settings?: { allow_insecure_certs?: boolean } | null,
): boolean {
  if (
    "allow_insecure_certs" in draft &&
    draft.allow_insecure_certs !== undefined &&
    draft.allow_insecure_certs.trim() !== ""
  ) {
    const raw = draft.allow_insecure_certs.trim().toLowerCase();
    return raw === "true" || raw === "1";
  }
  const item = dataSettings.find((s) => s.key === "allow_insecure_certs");
  if (item && item.value.trim() !== "") {
    const itemVal = item.value.trim().toLowerCase();
    return itemVal === "true" || itemVal === "1";
  }
  return Boolean(settings?.allow_insecure_certs);
}

export function isMaskedSecretPlaceholder(value: string): boolean {
  const trimmed = value.trim();
  return trimmed.length >= 3 && MASKED_PLACEHOLDER_RE.test(trimmed);
}

export function isSettingDbControlled(item: SanitizedSettingItem): boolean {
  if (item.db_controlled) return true;
  const src = (item.source || "").toLowerCase();
  return (
    src === "db_admin" ||
    src === "admin_db" ||
    src === "postgres_admin" ||
    src === "admin_controlled_settings" ||
    src === "db_controlled" ||
    src.startsWith("db_admin")
  );
}

export function isSettingLocked(item: SanitizedSettingItem): boolean {
  return Boolean(item.locked || item.locked_for_analysts);
}

export interface SettingSourceMeta {
  label: string;
  variant: "ok" | "cyan" | "warn" | "secondary";
  isDbControlled: boolean;
  isLocked: boolean;
}

export function describeSettingSource(item: SanitizedSettingItem): SettingSourceMeta {
  const isDbControlled = isSettingDbControlled(item);
  const isLocked = isSettingLocked(item);
  const src = (item.source || "").toLowerCase();

  if (!item.configured) {
    return {
      label: src === "default" ? "DEFAULT" : "UNSET",
      variant: "secondary",
      isDbControlled: false,
      isLocked,
    };
  }

  if (isDbControlled) {
    return {
      label: isLocked ? "DB ADMIN • LOCKED" : "DB ADMIN",
      variant: isLocked ? "warn" : "cyan",
      isDbControlled: true,
      isLocked,
    };
  }

  if (src === "user_db" || src === "user_credentials" || src === "postgres_user") {
    return {
      label: "USER DB",
      variant: "cyan",
      isDbControlled: false,
      isLocked,
    };
  }

  if (src === "pam" || src === "vault" || src === "local_vault") {
    return {
      label: src === "pam" ? "PAM" : "VAULT",
      variant: "ok",
      isDbControlled: false,
      isLocked,
    };
  }

  if (src === "env" || src === "environment") {
    return {
      label: "ENV",
      variant: "ok",
      isDbControlled: false,
      isLocked,
    };
  }

  return {
    label: src ? src.replace(/_/g, " ").toUpperCase() : "CONFIGURED",
    variant: "ok",
    isDbControlled: false,
    isLocked,
  };
}

/**
 * Build initial editable draft values from backend sanitized settings.
 * Secret keys stay empty in the input until the analyst intentionally types a replacement,
 * preventing masked placeholders ("********" / "••••••") from ever being sent back on save.
 */
export function buildInitialSettingsDraft(items: SanitizedSettingItem[]): Record<string, string> {
  const nextDraft: Record<string, string> = {};
  for (const item of items) {
    if (item.secret && isMaskedSecretPlaceholder(item.value)) {
      nextDraft[item.key] = "";
    } else {
      nextDraft[item.key] = item.value ?? "";
    }
  }
  return nextDraft;
}

/**
 * Compute ONLY the keys explicitly modified or cleared by the user.
 * Never sends untouched empty strings, masked secret placeholders, or locked DB-admin keys,
 * guaranteeing hydrated API keys and DB-controlled values are never clobbered on Save.
 */
export function computeDirtySettingUpdates(
  items: SanitizedSettingItem[],
  draft: Record<string, string>,
  initialValues: Record<string, string>,
  clearKeys: string[],
  options?: { allowLocked?: boolean },
): { updates: Record<string, string>; effectiveClearKeys: string[]; dirtyCount: number } {
  const byKey = new Map(items.map((item) => [item.key, item]));
  const allowLocked = Boolean(options?.allowLocked);
  const clearSet = new Set(clearKeys.map((k) => k.trim()).filter(Boolean));
  const effectiveClearKeys: string[] = [];

  for (const key of clearSet) {
    const spec = byKey.get(key);
    if (spec && !allowLocked && isSettingLocked(spec)) continue;
    effectiveClearKeys.push(key);
  }

  const effectiveClearSet = new Set(effectiveClearKeys);
  const updates: Record<string, string> = {};

  for (const [key, rawValue] of Object.entries(draft)) {
    if (effectiveClearSet.has(key)) continue;
    const spec = byKey.get(key);
    if (spec && !allowLocked && isSettingLocked(spec)) continue;

    const initialVal = initialValues[key] ?? "";
    if (rawValue === initialVal) continue;

    const trimmed = rawValue.trim();
    const isDynamicInstanceSecret = key.includes("_instance_");
    if (spec?.secret || isDynamicInstanceSecret) {
      // Never submit masked placeholders or accidental empty strings for secrets unless explicitly cleared
      if (!trimmed || isMaskedSecretPlaceholder(trimmed)) continue;
      updates[key] = trimmed;
      continue;
    }

    if (trimmed === "" && initialVal === "") continue;
    updates[key] = rawValue;
  }

  return {
    updates,
    effectiveClearKeys,
    dirtyCount: Object.keys(updates).length + effectiveClearKeys.length,
  };
}

export interface KeyReadinessSummary {
  keysReady: boolean;
  configuredSecretCount: number | null;
  dbControlledCount: number;
  hasConnectorKeys: boolean;
  tooltip: string;
}

const CONNECTOR_SECRET_KEYS = new Set([
  "splunk_token",
  "s1_api_token",
  "s1_token",
  "rf_api_token",
  "rf_token",
  "checkpoint_email_client_secret",
  "checkpoint_email_client_id",
  "knowbe4_phisher_api_token",
  "knowbe4_kmsat_api_token",
  "servicenow_password",
  "servicenow_client_secret",
  "xmatters_api_key",
  "xmatters_api_secret",
  "xmatters_password",
  "xmatters_flow_trigger_url",
  "slack_bot_token",
  "slack_webhook_url",
  "wazuh_manager_password",
  "wazuh_indexer_password",
  "elastic_api_key",
  "elastic_password",
  "opensearch_password",
  "opensearch_api_token",
  "misp_api_key",
  "opencti_api_token",
  "dfir_iris_api_key",
  "jira_api_token",
  "okta_api_token",
  "cloudflare_api_token",
  "github_token",
  "crowdstrike_client_secret",
  "ms_defender_client_secret",
  "ms_sentinel_client_secret",
  "cortex_xdr_api_key",
  "wiz_client_secret",
  "tenable_access_key",
  "tenable_secret_key",
  "proofpoint_tap_secret",
  "abusech_auth_key",
]);

export function computeKeyReadiness(bootstrap: BootstrapState): KeyReadinessSummary {
  const dbControlledCount = bootstrap.db_controlled_count ?? 0;
  if (Array.isArray(bootstrap.configured_secrets)) {
    const count = bootstrap.configured_secrets.length;
    const hasConnectorKeys = bootstrap.configured_secrets.some((k) =>
      CONNECTOR_SECRET_KEYS.has(k.toLowerCase()),
    );
    const sources = bootstrap.secret_sources ?? {};
    const parts = bootstrap.configured_secrets.slice(0, 8).map((k) => {
      const src = sources[k];
      return src ? `${k} (${src})` : k;
    });
    const suffix = count > 8 ? ` +${count - 8} more` : "";
    const tooltip =
      count > 0
        ? `${count} hydrated API key(s): ${parts.join(", ")}${suffix}${dbControlledCount > 0 ? ` • ${dbControlledCount} DB-managed setting(s)` : ""}`
        : "No API keys hydrated yet — open Settings (Alt+5) or connect PostgreSQL";
    return {
      keysReady: count > 0,
      configuredSecretCount: count,
      dbControlledCount,
      hasConnectorKeys,
      tooltip,
    };
  }

  return {
    keysReady: false,
    configuredSecretCount: 0,
    dbControlledCount,
    hasConnectorKeys: false,
    tooltip: "No API keys hydrated yet — open Settings (Alt+5) or connect PostgreSQL",
  };
}

export function formatSyncReportSummary(report: SyncConnectorsReport): {
  summary: string;
  hasErrors: boolean;
} {
  const sources = Array.isArray(report.sources) ? report.sources : [];
  const okParts = sources
    .filter((s) => s.ok)
    .map((s) => `${s.source}: ${s.synced}`);
  const errParts = sources
    .filter((s) => !s.ok)
    .map((s) => `${s.source}: ${s.error || "failed"}`);

  const segments: string[] = [`Synced ${report.total_synced} queue item(s)`];
  if (report.tenants_discovered > 0) {
    segments.push(`${report.tenants_discovered} tenant(s)`);
  }
  if (okParts.length > 0) {
    segments.push(`[${okParts.join(", ")}]`);
  }
  if (errParts.length > 0) {
    segments.push(`Errors: ${errParts.join(" | ")}`);
  }
  return {
    summary: segments.join(" • "),
    hasErrors: errParts.length > 0,
  };
}

