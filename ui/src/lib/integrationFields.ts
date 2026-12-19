import {
  MULTI_INSTANCE_INTEGRATION_IDS,
  type AlertQueueItem,
  type IntegrationInstanceMeta,
  type SanitizedSettingItem,
} from "../types";

const HTTPS_SCHEME = ["https", "//"].join(":");

export type IntegrationFieldKind = "url" | "text" | "secret" | "choice" | "verify_ssl";

export interface IntegrationFieldSpec {
  key: string;
  label: string;
  kind: IntegrationFieldKind;
  secret?: boolean;
  placeholder?: string;
  description?: string;
  defaultValue?: string;
  choices?: readonly string[];
  /** Show prominently in onboarding quick-setup; advanced fields collapse cleanly. */
  primary?: boolean;
}

export interface EditableIntegrationInstance {
  /** Stable React row key so editing `id` slug never loses input focus. */
  rowKey: string;
  /** `"default"` for primary instance, or slug `[a-z0-9][a-z0-9_-]{0,31}` for named instances. */
  id: string;
  name: string;
  enabled: boolean;
  isPrimary: boolean;
  settings: Record<string, string>;
  secrets: Record<string, string>;
  /** Keys whose secret is already stored in encrypted vault (Settings mode). */
  configuredSecrets?: Record<string, boolean>;
}

export const MULTI_INSTANCE_INTEGRATION_ID_SET: ReadonlySet<string> = new Set<string>(
  MULTI_INSTANCE_INTEGRATION_IDS,
);

export const INSTANCE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
export const RESERVED_INSTANCE_SLUGS = new Set(["default", "all", "primary"]);
export const MAX_ADDITIONAL_INSTANCES = 16;

const FORBIDDEN_SECRET_KEY_SUBSTRINGS = [
  "token",
  "password",
  "secret",
  "apikey",
  "api_key",
  "authorization",
  "bearer",
  "cookie",
  "privatekey",
  "private_key",
  "access_key",
  "auth_key",
];

export function isMultiInstanceIntegration(integrationId: string): boolean {
  return MULTI_INSTANCE_INTEGRATION_ID_SET.has(integrationId);
}

export function isForbiddenSecretKeyName(key: string): boolean {
  const low = key.trim().toLowerCase();
  if (!low) return false;
  return FORBIDDEN_SECRET_KEY_SUBSTRINGS.some((s) => low.includes(s));
}

export function slugifyInstanceName(raw: string): string {
  const base = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^[-_]+|[-_]+$/g, "")
    .slice(0, 32);
  if (!base || RESERVED_INSTANCE_SLUGS.has(base)) return "";
  return base;
}

export function validateInstanceSlug(
  slug: string,
  allSlugs: readonly string[],
  selfIndex?: number,
): string | null {
  const clean = slug.trim();
  if (!clean) {
    return "Instance ID is required (lowercase letters, digits, '-' or '_').";
  }
  if (RESERVED_INSTANCE_SLUGS.has(clean.toLowerCase())) {
    return `Instance ID "${clean}" is reserved. Choose a distinct slug such as "prod" or "mssp-eu".`;
  }
  if (!INSTANCE_SLUG_RE.test(clean)) {
    return "Instance ID must start with a-z or 0-9 and use only lowercase a-z, 0-9, '-', '_' (max 32 chars).";
  }
  const duplicate = allSlugs.some(
    (other, idx) => idx !== selfIndex && other.trim().toLowerCase() === clean.toLowerCase(),
  );
  if (duplicate) {
    return `Instance ID "${clean}" is already in use.`;
  }
  return null;
}

export function instanceSecretKey(
  integrationId: string,
  instanceId: string,
  canonicalSecretKey: string,
): string {
  const slug = instanceId.trim();
  if (!slug || slug === "default") return canonicalSecretKey;
  return `${integrationId}_instance_${slug}_${canonicalSecretKey}`;
}

export function instancesJsonKey(integrationId: string): string {
  return `${integrationId}_instances_json`;
}

/**
 * Serialize non-primary instances into zero-secret JSON for `<integration>_instances_json`.
 * Strips any secret field spec or forbidden secret key name so plaintext credentials can
 * never be embedded in JSON metadata.
 */
export function serializeInstancesMeta(
  instances: readonly EditableIntegrationInstance[],
  fieldSpecs: readonly IntegrationFieldSpec[],
): string {
  const allowedNonSecretKeys = new Set(
    fieldSpecs
      .filter((f) => !f.secret && f.kind !== "secret" && f.kind !== "verify_ssl")
      .map((f) => f.key),
  );
  const additional: IntegrationInstanceMeta[] = [];
  for (const inst of instances) {
    if (inst.isPrimary || inst.id === "default") continue;
    const cleanSettings: Record<string, string> = {};
    for (const [k, v] of Object.entries(inst.settings)) {
      if (isForbiddenSecretKeyName(k)) continue;
      if (allowedNonSecretKeys.size > 0 && !allowedNonSecretKeys.has(k)) continue;
      const trimmed = v.trim();
      if (trimmed !== "") cleanSettings[k] = trimmed;
    }
    additional.push({
      id: inst.id.trim(),
      name: inst.name.trim() || inst.id.trim(),
      enabled: inst.enabled,
      settings: cleanSettings,
    });
  }
  if (additional.length === 0) return "";
  return JSON.stringify(additional);
}

export function parseInstancesMeta(
  rawJson: string | undefined,
  fieldSpecs: readonly IntegrationFieldSpec[],
): IntegrationInstanceMeta[] {
  if (!rawJson || !rawJson.trim()) return [];
  try {
    const parsed = JSON.parse(rawJson);
    if (!Array.isArray(parsed)) return [];
    const secretKeys = new Set(
      fieldSpecs.filter((f) => f.secret || f.kind === "secret").map((f) => f.key),
    );
    const out: IntegrationInstanceMeta[] = [];
    for (const item of parsed) {
      if (!item || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      const id = typeof rec.id === "string" ? rec.id.trim() : "";
      if (!id || RESERVED_INSTANCE_SLUGS.has(id.toLowerCase())) continue;
      const name = typeof rec.name === "string" && rec.name.trim() ? rec.name.trim() : id;
      const enabled = typeof rec.enabled === "boolean" ? rec.enabled : true;
      const rawSettings =
        rec.settings && typeof rec.settings === "object" && !Array.isArray(rec.settings)
          ? (rec.settings as Record<string, unknown>)
          : {};
      const cleanSettings: Record<string, string> = {};
      for (const [k, v] of Object.entries(rawSettings)) {
        if (secretKeys.has(k) || isForbiddenSecretKeyName(k)) continue;
        if (typeof v === "string") cleanSettings[k] = v;
        else if (typeof v === "number" || typeof v === "boolean") cleanSettings[k] = String(v);
      }
      out.push({ id, name, enabled, settings: cleanSettings });
    }
    return out;
  } catch {
    return [];
  }
}

export function fieldsFromSanitizedSettings(
  integrationId: string,
  items: readonly SanitizedSettingItem[],
  enabledKey: string,
): IntegrationFieldSpec[] {
  const jsonKey = instancesJsonKey(integrationId);
  const dynamicSpecs = items
    .filter(
      (s) =>
        s.category === integrationId &&
        s.key !== enabledKey &&
        s.key !== jsonKey &&
        !s.key.includes("_instance_"),
    )
    .map<IntegrationFieldSpec>((s) => {
      const low = s.key.toLowerCase();
      let kind: IntegrationFieldKind = "text";
      if (low === "verify_ssl" || low.endsWith("_verify_ssl")) kind = "verify_ssl";
      else if (s.secret || s.value_type === "secret") kind = "secret";
      else if (s.value_type === "url") kind = "url";
      else if (s.choices && s.choices.length > 0) kind = "choice";
      return {
        key: s.key,
        label: s.label,
        kind,
        secret: s.secret,
        description: s.description,
        choices: s.choices,
        primary: true,
      };
    });
  if (dynamicSpecs.length > 0) return dynamicSpecs;
  return [...getIntegrationFieldSpecs(integrationId)];
}

/**
 * Canonical declarative field specs matching Rust `SETTING_SPECS` for all 30 integrations,
 * enabling pre-unlock onboarding configuration and validation before `get_structured_settings`.
 */
export const INTEGRATION_FIELD_SPECS: Record<string, readonly IntegrationFieldSpec[]> = {
  sentinelone: [
    { key: "s1_console_url", label: "Console URL", kind: "url", placeholder: "usea1-partners.sentinelone.net", primary: true },
    { key: "s1_api_token", label: "API Token", kind: "secret", secret: true, placeholder: "Paste SentinelOne API token", primary: true },
    { key: "s1_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  splunk: [
    { key: "splunk_host", label: "Management Host URL", kind: "url", placeholder: "splunk.example.com:8089", primary: true },
    { key: "splunk_token", label: "Bearer Token", kind: "secret", secret: true, placeholder: "Paste Splunk REST bearer token", primary: true },
    { key: "splunk_web_url", label: "Web UI URL (Optional)", kind: "url", placeholder: "splunk.example.com:8000", primary: true },
    { key: "splunk_app", label: "App Namespace", kind: "text", defaultValue: "SplunkEnterpriseSecuritySuite", placeholder: "SplunkEnterpriseSecuritySuite" },
    { key: "splunk_username", label: "Username (Basic Fallback)", kind: "text", placeholder: "Optional if using Bearer token" },
    { key: "splunk_password", label: "Password (Basic Fallback)", kind: "secret", secret: true, placeholder: "Optional password" },
    { key: "splunk_es_tenant_field", label: "ES Tenant Field", kind: "text", defaultValue: "tenant_id" },
    { key: "splunk_es_tenant_aliases", label: "ES Tenant Aliases", kind: "text", defaultValue: "org_id,client_code,customer_id", placeholder: "tenant,tenant_id,org_id", description: "Fallback tenant field aliases (CSV)." },
    { key: "splunk_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  recorded_future: [
    { key: "rf_base_url", label: "Core Base URL", kind: "url", defaultValue: `${HTTPS_SCHEME}api.recordedfuture.com`, placeholder: "api.recordedfuture.com", primary: true },
    { key: "rf_api_token", label: "Core API Token", kind: "secret", secret: true, placeholder: "Paste Recorded Future X-RFToken", primary: true },
    { key: "rf_sandbox_token", label: "Sandbox Token (Optional)", kind: "secret", secret: true, placeholder: "Optional RF Sandbox token" },
    { key: "rf_sandbox_base_url", label: "Sandbox Base URL", kind: "url", placeholder: "Optional RF Sandbox URL" },
    { key: "rf_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  checkpoint_email: [
    { key: "checkpoint_email_api_url", label: "Harmony Email API URL", kind: "url", placeholder: "cloudinfra-gw.portal.checkpoint.com", primary: true },
    { key: "checkpoint_email_client_id", label: "OAuth2 Client ID", kind: "text", placeholder: "Infinity Portal Client ID", primary: true },
    { key: "checkpoint_email_client_secret", label: "OAuth2 Client Secret", kind: "secret", secret: true, placeholder: "Infinity Portal Client Secret", primary: true },
    { key: "checkpoint_email_region", label: "Cloud Region", kind: "choice", defaultValue: "us", choices: ["us", "eu", "au", "ca", "uk", "ae", "in"], primary: true },
  ],
  knowbe4: [
    { key: "knowbe4_phisher_api_url", label: "PhishER GraphQL URL", kind: "url", placeholder: "api.phisher.knowbe4.com/graphql", primary: true },
    { key: "knowbe4_phisher_api_token", label: "PhishER API Token", kind: "secret", secret: true, placeholder: "PhishER Bearer Token", primary: true },
    { key: "knowbe4_kmsat_api_url", label: "KMSAT Reporting URL", kind: "url", placeholder: "us.api.knowbe4.com" },
    { key: "knowbe4_kmsat_api_token", label: "KMSAT API Token", kind: "secret", secret: true, placeholder: "Optional KMSAT Bearer Token" },
  ],
  servicenow: [
    { key: "servicenow_instance_url", label: "Instance URL", kind: "url", placeholder: "org.service-now.com", primary: true },
    { key: "servicenow_auth_mode", label: "Auth Mode", kind: "choice", defaultValue: "oauth2_client_credentials", choices: ["oauth2_client_credentials", "basic", "oauth2_password"], primary: true },
    { key: "servicenow_client_id", label: "OAuth2 Client ID", kind: "text", placeholder: "Client ID", primary: true },
    { key: "servicenow_client_secret", label: "OAuth2 Client Secret", kind: "secret", secret: true, placeholder: "Client Secret", primary: true },
    { key: "servicenow_username", label: "Username", kind: "text", placeholder: "Basic / ROPC username" },
    { key: "servicenow_password", label: "Password", kind: "secret", secret: true, placeholder: "Basic / ROPC password" },
    { key: "servicenow_table", label: "Default Table", kind: "choice", defaultValue: "incident", choices: ["incident", "sn_customerservice_case", "sc_req_item", "sn_si_incident", "change_request"] },
    { key: "servicenow_web_portal_url", label: "Web Portal URL", kind: "url", placeholder: "Optional separated portal URL" },
    { key: "servicenow_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  xmatters: [
    { key: "xmatters_base_url", label: "xMatters Base URL", kind: "url", placeholder: "company.xmatters.com", primary: true },
    { key: "xmatters_auth_mode", label: "Auth Mode", kind: "choice", defaultValue: "api_key", choices: ["api_key", "basic", "oauth2"], primary: true },
    { key: "xmatters_api_key", label: "API Key", kind: "secret", secret: true, primary: true },
    { key: "xmatters_api_secret", label: "API Secret", kind: "secret", secret: true, primary: true },
    { key: "xmatters_username", label: "Username", kind: "text" },
    { key: "xmatters_password", label: "Password", kind: "secret", secret: true },
    { key: "xmatters_default_group", label: "Default On-Call Group", kind: "text" },
    { key: "xmatters_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  wazuh: [
    { key: "wazuh_manager_url", label: "Manager API URL", kind: "url", placeholder: "wazuh.example.com:55000", primary: true },
    { key: "wazuh_manager_user", label: "Manager Username", kind: "text", primary: true },
    { key: "wazuh_manager_password", label: "Manager Password", kind: "secret", secret: true, primary: true },
    { key: "wazuh_indexer_url", label: "Indexer URL", kind: "url", placeholder: "wazuh.example.com:9200" },
    { key: "wazuh_indexer_user", label: "Indexer Username", kind: "text" },
    { key: "wazuh_indexer_password", label: "Indexer Password", kind: "secret", secret: true },
    { key: "wazuh_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  elastic_security: [
    { key: "elastic_es_url", label: "Elasticsearch URL", kind: "url", placeholder: "es.example.com:9200", primary: true },
    { key: "elastic_kibana_url", label: "Kibana URL", kind: "url", placeholder: "kibana.example.com:5601", primary: true },
    { key: "elastic_api_key", label: "Encoded API Key", kind: "secret", secret: true, primary: true },
    { key: "elastic_username", label: "Username (Fallback)", kind: "text" },
    { key: "elastic_password", label: "Password (Fallback)", kind: "secret", secret: true },
    { key: "elastic_space_id", label: "Kibana Space ID", kind: "text" },
    { key: "elastic_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  opensearch_siem: [
    { key: "opensearch_url", label: "OpenSearch URL", kind: "url", placeholder: "opensearch.example.com:9200", primary: true },
    { key: "opensearch_username", label: "Username", kind: "text", primary: true },
    { key: "opensearch_password", label: "Password", kind: "secret", secret: true, primary: true },
    { key: "opensearch_api_token", label: "API Token (Optional)", kind: "secret", secret: true },
    { key: "opensearch_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  misp: [
    { key: "misp_base_url", label: "MISP Base URL", kind: "url", placeholder: "misp.example.com", primary: true },
    { key: "misp_api_key", label: "MISP Auth Key", kind: "secret", secret: true, primary: true },
    { key: "misp_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  opencti: [
    { key: "opencti_base_url", label: "OpenCTI Base URL", kind: "url", placeholder: "opencti.example.com", primary: true },
    { key: "opencti_api_token", label: "OpenCTI API Token", kind: "secret", secret: true, primary: true },
    { key: "opencti_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  dfir_iris: [
    { key: "dfir_iris_base_url", label: "DFIR-IRIS Base URL", kind: "url", placeholder: "iris.example.com", primary: true },
    { key: "dfir_iris_api_key", label: "DFIR-IRIS API Key", kind: "secret", secret: true, primary: true },
    { key: "dfir_iris_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  jira_cloud: [
    { key: "jira_base_url", label: "Jira Site URL", kind: "url", placeholder: "org.atlassian.net", primary: true },
    { key: "jira_email", label: "Account Email", kind: "text", placeholder: "soc@example.com", primary: true },
    { key: "jira_api_token", label: "Jira API Token", kind: "secret", secret: true, primary: true },
    { key: "jira_project_key", label: "Project Key", kind: "text", placeholder: "SEC", primary: true },
    { key: "jira_issue_type", label: "Issue Type", kind: "text", defaultValue: "Task" },
    { key: "jira_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  okta: [
    { key: "okta_domain_url", label: "Okta Org URL", kind: "url", placeholder: "org.okta.com", primary: true },
    { key: "okta_api_token", label: "Okta API Token", kind: "secret", secret: true, primary: true },
    { key: "okta_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  cloudflare: [
    { key: "cloudflare_api_token", label: "API Token", kind: "secret", secret: true, primary: true },
    { key: "cloudflare_zone_id", label: "Zone ID", kind: "text", primary: true },
    { key: "cloudflare_account_id", label: "Account ID (Optional)", kind: "text" },
    { key: "cloudflare_api_base_url", label: "API Base URL", kind: "url", defaultValue: `${HTTPS_SCHEME}api.cloudflare.com/client/v4` },
    { key: "cloudflare_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  github_security: [
    { key: "github_api_base_url", label: "GitHub API Base URL", kind: "url", defaultValue: `${HTTPS_SCHEME}api.github.com`, primary: true },
    { key: "github_token", label: "Fine-Grained PAT", kind: "secret", secret: true, primary: true },
    { key: "github_owner", label: "Owner / Org", kind: "text", primary: true },
    { key: "github_repo", label: "Repository", kind: "text", primary: true },
    { key: "github_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  crowdstrike: [
    { key: "crowdstrike_base_url", label: "Cloud Base URL", kind: "url", defaultValue: `${HTTPS_SCHEME}api.crowdstrike.com`, primary: true },
    { key: "crowdstrike_client_id", label: "OAuth2 Client ID", kind: "text", primary: true },
    { key: "crowdstrike_client_secret", label: "OAuth2 Client Secret", kind: "secret", secret: true, primary: true },
    { key: "crowdstrike_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  ms_defender_xdr: [
    { key: "ms_defender_tenant_id", label: "Entra Tenant ID", kind: "text", primary: true },
    { key: "ms_defender_client_id", label: "App Client ID", kind: "text", primary: true },
    { key: "ms_defender_client_secret", label: "App Client Secret", kind: "secret", secret: true, primary: true },
    { key: "ms_defender_graph_base_url", label: "Graph Base URL", kind: "url", defaultValue: `${HTTPS_SCHEME}graph.microsoft.com` },
    { key: "ms_defender_mde_base_url", label: "MDE Base URL", kind: "url", defaultValue: `${HTTPS_SCHEME}api.security.microsoft.com` },
    { key: "ms_defender_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  ms_sentinel: [
    { key: "ms_sentinel_tenant_id", label: "Entra Tenant ID", kind: "text", primary: true },
    { key: "ms_sentinel_client_id", label: "App Client ID", kind: "text", primary: true },
    { key: "ms_sentinel_client_secret", label: "App Client Secret", kind: "secret", secret: true, primary: true },
    { key: "ms_sentinel_subscription_id", label: "Subscription ID", kind: "text", primary: true },
    { key: "ms_sentinel_resource_group", label: "Resource Group", kind: "text", primary: true },
    { key: "ms_sentinel_workspace_name", label: "Workspace Name", kind: "text", primary: true },
    { key: "ms_sentinel_workspace_id", label: "Workspace GUID", kind: "text" },
    { key: "ms_sentinel_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  cortex_xdr: [
    { key: "cortex_xdr_base_url", label: "API Base URL", kind: "url", placeholder: "api-tenant.xdr.us.paloaltonetworks.com", primary: true },
    { key: "cortex_xdr_api_key_id", label: "API Key ID", kind: "text", primary: true },
    { key: "cortex_xdr_api_key", label: "API Key", kind: "secret", secret: true, primary: true },
    { key: "cortex_xdr_auth_mode", label: "Auth Mode", kind: "choice", defaultValue: "advanced", choices: ["advanced", "standard"] },
    { key: "cortex_xdr_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  proofpoint_tap: [
    { key: "proofpoint_tap_base_url", label: "TAP Base URL", kind: "url", defaultValue: `${HTTPS_SCHEME}tap-api-v2.proofpoint.com`, primary: true },
    { key: "proofpoint_tap_principal", label: "Service Principal", kind: "text", primary: true },
    { key: "proofpoint_tap_secret", label: "TAP Secret", kind: "secret", secret: true, primary: true },
    { key: "proofpoint_tap_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  wiz: [
    { key: "wiz_api_url", label: "GraphQL API URL", kind: "url", placeholder: "api.us1.app.wiz.io/graphql", primary: true },
    { key: "wiz_auth_url", label: "OAuth2 Token URL", kind: "url", defaultValue: `${HTTPS_SCHEME}auth.app.wiz.io/oauth/token`, primary: true },
    { key: "wiz_client_id", label: "Client ID", kind: "text", primary: true },
    { key: "wiz_client_secret", label: "Client Secret", kind: "secret", secret: true, primary: true },
    { key: "wiz_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  tenable_vm: [
    { key: "tenable_base_url", label: "Tenable Base URL", kind: "url", defaultValue: `${HTTPS_SCHEME}cloud.tenable.com`, primary: true },
    { key: "tenable_access_key", label: "Access Key", kind: "secret", secret: true, primary: true },
    { key: "tenable_secret_key", label: "Secret Key", kind: "secret", secret: true, primary: true },
    { key: "tenable_verify_ssl", label: "SSL Verification", kind: "verify_ssl", defaultValue: "true" },
  ],
  grafana: [
    { key: "grafana_base_url", label: "Grafana URL", kind: "url", placeholder: "grafana.example.com", primary: true },
    { key: "grafana_api_token", label: "Service Account Token", kind: "secret", secret: true, primary: true },
    { key: "grafana_org_id", label: "Org ID", kind: "text", defaultValue: "1" },
  ],
  salesforce: [
    { key: "salesforce_api_url", label: "Salesforce API URL", kind: "url", placeholder: "org.my.salesforce.com", primary: true },
    { key: "salesforce_client_id", label: "Connected App Client ID", kind: "text", primary: true },
    { key: "salesforce_client_secret", label: "Client Secret", kind: "secret", secret: true, primary: true },
  ],
  slack: [
    { key: "slack_delivery_mode", label: "Delivery Mode", kind: "choice", defaultValue: "incoming_webhook", choices: ["incoming_webhook", "bot_api"], primary: true },
    { key: "slack_webhook_url", label: "Incoming Webhook URL", kind: "secret", secret: true, primary: true },
    { key: "slack_bot_token", label: "Bot OAuth Token (Optional)", kind: "secret", secret: true },
  ],
  teams: [
    { key: "teams_webhook_url", label: "Teams Webhook URL", kind: "secret", secret: true, primary: true },
  ],
  webhooks: [
    { key: "webhook_default_url", label: "Webhook Target URL", kind: "url", placeholder: "hooks.example.com/soclens", primary: true },
    { key: "webhook_signing_secret", label: "HMAC Signing Secret", kind: "secret", secret: true },
  ],
  osint: [
    { key: "virustotal_api_key", label: "VirusTotal API Key", kind: "secret", secret: true, primary: true },
    { key: "abuseipdb_api_key", label: "AbuseIPDB API Key", kind: "secret", secret: true, primary: true },
    { key: "greynoise_api_key", label: "GreyNoise API Key", kind: "secret", secret: true, primary: true },
    { key: "urlscan_api_key", label: "URLScan.io API Key", kind: "secret", secret: true },
    { key: "alienvault_otx_api_key", label: "AlienVault OTX API Key", kind: "secret", secret: true },
    { key: "abusech_auth_key", label: "abuse.ch Auth-Key", kind: "secret", secret: true },
  ],
};

export function getIntegrationFieldSpecs(integrationId: string): readonly IntegrationFieldSpec[] {
  return INTEGRATION_FIELD_SPECS[integrationId] ?? [];
}

export function createPrimaryInstance(integrationId: string): EditableIntegrationInstance {
  const specs = getIntegrationFieldSpecs(integrationId);
  const settings: Record<string, string> = {};
  for (const spec of specs) {
    if (!spec.secret && spec.kind !== "secret" && spec.kind !== "verify_ssl" && spec.defaultValue) {
      settings[spec.key] = spec.defaultValue;
    }
  }
  return {
    rowKey: `${integrationId}_primary`,
    id: "default",
    name: "Primary",
    enabled: true,
    isPrimary: true,
    settings,
    secrets: {},
  };
}

export function isInstanceConfigured(
  inst: EditableIntegrationInstance,
  specs?: readonly IntegrationFieldSpec[],
): boolean {
  const hasSecret = Object.values(inst.secrets).some((v) => v.trim().length > 0);
  const hasConfiguredSecret = Object.values(inst.configuredSecrets ?? {}).some(Boolean);
  if (hasSecret || hasConfiguredSecret) return true;
  const specMap = specs ? new Map(specs.map((s) => [s.key, s])) : null;
  return Object.entries(inst.settings).some(([k, v]) => {
    const trimmed = v.trim();
    if (!trimmed) return false;
    if (k.endsWith("_verify_ssl")) return false;
    const spec = specMap?.get(k);
    if (spec?.defaultValue && trimmed === spec.defaultValue) return false;
    return true;
  });
}

export function getInstanceEndpointSummary(
  inst: EditableIntegrationInstance,
  specs: readonly IntegrationFieldSpec[],
): string {
  const urlSpec = specs.find((s) => s.kind === "url");
  if (urlSpec && inst.settings[urlSpec.key]?.trim()) {
    return inst.settings[urlSpec.key].trim();
  }
  const firstText = specs.find((s) => s.kind === "text" && inst.settings[s.key]?.trim());
  if (firstText) return inst.settings[firstText.key].trim();
  const hasSecret =
    Object.values(inst.secrets).some((v) => v.trim().length > 0) ||
    Object.values(inst.configuredSecrets ?? {}).some(Boolean);
  if (hasSecret) return "Credentials configured";
  return "Not configured yet";
}

export function resolveAlertInstanceLabel(alert: AlertQueueItem): string | null {
  const explicitName = alert.instance_name?.trim();
  if (explicitName && explicitName.toLowerCase() !== "default") {
    return explicitName;
  }
  const explicitId = alert.instance_id?.trim();
  if (explicitId && explicitId.toLowerCase() !== "default") {
    return explicitId;
  }
  const raw = alert.raw_json;
  if (raw && typeof raw === "object") {
    const rawName = raw.soclens_instance_name;
    if (typeof rawName === "string" && rawName.trim() && rawName.trim().toLowerCase() !== "default") {
      return rawName.trim();
    }
    const rawId = raw.soclens_instance_id;
    if (typeof rawId === "string" && rawId.trim() && rawId.trim().toLowerCase() !== "default") {
      return rawId.trim();
    }
  }
  return null;
}
