import { INTEGRATION_CATALOG, type IntegrationDomainId } from "./integrationCatalog";

export interface IntegrationProfileMapping {
  integrationId: string;
  settingKey: string;
  label: string;
  domain: IntegrationDomainId;
  placeholder: string;
  assignMode: "upstream" | "local";
  notesMode: "upstream" | "local";
  supportsUserDirectory: boolean;
}

const DIRECTORY_CAPABLE_IDS = new Set([
  "splunk",
  "dfir_iris",
  "opencti",
  "salesforce",
  "servicenow",
  "elastic_security",
  "misp",
  "slack",
  "jira_cloud",
  "okta",
  "sentinelone",
  "recorded_future",
  "grafana",
]);

const EXPLICIT_SETTING_KEYS: Record<string, string> = {
  splunk: "splunk_es_user",
  recorded_future: "rf_user_account",
  dfir_iris: "dfir_iris_user",
  opencti: "opencti_user",
  elastic_security: "elastic_user",
  misp: "misp_user",
  sentinelone: "s1_user",
  grafana: "grafana_user",
};

const UPSTREAM_ASSIGN_IDS = new Set([
  "splunk",
  "recorded_future",
  "dfir_iris",
  "opencti",
  "elastic_security",
  "misp",
]);

const UPSTREAM_NOTES_IDS = new Set([
  "splunk",
  "sentinelone",
  "recorded_future",
  "dfir_iris",
  "opencti",
  "elastic_security",
  "misp",
  "grafana",
]);

const PLACEHOLDERS: Record<string, string> = {
  splunk: "Splunk ES owner username",
  recorded_future: "uhash:... or analyst email",
  dfir_iris: "IRIS login, email, or user ID",
  opencti: "OpenCTI user name, email, or UUID",
  elastic_security: "Kibana / Elastic username",
  misp: "MISP user email",
};

export const INTEGRATION_PROFILE_MAPPINGS: readonly IntegrationProfileMapping[] =
  INTEGRATION_CATALOG.map((desc) => ({
    integrationId: desc.id,
    settingKey: EXPLICIT_SETTING_KEYS[desc.id] ?? `profile_user_${desc.id}`,
    label: desc.label,
    domain: desc.domain,
    placeholder: PLACEHOLDERS[desc.id] ?? `${desc.label} username or email`,
    assignMode: UPSTREAM_ASSIGN_IDS.has(desc.id) ? "upstream" : "local",
    notesMode: UPSTREAM_NOTES_IDS.has(desc.id) ? "upstream" : "local",
    supportsUserDirectory: DIRECTORY_CAPABLE_IDS.has(desc.id),
  }));

export const DIRECTORY_PROFILE_MAPPINGS: readonly IntegrationProfileMapping[] =
  INTEGRATION_PROFILE_MAPPINGS.filter((m) => m.supportsUserDirectory);

export function extractProfileMappingValues(
  customFields: Record<string, string> | undefined,
  draftSplunkEsUser?: string,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const mapping of INTEGRATION_PROFILE_MAPPINGS) {
    if (mapping.settingKey === "splunk_es_user") {
      out[mapping.settingKey] =
        draftSplunkEsUser ?? customFields?.splunk_es_user ?? "";
    } else {
      out[mapping.settingKey] = customFields?.[mapping.settingKey] ?? "";
    }
  }
  return out;
}
