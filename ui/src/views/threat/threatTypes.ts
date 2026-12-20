export type RfCapabilityStatus =
  | "active"
  | "unauthorized"
  | "missing_api_privileges"
  | "missing_data_permissions"
  | "rate_limited"
  | "not_found"
  | "blocked"
  | "error"
  | "separate_auth_required";

export interface RfCapabilityEntry {
  id: string;
  name: string;
  method: string;
  path: string;
  status: RfCapabilityStatus;
  status_label: string;
  http_status: number | null;
  active: boolean;
  separate_auth: boolean;
  retries_attempted: number;
  latency_ms: number;
  detail: string;
}

export interface RfCapabilitiesReport {
  base_url: string;
  probed_at: string;
  capabilities: RfCapabilityEntry[];
  separate_auth_modules: RfCapabilityEntry[];
  active_count: number;
  total_probed: number;
}

export type RfCtiModule =
  | "threat_maps"
  | "vulnerabilities_v2"
  | "detection_rules"
  | "analyst_notes"
  | "lists"
  | "identity_credentials"
  | "collective_insights";

export const RF_CTI_MODULES: readonly RfCtiModule[] = [
  "detection_rules",
  "vulnerabilities_v2",
  "analyst_notes",
  "threat_maps",
  "lists",
  "identity_credentials",
  "collective_insights",
] as const;

export const RF_MODULE_LABELS: Record<RfCtiModule, string> = {
  detection_rules: "Detection Rules",
  vulnerabilities_v2: "Vulnerabilities v2",
  analyst_notes: "Analyst Notes",
  threat_maps: "Threat Maps",
  lists: "Lists",
  identity_credentials: "Identity Credentials",
  collective_insights: "Collective Insights",
};

export interface RfThreatMapItem {
  id: string;
  name: string;
  category: string;
  description: string;
}

export interface RfThreatMapsResponse {
  items: RfThreatMapItem[];
  untrusted_source: string;
  untrusted_notice: string;
}

export interface RfVulnerabilityItem {
  id: string;
  cve: string;
  risk_score: number;
  criticality: string;
  summary: string;
}

export interface RfVulnerabilitiesResponse {
  items: RfVulnerabilityItem[];
  untrusted_source: string;
  untrusted_notice: string;
}

export interface RfSigmaRule {
  rule_id: string;
  title: string;
  file_name: string;
  yaml: string;
}

export interface RfDetectionRuleItem {
  id: string;
  title: string;
  rule_type: string;
  description: string;
  sigma_yaml: string | null;
}

export interface RfDetectionRulesResponse {
  items: RfDetectionRuleItem[];
  sigma_rules: RfSigmaRule[];
  untrusted_source: string;
  untrusted_notice: string;
}

export interface RfAnalystNoteItem {
  id: string;
  title: string;
  summary: string;
  published_at: string;
  topics: string[];
}

export interface RfAnalystNotesResponse {
  items: RfAnalystNoteItem[];
  untrusted_source: string;
  untrusted_notice: string;
}

export interface RfListItem {
  id: string;
  name: string;
  list_type: string;
  owner: string;
}

export interface RfListsResponse {
  items: RfListItem[];
  untrusted_source: string;
  untrusted_notice: string;
}

export interface RfIdentityCredentialItem {
  login: string;
  domain: string;
  dump_name: string;
  exposed_at: string;
  raw_redacted: Record<string, unknown>;
}

export interface RfIdentityCredentialsResponse {
  items: RfIdentityCredentialItem[];
  untrusted_source: string;
  untrusted_notice: string;
}

export interface RfCollectiveInsightItem {
  id: string;
  ioc: string;
  sightings: number;
  source: string;
  last_seen: string;
}

export interface RfCollectiveInsightsResponse {
  items: RfCollectiveInsightItem[];
  untrusted_source: string;
  untrusted_notice: string;
}

export type RfCtiQueryResult =
  | { module: "threat_maps"; data: RfThreatMapsResponse }
  | { module: "vulnerabilities_v2"; data: RfVulnerabilitiesResponse }
  | { module: "detection_rules"; data: RfDetectionRulesResponse }
  | { module: "analyst_notes"; data: RfAnalystNotesResponse }
  | { module: "lists"; data: RfListsResponse }
  | { module: "identity_credentials"; data: RfIdentityCredentialsResponse }
  | { module: "collective_insights"; data: RfCollectiveInsightsResponse };

export interface RfCtiQueryRequest {
  module: RfCtiModule;
  query?: string;
  limit?: number;
}

export type OfflineDecodeMode = "base64" | "powershell_utf16le" | "url" | "hex" | "jwt";

export type ExtractedIocKind = "ipv4" | "domain" | "url" | "sha256" | "md5" | "cve" | "email";

export interface ExtractedIoc {
  kind: ExtractedIocKind;
  value: string;
  isPrivateOrReserved?: boolean;
}

export type OfflineDecodeResult =
  | {
      ok: true;
      mode: OfflineDecodeMode;
      output: string;
      byteLength: number;
      iocs: ExtractedIoc[];
      warning?: string;
      jwtHeader?: Record<string, unknown>;
      jwtPayload?: Record<string, unknown>;
      unverified?: boolean;
    }
  | {
      ok: false;
      mode: OfflineDecodeMode;
      error: string;
      code: "too_large" | "invalid_input" | "invalid_output" | "output_too_large";
    };

export interface ThreatDetailSelection {
  id: string;
  moduleLabel: string;
  title: string;
  subtitle?: string;
  untrustedSource: string;
  untrustedNotice: string;
  fields: Array<{ label: string; value: string }>;
  sigmaYaml?: string | null;
}

export type RfStatusTone = "ok" | "warn" | "destructive" | "cyan" | "secondary";

export interface RfStatusMeta {
  label: string;
  shortNotice: string;
  remediation: string;
  tone: RfStatusTone;
}

export const RF_STATUS_META: Record<RfCapabilityStatus, RfStatusMeta> = {
  active: {
    label: "200 Active",
    shortNotice: "Entitlement active for this credential.",
    remediation: "Module queries are enabled.",
    tone: "ok",
  },
  unauthorized: {
    label: "401 Unauthorized",
    shortNotice: "Authentication failed for the configured Recorded Future credential.",
    remediation: "Verify or rotate the X-RFToken secret in Settings before re-probing.",
    tone: "destructive",
  },
  missing_api_privileges: {
    label: "403 Missing API privileges",
    shortNotice: "API endpoint privilege scope is missing from this token.",
    remediation: "Ask your Recorded Future administrator to grant API endpoint privileges for this module.",
    tone: "warn",
  },
  missing_data_permissions: {
    label: "403 Missing Data permissions",
    shortNotice: "Endpoint is reachable, but tenant data or entity entitlement is missing.",
    remediation: "Request the corresponding Recorded Future data package or entity license.",
    tone: "destructive",
  },
  rate_limited: {
    label: "429 Rate Limited",
    shortNotice: "Request quota was exhausted after bounded retries.",
    remediation: "Wait for the rate-limit window to reset, then click Re-probe.",
    tone: "warn",
  },
  not_found: {
    label: "404 Not Found",
    shortNotice: "Endpoint path is unavailable on this Recorded Future base URL.",
    remediation: "Verify your configured API base URL and module availability.",
    tone: "secondary",
  },
  blocked: {
    label: "Blocked",
    shortNotice: "Probe was blocked by an outbound security guard (redirect or payload limit).",
    remediation: "Inspect connector TLS/base URL settings; redirects are denied fail-closed.",
    tone: "destructive",
  },
  error: {
    label: "Error",
    shortNotice: "Probe encountered a network or service error.",
    remediation: "Check proxy, CA bundle, and connectivity settings, then retry.",
    tone: "destructive",
  },
  separate_auth_required: {
    label: "Separate auth required",
    shortNotice: "This module requires independent authentication credentials and endpoint configuration.",
    remediation: "Configure module-specific credentials separately from the core X-RFToken.",
    tone: "cyan",
  },
};

export function isRfCtiModule(id: string): id is RfCtiModule {
  return (RF_CTI_MODULES as readonly string[]).includes(id);
}
