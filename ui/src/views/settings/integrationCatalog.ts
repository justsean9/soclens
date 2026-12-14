import { getToolsForIntegration } from "../../lib/toolCatalog";
import type {
  BootstrapState,
  ConnectorHealthCard,
  SanitizedSettingItem,
  SettingCategoryInfo,
  StructuredSettingsPayload,
} from "../../types";

export type IntegrationDomainId =
  | "siem"
  | "edr_xdr"
  | "email_security"
  | "itsm_response"
  | "threat_intel"
  | "cloud_identity"
  | "osint";

export type IntegrationStatusKind = "connected" | "attention" | "disabled";

export interface IntegrationDomainDef {
  id: IntegrationDomainId;
  label: string;
}

export const INTEGRATION_DOMAINS: readonly IntegrationDomainDef[] = [
  { id: "siem", label: "SIEM" },
  { id: "edr_xdr", label: "EDR & XDR" },
  { id: "email_security", label: "Email Security" },
  { id: "itsm_response", label: "ITSM & Response" },
  { id: "threat_intel", label: "Threat Intel" },
  { id: "cloud_identity", label: "Cloud & Identity" },
  { id: "osint", label: "OSINT Feeds" },
];

export interface IntegrationDescriptor {
  id: string;
  label: string;
  domain: IntegrationDomainId;
  enabledKey: string;
  description: string;
  healthIds?: readonly string[];
}

export const INTEGRATION_CATALOG: readonly IntegrationDescriptor[] = [
  // SIEM
  {
    id: "splunk",
    label: "Splunk & Splunk ES",
    domain: "siem",
    enabledKey: "splunk_enabled",
    description: "Notable triage, read-only SPL hunting, and ES closeout workflows.",
    healthIds: ["splunk", "splunk_es"],
  },
  {
    id: "grafana",
    label: "Grafana, Loki & Prometheus",
    domain: "siem",
    enabledKey: "grafana_enabled",
    description: "Multi-instance Alerting, LogQL log search, and PromQL metrics.",
    healthIds: ["grafana"],
  },
  {
    id: "wazuh",
    label: "Wazuh SIEM / XDR",
    domain: "siem",
    enabledKey: "wazuh_enabled",
    description: "Host telemetry, SCA posture, and indexer alert correlation.",
  },
  {
    id: "elastic_security",
    label: "Elastic Security",
    domain: "siem",
    enabledKey: "elastic_enabled",
    description: "Detection alerts, timeline search, and KQL/EQL telemetry.",
  },
  {
    id: "opensearch_siem",
    label: "OpenSearch Security Analytics",
    domain: "siem",
    enabledKey: "opensearch_enabled",
    description: "Sigma findings, index searches, and alert triage.",
  },
  {
    id: "ms_sentinel",
    label: "Microsoft Sentinel",
    domain: "siem",
    enabledKey: "ms_sentinel_enabled",
    description: "Cloud SIEM incidents and KQL analytics workspace queries.",
  },

  // EDR & XDR
  {
    id: "sentinelone",
    label: "SentinelOne EDR",
    domain: "edr_xdr",
    enabledKey: "sentinelone_enabled",
    description: "Endpoint threat triage, Deep Visibility S1QL, and host posture.",
    healthIds: ["sentinelone", "sentinel_one"],
  },
  {
    id: "crowdstrike",
    label: "CrowdStrike Falcon",
    domain: "edr_xdr",
    enabledKey: "crowdstrike_enabled",
    description: "Falcon detections, host inventory, and containment posture.",
  },
  {
    id: "ms_defender_xdr",
    label: "Microsoft Defender XDR",
    domain: "edr_xdr",
    enabledKey: "ms_defender_enabled",
    description: "Endpoint, identity, and M365 unified incident telemetry.",
  },
  {
    id: "cortex_xdr",
    label: "Palo Alto Cortex XDR",
    domain: "edr_xdr",
    enabledKey: "cortex_xdr_enabled",
    description: "Cross-endpoint XDR incidents and causality chain context.",
  },

  // Email Security
  {
    id: "checkpoint_email",
    label: "Check Point Harmony Email",
    domain: "email_security",
    enabledKey: "checkpoint_email_enabled",
    description: "Phishing quarantine alerts, sender intelligence, and email triage.",
    healthIds: ["checkpoint_email", "checkpoint_harmony_email"],
  },
  {
    id: "knowbe4",
    label: "KnowBe4 PhishER / KMSAT",
    domain: "email_security",
    enabledKey: "knowbe4_enabled",
    description: "User-reported phishing triage and awareness campaign context.",
    healthIds: ["knowbe4", "knowbe4_phisher"],
  },
  {
    id: "proofpoint_tap",
    label: "Proofpoint TAP",
    domain: "email_security",
    enabledKey: "proofpoint_tap_enabled",
    description: "Targeted email threats, click forensics, and campaign attribution.",
  },

  // ITSM & Response
  {
    id: "servicenow",
    label: "ServiceNow ITSM / SecOps",
    domain: "itsm_response",
    enabledKey: "servicenow_enabled",
    description: "Incidents, cases, RITMs, CMDB enrichment, and closeout sync.",
  },
  {
    id: "salesforce",
    label: "Salesforce Service Cloud",
    domain: "itsm_response",
    enabledKey: "salesforce_enabled",
    description: "Multi-org SOC case ticketing, account hydration, and case comments.",
  },
  {
    id: "xmatters",
    label: "Everbridge xMatters",
    domain: "itsm_response",
    enabledKey: "xmatters_enabled",
    description: "On-call responder lookup, paging, and incident escalation.",
  },
  {
    id: "slack",
    label: "Slack",
    domain: "itsm_response",
    enabledKey: "slack_enabled",
    description: "Incoming Webhooks (default) or optional Bot API for war rooms & responder alerts.",
  },
  {
    id: "teams",
    label: "Microsoft Teams",
    domain: "itsm_response",
    enabledKey: "teams_enabled",
    description: "Adaptive Card incident notifications and Graph channel routing.",
  },
  {
    id: "webhooks",
    label: "Outbound Webhooks",
    domain: "itsm_response",
    enabledKey: "webhooks_enabled",
    description: "Signed custom webhook targets and automated notification routing.",
  },
  {
    id: "dfir_iris",
    label: "DFIR-IRIS",
    domain: "itsm_response",
    enabledKey: "dfir_iris_enabled",
    description: "Collaborative DFIR case notes, IOC tracking, and timelines.",
  },
  {
    id: "jira_cloud",
    label: "Jira Cloud",
    domain: "itsm_response",
    enabledKey: "jira_enabled",
    description: "Engineering security tickets and remediation issue tracking.",
  },

  // Threat Intel
  {
    id: "recorded_future",
    label: "Recorded Future",
    domain: "threat_intel",
    enabledKey: "recorded_future_enabled",
    description: "Risk-scored alerts, IOC intelligence, and sandbox triage.",
    healthIds: ["recorded_future"],
  },
  {
    id: "misp",
    label: "MISP Threat Sharing",
    domain: "threat_intel",
    enabledKey: "misp_enabled",
    description: "Community threat events, attributes, and galaxy enrichment.",
  },
  {
    id: "opencti",
    label: "OpenCTI",
    domain: "threat_intel",
    enabledKey: "opencti_enabled",
    description: "STIX2 knowledge graph indicators, intrusions, and reports.",
  },

  // Cloud & Identity
  {
    id: "okta",
    label: "Okta Identity",
    domain: "cloud_identity",
    enabledKey: "okta_enabled",
    description: "System log authentication trails, MFA anomalies, and user state.",
  },
  {
    id: "cloudflare",
    label: "Cloudflare WAF / Edge",
    domain: "cloud_identity",
    enabledKey: "cloudflare_enabled",
    description: "Edge firewall events, IP lists, and containment block verification.",
  },
  {
    id: "github_security",
    label: "GitHub Security (GHAS)",
    domain: "cloud_identity",
    enabledKey: "github_enabled",
    description: "Dependabot, secret scanning, and CodeQL security alerts.",
  },
  {
    id: "wiz",
    label: "Wiz CNAPP",
    domain: "cloud_identity",
    enabledKey: "wiz_enabled",
    description: "Cloud security graph issues, toxic combinations, and workloads.",
  },
  {
    id: "tenable_vm",
    label: "Tenable Vulnerability Mgmt",
    domain: "cloud_identity",
    enabledKey: "tenable_enabled",
    description: "Asset vulnerability exposure, VPR scores, and CVE context.",
  },

  // OSINT Feeds
  {
    id: "osint",
    label: "Passive OSINT Enrichment",
    domain: "osint",
    enabledKey: "osint_enabled",
    description: "API keys for VirusTotal, AbuseIPDB, GreyNoise, URLScan, OTX, and Abuse.ch.",
  },
];

export const INTEGRATION_CATALOG_BY_ID = new Map<string, IntegrationDescriptor>(
  INTEGRATION_CATALOG.map((item) => [item.id, item]),
);

export const ALL_INTEGRATION_IDS = new Set<string>(INTEGRATION_CATALOG.map((item) => item.id));

export const INTEGRATION_ENABLED_KEYS = new Set<string>(
  INTEGRATION_CATALOG.map((item) => item.enabledKey),
);

export function domainLabel(domain: IntegrationDomainId): string {
  return INTEGRATION_DOMAINS.find((d) => d.id === domain)?.label ?? domain;
}

function parseBoolFlag(raw: string | undefined): boolean | null {
  if (!raw) return null;
  const low = raw.trim().toLowerCase();
  if (low === "true" || low === "1" || low === "yes" || low === "on") return true;
  if (low === "false" || low === "0" || low === "no" || low === "off") return false;
  return null;
}

function isVerifySslKey(key: string): boolean {
  const low = key.toLowerCase();
  return low === "verify_ssl" || low.endsWith("_verify_ssl");
}

function hasConfiguredItem(desc: IntegrationDescriptor, settings: SanitizedSettingItem[]): boolean {
  return settings.some(
    (s) =>
      s.category === desc.id &&
      s.key !== desc.enabledKey &&
      !isVerifySslKey(s.key) &&
      s.value_type !== "choice" &&
      s.configured &&
      s.source !== "default" &&
      Boolean(s.value && s.value.trim() !== ""),
  );
}

/**
 * Resolve the authoritative set of enabled integration IDs from StructuredSettingsPayload
 * (plus any in-progress draft overrides on `*_enabled` keys).
 */
export function resolveEnabledIntegrations(
  data: StructuredSettingsPayload,
  draft?: Record<string, string>,
): Set<string> {
  const enabled = new Set<string>();
  const hasBackendList = Array.isArray(data.enabled_integrations);

  if (hasBackendList) {
    for (const id of data.enabled_integrations ?? []) {
      enabled.add(id.toLowerCase());
    }
  } else {
    for (const desc of INTEGRATION_CATALOG) {
      const flagItem = data.settings.find((s) => s.key === desc.enabledKey);
      const explicit = flagItem?.configured ? parseBoolFlag(flagItem.value) : null;
      if (explicit === true || (explicit === null && hasConfiguredItem(desc, data.settings))) {
        enabled.add(desc.id);
      }
    }
  }

  if (draft) {
    for (const desc of INTEGRATION_CATALOG) {
      const flagItem = data.settings.find((s) => s.key === desc.enabledKey);
      const draftVal = draft[desc.enabledKey];
      const baseVal = flagItem?.value ?? "";
      // Only treat draft as an override when it was actually edited from its initial value
      // (prevents default "false" values in draft from wiping out backend auto-enabled integrations).
      if (draftVal === undefined || draftVal === baseVal) continue;
      const explicit = parseBoolFlag(draftVal);
      if (explicit === true) enabled.add(desc.id);
      else if (explicit === false) enabled.delete(desc.id);
    }
  }

  return enabled;
}

/**
 * Resolve enabled integrations from BootstrapState (used in Hunt/Queue tool pickers).
 */
export function resolveEnabledIntegrationsFromBootstrap(bootstrap?: BootstrapState): Set<string> | undefined {
  if (!bootstrap) return undefined;
  if (Array.isArray(bootstrap.enabled_integrations)) {
    return new Set(bootstrap.enabled_integrations.map((id) => id.toLowerCase()));
  }
  const cf = bootstrap.settings?.custom_fields ?? {};
  const out = new Set<string>();
  for (const desc of INTEGRATION_CATALOG) {
    const explicit = parseBoolFlag(cf[desc.enabledKey]);
    if (explicit === true) {
      out.add(desc.id);
    } else if (explicit === null) {
      if (desc.id === "splunk" && bootstrap.settings?.splunk_base_url?.trim()) out.add("splunk");
      if (desc.id === "sentinelone" && bootstrap.settings?.s1_base_url?.trim()) out.add("sentinelone");
      if (desc.id === "recorded_future" && bootstrap.settings?.rf_base_url?.trim()) out.add("recorded_future");
    }
  }
  return out;
}

export function matchIntegrationHealthCards(
  integrationId: string,
  cards: ConnectorHealthCard[],
): ConnectorHealthCard[] {
  const desc = INTEGRATION_CATALOG_BY_ID.get(integrationId);
  const explicitIds = desc?.healthIds;
  if (integrationId === "grafana") {
    return cards.filter((c) => c.id === "grafana" || c.id.startsWith("grafana:"));
  }
  if (explicitIds && explicitIds.length > 0) {
    return cards.filter((c) => explicitIds.includes(c.id));
  }
  return cards.filter((c) => c.id === integrationId);
}

export interface IntegrationRuntimeSummary {
  descriptor: IntegrationDescriptor;
  enabled: boolean;
  toolCount: number;
  settingsCount: number;
  configuredCount: number;
  configuredSecrets: number;
  status: IntegrationStatusKind;
  statusLabel: string;
  latencyMs?: number;
  healthDetail: string;
  healthCards: ConnectorHealthCard[];
}

export function summarizeIntegration(
  descriptor: IntegrationDescriptor,
  settings: SanitizedSettingItem[],
  healthCards: ConnectorHealthCard[],
  enabledSet?: ReadonlySet<string>,
): IntegrationRuntimeSummary {
  const items = settings.filter(
    (s) => s.category === descriptor.id && s.key !== descriptor.enabledKey,
  );
  const configuredCount = items.filter((s) => s.configured).length;
  const configuredSecrets = items.filter((s) => s.secret && s.configured).length;
  const matched = matchIntegrationHealthCards(descriptor.id, healthCards);
  const toolCount = getToolsForIntegration(descriptor.id).length;

  const flagItem = settings.find((s) => s.key === descriptor.enabledKey);
  const explicit = flagItem?.configured ? parseBoolFlag(flagItem.value) : null;
  const enabled = enabledSet
    ? enabledSet.has(descriptor.id)
    : explicit === true || (explicit === null && hasConfiguredItem(descriptor, settings));

  if (!enabled) {
    return {
      descriptor,
      enabled: false,
      toolCount,
      settingsCount: items.length,
      configuredCount,
      configuredSecrets,
      status: "disabled",
      statusLabel: "Disabled",
      healthDetail:
        toolCount > 0
          ? `Settings hidden · ${toolCount} AI tool${toolCount === 1 ? "" : "s"} disabled`
          : "Settings hidden · sync & notifications disabled",
      healthCards: [],
    };
  }

  const hasErrorCard = matched.some((c) => !c.ok && Boolean(c.error));
  const okCard = matched.find((c) => c.ok && c.configured !== false);
  const latencyMs = matched.find((c) => typeof c.latency_ms === "number")?.latency_ms;

  let status: IntegrationStatusKind = "connected";
  let statusLabel = "Enabled";
  let healthDetail = "Enabled — configure credentials below";

  if (hasErrorCard) {
    status = "attention";
    statusLabel = "Needs attention";
    const errCard = matched.find((c) => !c.ok && c.error);
    healthDetail = errCard?.error || errCard?.detail || "Connection check failed";
  } else if (okCard) {
    status = "connected";
    statusLabel = typeof latencyMs === "number" ? `Connected · ${latencyMs}ms` : "Connected";
    healthDetail = okCard.detail || "Healthy";
  } else if (configuredCount > 0) {
    const hasSecretSpec = items.some((s) => s.secret);
    if (hasSecretSpec && configuredSecrets === 0 && descriptor.id !== "osint") {
      status = "attention";
      statusLabel = "Incomplete";
      healthDetail = "Endpoint configured, credentials missing";
    } else {
      status = "connected";
      statusLabel = "Configured";
      healthDetail = `${configuredCount} setting${configuredCount === 1 ? "" : "s"} active`;
    }
  } else if (descriptor.id === "osint") {
    status = "connected";
    statusLabel = "Active · Passive";
    healthDetail = "6 passive no-key feeds active (add optional API keys below)";
  } else {
    status = "attention";
    statusLabel = "Needs setup";
  }

  return {
    descriptor,
    enabled: true,
    toolCount,
    settingsCount: items.length,
    configuredCount,
    configuredSecrets,
    status,
    statusLabel,
    latencyMs,
    healthDetail,
    healthCards: matched,
  };
}

/**
 * Build catalog descriptors merged with any extra backend integration categories not yet listed.
 */
export function resolveIntegrationDescriptors(
  categories: SettingCategoryInfo[],
): IntegrationDescriptor[] {
  const nonIntegration = new Set(["ai", "secret_manager", "database", "network", "workspace"]);
  const list = [...INTEGRATION_CATALOG];
  for (const cat of categories) {
    if (!nonIntegration.has(cat.id) && !INTEGRATION_CATALOG_BY_ID.has(cat.id)) {
      list.push({
        id: cat.id,
        label: cat.label,
        domain: "itsm_response",
        enabledKey: `${cat.id}_enabled`,
        description: `Configure ${cat.label} connection and credentials.`,
      });
    }
  }
  return list;
}
