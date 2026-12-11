import type { ConnectorHealthCard, SanitizedSettingItem, SettingCategoryInfo } from "../../types";

export type IntegrationDomainId =
  | "siem"
  | "edr_xdr"
  | "email_security"
  | "itsm_response"
  | "threat_intel"
  | "cloud_identity"
  | "osint";

export type IntegrationStatusKind = "connected" | "attention" | "not_configured";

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
  description: string;
  healthIds?: readonly string[];
}

export const INTEGRATION_CATALOG: readonly IntegrationDescriptor[] = [
  // SIEM
  {
    id: "splunk",
    label: "Splunk & Splunk ES",
    domain: "siem",
    description: "Notable triage, read-only SPL hunting, and ES closeout workflows.",
    healthIds: ["splunk", "splunk_es"],
  },
  {
    id: "grafana",
    label: "Grafana, Loki & Prometheus",
    domain: "siem",
    description: "Multi-instance Alerting, LogQL log search, and PromQL metrics.",
    healthIds: ["grafana"],
  },
  {
    id: "wazuh",
    label: "Wazuh SIEM / XDR",
    domain: "siem",
    description: "Host telemetry, SCA posture, and indexer alert correlation.",
  },
  {
    id: "elastic_security",
    label: "Elastic Security",
    domain: "siem",
    description: "Detection alerts, timeline search, and KQL/EQL telemetry.",
  },
  {
    id: "opensearch_siem",
    label: "OpenSearch Security Analytics",
    domain: "siem",
    description: "Sigma findings, index searches, and alert triage.",
  },
  {
    id: "ms_sentinel",
    label: "Microsoft Sentinel",
    domain: "siem",
    description: "Cloud SIEM incidents and KQL analytics workspace queries.",
  },

  // EDR & XDR
  {
    id: "sentinelone",
    label: "SentinelOne EDR",
    domain: "edr_xdr",
    description: "Endpoint threat triage, Deep Visibility S1QL, and host posture.",
    healthIds: ["sentinelone", "sentinel_one"],
  },
  {
    id: "crowdstrike",
    label: "CrowdStrike Falcon",
    domain: "edr_xdr",
    description: "Falcon detections, host inventory, and containment posture.",
  },
  {
    id: "ms_defender_xdr",
    label: "Microsoft Defender XDR",
    domain: "edr_xdr",
    description: "Endpoint, identity, and M365 unified incident telemetry.",
  },
  {
    id: "cortex_xdr",
    label: "Palo Alto Cortex XDR",
    domain: "edr_xdr",
    description: "Cross-endpoint XDR incidents and causality chain context.",
  },

  // Email Security
  {
    id: "checkpoint_email",
    label: "Check Point Harmony Email",
    domain: "email_security",
    description: "Phishing quarantine alerts, sender intelligence, and email triage.",
    healthIds: ["checkpoint_email", "checkpoint_harmony_email"],
  },
  {
    id: "knowbe4",
    label: "KnowBe4 PhishER / KMSAT",
    domain: "email_security",
    description: "User-reported phishing triage and awareness campaign context.",
    healthIds: ["knowbe4", "knowbe4_phisher"],
  },
  {
    id: "proofpoint_tap",
    label: "Proofpoint TAP",
    domain: "email_security",
    description: "Targeted email threats, click forensics, and campaign attribution.",
  },

  // ITSM & Response
  {
    id: "servicenow",
    label: "ServiceNow ITSM / SecOps",
    domain: "itsm_response",
    description: "Incidents, cases, RITMs, CMDB enrichment, and closeout sync.",
  },
  {
    id: "salesforce",
    label: "Salesforce Service Cloud",
    domain: "itsm_response",
    description: "Multi-org SOC case ticketing, account hydration, and case comments.",
  },
  {
    id: "xmatters",
    label: "Everbridge xMatters",
    domain: "itsm_response",
    description: "On-call responder lookup, paging, and incident escalation.",
  },
  {
    id: "slack",
    label: "Slack",
    domain: "itsm_response",
    description: "Alert escalations, incident war rooms, and responder notifications.",
  },
  {
    id: "teams",
    label: "Microsoft Teams",
    domain: "itsm_response",
    description: "Adaptive Card incident notifications and Graph channel routing.",
  },
  {
    id: "webhooks",
    label: "Outbound Webhooks",
    domain: "itsm_response",
    description: "Signed custom webhook targets and automated notification routing.",
  },
  {
    id: "dfir_iris",
    label: "DFIR-IRIS",
    domain: "itsm_response",
    description: "Collaborative DFIR case notes, IOC tracking, and timelines.",
  },
  {
    id: "jira_cloud",
    label: "Jira Cloud",
    domain: "itsm_response",
    description: "Engineering security tickets and remediation issue tracking.",
  },

  // Threat Intel
  {
    id: "recorded_future",
    label: "Recorded Future",
    domain: "threat_intel",
    description: "Risk-scored alerts, IOC intelligence, and sandbox triage.",
    healthIds: ["recorded_future"],
  },
  {
    id: "misp",
    label: "MISP Threat Sharing",
    domain: "threat_intel",
    description: "Community threat events, attributes, and galaxy enrichment.",
  },
  {
    id: "opencti",
    label: "OpenCTI",
    domain: "threat_intel",
    description: "STIX2 knowledge graph indicators, intrusions, and reports.",
  },

  // Cloud & Identity
  {
    id: "okta",
    label: "Okta Identity",
    domain: "cloud_identity",
    description: "System log authentication trails, MFA anomalies, and user state.",
  },
  {
    id: "cloudflare",
    label: "Cloudflare WAF / Edge",
    domain: "cloud_identity",
    description: "Edge firewall events, IP lists, and containment block verification.",
  },
  {
    id: "github_security",
    label: "GitHub Security (GHAS)",
    domain: "cloud_identity",
    description: "Dependabot, secret scanning, and CodeQL security alerts.",
  },
  {
    id: "wiz",
    label: "Wiz CNAPP",
    domain: "cloud_identity",
    description: "Cloud security graph issues, toxic combinations, and workloads.",
  },
  {
    id: "tenable_vm",
    label: "Tenable Vulnerability Mgmt",
    domain: "cloud_identity",
    description: "Asset vulnerability exposure, VPR scores, and CVE context.",
  },

  // OSINT Feeds
  {
    id: "osint",
    label: "Passive OSINT Enrichment",
    domain: "osint",
    description: "API keys for VirusTotal, AbuseIPDB, GreyNoise, URLScan, OTX, and Abuse.ch.",
  },
];

export const INTEGRATION_CATALOG_BY_ID = new Map<string, IntegrationDescriptor>(
  INTEGRATION_CATALOG.map((item) => [item.id, item]),
);

export const ALL_INTEGRATION_IDS = new Set<string>(INTEGRATION_CATALOG.map((item) => item.id));

export function domainLabel(domain: IntegrationDomainId): string {
  return INTEGRATION_DOMAINS.find((d) => d.id === domain)?.label ?? domain;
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
): IntegrationRuntimeSummary {
  const items = settings.filter((s) => s.category === descriptor.id);
  const configuredCount = items.filter((s) => s.configured).length;
  const configuredSecrets = items.filter((s) => s.secret && s.configured).length;
  const matched = matchIntegrationHealthCards(descriptor.id, healthCards);

  const hasErrorCard = matched.some((c) => !c.ok && Boolean(c.error));
  const okCard = matched.find((c) => c.ok && c.configured !== false);
  const latencyMs = matched.find((c) => typeof c.latency_ms === "number")?.latency_ms;

  let status: IntegrationStatusKind = "not_configured";
  let statusLabel = "Not configured";
  let healthDetail = "";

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
  }

  return {
    descriptor,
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
        description: `Configure ${cat.label} connection and credentials.`,
      });
    }
  }
  return list;
}
