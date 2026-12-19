import { PROVIDER_LAYOUTS_EXT } from "./providerLayoutsExt";

export interface NativeFieldSpec {
  label: string;
  paths: string[];
  group: string;
  semantic?:
    | "plain"
    | "badge"
    | "query"
    | "timestamp"
    | "ticket_ref"
    | "tenant"
    | "ioc"
    | "bytes"
    | "duration"
    | "status"
    | "disposition";
  fallback?: string;
}

export interface ResolveBlueprintOptions {
  configuredTenantField?: string | null;
  tenantAliases?: readonly string[] | string | null;
}

export interface NativeKpiSpec {
  label: string;
  paths: string[];
  max?: number;
  kind?: "score" | "severity_bars" | "pill" | "text";
}

export interface ProviderNativeBlueprint {
  providerId: string;
  overviewTitle: string;
  descriptionPaths: string[];
  kpiSpecs?: NativeKpiSpec[];
  groupOrder?: string[];
  fields: NativeFieldSpec[];
  queryField?: {
    title: string;
    labelPaths: string[];
    queryPaths: string[];
    interpolateTokens?: boolean;
  };
  codeWells?: Array<{ label: string; paths: string[] }>;
  compliancePaths?: string[];
  tlpPaths?: string[];
  mitrePaths?: string[];
}

const CORE_PROVIDER_LAYOUTS: Record<string, ProviderNativeBlueprint> = {
  splunk_es: {
    providerId: "splunk_es",
    overviewTitle: "Splunk ES Finding Details",
    descriptionPaths: ["rule_description", "orig_rule_description", "description"],
    kpiSpecs: [
      { label: "Urgency", paths: ["urgency"], kind: "severity_bars" },
      { label: "Severity", paths: ["severity", "severities"], kind: "pill" },
      { label: "Security Domain", paths: ["security_domain", "orig_security_domain"], kind: "pill" },
      { label: "Risk Score", paths: ["risk_score"], max: 100, kind: "score" },
    ],
    groupOrder: [
      "Finding metadata",
      "Source",
      "Destination",
      "Assets & Identities",
      "Additional fields",
      "Event",
    ],
    fields: [
      { label: "Event ID", paths: ["event_id", "finding_id"], group: "Event" },
      { label: "Rule Name", paths: ["rule_name", "search_name"], group: "Finding metadata" },
      { label: "Rule Title", paths: ["rule_title", "orig_rule_title"], group: "Finding metadata" },
      { label: "Security Domain", paths: ["security_domain", "orig_security_domain"], group: "Finding metadata", semantic: "badge" },
      { label: "Status", paths: ["status_label", "status_name", "status"], group: "Finding metadata", semantic: "status" },
      { label: "Status Description", paths: ["status_description"], group: "Finding metadata" },
      { label: "Disposition", paths: ["disposition_label", "disposition_name", "disposition"], group: "Finding metadata", semantic: "disposition" },
      { label: "Owner", paths: ["owner_realname", "owner"], group: "Finding metadata" },
      { label: "Priority", paths: ["priority"], group: "Finding metadata", semantic: "badge" },
      { label: "Sensitivity", paths: ["sensitivity"], group: "Finding metadata", semantic: "badge" },
      { label: "Source", paths: ["src", "src_ip"], group: "Source", semantic: "ioc" },
      { label: "Source Port", paths: ["src_port"], group: "Source" },
      { label: "Destination", paths: ["dest", "dest_ip"], group: "Destination", semantic: "ioc" },
      { label: "Destination Port", paths: ["dest_port"], group: "Destination" },
      { label: "Asset", paths: ["asset", "orig_host", "host"], group: "Assets & Identities", semantic: "ioc" },
      { label: "User", paths: ["user", "src_user"], group: "Assets & Identities", semantic: "ioc" },
      { label: "Target Users", paths: ["target_users"], group: "Assets & Identities" },
      { label: "Target Groups", paths: ["target_groups"], group: "Assets & Identities" },
      { label: "Tenant / FI", paths: ["tenant_code", "org_fi", "tenant_id", "tenant"], group: "Additional fields", semantic: "tenant" },
      { label: "Event Count", paths: ["count"], group: "Additional fields" },
      { label: "Distinct Ports", paths: ["distinct_ports"], group: "Additional fields" },
      { label: "Policies", paths: ["policies"], group: "Additional fields" },
      { label: "Events", paths: ["events"], group: "Additional fields" },
      { label: "Findings", paths: ["count_findings"], group: "Additional fields" },
      { label: "Risk Events", paths: ["risk_event_count"], group: "Additional fields" },
      { label: "App", paths: ["app_name"], group: "Event" },
      { label: "Event Time", paths: ["_time", "time"], group: "Event", semantic: "timestamp" },
      { label: "Original Time", paths: ["orig_time"], group: "Event", semantic: "timestamp" },
      { label: "Review Time", paths: ["review_time"], group: "Event", semantic: "timestamp" },
      { label: "Created Time", paths: ["create_time"], group: "Event", semantic: "timestamp" },
      { label: "Updated Time", paths: ["update_time"], group: "Event", semantic: "timestamp" },
      { label: "Event Type", paths: ["eventtype"], group: "Event" },
      { label: "Index", paths: ["index"], group: "Event" },
      { label: "Sourcetype", paths: ["sourcetype"], group: "Event" },
    ],
    queryField: {
      title: "Drilldown and Next Steps",
      labelPaths: ["drilldown_name"],
      queryPaths: ["drilldown_search"],
      interpolateTokens: true,
    },
    codeWells: [
      { label: "Commands / Execution", paths: ["commands", "command_line", "CommandLine"] },
      { label: "Hashes", paths: ["hashes", "sha256"] },
    ],
    tlpPaths: ["sensitivity"],
    mitrePaths: ["annotations.mitre_attack.mitre_technique_id", "mitre_technique_id", "mitre_tactic"],
  },

  elastic_security: {
    providerId: "elastic_security",
    overviewTitle: "Elastic Security Alert Details",
    descriptionPaths: ["kibana.alert.rule.description", "kibana.alert.reason", "message"],
    kpiSpecs: [
      { label: "Workflow Status", paths: ["kibana.alert.workflow_status"], kind: "pill" },
      { label: "Risk Score", paths: ["kibana.alert.risk_score"], max: 100, kind: "score" },
      { label: "Severity", paths: ["kibana.alert.severity"], kind: "severity_bars" },
      { label: "Rule Type", paths: ["kibana.alert.rule.type"], kind: "pill" },
    ],
    groupOrder: ["About", "Highlighted ECS Fields", "Rule & Index"],
    fields: [
      { label: "Alert Reason", paths: ["kibana.alert.reason"], group: "About" },
      { label: "Investigation Guide", paths: ["kibana.alert.rule.note"], group: "About" },
      { label: "Rule Name", paths: ["kibana.alert.rule.name"], group: "Rule & Index" },
      { label: "Rule ID", paths: ["kibana.alert.rule.rule_id", "kibana.alert.rule.uuid"], group: "Rule & Index" },
      { label: "Alert UUID", paths: ["kibana.alert.uuid", "_id"], group: "Rule & Index" },
      { label: "Index", paths: ["_index"], group: "Rule & Index" },
      { label: "Tags", paths: ["kibana.alert.rule.tags", "kibana.alert.workflow_tags"], group: "About" },
      { label: "Host Name", paths: ["host.name"], group: "Highlighted ECS Fields", semantic: "ioc" },
      { label: "Host OS", paths: ["host.os.name", "host.os.full"], group: "Highlighted ECS Fields" },
      { label: "User Name", paths: ["user.name"], group: "Highlighted ECS Fields", semantic: "ioc" },
      { label: "Process Name", paths: ["process.name"], group: "Highlighted ECS Fields" },
      { label: "Process Executable", paths: ["process.executable"], group: "Highlighted ECS Fields" },
      { label: "Parent Process", paths: ["process.parent.name"], group: "Highlighted ECS Fields" },
      { label: "Source IP", paths: ["source.ip"], group: "Highlighted ECS Fields", semantic: "ioc" },
      { label: "Destination IP", paths: ["destination.ip"], group: "Highlighted ECS Fields", semantic: "ioc" },
      { label: "Event Action", paths: ["event.action", "event.category"], group: "Highlighted ECS Fields" },
    ],
    queryField: {
      title: "Detection Rule Query",
      labelPaths: ["kibana.alert.rule.name"],
      queryPaths: ["kibana.alert.rule.query"],
    },
    codeWells: [
      { label: "Process Command Line", paths: ["process.command_line"] },
      { label: "File SHA-256", paths: ["file.hash.sha256", "process.hash.sha256"] },
    ],
    mitrePaths: ["kibana.alert.rule.threat"],
  },

  wazuh: {
    providerId: "wazuh",
    overviewTitle: "Wazuh Security Event",
    descriptionPaths: ["rule.description", "full_log"],
    kpiSpecs: [
      { label: "Rule Level", paths: ["rule.level"], max: 15, kind: "score" },
      { label: "Rule ID", paths: ["rule.id"], kind: "pill" },
      { label: "Agent", paths: ["agent.name"], kind: "pill" },
      { label: "Decoder", paths: ["decoder.name"], kind: "pill" },
    ],
    groupOrder: ["Rule Metadata", "Agent & Manager", "Network & Event"],
    fields: [
      { label: "Rule ID", paths: ["rule.id"], group: "Rule Metadata", semantic: "badge" },
      { label: "Rule Level", paths: ["rule.level"], group: "Rule Metadata", semantic: "badge" },
      { label: "Rule Groups", paths: ["rule.groups"], group: "Rule Metadata" },
      { label: "Fired Times", paths: ["rule.firedtimes"], group: "Rule Metadata" },
      { label: "Agent Name", paths: ["agent.name"], group: "Agent & Manager", semantic: "ioc" },
      { label: "Agent ID", paths: ["agent.id"], group: "Agent & Manager" },
      { label: "Agent IP", paths: ["agent.ip"], group: "Agent & Manager", semantic: "ioc" },
      { label: "Manager", paths: ["manager.name"], group: "Agent & Manager" },
      { label: "Decoder", paths: ["decoder.name"], group: "Agent & Manager" },
      { label: "Location", paths: ["location"], group: "Network & Event" },
      { label: "Source IP", paths: ["data.srcip"], group: "Network & Event", semantic: "ioc" },
      { label: "Destination IP", paths: ["data.dstip"], group: "Network & Event", semantic: "ioc" },
      { label: "Source User", paths: ["data.srcuser"], group: "Network & Event", semantic: "ioc" },
      { label: "Syscheck Path", paths: ["syscheck.path"], group: "Network & Event" },
    ],
    codeWells: [{ label: "Full Log", paths: ["full_log"] }],
    compliancePaths: ["rule.pci_dss", "rule.hipaa", "rule.gdpr", "rule.nist_800_53", "rule.tsc", "rule.gpg13"],
    mitrePaths: ["rule.mitre.id", "rule.mitre.technique", "rule.mitre.tactic"],
  },

  opensearch_siem: {
    providerId: "opensearch_siem",
    overviewTitle: "OpenSearch Finding Details",
    descriptionPaths: ["trigger_name", "detector_name"],
    kpiSpecs: [
      { label: "Severity", paths: ["severity"], kind: "severity_bars" },
      { label: "State", paths: ["state"], kind: "pill" },
      { label: "Detector", paths: ["detector_name", "detector_id"], kind: "pill" },
    ],
    fields: [
      { label: "Finding IDs", paths: ["finding_ids"], group: "Finding Metadata" },
      { label: "Detector ID", paths: ["detector_id"], group: "Finding Metadata" },
      { label: "Detector Name", paths: ["detector_name"], group: "Finding Metadata" },
      { label: "Trigger ID", paths: ["trigger_id"], group: "Finding Metadata" },
      { label: "Trigger Name", paths: ["trigger_name"], group: "Finding Metadata" },
      { label: "Start Time", paths: ["start_time"], group: "Timeline", semantic: "timestamp" },
      { label: "Last Notification", paths: ["last_notification_time"], group: "Timeline", semantic: "timestamp" },
      { label: "Acknowledged Time", paths: ["acknowledged_time"], group: "Timeline", semantic: "timestamp" },
    ],
  },

  ms_sentinel: {
    providerId: "ms_sentinel",
    overviewTitle: "Microsoft Sentinel Incident",
    descriptionPaths: ["properties.description", "description"],
    kpiSpecs: [
      { label: "Severity", paths: ["properties.severity"], kind: "severity_bars" },
      { label: "Status", paths: ["properties.status"], kind: "pill" },
      { label: "Alerts", paths: ["properties.additionalData.alertsCount"], kind: "pill" },
      { label: "Bookmarks", paths: ["properties.additionalData.bookmarksCount"], kind: "pill" },
    ],
    fields: [
      { label: "Incident #", paths: ["properties.incidentNumber"], group: "Incident Details", semantic: "ticket_ref" },
      { label: "Classification", paths: ["properties.classification"], group: "Incident Details", semantic: "badge" },
      { label: "Classification Reason", paths: ["properties.classificationReason"], group: "Incident Details" },
      { label: "Classification Comment", paths: ["properties.classificationComment"], group: "Incident Details" },
      { label: "Owner", paths: ["properties.owner.assignedTo", "properties.owner.email", "properties.owner.userPrincipalName"], group: "Incident Details" },
      { label: "Alert Products", paths: ["properties.additionalData.alertProductNames"], group: "Evidence" },
      { label: "Labels", paths: ["properties.labels"], group: "Incident Details" },
      { label: "Created Time", paths: ["properties.createdTimeUtc"], group: "Timeline", semantic: "timestamp" },
      { label: "Last Activity", paths: ["properties.lastActivityTimeUtc"], group: "Timeline", semantic: "timestamp" },
    ],
    mitrePaths: ["properties.additionalData.tactics", "properties.additionalData.techniques"],
  },

  sentinel_one: {
    providerId: "sentinel_one",
    overviewTitle: "SentinelOne Singularity Threat",
    descriptionPaths: ["threatInfo.threatName", "threatInfo.classification"],
    kpiSpecs: [
      { label: "Confidence", paths: ["threatInfo.confidenceLevel"], kind: "pill" },
      { label: "Mitigation", paths: ["threatInfo.mitigationStatus"], kind: "pill" },
      { label: "Detection Type", paths: ["threatInfo.detectionType"], kind: "pill" },
      { label: "Network Status", paths: ["agentRealtimeInfo.agentNetworkStatus"], kind: "pill" },
    ],
    fields: [
      { label: "Classification", paths: ["threatInfo.classification"], group: "Threat Details", semantic: "badge" },
      { label: "Classification Source", paths: ["threatInfo.classificationSource"], group: "Threat Details" },
      { label: "Engines", paths: ["threatInfo.engines"], group: "Threat Details" },
      { label: "Storyline ID", paths: ["threatInfo.storyline"], group: "Threat Details", semantic: "ioc" },
      { label: "Analyst Verdict", paths: ["threatInfo.analystVerdict"], group: "Threat Details", semantic: "badge" },
      { label: "Publisher", paths: ["threatInfo.publisherName"], group: "File & Process" },
      { label: "Originating Process", paths: ["threatInfo.originatorProcess"], group: "File & Process" },
      { label: "Account / Site", paths: ["agentDetectionInfo.accountName", "agentDetectionInfo.siteName"], group: "Endpoint" },
      { label: "Endpoint OS", paths: ["agentRealtimeInfo.agentOsName"], group: "Endpoint" },
      { label: "Agent Version", paths: ["agentRealtimeInfo.agentVersion"], group: "Endpoint" },
      { label: "Logged-in User", paths: ["agentDetectionInfo.agentLastLoggedInUserName"], group: "Endpoint", semantic: "ioc" },
    ],
    codeWells: [
      { label: "Command Line", paths: ["threatInfo.maliciousProcessArguments"] },
      { label: "File Path", paths: ["threatInfo.filePath"] },
      { label: "SHA-256", paths: ["threatInfo.sha256"] },
    ],
    mitrePaths: ["threatInfo.indicators"],
  },

  crowdstrike: {
    providerId: "crowdstrike",
    overviewTitle: "CrowdStrike Falcon Detection",
    descriptionPaths: ["description", "behaviors.0.description"],
    kpiSpecs: [
      { label: "Severity", paths: ["severity_name", "severity"], kind: "severity_bars" },
      { label: "Confidence", paths: ["confidence"], max: 100, kind: "score" },
      { label: "Status", paths: ["status"], kind: "pill" },
      { label: "Containment", paths: ["device.containment_status"], kind: "pill" },
    ],
    fields: [
      { label: "Tactic", paths: ["tactic", "behaviors.0.tactic"], group: "MITRE & Behavior", semantic: "badge" },
      { label: "Technique", paths: ["technique", "behaviors.0.technique"], group: "MITRE & Behavior", semantic: "badge" },
      { label: "Objective", paths: ["objective", "behaviors.0.objective"], group: "MITRE & Behavior" },
      { label: "Pattern Disposition", paths: ["pattern_disposition_description"], group: "MITRE & Behavior", semantic: "badge" },
      { label: "Hostname", paths: ["device.hostname"], group: "Host Details", semantic: "ioc" },
      { label: "Device ID (AID)", paths: ["device.device_id"], group: "Host Details" },
      { label: "OS / Platform", paths: ["device.os_version", "device.platform_name"], group: "Host Details" },
      { label: "Local IP", paths: ["device.local_ip"], group: "Host Details", semantic: "ioc" },
      { label: "External IP", paths: ["device.external_ip"], group: "Host Details", semantic: "ioc" },
      { label: "Site / OU", paths: ["device.site_name", "device.ou"], group: "Host Details" },
      { label: "Parent Process", paths: ["parent_details.filename"], group: "Execution" },
      { label: "User", paths: ["user_name", "behaviors.0.user_name"], group: "Execution", semantic: "ioc" },
    ],
    codeWells: [
      { label: "Command Line", paths: ["cmdline", "behaviors.0.cmdline"] },
      { label: "File Path", paths: ["filepath", "behaviors.0.filepath"] },
      { label: "SHA-256", paths: ["sha256", "behaviors.0.sha256"] },
    ],
    mitrePaths: ["tactic_id", "technique_id", "mitre_attack"],
  },

  ms_defender_xdr: {
    providerId: "ms_defender_xdr",
    overviewTitle: "Microsoft Defender XDR Incident",
    descriptionPaths: ["description", "alerts.0.description"],
    kpiSpecs: [
      { label: "Severity", paths: ["severity"], kind: "severity_bars" },
      { label: "Status", paths: ["status"], kind: "pill" },
      { label: "Classification", paths: ["classification"], kind: "pill" },
      { label: "Determination", paths: ["determination"], kind: "pill" },
    ],
    fields: [
      { label: "Category", paths: ["alerts.0.category"], group: "Alert Details", semantic: "badge" },
      { label: "Detection Source", paths: ["alerts.0.detectionSource"], group: "Alert Details" },
      { label: "Service Source", paths: ["alerts.0.serviceSource"], group: "Alert Details" },
      { label: "Recommended Actions", paths: ["recommendedActions", "alerts.0.recommendedActions"], group: "Alert Details" },
      { label: "Custom Tags", paths: ["customTags"], group: "Alert Details" },
      { label: "System Tags", paths: ["systemTags"], group: "Alert Details" },
      { label: "Assigned To", paths: ["assignedTo"], group: "Alert State" },
      { label: "Resolving Comment", paths: ["resolvingComment"], group: "Alert State" },
    ],
    mitrePaths: ["alerts.0.mitreTechniques"],
  },

  cortex_xdr: {
    providerId: "cortex_xdr",
    overviewTitle: "Cortex XDR Incident",
    descriptionPaths: ["description", "resolve_comment"],
    kpiSpecs: [
      { label: "Incident Score", paths: ["score"], max: 100, kind: "score" },
      { label: "Severity", paths: ["severity"], kind: "severity_bars" },
      { label: "Alerts", paths: ["alert_count"], kind: "pill" },
      { label: "Hosts", paths: ["host_count"], kind: "pill" },
    ],
    fields: [
      { label: "Incident ID", paths: ["incident_id"], group: "Case Details" },
      { label: "Matching Status", paths: ["status"], group: "Case Details", semantic: "badge" },
      { label: "Categories", paths: ["alert_categories"], group: "Case Details" },
      { label: "Sources", paths: ["incident_sources"], group: "Case Details" },
      { label: "Hosts", paths: ["hosts"], group: "Assets" },
      { label: "Users", paths: ["users"], group: "Assets" },
      { label: "Resolve Comment", paths: ["resolve_comment"], group: "Resolution" },
    ],
    mitrePaths: ["mitre_techniques_ids_and_names", "mitre_tactics_ids_and_names"],
  },

  wiz: {
    providerId: "wiz",
    overviewTitle: "Wiz Issue Detail",
    descriptionPaths: ["description", "sourceRule.description"],
    kpiSpecs: [
      { label: "Severity", paths: ["severity"], kind: "severity_bars" },
      { label: "Status", paths: ["status"], kind: "pill" },
      { label: "Issue Type", paths: ["type"], kind: "pill" },
      { label: "Cloud", paths: ["entitySnapshot.cloudPlatform"], kind: "pill" },
    ],
    fields: [
      { label: "Source Rule", paths: ["sourceRule.name"], group: "Issue Overview" },
      { label: "Resource Name", paths: ["entitySnapshot.name"], group: "Affected Resource", semantic: "ioc" },
      { label: "Resource Type", paths: ["entitySnapshot.type"], group: "Affected Resource" },
      { label: "Native Type", paths: ["entitySnapshot.nativeType"], group: "Affected Resource" },
      { label: "Cloud Platform", paths: ["entitySnapshot.cloudPlatform"], group: "Affected Resource", semantic: "badge" },
      { label: "Region", paths: ["entitySnapshot.region"], group: "Affected Resource" },
      { label: "Subscription", paths: ["entitySnapshot.subscriptionName", "entitySnapshot.subscriptionExternalId"], group: "Affected Resource" },
      { label: "Resolution Reason", paths: ["resolutionReason"], group: "Remediation" },
      { label: "Remediation", paths: ["sourceRule.resolutionRecommendation"], group: "Remediation" },
      { label: "Projects", paths: ["projects.0.name"], group: "Issue Overview", semantic: "tenant" },
    ],
  },

  tenable_vm: {
    providerId: "tenable_vm",
    overviewTitle: "Tenable Vulnerability Details",
    descriptionPaths: ["description", "synopsis"],
    kpiSpecs: [
      { label: "VPR Score", paths: ["vpr_score", "vpr.score"], max: 10, kind: "score" },
      { label: "CVSSv3", paths: ["cvss3_base_score"], max: 10, kind: "score" },
      { label: "CVSSv2", paths: ["cvss_base_score"], max: 10, kind: "score" },
      { label: "Affected Assets", paths: ["count"], kind: "pill" },
    ],
    fields: [
      { label: "Plugin ID", paths: ["plugin_id"], group: "Plugin Details" },
      { label: "Plugin Family", paths: ["plugin_family"], group: "Plugin Details" },
      { label: "Synopsis", paths: ["synopsis"], group: "Vulnerability Info" },
      { label: "Solution", paths: ["solution"], group: "Fixes" },
      { label: "CVEs", paths: ["cve"], group: "Risk Info" },
      { label: "CVSSv3 Vector", paths: ["cvss3_vector"], group: "Risk Info" },
      { label: "Exploited by Malware", paths: ["exploited_by_malware"], group: "Risk Info", semantic: "badge" },
      { label: "First Found", paths: ["first_found"], group: "Timeline", semantic: "timestamp" },
      { label: "Last Found", paths: ["last_found"], group: "Timeline", semantic: "timestamp" },
    ],
    codeWells: [{ label: "Plugin Output", paths: ["output"] }],
  },
};

const GENERIC_LAYOUT: ProviderNativeBlueprint = {
  providerId: "generic",
  overviewTitle: "Finding Overview",
  descriptionPaths: ["description", "summary", "message", "rule_description", "detail"],
  fields: [],
};

const ALL_LAYOUTS: Record<string, ProviderNativeBlueprint> = {
  ...CORE_PROVIDER_LAYOUTS,
  ...PROVIDER_LAYOUTS_EXT,
};

const FORBIDDEN_PATH_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);

function collectTenantPriorityPaths(options?: ResolveBlueprintOptions): string[] {
  if (!options) return [];
  const rawList: string[] = [];
  if (typeof options.configuredTenantField === "string") {
    rawList.push(options.configuredTenantField);
  }
  if (Array.isArray(options.tenantAliases)) {
    for (const alias of options.tenantAliases) {
      if (typeof alias === "string") rawList.push(alias);
    }
  } else if (typeof options.tenantAliases === "string") {
    for (const part of options.tenantAliases.split(",")) {
      rawList.push(part);
    }
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of rawList) {
    const clean = item.trim();
    if (!clean || clean.split(".").some((s) => FORBIDDEN_PATH_SEGMENTS.has(s))) continue;
    const low = clean.toLowerCase();
    if (seen.has(low)) continue;
    seen.add(low);
    out.push(clean);
  }
  return out;
}

export function resolveProviderBlueprint(
  providerId: string,
  options?: ResolveBlueprintOptions,
): ProviderNativeBlueprint {
  const key = providerId.trim().toLowerCase();
  const base = ALL_LAYOUTS[key] ?? GENERIC_LAYOUT;
  const priorityPaths = collectTenantPriorityPaths(options);
  if (priorityPaths.length === 0) return base;

  return {
    ...base,
    fields: base.fields.map((field) => {
      if (field.semantic !== "tenant") return field;
      const seen = new Set(priorityPaths.map((p) => p.toLowerCase()));
      const merged = [
        ...priorityPaths,
        ...field.paths.filter((p) => !seen.has(p.toLowerCase())),
      ];
      return { ...field, paths: merged };
    }),
  };
}
