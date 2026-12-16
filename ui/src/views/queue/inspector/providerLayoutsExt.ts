import type { ProviderNativeBlueprint } from "./providerLayouts";

export const PROVIDER_LAYOUTS_EXT: Record<string, ProviderNativeBlueprint> = {
  checkpoint_harmony_email: {
    providerId: "checkpoint_harmony_email",
    overviewTitle: "Harmony Email Security Event",
    descriptionPaths: ["description", "entity_payload.description_text", "data"],
    kpiSpecs: [
      { label: "Severity", paths: ["severity", "entity_payload.severity"], kind: "severity_bars" },
      { label: "State", paths: ["state", "entity_payload.current_state"], kind: "pill" },
      { label: "SaaS", paths: ["saas", "entity_payload.saas"], kind: "pill" },
      { label: "Confidence", paths: ["confidenceIndicator", "entity_payload.confidence_indicator"], kind: "pill" },
    ],
    fields: [
      { label: "Threat Type", paths: ["type", "entity_payload.category"], group: "Security Stack", semantic: "badge" },
      { label: "Detection Reasons", paths: ["ap_detection_reasons"], group: "Security Stack" },
      { label: "Sender IP", paths: ["senderIp", "entityPayload.senderIp"], group: "Email Profile", semantic: "ioc" },
      { label: "Direction", paths: ["direction", "entityPayload.direction"], group: "Email Profile" },
      { label: "Policy Rule", paths: ["entity_payload.policy_rule_id"], group: "Security Stack" },
    ],
  },

  knowbe4_phisher: {
    providerId: "knowbe4_phisher",
    overviewTitle: "KnowBe4 PhishER Message Details",
    descriptionPaths: ["category", "subject"],
    kpiSpecs: [
      { label: "PhishML Threat", paths: ["phishmlReport.confidenceThreat"], max: 100, kind: "score" },
      { label: "PhishML Spam", paths: ["phishmlReport.confidenceSpam"], max: 100, kind: "score" },
      { label: "PhishML Clean", paths: ["phishmlReport.confidenceClean"], max: 100, kind: "score" },
      { label: "Action Status", paths: ["actionStatus"], kind: "pill" },
    ],
    fields: [
      { label: "Reported By", paths: ["reportedBy"], group: "Message Metadata", semantic: "ioc" },
      { label: "Pipeline Status", paths: ["pipelineStatus"], group: "Message Metadata", semantic: "badge" },
      { label: "Tags", paths: ["tags"], group: "Message Metadata" },
      { label: "Matched Rules", paths: ["rules"], group: "Matched Rules" },
    ],
  },

  proofpoint_tap: {
    providerId: "proofpoint_tap",
    overviewTitle: "Proofpoint TAP Threat Details",
    descriptionPaths: ["threatsInfoMap.0.classification", "subject"],
    kpiSpecs: [
      { label: "Phish Score", paths: ["phishScore"], max: 100, kind: "score" },
      { label: "Impostor Score", paths: ["impostorScore"], max: 100, kind: "score" },
      { label: "Malware Score", paths: ["malwareScore"], max: 100, kind: "score" },
      { label: "Spam Score", paths: ["spamScore"], max: 100, kind: "score" },
    ],
    fields: [
      { label: "Sender IP", paths: ["senderIP", "clickIP"], group: "Delivery", semantic: "ioc" },
      { label: "Quarantine Folder", paths: ["quarantineFolder"], group: "Delivery" },
      { label: "Quarantine Rule", paths: ["quarantineRule"], group: "Delivery" },
      { label: "Policy Routes", paths: ["policyRoutes"], group: "Delivery" },
      { label: "Modules Run", paths: ["modulesRun"], group: "Delivery" },
      { label: "Completely Rewritten", paths: ["completelyRewritten"], group: "Delivery", semantic: "badge" },
      { label: "Campaign ID", paths: ["threatsInfoMap.0.campaignId", "campaignId"], group: "Attribution" },
    ],
  },

  recorded_future: {
    providerId: "recorded_future",
    overviewTitle: "Recorded Future Intelligence Alert",
    descriptionPaths: ["ai_insights.text", "panel_evidence_summary.explanation", "rule.name"],
    kpiSpecs: [
      { label: "Risk Score", paths: ["risk_score", "panel_status.risk_score"], max: 99, kind: "score" },
      { label: "Priority", paths: ["review.priority", "panel_status.priority", "priority"], kind: "severity_bars" },
      { label: "Status", paths: ["review.statusInPortal", "panel_status.status", "status"], kind: "pill" },
    ],
    fields: [
      { label: "Alert Rule", paths: ["rule.name", "panel_status.alert_rule.label"], group: "Rule & Status" },
      { label: "Alert Type", paths: ["type", "category", "panel_status.category"], group: "Rule & Status", semantic: "badge" },
      { label: "Entity Criticality", paths: ["panel_status.entity_criticality"], group: "Rule & Status", semantic: "badge" },
      { label: "Targets", paths: ["panel_status.targets", "targets"], group: "Targets & Context" },
      { label: "AI Insights", paths: ["ai_insights.text"], group: "Intelligence" },
      { label: "Triggered Hit", paths: ["hits.0.document.title"], group: "Intelligence" },
    ],
  },

  misp: {
    providerId: "misp",
    overviewTitle: "MISP Threat Event",
    descriptionPaths: ["info"],
    kpiSpecs: [
      { label: "Threat Level", paths: ["threat_level_id"], kind: "pill" },
      { label: "Analysis", paths: ["analysis"], kind: "pill" },
      { label: "Attributes", paths: ["attribute_count"], kind: "pill" },
      { label: "Published", paths: ["published"], kind: "pill" },
    ],
    fields: [
      { label: "UUID", paths: ["uuid"], group: "Event Metadata" },
      { label: "Event Date", paths: ["date"], group: "Event Metadata" },
      { label: "Creator Org", paths: ["Orgc.name", "Org.name"], group: "Event Metadata", semantic: "tenant" },
      { label: "Distribution", paths: ["distribution"], group: "Event Metadata" },
      { label: "Galaxies", paths: ["Galaxy"], group: "Context" },
    ],
  },

  opencti: {
    providerId: "opencti",
    overviewTitle: "OpenCTI Incident Overview",
    descriptionPaths: ["description"],
    kpiSpecs: [
      { label: "Confidence", paths: ["confidence"], max: 100, kind: "score" },
      { label: "Severity", paths: ["severity"], kind: "severity_bars" },
      { label: "Incident Type", paths: ["incident_type"], kind: "pill" },
    ],
    fields: [
      { label: "Standard STIX ID", paths: ["standard_id"], group: "Basic Information" },
      { label: "Source", paths: ["source"], group: "Details" },
      { label: "Objective", paths: ["objective"], group: "Details" },
      { label: "Author", paths: ["createdBy.name"], group: "Basic Information" },
      { label: "Processing Status", paths: ["status.template.name"], group: "Basic Information", semantic: "badge" },
      { label: "First Seen", paths: ["first_seen"], group: "Timeline", semantic: "timestamp" },
      { label: "Last Seen", paths: ["last_seen"], group: "Timeline", semantic: "timestamp" },
    ],
    tlpPaths: ["objectMarking"],
  },

  cloudflare: {
    providerId: "cloudflare",
    overviewTitle: "Cloudflare Security Event",
    descriptionPaths: ["description", "ruleId"],
    kpiSpecs: [
      { label: "Action Taken", paths: ["action"], kind: "pill" },
      { label: "WAF Service", paths: ["source"], kind: "pill" },
      { label: "Edge Status", paths: ["edgeResponseStatus"], kind: "pill" },
      { label: "Country", paths: ["clientCountryName"], kind: "pill" },
    ],
    fields: [
      { label: "Ray ID", paths: ["rayName"], group: "Request Details" },
      { label: "Ruleset ID", paths: ["rulesetId"], group: "Matched Service" },
      { label: "Rule ID", paths: ["ruleId"], group: "Matched Service" },
      { label: "Client IP", paths: ["clientIP"], group: "Request Details", semantic: "ioc" },
      { label: "ASN", paths: ["clientAsn", "clientASNDescription"], group: "Request Details" },
      { label: "HTTP Method", paths: ["clientRequestHTTPMethodName"], group: "Request Details", semantic: "badge" },
      { label: "Host", paths: ["clientRequestHTTPHost"], group: "Request Details", semantic: "ioc" },
      { label: "Path", paths: ["clientRequestPath"], group: "Request Details" },
      { label: "Query String", paths: ["clientRequestQuery"], group: "Request Details" },
      { label: "Edge Colo", paths: ["edgeColoName"], group: "Request Details" },
      { label: "User-Agent", paths: ["userAgent"], group: "Request Details" },
    ],
  },

  servicenow: {
    providerId: "servicenow",
    overviewTitle: "ServiceNow Record Details",
    descriptionPaths: ["description", "short_description"],
    kpiSpecs: [
      { label: "Priority", paths: ["priority"], kind: "severity_bars" },
      { label: "State", paths: ["state"], kind: "pill" },
      { label: "Risk Score", paths: ["risk_score"], max: 100, kind: "score" },
      { label: "Impact", paths: ["impact"], kind: "pill" },
    ],
    fields: [
      { label: "Number", paths: ["number"], group: "Record Banner", semantic: "ticket_ref" },
      { label: "Category", paths: ["category", "subcategory"], group: "Record Banner" },
      { label: "Assignment Group", paths: ["assignment_group"], group: "Assignment" },
      { label: "Assigned To", paths: ["assigned_to"], group: "Assignment" },
      { label: "Caller / Affected User", paths: ["caller_id", "affected_user"], group: "Assignment", semantic: "ioc" },
      { label: "CMDB CI", paths: ["cmdb_ci"], group: "Business Impact", semantic: "ioc" },
      { label: "Business Service", paths: ["business_service"], group: "Business Impact" },
      { label: "Close Code", paths: ["close_code", "resolution_code"], group: "Resolution" },
      { label: "Close Notes", paths: ["close_notes"], group: "Resolution" },
      { label: "SLA Due", paths: ["sla_due"], group: "Timeline", semantic: "timestamp" },
    ],
    mitrePaths: ["mitre_technique", "mitre_tactic"],
  },

  jira_cloud: {
    providerId: "jira_cloud",
    overviewTitle: "Jira Cloud Work Item",
    descriptionPaths: ["fields.description", "description"],
    kpiSpecs: [
      { label: "Status", paths: ["fields.status.name"], kind: "pill" },
      { label: "Priority", paths: ["fields.priority.name"], kind: "severity_bars" },
      { label: "Issue Type", paths: ["fields.issuetype.name"], kind: "pill" },
    ],
    fields: [
      { label: "Issue Key", paths: ["key"], group: "Details", semantic: "ticket_ref" },
      { label: "Project", paths: ["fields.project.name", "fields.project.key"], group: "Details", semantic: "tenant" },
      { label: "Assignee", paths: ["fields.assignee.displayName"], group: "Details" },
      { label: "Reporter", paths: ["fields.reporter.displayName"], group: "Details" },
      { label: "Labels", paths: ["fields.labels"], group: "Details" },
      { label: "Resolution", paths: ["fields.resolution.name"], group: "Details" },
      { label: "Due Date", paths: ["fields.duedate"], group: "Timeline", semantic: "timestamp" },
    ],
  },

  dfir_iris: {
    providerId: "dfir_iris",
    overviewTitle: "DFIR-IRIS Alert Card",
    descriptionPaths: ["alert_description", "description"],
    kpiSpecs: [
      { label: "Severity", paths: ["severity.severity_name"], kind: "severity_bars" },
      { label: "Status", paths: ["status.status_name"], kind: "pill" },
      { label: "Classification", paths: ["classification.name_expanded"], kind: "pill" },
    ],
    fields: [
      { label: "Alert Source", paths: ["alert_source"], group: "General Info" },
      { label: "Source Reference", paths: ["alert_source_ref"], group: "General Info" },
      { label: "Customer", paths: ["customer.customer_name"], group: "General Info", semantic: "tenant" },
      { label: "Owner", paths: ["owner.user_name"], group: "General Info" },
      { label: "Tags", paths: ["alert_tags"], group: "General Info" },
      { label: "Resolution Status", paths: ["resolution_status.resolution_status_name"], group: "General Info", semantic: "badge" },
    ],
  },

  okta: {
    providerId: "okta",
    overviewTitle: "Okta System Log Event",
    descriptionPaths: ["displayMessage", "outcome.reason"],
    kpiSpecs: [
      { label: "Outcome", paths: ["outcome.result"], kind: "pill" },
      { label: "Severity", paths: ["severity"], kind: "severity_bars" },
      { label: "Proxy", paths: ["securityContext.isProxy"], kind: "pill" },
    ],
    fields: [
      { label: "Event Type", paths: ["eventType"], group: "Event", semantic: "badge" },
      { label: "Outcome Reason", paths: ["outcome.reason"], group: "Event" },
      { label: "Actor", paths: ["actor.displayName", "actor.alternateId"], group: "Actor", semantic: "ioc" },
      { label: "Client IP", paths: ["client.ipAddress"], group: "Client & Geo", semantic: "ioc" },
      { label: "Location", paths: ["client.geographicalContext.city", "client.geographicalContext.country"], group: "Client & Geo" },
      { label: "AS Org / ISP", paths: ["securityContext.asOrg", "securityContext.isp"], group: "Client & Geo" },
      { label: "Browser / OS", paths: ["client.userAgent.browser", "client.userAgent.os"], group: "Client & Geo" },
      { label: "Auth Provider", paths: ["authenticationContext.authenticationProvider"], group: "Auth" },
      { label: "Credential Type", paths: ["authenticationContext.credentialType"], group: "Auth" },
      { label: "Target", paths: ["target.0.displayName", "target.0.alternateId"], group: "Target" },
    ],
  },

  github_security: {
    providerId: "github_security",
    overviewTitle: "GitHub Security Alert",
    descriptionPaths: [
      "security_advisory.description",
      "rule.full_description",
      "rule.description",
      "most_recent_instance.message.text",
    ],
    kpiSpecs: [
      { label: "State", paths: ["state"], kind: "pill" },
      { label: "CVSS", paths: ["security_advisory.cvss.score"], max: 10, kind: "score" },
      { label: "Validity", paths: ["validity"], kind: "pill" },
    ],
    fields: [
      { label: "Rule ID", paths: ["rule.id"], group: "Code Scanning", semantic: "badge" },
      { label: "Tool", paths: ["tool.name"], group: "Code Scanning" },
      { label: "Location", paths: ["most_recent_instance.location.path"], group: "Code Scanning" },
      { label: "Package", paths: ["dependency.package.name"], group: "Dependabot" },
      { label: "Manifest", paths: ["dependency.manifest_path"], group: "Dependabot" },
      { label: "Patched Version", paths: ["security_vulnerability.first_patched_version.identifier"], group: "Dependabot", semantic: "badge" },
      { label: "CVE / GHSA", paths: ["security_advisory.cve_id", "security_advisory.ghsa_id"], group: "Dependabot", semantic: "ioc" },
      { label: "Secret Type", paths: ["secret_type_display_name", "secret_type"], group: "Secret Scanning", semantic: "badge" },
      { label: "Publicly Leaked", paths: ["publicly_leaked"], group: "Secret Scanning", semantic: "badge" },
      { label: "Push Protection Bypassed", paths: ["push_protection_bypassed"], group: "Secret Scanning" },
    ],
  },

  grafana: {
    providerId: "grafana",
    overviewTitle: "Grafana Alert Instance",
    descriptionPaths: ["annotations.description", "annotations.summary", "annotations.message"],
    kpiSpecs: [
      { label: "State", paths: ["status.state"], kind: "pill" },
      { label: "Severity", paths: ["labels.severity"], kind: "severity_bars" },
      { label: "Rule UID", paths: ["rule_uid", "labels.__alert_rule_uid__"], kind: "pill" },
    ],
    fields: [
      { label: "Summary", paths: ["annotations.summary"], group: "Annotations" },
      { label: "Folder", paths: ["labels.grafana_folder"], group: "Location", semantic: "tenant" },
      { label: "Instance", paths: ["grafana_instance_id"], group: "Location" },
      { label: "Service", paths: ["labels.service"], group: "Labels" },
      { label: "Silenced By", paths: ["status.silencedBy"], group: "State" },
    ],
  },

  xmatters: {
    providerId: "xmatters",
    overviewTitle: "xMatters Incident Console",
    descriptionPaths: ["description", "summary"],
    kpiSpecs: [
      { label: "Status", paths: ["status.name", "status"], kind: "pill" },
      { label: "Severity", paths: ["severity.name", "severity"], kind: "severity_bars" },
    ],
    fields: [
      { label: "Incident Identifier", paths: ["incidentIdentifier"], group: "Header", semantic: "ticket_ref" },
      { label: "Commander", paths: ["commander"], group: "Resolvers" },
      { label: "Initiated At", paths: ["initiatedAt"], group: "Timeline", semantic: "timestamp" },
      { label: "Mitigated At", paths: ["mitigatedAt"], group: "Timeline", semantic: "timestamp" },
      { label: "Resolved At", paths: ["resolvedAt"], group: "Timeline", semantic: "timestamp" },
    ],
  },

  slack: {
    providerId: "slack",
    overviewTitle: "Slack Alert Message",
    descriptionPaths: ["text"],
    fields: [
      { label: "Channel", paths: ["channel"], group: "Message" },
      { label: "Bot / App", paths: ["bot_profile.name", "username"], group: "Message" },
      { label: "Thread TS", paths: ["thread_ts", "ts"], group: "Message" },
      { label: "Reply Count", paths: ["reply_count"], group: "Message" },
    ],
  },
};
