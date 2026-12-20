import type {
  ProviderActionSpec,
  ProviderDescriptor,
  ProviderDispositionOption,
  ProviderOption,
} from "../types/queue";

export const CLOSED_STATUS_VALUES = new Set([
  "closed",
  "resolved",
  "dismissed",
  "no-action",
  "cancelled",
  "terminated",
  "rejected",
  "completed",
  "done",
  "fixed",
  "cleared",
  "redirected",
  "resolved_true_positive",
  "resolved_threat_handled",
  "resolved_false_positive",
  "resolved_known_issue",
  "resolved_duplicate",
  "resolved_other",
  "4",
  "5",
]);

export const opt = (
  value: string,
  label: string,
  extra: Partial<Pick<ProviderOption, "is_closed" | "is_custom" | "is_default" | "description" | "rank">> = {},
): ProviderOption => ({
  value,
  label,
  is_closed: extra.is_closed ?? CLOSED_STATUS_VALUES.has(value.trim().toLowerCase()),
  ...extra,
});

export const disp = (
  value: string,
  label: string,
  tone: ProviderDispositionOption["tone"],
  extra: Partial<Pick<ProviderDispositionOption, "is_default" | "description">> = {},
): ProviderDispositionOption => ({ value, label, tone, ...extra });

export const act = (
  id: string,
  label: string,
  default_status: string,
  default_disposition: string,
  extra: Partial<ProviderActionSpec> = {},
): ProviderActionSpec => ({
  id,
  label,
  kind: extra.kind ?? "closeout",
  risk_level: extra.risk_level ?? "safe",
  default_status,
  default_disposition,
  requires_note: extra.requires_note ?? true,
  requires_confirmation:
    extra.requires_confirmation ??
    Boolean(extra.confirmation_hint || extra.risk_level === "destructive"),
  confirmation_hint: extra.confirmation_hint ?? "",
});

export const STD_STATUSES: ProviderOption[] = [
  opt("new", "New"),
  opt("in_progress", "In Progress"),
  opt("closed", "Closed", { is_closed: true }),
];

export const STD_DISPOSITIONS: ProviderDispositionOption[] = [
  disp("true_positive", "True Positive", "danger"),
  disp("benign_positive", "Benign Positive", "warn"),
  disp("false_positive", "False Positive", "ok"),
  disp("undetermined", "Undetermined", "neutral"),
];

const opts = (pairs: ReadonlyArray<[string, string]>): ProviderOption[] =>
  pairs.map(([v, l]) => opt(v, l));

const actSpec = (
  id: string,
  label: string,
  kind: ProviderActionSpec["kind"],
  risk_level: ProviderActionSpec["risk_level"],
  default_status: string,
  default_disposition: string,
  confirmation_hint = "",
): ProviderActionSpec =>
  act(id, label, default_status, default_disposition, {
    kind,
    risk_level,
    requires_note: kind !== "triage",
    requires_confirmation: Boolean(confirmation_hint) || risk_level === "destructive",
    confirmation_hint,
  });

const builtin = (
  id: string,
  display_name: string,
  short_badge: string,
  category: ProviderDescriptor["category"],
  ui_card_type: ProviderDescriptor["ui_card_type"],
  accent_color: string,
  statuses: ProviderOption[],
  dispositions: ProviderDispositionOption[],
  actions: ProviderActionSpec[],
  extra: Partial<Pick<ProviderDescriptor, "configured" | "supports_polling" | "supports_writeback">> = {},
): ProviderDescriptor => ({
  id,
  display_name,
  short_badge,
  category,
  ui_card_type,
  accent_color,
  builtin: true,
  configured: extra.configured ?? false,
  supports_polling: extra.supports_polling ?? true,
  supports_writeback: extra.supports_writeback ?? true,
  statuses,
  dispositions,
  actions,
});

export const DEFAULT_BUILT_IN_PROVIDERS: ProviderDescriptor[] = [
  // Core 5 platforms
  builtin(
    "splunk_es", "Splunk ES", "SPLUNK", "siem", "siem_notable", "emerald",
    opts([["new", "New"], ["in_progress", "In Progress"], ["pending", "Pending"], ["resolved", "Resolved"], ["closed", "Closed"]]),
    STD_DISPOSITIONS,
    [
      act("close_true_positive", "Close as True Positive", "closed", "true_positive"),
      act("close_false_positive", "Close as False Positive", "closed", "false_positive"),
      act("close_benign_positive", "Close as Benign Positive", "closed", "benign_positive"),
      act("mark_in_progress", "Mark In Progress", "in_progress", "undetermined", { kind: "triage", requires_note: false }),
    ],
  ),
  builtin(
    "sentinel_one", "SentinelOne", "S1", "edr", "endpoint_process", "purple",
    opts([["unresolved", "Unresolved"], ["in_progress", "In Progress"], ["resolved", "Resolved"]]),
    [
      disp("false_positive", "False Positive", "ok"), disp("true_positive", "True Positive", "danger"),
      disp("suspicious", "Suspicious", "warn"), disp("undetermined", "Undetermined", "neutral"),
    ],
    [
      act("resolve_fp", "Resolve False Positive", "resolved", "false_positive"),
      act("resolve_tp", "Resolve True Positive", "resolved", "true_positive"),
    ],
  ),
  builtin(
    "recorded_future", "Recorded Future", "RF", "threat_intel", "threat_intel", "cyan",
    opts([["new", "New"], ["pending", "Pending"], ["in_progress", "Investigating"], ["resolved", "Resolved"], ["dismissed", "Dismissed"], ["no-action", "No Action"]]),
    STD_DISPOSITIONS,
    [
      act("resolve_confirmed", "Resolve Confirmed Alert", "resolved", "true_positive"),
      act("dismiss_no_action", "Dismiss (No Action)", "no-action", "false_positive"),
    ],
    { supports_polling: false },
  ),
  builtin(
    "checkpoint_harmony_email", "Check Point Harmony Email", "CP-EMAIL", "email_security", "email_security", "rose",
    opts([["new", "New / Pending"], ["in_progress", "Investigating"], ["closed", "Closed / Resolved"]]),
    [
      disp("true_positive", "True Positive (Malicious)", "danger"), disp("false_positive", "False Positive (Benign)", "ok"),
      disp("benign_positive", "Spam / Graymail", "warn"), disp("undetermined", "Undetermined", "neutral"),
    ],
    [
      act("close_malicious_keep_quarantined", "Confirm Threat & Keep Quarantined", "closed", "true_positive"),
      act("quarantine", "Quarantine Email Now", "closed", "true_positive", {
        kind: "remediation", risk_level: "moderate", requires_confirmation: true,
        confirmation_hint: "Pulls the delivered message from recipient mailbox(es) into Harmony quarantine.",
      }),
      act("restore", "Restore to Mailbox (False Positive)", "closed", "false_positive", {
        risk_level: "destructive", requires_confirmation: true,
        confirmation_hint: "Releases this quarantined email directly into recipient mailbox(es).",
      }),
      act("decline_restore_request", "Decline Restore Request", "closed", "true_positive"),
    ],
  ),
  builtin(
    "knowbe4_phisher", "KnowBe4 PhishER", "KB4", "email_security", "email_security", "amber",
    opts([["new", "Received / New"], ["in_progress", "In Review"], ["closed", "Closed / Resolved"]]),
    [
      disp("threat", "Threat (Malicious)", "danger"), disp("spam", "Spam / Unwanted", "warn"),
      disp("clean", "Clean (Benign / Sim)", "ok"), disp("undetermined", "Undetermined", "neutral"),
    ],
    [
      act("close_threat", "Close as Threat", "closed", "threat", { risk_level: "moderate" }),
      act("close_threat_phishrip", "Close as Threat + PhishRIP Purge", "closed", "threat", {
        kind: "remediation", risk_level: "destructive", requires_confirmation: true,
        confirmation_hint: "Runs PhishRIP to hunt and quarantine matching emails across tenant mailboxes.",
      }),
      act("close_spam", "Close as Spam", "closed", "spam"),
      act("close_clean", "Close as Clean", "closed", "clean"),
    ],
  ),

  // Company Trio (3)
  builtin(
    "servicenow", "ServiceNow", "SNOW", "itsm", "generic_kv", "emerald",
    opts([["new", "New"], ["in_progress", "In Progress"], ["on_hold", "On Hold"], ["resolved", "Resolved"], ["closed", "Closed"], ["cancelled", "Cancelled"]]),
    STD_DISPOSITIONS,
    [
      actSpec("resolve_incident", "Resolve Incident", "closeout", "safe", "resolved", "true_positive"),
      actSpec("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive"),
      actSpec("add_work_note", "Add Work Note", "triage", "safe", "in_progress", "undetermined"),
      actSpec("escalate_case", "Escalate to CSM Case", "remediation", "safe", "in_progress", "true_positive"),
      actSpec("escalate_ritm", "Escalate to RITM", "remediation", "safe", "in_progress", "true_positive"),
      actSpec("escalate_sir", "Escalate to SecOps SIR", "remediation", "moderate", "in_progress", "true_positive", "Creates or escalates a ServiceNow SecOps SIR (sn_si_incident) record."),
    ],
  ),
  builtin(
    "xmatters", "xMatters", "XM", "incident_response", "generic_kv", "cyan",
    opts([["open", "Open"], ["in_progress", "In Progress"], ["mitigated", "Mitigated"], ["resolved", "Resolved"], ["rejected", "Rejected"], ["terminated", "Terminated"]]),
    STD_DISPOSITIONS,
    [
      actSpec("resolve_incident", "Resolve Incident", "closeout", "safe", "resolved", "true_positive"),
      actSpec("mitigate_incident", "Mark Mitigated", "triage", "safe", "mitigated", "true_positive"),
      actSpec("add_timeline_note", "Post Timeline Note", "triage", "safe", "in_progress", "undetermined"),
      actSpec("trigger_escalation", "Page On-Call Group", "remediation", "moderate", "in_progress", "true_positive", "Triggers an xMatters Flow Designer alert to page the on-call group."),
      actSpec("terminate_event", "Terminate Alert Event", "closeout", "destructive", "terminated", "false_positive", "Terminates the active xMatters alert event and stops further escalations."),
    ],
  ),
  builtin(
    "slack", "Slack", "SLACK", "collaboration", "generic_kv", "fuchsia",
    opts([["new", "New"], ["in_progress", "Investigating"], ["resolved", "Resolved"], ["closed", "Closed"]]),
    STD_DISPOSITIONS,
    [
      actSpec("post_closeout", "Post Closeout Summary", "closeout", "safe", "closed", "true_positive"),
      actSpec("post_false_positive", "Post False Positive Closeout", "closeout", "safe", "closed", "false_positive"),
      actSpec("post_thread_update", "Post Thread Update", "triage", "safe", "in_progress", "undetermined"),
      actSpec("create_war_room", "Create War Room Channel", "remediation", "moderate", "in_progress", "true_positive", "Creates a new private Slack incident war room channel and invites responders."),
    ],
  ),

  // Free-Testable 10
  builtin(
    "wazuh", "Wazuh", "WAZUH", "siem", "siem_notable", "sky",
    opts([["new", "New"], ["in_progress", "Investigating"], ["resolved", "Resolved"], ["closed", "Closed"]]),
    STD_DISPOSITIONS,
    [
      actSpec("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive"),
      actSpec("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive"),
      actSpec("active_response_block", "Active Response: Block IP", "remediation", "destructive", "in_progress", "true_positive", "Executes Wazuh Active Response (PUT /active-response) to drop the IP on the target agent."),
    ],
  ),
  builtin(
    "elastic_security", "Elastic Security", "ELASTIC", "siem", "siem_notable", "teal",
    opts([["open", "Open"], ["acknowledged", "Acknowledged"], ["in-progress", "In Progress"], ["closed", "Closed"]]),
    STD_DISPOSITIONS,
    [
      actSpec("acknowledge_signal", "Acknowledge Alert", "triage", "safe", "acknowledged", "undetermined"),
      actSpec("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive"),
      actSpec("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive"),
      actSpec("close_benign_positive", "Close as Benign Positive", "closeout", "safe", "closed", "benign_positive"),
    ],
  ),
  builtin(
    "opensearch_siem", "OpenSearch Security Analytics", "OPENSEARCH", "siem", "siem_notable", "blue",
    opts([["active", "Active"], ["acknowledged", "Acknowledged"], ["completed", "Completed"], ["closed", "Closed"]]),
    STD_DISPOSITIONS,
    [
      actSpec("acknowledge_alert", "Acknowledge Detector Alert", "closeout", "safe", "acknowledged", "true_positive"),
      actSpec("close_false_positive", "Acknowledge False Positive", "closeout", "safe", "completed", "false_positive"),
    ],
  ),
  builtin(
    "misp", "MISP", "MISP", "threat_intel", "threat_intel", "indigo",
    opts([["new", "New"], ["in_progress", "Investigating"], ["resolved", "Confirmed Sighting"], ["dismissed", "False Positive"]]),
    STD_DISPOSITIONS,
    [
      actSpec("add_sighting", "Record Positive Sighting", "closeout", "safe", "resolved", "true_positive"),
      actSpec("add_false_positive_sighting", "Record False-Positive Sighting", "closeout", "moderate", "dismissed", "false_positive", "Submits a MISP false-positive sighting (type=1) for the matched attribute(s)."),
    ],
  ),
  builtin(
    "opencti", "OpenCTI", "OPENCTI", "threat_intel", "threat_intel", "cyan",
    opts([["new", "New"], ["in_progress", "Analyzing"], ["resolved", "Resolved"], ["closed", "Closed"]]),
    STD_DISPOSITIONS,
    [
      actSpec("close_true_positive", "Confirm & Close Alert", "closeout", "safe", "closed", "true_positive"),
      actSpec("close_false_positive", "Dismiss as False Positive", "closeout", "safe", "closed", "false_positive"),
    ],
  ),
  builtin(
    "dfir_iris", "DFIR-IRIS", "IRIS", "incident_response", "generic_kv", "violet",
    opts([["new", "New"], ["in_progress", "In Progress"], ["escalated", "Escalated to Case"], ["closed", "Closed"]]),
    STD_DISPOSITIONS,
    [
      actSpec("close_true_positive", "Close Alert (True Positive)", "closeout", "safe", "closed", "true_positive"),
      actSpec("close_false_positive", "Close Alert (False Positive)", "closeout", "safe", "closed", "false_positive"),
      actSpec("escalate_to_case", "Escalate Alert to Case", "remediation", "moderate", "escalated", "true_positive", "Escalates this DFIR-IRIS alert into a full investigation case importing IOCs and assets."),
    ],
  ),
  builtin(
    "jira_cloud", "Jira Cloud", "JIRA", "itsm", "generic_kv", "blue",
    opts([["new", "To Do"], ["in_progress", "In Progress"], ["done", "Done"], ["closed", "Closed"]]),
    STD_DISPOSITIONS,
    [
      actSpec("transition_done", "Transition Issue to Done", "closeout", "safe", "done", "true_positive"),
      actSpec("close_false_positive", "Close as False Positive", "closeout", "safe", "done", "false_positive"),
      actSpec("add_comment", "Add ADF Comment", "triage", "safe", "in_progress", "undetermined"),
    ],
  ),
  builtin(
    "okta", "Okta", "OKTA", "identity", "generic_kv", "indigo",
    opts([["new", "New"], ["in_progress", "Investigating"], ["resolved", "Resolved"], ["closed", "Closed"]]),
    STD_DISPOSITIONS,
    [
      actSpec("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive"),
      actSpec("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive"),
      actSpec("revoke_sessions", "Revoke Sessions & OAuth Tokens", "remediation", "destructive", "in_progress", "true_positive", "Revokes all active Okta user sessions and OAuth tokens immediately."),
      actSpec("suspend_user", "Suspend Okta User", "remediation", "destructive", "in_progress", "true_positive", "Suspends the Okta user account and blocks all SSO authentication."),
    ],
  ),
  builtin(
    "cloudflare", "Cloudflare", "CF", "network_edge", "siem_notable", "amber",
    opts([["new", "New"], ["in_progress", "Investigating"], ["resolved", "Mitigated"], ["closed", "Closed"]]),
    STD_DISPOSITIONS,
    [
      actSpec("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive"),
      actSpec("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive"),
      actSpec("block_ip", "Block IP in Cloudflare", "remediation", "destructive", "resolved", "true_positive", "Creates a Cloudflare IP Access Rule (mode='block') for the offending IP."),
    ],
  ),
  builtin(
    "github_security", "GitHub Security", "GH-SEC", "appsec", "generic_kv", "slate",
    opts([["open", "Open"], ["in_progress", "Investigating"], ["dismissed", "Dismissed"], ["resolved", "Resolved"], ["fixed", "Fixed"]]),
    STD_DISPOSITIONS,
    [
      actSpec("dismiss_false_positive", "Dismiss as False Positive", "closeout", "safe", "dismissed", "false_positive"),
      actSpec("dismiss_tolerable_risk", "Dismiss (Tolerable Risk / Won't Fix)", "closeout", "moderate", "dismissed", "benign_positive", "Dismisses the GitHub security alert upstream as tolerable risk / won't fix."),
      actSpec("resolve_revoked", "Resolve Secret Alert (Revoked)", "closeout", "safe", "resolved", "true_positive"),
    ],
  ),
  builtin(
    "grafana", "Grafana", "GRAFANA", "observability", "siem_notable", "amber",
    opts([
      ["firing", "Firing"],
      ["suppressed", "Suppressed"],
      ["acknowledged", "Acknowledged"],
      ["resolved", "Resolved"],
      ["closed", "Closed"],
    ]),
    STD_DISPOSITIONS,
    [
      actSpec("acknowledge_annotation", "Post Acknowledgement Annotation", "triage", "safe", "acknowledged", "undetermined"),
      actSpec("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive"),
      actSpec("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive"),
      actSpec("create_silence", "Create Alertmanager Silence", "remediation", "moderate", "suppressed", "false_positive", "Creates an upstream Grafana Alertmanager silence matching this alert's labels."),
    ],
  ),

  // Commercial Enterprise 7
  builtin(
    "crowdstrike", "CrowdStrike Falcon", "CS", "edr", "endpoint_process", "red",
    opts([["new", "New"], ["in_progress", "In Progress"], ["reopened", "Reopened"], ["closed", "Closed"]]),
    STD_DISPOSITIONS,
    [
      actSpec("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive"),
      actSpec("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive"),
      actSpec("mark_in_progress", "Mark In Progress", "triage", "safe", "in_progress", "undetermined"),
      actSpec("contain_host", "Network Contain Host", "remediation", "destructive", "in_progress", "true_positive", "Network-contains the CrowdStrike Falcon endpoint, blocking all non-Falcon traffic."),
      actSpec("lift_containment", "Lift Host Containment", "remediation", "moderate", "resolved", "true_positive", "Restores full network connectivity to the contained CrowdStrike Falcon host."),
    ],
  ),
  builtin(
    "ms_defender_xdr", "Microsoft Defender XDR", "MDE", "edr", "endpoint_process", "blue",
    opts([["active", "Active"], ["in_progress", "In Progress"], ["resolved", "Resolved"], ["redirected", "Redirected"]]),
    [
      disp("true_positive", "True Positive", "danger"), disp("benign_positive", "Informational / Expected", "warn"),
      disp("false_positive", "False Positive", "ok"), disp("undetermined", "Unknown", "neutral"),
    ],
    [
      actSpec("resolve_true_positive", "Resolve Incident (True Positive)", "closeout", "safe", "resolved", "true_positive"),
      actSpec("resolve_false_positive", "Resolve Incident (False Positive)", "closeout", "safe", "resolved", "false_positive"),
      actSpec("isolate_machine", "Isolate Machine (Full)", "remediation", "destructive", "in_progress", "true_positive", "Isolates the endpoint via Defender for Endpoint (POST /api/machines/{id}/isolate)."),
      actSpec("unisolate_machine", "Release Machine Isolation", "remediation", "moderate", "resolved", "true_positive", "Releases the endpoint from Defender for Endpoint network isolation."),
    ],
  ),
  builtin(
    "ms_sentinel", "Microsoft Sentinel", "SENTINEL", "siem", "siem_notable", "sky",
    opts([["new", "New"], ["active", "Active"], ["closed", "Closed"]]),
    STD_DISPOSITIONS,
    [
      actSpec("close_true_positive", "Close Incident (True Positive)", "closeout", "safe", "closed", "true_positive"),
      actSpec("close_false_positive", "Close Incident (False Positive)", "closeout", "safe", "closed", "false_positive"),
      actSpec("close_benign_positive", "Close Incident (Benign Positive)", "closeout", "safe", "closed", "benign_positive"),
      actSpec("mark_active", "Mark Active", "triage", "safe", "active", "undetermined"),
    ],
  ),
  builtin(
    "cortex_xdr", "Cortex XDR", "CORTEX", "edr", "endpoint_process", "emerald",
    opts([
      ["new", "New"], ["under_investigation", "Under Investigation"],
      ["resolved_threat_handled", "Resolved (Threat Handled)"],
      ["resolved_true_positive", "Resolved (True Positive)"],
      ["resolved_false_positive", "Resolved (False Positive)"],
      ["resolved_known_issue", "Resolved (Known Issue)"],
    ]),
    STD_DISPOSITIONS,
    [
      actSpec("resolve_threat_handled", "Resolve (Threat Handled)", "closeout", "safe", "resolved_threat_handled", "true_positive"),
      actSpec("resolve_false_positive", "Resolve (False Positive)", "closeout", "safe", "resolved_false_positive", "false_positive"),
      actSpec("isolate_endpoint", "Isolate Endpoint", "remediation", "destructive", "under_investigation", "true_positive", "Queues Cortex XDR endpoint isolation (POST /public_api/v1/endpoints/isolate)."),
      actSpec("unisolate_endpoint", "Unisolate Endpoint", "remediation", "moderate", "resolved_threat_handled", "true_positive", "Releases Cortex XDR endpoint isolation (POST /public_api/v1/endpoints/unisolate)."),
    ],
  ),
  builtin(
    "wiz", "Wiz", "WIZ", "cloud", "generic_kv", "cyan",
    opts([["open", "Open"], ["in_progress", "In Progress"], ["rejected", "Rejected"], ["resolved", "Resolved (Scan-Verified)"]]),
    STD_DISPOSITIONS,
    [
      actSpec("mark_in_progress", "Mark Issue In Progress", "triage", "safe", "in_progress", "true_positive"),
      actSpec("reject_issue", "Reject Issue (Requires Note)", "closeout", "moderate", "rejected", "false_positive", "Marks the Wiz issue REJECTED via updateIssue mutation with mandatory justification note."),
    ],
  ),
  builtin(
    "tenable_vm", "Tenable VM", "TENABLE", "vuln_mgmt", "generic_kv", "teal",
    opts([["open", "Open"], ["reopened", "Reopened"], ["in_progress", "Remediation Tracked"], ["fixed", "Fixed"], ["closed", "Closed"]]),
    STD_DISPOSITIONS,
    [
      actSpec("close_true_positive", "Confirm Vulnerability", "closeout", "safe", "closed", "true_positive"),
      actSpec("close_false_positive", "Close as Accepted Risk / FP", "closeout", "safe", "closed", "false_positive"),
    ],
  ),
  builtin(
    "proofpoint_tap", "Proofpoint TAP", "PP-TAP", "email_security", "email_security", "amber",
    opts([["active", "Active Threat"], ["in_progress", "Investigating"], ["cleared", "Cleared"], ["closed", "Closed"]]),
    [
      disp("true_positive", "True Positive (Malicious)", "danger"), disp("false_positive", "False Positive", "ok"),
      disp("benign_positive", "Spam / Graymail", "warn"), disp("undetermined", "Undetermined", "neutral"),
    ],
    [
      actSpec("close_true_positive", "Close Confirmed Email Threat", "closeout", "safe", "closed", "true_positive"),
      actSpec("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive"),
      actSpec("mark_in_progress", "Mark In Progress", "triage", "safe", "in_progress", "undetermined"),
    ],
  ),

  // Demo (26th built-in descriptor)
  builtin(
    "demo", "Local / Demo", "DEMO", "custom", "generic_kv", "slate",
    STD_STATUSES,
    STD_DISPOSITIONS,
    [
      act("close_true_positive", "Close as True Positive", "closed", "true_positive"),
      act("close_false_positive", "Close as False Positive", "closed", "false_positive"),
    ],
    { configured: true, supports_polling: false, supports_writeback: false },
  ),
];
