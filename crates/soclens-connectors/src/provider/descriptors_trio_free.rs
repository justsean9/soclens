use super::{act, builtin_desc, opts, std_disps};
use soclens_core::ProviderDescriptor;

/// Company trio (ServiceNow, xMatters, Slack) + 10 free-testable Top-25 platform descriptors.
pub(super) fn trio_and_free_provider_descriptors() -> Vec<ProviderDescriptor> {
    vec![
        // Company Trio (3)
        builtin_desc(
            "servicenow", "ServiceNow", "SNOW", "itsm", "generic_kv", "emerald", true,
            opts(&[
                ("new", "New"), ("in_progress", "In Progress"), ("on_hold", "On Hold"),
                ("resolved", "Resolved"), ("closed", "Closed"), ("cancelled", "Cancelled"),
            ]),
            std_disps(),
            vec![
                act("resolve_incident", "Resolve Incident", "closeout", "safe", "resolved", "true_positive", ""),
                act("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive", ""),
                act("add_work_note", "Add Work Note", "triage", "safe", "in_progress", "undetermined", ""),
                act("escalate_case", "Escalate to CSM Case", "remediation", "safe", "in_progress", "true_positive", ""),
                act("escalate_ritm", "Escalate to Service Catalog RITM", "remediation", "safe", "in_progress", "true_positive", ""),
                act("escalate_sir", "Escalate to SecOps SIR", "remediation", "moderate", "in_progress", "true_positive", "Creates or escalates a ServiceNow SecOps SIR (sn_si_incident) record."),
                act("escalate_change", "Escalate to Change Request", "remediation", "moderate", "in_progress", "true_positive", "Creates a ServiceNow Change Request (change_request) record for controlled remediation."),
            ],
        ),
        builtin_desc(
            "xmatters", "xMatters", "XM", "incident_response", "generic_kv", "cyan", true,
            opts(&[
                ("open", "Open"), ("in_progress", "In Progress"), ("mitigated", "Mitigated"),
                ("resolved", "Resolved"), ("rejected", "Rejected"), ("terminated", "Terminated"),
            ]),
            std_disps(),
            vec![
                act("resolve_incident", "Resolve Incident", "closeout", "safe", "resolved", "true_positive", ""),
                act("mitigate_incident", "Mark Mitigated", "triage", "safe", "mitigated", "true_positive", ""),
                act("add_timeline_note", "Post Timeline Note", "triage", "safe", "in_progress", "undetermined", ""),
                act("trigger_escalation", "Page On-Call Group", "remediation", "moderate", "in_progress", "true_positive", "Triggers an xMatters Flow Designer alert to page the on-call group."),
                act("terminate_event", "Terminate Alert Event", "closeout", "destructive", "terminated", "false_positive", "Terminates the active xMatters alert event and stops further escalations."),
            ],
        ),
        builtin_desc(
            "slack", "Slack", "SLACK", "collaboration", "generic_kv", "fuchsia", true,
            opts(&[
                ("new", "New"), ("in_progress", "Investigating"),
                ("resolved", "Resolved"), ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("post_closeout", "Post Closeout Summary", "closeout", "safe", "closed", "true_positive", ""),
                act("post_false_positive", "Post False Positive Closeout", "closeout", "safe", "closed", "false_positive", ""),
                act("post_thread_update", "Post Thread Update", "triage", "safe", "in_progress", "undetermined", ""),
                act("create_war_room", "Create War Room Channel", "remediation", "moderate", "in_progress", "true_positive", "Creates a new private Slack incident war room channel and invites responders."),
            ],
        ),
        // Free-Testable 10
        builtin_desc(
            "wazuh", "Wazuh", "WAZUH", "siem", "siem_notable", "sky", true,
            opts(&[
                ("new", "New"), ("in_progress", "Investigating"),
                ("resolved", "Resolved"), ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive", ""),
                act("active_response_block", "Active Response: Block IP", "remediation", "destructive", "in_progress", "true_positive", "Executes Wazuh Active Response (PUT /active-response) to drop the IP on the target agent."),
            ],
        ),
        builtin_desc(
            "elastic_security", "Elastic Security", "ELASTIC", "siem", "siem_notable", "teal", true,
            opts(&[
                ("open", "Open"), ("acknowledged", "Acknowledged"),
                ("in-progress", "In Progress"), ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("acknowledge_signal", "Acknowledge Alert", "triage", "safe", "acknowledged", "undetermined", ""),
                act("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive", ""),
                act("close_benign_positive", "Close as Benign Positive", "closeout", "safe", "closed", "benign_positive", ""),
            ],
        ),
        builtin_desc(
            "opensearch_siem", "OpenSearch Security Analytics", "OPENSEARCH", "siem", "siem_notable", "blue", true,
            opts(&[
                ("active", "Active"), ("acknowledged", "Acknowledged"),
                ("completed", "Completed"), ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("acknowledge_alert", "Acknowledge Detector Alert", "closeout", "safe", "acknowledged", "true_positive", ""),
                act("close_false_positive", "Acknowledge False Positive", "closeout", "safe", "completed", "false_positive", ""),
            ],
        ),
        builtin_desc(
            "misp", "MISP", "MISP", "threat_intel", "threat_intel", "indigo", true,
            opts(&[
                ("new", "New"), ("in_progress", "Investigating"),
                ("resolved", "Confirmed Sighting"), ("dismissed", "False Positive"),
            ]),
            std_disps(),
            vec![
                act("add_sighting", "Record Positive Sighting", "closeout", "safe", "resolved", "true_positive", ""),
                act("add_false_positive_sighting", "Record False-Positive Sighting", "closeout", "moderate", "dismissed", "false_positive", "Submits a MISP false-positive sighting (type=1) for the matched attribute(s)."),
            ],
        ),
        builtin_desc(
            "opencti", "OpenCTI", "OPENCTI", "threat_intel", "threat_intel", "cyan", true,
            opts(&[
                ("new", "New"), ("in_progress", "Analyzing"),
                ("resolved", "Resolved"), ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("close_true_positive", "Confirm & Close Alert", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Dismiss as False Positive", "closeout", "safe", "closed", "false_positive", ""),
            ],
        ),
        builtin_desc(
            "dfir_iris", "DFIR-IRIS", "IRIS", "incident_response", "generic_kv", "violet", true,
            opts(&[
                ("new", "New"), ("in_progress", "In Progress"),
                ("escalated", "Escalated to Case"), ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("close_true_positive", "Close Alert (True Positive)", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Close Alert (False Positive)", "closeout", "safe", "closed", "false_positive", ""),
                act("escalate_to_case", "Escalate Alert to Case", "remediation", "moderate", "escalated", "true_positive", "Escalates this DFIR-IRIS alert into a full investigation case importing IOCs and assets."),
            ],
        ),
        builtin_desc(
            "jira_cloud", "Jira Cloud", "JIRA", "itsm", "generic_kv", "blue", true,
            opts(&[
                ("new", "To Do"), ("in_progress", "In Progress"),
                ("done", "Done"), ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("transition_done", "Transition Issue to Done", "closeout", "safe", "done", "true_positive", ""),
                act("close_false_positive", "Close as False Positive", "closeout", "safe", "done", "false_positive", ""),
                act("add_comment", "Add ADF Comment", "triage", "safe", "in_progress", "undetermined", ""),
            ],
        ),
        builtin_desc(
            "okta", "Okta", "OKTA", "identity", "generic_kv", "indigo", true,
            opts(&[
                ("new", "New"), ("in_progress", "Investigating"),
                ("resolved", "Resolved"), ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive", ""),
                act("revoke_sessions", "Revoke Sessions & OAuth Tokens", "remediation", "destructive", "in_progress", "true_positive", "Revokes all active Okta user sessions and OAuth tokens immediately."),
                act("suspend_user", "Suspend Okta User", "remediation", "destructive", "in_progress", "true_positive", "Suspends the Okta user account and blocks all SSO authentication."),
            ],
        ),
        builtin_desc(
            "cloudflare", "Cloudflare", "CF", "network_edge", "siem_notable", "amber", true,
            opts(&[
                ("new", "New"), ("in_progress", "Investigating"),
                ("resolved", "Mitigated"), ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive", ""),
                act("block_ip", "Block IP in Cloudflare", "remediation", "destructive", "resolved", "true_positive", "Creates a Cloudflare IP Access Rule (mode='block') for the offending IP."),
                act("unblock_ip", "Unblock IP in Cloudflare", "remediation", "moderate", "resolved", "true_positive", "Deletes an active Cloudflare IP Access Rule by rule_id."),
            ],
        ),
        builtin_desc(
            "github_security", "GitHub Security", "GH-SEC", "appsec", "generic_kv", "slate", true,
            opts(&[
                ("open", "Open"), ("in_progress", "Investigating"),
                ("dismissed", "Dismissed"), ("resolved", "Resolved"), ("fixed", "Fixed"),
            ]),
            std_disps(),
            vec![
                act("dismiss_false_positive", "Dismiss as False Positive", "closeout", "safe", "dismissed", "false_positive", ""),
                act("dismiss_tolerable_risk", "Dismiss (Tolerable Risk / Won't Fix)", "closeout", "moderate", "dismissed", "benign_positive", "Dismisses the GitHub security alert upstream as tolerable risk / won't fix."),
                act("resolve_revoked", "Resolve Secret Alert (Revoked)", "closeout", "safe", "resolved", "true_positive", ""),
            ],
        ),
        builtin_desc(
            "grafana", "Grafana", "GRAFANA", "observability", "siem_notable", "amber", true,
            opts(&[
                ("firing", "Firing"), ("suppressed", "Suppressed"),
                ("acknowledged", "Acknowledged"), ("resolved", "Resolved"), ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("acknowledge_annotation", "Acknowledge (Post Annotation)", "triage", "safe", "acknowledged", "undetermined", ""),
                act("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive", ""),
                act("create_silence", "Create Alertmanager Silence", "remediation", "moderate", "suppressed", "false_positive", "Creates a time-bounded Alertmanager silence in Grafana suppressing matching firing alerts."),
            ],
        ),
    ]
}
