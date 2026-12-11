use super::{act, builtin_desc, disps, opts, std_disps};
use soclens_core::ProviderDescriptor;

/// 7 commercial enterprise Top-25 cybersecurity platform descriptors.
pub(super) fn commercial_provider_descriptors() -> Vec<ProviderDescriptor> {
    vec![
        builtin_desc(
            "crowdstrike", "CrowdStrike Falcon", "CS", "edr", "endpoint_process", "red", true,
            opts(&[
                ("new", "New"), ("in_progress", "In Progress"),
                ("reopened", "Reopened"), ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive", ""),
                act("mark_in_progress", "Mark In Progress", "triage", "safe", "in_progress", "undetermined", ""),
                act("contain_host", "Network Contain Host", "remediation", "destructive", "in_progress", "true_positive", "Network-contains the CrowdStrike Falcon endpoint, blocking all non-Falcon traffic."),
                act("lift_containment", "Lift Host Containment", "remediation", "moderate", "resolved", "true_positive", "Restores full network connectivity to the contained CrowdStrike Falcon host."),
            ],
        ),
        builtin_desc(
            "ms_defender_xdr", "Microsoft Defender XDR", "MDE", "edr", "endpoint_process", "blue", true,
            opts(&[
                ("active", "Active"), ("in_progress", "In Progress"),
                ("resolved", "Resolved"), ("redirected", "Redirected"),
            ]),
            disps(&[
                ("true_positive", "True Positive", "danger"),
                ("benign_positive", "Informational / Expected", "warn"),
                ("false_positive", "False Positive", "ok"),
                ("undetermined", "Unknown", "neutral"),
            ]),
            vec![
                act("resolve_true_positive", "Resolve Incident (True Positive)", "closeout", "safe", "resolved", "true_positive", ""),
                act("resolve_false_positive", "Resolve Incident (False Positive)", "closeout", "safe", "resolved", "false_positive", ""),
                act("isolate_machine", "Isolate Machine (Full)", "remediation", "destructive", "in_progress", "true_positive", "Isolates the endpoint via Defender for Endpoint (POST /api/machines/{id}/isolate)."),
                act("unisolate_machine", "Release Machine Isolation", "remediation", "moderate", "resolved", "true_positive", "Releases the endpoint from Defender for Endpoint network isolation."),
                act("block_email_sender", "Block Email Sender/Domain", "remediation", "destructive", "resolved", "true_positive", "Submits an M365 Defender Tenant Allow/Block List email block via Microsoft Graph beta."),
                act("unblock_email_sender", "Unblock Email Sender/Domain", "remediation", "moderate", "resolved", "true_positive", "Removes an M365 Defender Tenant Allow/Block List email block submission via Microsoft Graph beta."),
            ],
        ),
        builtin_desc(
            "ms_sentinel", "Microsoft Sentinel", "SENTINEL", "siem", "siem_notable", "sky", true,
            opts(&[
                ("new", "New"), ("active", "Active"), ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("close_true_positive", "Close Incident (True Positive)", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Close Incident (False Positive)", "closeout", "safe", "closed", "false_positive", ""),
                act("close_benign_positive", "Close Incident (Benign Positive)", "closeout", "safe", "closed", "benign_positive", ""),
                act("mark_active", "Mark Active", "triage", "safe", "active", "undetermined", ""),
            ],
        ),
        builtin_desc(
            "cortex_xdr", "Cortex XDR", "CORTEX", "edr", "endpoint_process", "emerald", true,
            opts(&[
                ("new", "New"),
                ("under_investigation", "Under Investigation"),
                ("resolved_threat_handled", "Resolved (Threat Handled)"),
                ("resolved_true_positive", "Resolved (True Positive)"),
                ("resolved_false_positive", "Resolved (False Positive)"),
                ("resolved_known_issue", "Resolved (Known Issue)"),
            ]),
            std_disps(),
            vec![
                act("resolve_threat_handled", "Resolve (Threat Handled)", "closeout", "safe", "resolved_threat_handled", "true_positive", ""),
                act("resolve_false_positive", "Resolve (False Positive)", "closeout", "safe", "resolved_false_positive", "false_positive", ""),
                act("isolate_endpoint", "Isolate Endpoint", "remediation", "destructive", "under_investigation", "true_positive", "Queues Cortex XDR endpoint isolation (POST /public_api/v1/endpoints/isolate)."),
                act("unisolate_endpoint", "Unisolate Endpoint", "remediation", "moderate", "resolved_threat_handled", "true_positive", "Releases Cortex XDR endpoint isolation (POST /public_api/v1/endpoints/unisolate)."),
            ],
        ),
        builtin_desc(
            "wiz", "Wiz", "WIZ", "cloud", "generic_kv", "cyan", true,
            opts(&[
                ("open", "Open"), ("in_progress", "In Progress"),
                ("rejected", "Rejected"), ("resolved", "Resolved (Scan-Verified)"),
            ]),
            std_disps(),
            vec![
                act("mark_in_progress", "Mark Issue In Progress", "triage", "safe", "in_progress", "true_positive", ""),
                act("reject_issue", "Reject Issue (Requires Note)", "closeout", "moderate", "rejected", "false_positive", "Marks the Wiz issue REJECTED via updateIssue mutation with mandatory justification note."),
            ],
        ),
        builtin_desc(
            "tenable_vm", "Tenable VM", "TENABLE", "vuln_mgmt", "generic_kv", "teal", true,
            opts(&[
                ("open", "Open"), ("reopened", "Reopened"),
                ("in_progress", "Remediation Tracked"), ("fixed", "Fixed"), ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("close_true_positive", "Confirm Vulnerability", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Close as Accepted Risk / FP", "closeout", "safe", "closed", "false_positive", ""),
            ],
        ),
        builtin_desc(
            "proofpoint_tap", "Proofpoint TAP", "PP-TAP", "email_security", "email_security", "amber", true,
            opts(&[
                ("active", "Active Threat"), ("in_progress", "Investigating"),
                ("cleared", "Cleared"), ("closed", "Closed"),
            ]),
            disps(&[
                ("true_positive", "True Positive (Malicious)", "danger"),
                ("false_positive", "False Positive", "ok"),
                ("benign_positive", "Spam / Graymail", "warn"),
                ("undetermined", "Undetermined", "neutral"),
            ]),
            vec![
                act("close_true_positive", "Close Confirmed Email Threat", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive", ""),
                act("mark_in_progress", "Mark In Progress", "triage", "safe", "in_progress", "undetermined", ""),
            ],
        ),
    ]
}
