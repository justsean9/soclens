use super::{act, builtin_desc, disps, opts, std_disps};
use soclens_core::ProviderDescriptor;

/// Original 5 built-in SOC platform descriptors plus Demo, preserved unchanged.
pub(super) fn core_provider_descriptors() -> Vec<ProviderDescriptor> {
    vec![
        builtin_desc(
            "splunk_es",
            "Splunk ES",
            "SPLUNK",
            "siem",
            "siem_notable",
            "emerald",
            true,
            opts(&[
                ("new", "New"),
                ("in_progress", "In Progress"),
                ("pending", "Pending"),
                ("resolved", "Resolved"),
                ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive", ""),
                act("close_benign_positive", "Close as Benign Positive", "closeout", "safe", "closed", "benign_positive", ""),
                act("mark_in_progress", "Mark In Progress", "triage", "safe", "in_progress", "undetermined", ""),
            ],
        ),
        builtin_desc(
            "sentinel_one",
            "SentinelOne",
            "S1",
            "edr",
            "endpoint_process",
            "violet",
            true,
            opts(&[
                ("unresolved", "Unresolved"),
                ("in_progress", "In Progress"),
                ("resolved", "Resolved"),
            ]),
            disps(&[
                ("false_positive", "False Positive", "ok"),
                ("true_positive", "True Positive", "danger"),
                ("suspicious", "Suspicious", "warn"),
                ("undetermined", "Undetermined", "neutral"),
            ]),
            vec![
                act("resolve_fp", "Resolve False Positive", "closeout", "safe", "resolved", "false_positive", ""),
                act("resolve_tp", "Resolve True Positive", "closeout", "safe", "resolved", "true_positive", ""),
            ],
        ),
        builtin_desc(
            "recorded_future",
            "Recorded Future",
            "RF",
            "threat_intel",
            "threat_intel",
            "sky",
            true,
            opts(&[
                ("new", "New"),
                ("pending", "Pending"),
                ("in_progress", "Investigating"),
                ("resolved", "Resolved"),
                ("dismissed", "Dismissed"),
                ("no-action", "No Action"),
            ]),
            std_disps(),
            vec![
                act("resolve_confirmed", "Resolve Confirmed Alert", "closeout", "safe", "resolved", "true_positive", ""),
                act("dismiss_no_action", "Dismiss (No Action)", "closeout", "safe", "no-action", "false_positive", ""),
            ],
        ),
        builtin_desc(
            "checkpoint_harmony_email",
            "Check Point Harmony Email",
            "CP-EMAIL",
            "email_security",
            "email_security",
            "rose",
            true,
            opts(&[
                ("new", "New / Pending"),
                ("in_progress", "Investigating"),
                ("closed", "Closed / Resolved"),
            ]),
            disps(&[
                ("true_positive", "True Positive (Malicious)", "danger"),
                ("false_positive", "False Positive (Benign)", "ok"),
                ("benign_positive", "Spam / Graymail", "warn"),
                ("undetermined", "Undetermined", "neutral"),
            ]),
            vec![
                act("close_malicious_keep_quarantined", "Confirm Threat & Keep Quarantined", "closeout", "safe", "closed", "true_positive", ""),
                act("quarantine", "Quarantine Email", "remediation", "moderate", "closed", "true_positive", ""),
                act("restore", "Restore to Mailbox (False Positive)", "closeout", "destructive", "closed", "false_positive", "Releases this quarantined email directly into recipient mailbox(es)."),
                act("decline_restore_request", "Decline Restore Request", "closeout", "safe", "closed", "true_positive", ""),
            ],
        ),
        builtin_desc(
            "knowbe4_phisher",
            "KnowBe4 PhishER",
            "KB4",
            "email_security",
            "email_security",
            "orange",
            true,
            opts(&[
                ("new", "Received / New"),
                ("in_progress", "In Review"),
                ("closed", "Resolved"),
            ]),
            disps(&[
                ("threat", "Threat (Malicious)", "danger"),
                ("spam", "Spam / Graymail", "warn"),
                ("clean", "Clean / Benign", "ok"),
                ("undetermined", "Undetermined", "neutral"),
            ]),
            vec![
                act("close_threat", "Resolve as Threat", "closeout", "safe", "closed", "threat", ""),
                act("close_threat_phishrip", "Resolve as Threat & Run PhishRIP", "closeout", "destructive", "closed", "threat", "Executes KnowBe4 PhishRIP to locate and pull matching messages from user mailboxes."),
                act("close_spam", "Resolve as Spam", "closeout", "safe", "closed", "spam", ""),
                act("close_clean", "Resolve as Clean / Simulated Phish", "closeout", "safe", "closed", "clean", ""),
            ],
        ),
        builtin_desc(
            "demo",
            "Demo",
            "DEMO",
            "demo",
            "generic",
            "slate",
            false,
            opts(&[
                ("new", "New"),
                ("in_progress", "Investigating"),
                ("closed", "Closed"),
            ]),
            std_disps(),
            vec![
                act("close_true_positive", "Close as True Positive", "closeout", "safe", "closed", "true_positive", ""),
                act("close_false_positive", "Close as False Positive", "closeout", "safe", "closed", "false_positive", ""),
            ],
        ),
    ]
}
