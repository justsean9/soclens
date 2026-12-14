use crate::triage_rules::{build_draft_note, is_alert_closed, recommend_provider_closeout};
use chrono::Utc;
use regex::Regex;
use soclens_connectors::provider::builtin_provider_descriptors;
use soclens_core::redaction::redact_secrets;
use soclens_core::{AiTriageAssessment, AlertQueueItem};
use std::sync::LazyLock;

pub use crate::triage_rules::analyze_alert_deterministic;

const ALLOWED_LLM_VERDICTS: &[&str] = &[
    "true_positive",
    "false_positive",
    "benign_positive",
    "suspicious",
    "inconclusive",
];

const CUSTOM_NON_DESTRUCTIVE_ACTIONS: &[&str] = &[
    "close_true_positive",
    "close_false_positive",
    "close_benign_positive",
    "mark_in_progress",
];

static UNTRUSTED_DELIMITER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)</?\s*(?:untrusted_[a-z0-9_]*|tenant_knowledge|static_soc_reference|approved_manual_lessons|system|similar_alerts_count|triage_constraints)(?:\s[^>]*)?>",
    )
    .unwrap()
});

/// Strip invisible Unicode characters and case-insensitive prompt-injection delimiter tags before wrapping untrusted data.
pub fn sanitize_untrusted_delimiters(input: &str) -> String {
    let mut cur = crate::prompt_safety::strip_invisible_for_scan(input);
    for _ in 0..3 {
        let next = UNTRUSTED_DELIMITER_RE
            .replace_all(&cur, "[stripped-delimiter]")
            .into_owned();
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

pub(crate) fn non_destructive_action_allowlist(alert: &AlertQueueItem) -> Vec<String> {
    let src_id = alert.source.as_str();
    if let Some(desc) = builtin_provider_descriptors()
        .into_iter()
        .find(|d| d.id == src_id)
    {
        return desc
            .actions
            .into_iter()
            .filter(|a| {
                !a.risk_level.eq_ignore_ascii_case("destructive") && !a.requires_confirmation
            })
            .map(|a| a.id)
            .collect();
    }
    CUSTOM_NON_DESTRUCTIVE_ACTIONS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

pub(crate) fn provider_valid_statuses_and_disps(
    alert: &AlertQueueItem,
) -> (Vec<String>, Vec<String>) {
    let src_id = alert.source.as_str();
    if let Some(desc) = builtin_provider_descriptors()
        .into_iter()
        .find(|d| d.id == src_id)
    {
        return (
            desc.statuses.into_iter().map(|s| s.value).collect(),
            desc.dispositions.into_iter().map(|d| d.value).collect(),
        );
    }
    (
        vec!["new".into(), "in_progress".into(), "closed".into()],
        vec![
            "true_positive".into(),
            "benign_positive".into(),
            "false_positive".into(),
            "undetermined".into(),
        ],
    )
}

fn is_valid_provider_status(cand: &str, valid_statuses: &[String]) -> bool {
    let trimmed = cand.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return false;
    }
    valid_statuses
        .iter()
        .any(|s| s.eq_ignore_ascii_case(trimmed))
        || (trimmed.len() <= 4 && trimmed.bytes().all(|b| b.is_ascii_digit()))
}

fn is_valid_provider_disposition(cand: &str, valid_disps: &[String]) -> bool {
    let trimmed = cand.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    valid_disps.iter().any(|d| d.eq_ignore_ascii_case(trimmed))
        || low
            .strip_prefix("disposition:")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn is_open_status_value(st: &str) -> bool {
    matches!(
        st.trim().to_ascii_lowercase().as_str(),
        "new" | "in_progress" | "pending" | "unresolved" | "unassigned" | "0" | "1" | "2" | "3"
    )
}

/// Validate and redact an LLM-returned triage assessment against strict verdict/action allowlists.
pub fn sanitize_llm_triage_assessment(
    mut parsed: AiTriageAssessment,
    alert: &AlertQueueItem,
    baseline: &AiTriageAssessment,
) -> AiTriageAssessment {
    parsed.status = "ready".into();
    let norm_verdict = parsed.verdict.trim().to_ascii_lowercase();
    parsed.verdict = if ALLOWED_LLM_VERDICTS.contains(&norm_verdict.as_str()) {
        norm_verdict
    } else {
        baseline.verdict.clone()
    };
    parsed.confidence = parsed.confidence.min(100);
    parsed.executive_summary = redact_secrets(&parsed.executive_summary);
    if parsed.executive_summary.trim().is_empty() {
        if parsed.verdict == baseline.verdict && !baseline.executive_summary.trim().is_empty() {
            parsed.executive_summary = redact_secrets(&baseline.executive_summary);
        } else {
            parsed.executive_summary = redact_secrets(&format!(
                "LLM triage assessed alert '{}' as {}.",
                alert.title.trim(),
                parsed.verdict.replace('_', " ")
            ));
        }
    }
    parsed.draft_closeout_note = redact_secrets(&parsed.draft_closeout_note);
    for st in &mut parsed.reasoning_steps {
        st.label = redact_secrets(&st.label);
        st.detail = redact_secrets(&st.detail);
        let outcome = st.outcome.trim().to_ascii_lowercase();
        st.outcome = match outcome.as_str() {
            "pass" | "warn" | "fail" | "info" => outcome,
            _ => "info".into(),
        };
    }
    parsed.matched_memory_ids = baseline.matched_memory_ids.clone();
    parsed.similar_alert_ids = baseline.similar_alert_ids.clone();

    let (valid_statuses, valid_disps) = provider_valid_statuses_and_disps(alert);
    let quarantine_state = alert
        .evidence
        .as_ref()
        .and_then(|e| e.email.as_ref())
        .map(|em| em.quarantine_status.as_str())
        .unwrap_or("");
    let is_sim_phish = alert
        .evidence
        .as_ref()
        .and_then(|e| e.email.as_ref())
        .is_some_and(|em| em.is_simulated_phish)
        && alert.source == soclens_core::AlertSource::KnowBe4Phisher;

    // Recompute canonical fallback strictly from the validated `parsed.verdict` (NOT stale `baseline.verdict`).
    let (verdict_disp, verdict_status, verdict_actions) = recommend_provider_closeout(
        &alert.source,
        &parsed.verdict,
        is_sim_phish,
        quarantine_state,
        false,
        alert.severity.eq_ignore_ascii_case("critical"),
    );

    let clean_disp = redact_secrets(parsed.recommended_disposition.trim());
    parsed.recommended_disposition = if is_valid_provider_disposition(&clean_disp, &valid_disps) {
        clean_disp.to_ascii_lowercase()
    } else {
        verdict_disp
    };

    let clean_status = redact_secrets(parsed.recommended_status.trim());
    parsed.recommended_status = if is_valid_provider_status(&clean_status, &valid_statuses) {
        clean_status.to_ascii_lowercase()
    } else {
        verdict_status
    };

    let already_closed = is_alert_closed(alert);
    let allowed = non_destructive_action_allowlist(alert);
    let verdict_safe_actions: Vec<String> = verdict_actions
        .into_iter()
        .filter(|id| allowed.iter().any(|a| a == id))
        .filter(|id| !already_closed || id != "mark_in_progress")
        .collect();
    let verdict_safe_primary = verdict_safe_actions.first().cloned();

    let filtered_actions: Vec<String> = parsed
        .recommended_actions
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|id| allowed.iter().any(|a| a == id))
        .filter(|id| !already_closed || id != "mark_in_progress")
        .collect();
    parsed.recommended_actions = if filtered_actions.is_empty() {
        verdict_safe_actions.clone()
    } else {
        filtered_actions
    };

    let mut chosen_primary = parsed
        .recommended_action_id
        .as_deref()
        .map(str::trim)
        .filter(|id| allowed.iter().any(|a| a == id))
        .filter(|id| !already_closed || *id != "mark_in_progress")
        .map(str::to_string);

    // High-confidence True Positive must not fall back to or keep `mark_in_progress`.
    if parsed.verdict == "true_positive"
        && parsed.confidence >= 75
        && chosen_primary.as_deref() == Some("mark_in_progress")
    {
        chosen_primary = verdict_safe_primary.clone();
    }
    parsed.recommended_action_id = chosen_primary.or(verdict_safe_primary);

    if already_closed {
        let closed_st = if alert.status.trim().is_empty() {
            "closed".to_string()
        } else {
            redact_secrets(alert.status.trim())
        };
        if is_open_status_value(&parsed.recommended_status) {
            parsed.recommended_status = closed_st.clone();
        }
        if parsed.recommended_action_id.as_deref() == Some("mark_in_progress") {
            parsed.recommended_action_id = None;
        }
        parsed
            .recommended_actions
            .retain(|a| a != "mark_in_progress");
        if crate::triage_rules::has_final_disposition(alert) {
            parsed.recommended_status = closed_st;
            parsed.recommended_disposition = redact_secrets(alert.disposition.trim());
            parsed.recommended_action_id = None;
            parsed.recommended_actions.clear();
        }
    }

    if parsed.draft_closeout_note.trim().is_empty() {
        let fallback_disp = if parsed.recommended_disposition.trim().is_empty() {
            parsed.verdict.as_str()
        } else {
            parsed.recommended_disposition.as_str()
        };
        let synthesized = build_draft_note(alert, fallback_disp, &parsed.executive_summary);
        parsed.draft_closeout_note = if synthesized.trim().is_empty() {
            redact_secrets(&baseline.draft_closeout_note)
        } else {
            redact_secrets(&synthesized)
        };
    }

    parsed.triaged_at = Some(Utc::now());
    parsed
}
