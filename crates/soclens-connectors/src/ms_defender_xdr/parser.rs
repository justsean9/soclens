//! Microsoft Defender XDR incident parser and classification/determination mappers.

use super::{guard, Res};
use crate::email_util::{json_rfc3339_at, json_str_at, redact_json_value};
use crate::provider::compute_alert_fingerprint;
use crate::tenable::{ev_fact, or_def};
use chrono::Utc;
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EndpointEvidence, NormalizedAlertEvidence, NormalizedObservable,
};

pub(super) fn map_classification(raw: &str) -> Res<&'static str> {
    match raw.trim().to_ascii_lowercase().replace('_', "").as_str() {
        "truepositive" => Ok("truePositive"),
        "falsepositive" => Ok("falsePositive"),
        "informationalexpectedactivity" | "benignpositive" | "informational" => {
            Ok("informationalExpectedActivity")
        }
        "unknown" | "undetermined" => Ok("unknown"),
        other => Err(guard(format!(
            "Unsupported Defender XDR classification '{other}'."
        ))),
    }
}

pub(super) fn map_determination(raw: &str) -> Res<&'static str> {
    const ALLOWED: &str = "unknown,apt,malware,securityPersonnel,securityTesting,unwantedSoftware,other,multiStagedAttack,compromisedUser,phishing,maliciousUserActivity,clean,insufficientData,confirmedUserActivity,lineOfBusinessApplication";
    ALLOWED
        .split(',')
        .find(|&a| a == raw.trim())
        .ok_or_else(|| {
            guard(format!(
                "Unsupported Defender XDR determination '{}'.",
                raw.trim()
            ))
        })
}

pub fn parse_defender_incident_row(
    row: &Value,
    ws_id: &str,
    default_tenant: &str,
) -> AlertQueueItem {
    let p = |ptrs: &[&str]| json_str_at(row, ptrs);
    let ext_id = or_def(&p(&["/id", "/incidentId"]), "unknown");
    let tenant_id = or_def(&or_def(&p(&["/tenantId"]), default_tenant), "global");
    let title = redact_secrets(&or_def(
        &p(&["/displayName", "/title"]),
        &format!("Microsoft Defender XDR Incident #{ext_id}"),
    ));
    let sev = p(&["/severity"]).to_ascii_lowercase();
    let severity = match sev.as_str() {
        "critical" | "high" | "low" => sev,
        "informational" => "info".into(),
        _ => "medium".into(),
    };
    let st = p(&["/status"]).to_ascii_lowercase();
    let status = match st.as_str() {
        "resolved" | "redirected" => st,
        "inprogress" | "in_progress" => "in_progress".into(),
        _ => "active".into(),
    };
    let cls = p(&["/classification"]);
    let disposition = match cls.to_ascii_lowercase().as_str() {
        "truepositive" => "true_positive",
        "falsepositive" => "false_positive",
        "informationalexpectedactivity" => "benign_positive",
        _ => "undetermined",
    }
    .into();
    let host = p(&["/alerts/0/evidence/0/deviceDnsName", "/alerts/0/machineId"]);
    let (mut entities, mut observables) = (Vec::new(), Vec::new());
    if !host.is_empty() {
        entities.push(host.clone());
        observables.push(NormalizedObservable {
            kind: "host".into(),
            value: host.clone(),
            role: "endpoint".into(),
            reputation: "unknown".into(),
            detail: String::new(),
        });
    }
    let fb = format!("Defender XDR incident ({severity}, status={status}, classification={cls})");
    let summary = redact_secrets(&or_def(&p(&["/description"]), &fb));
    let fp = compute_alert_fingerprint(
        &AlertSource::MicrosoftDefenderXdr,
        &tenant_id,
        &[&ext_id, &title],
    );
    AlertQueueItem {
        id: format!("mde_{ext_id}"),
        workspace_id: ws_id.into(),
        source: AlertSource::MicrosoftDefenderXdr,
        external_id: ext_id,
        title,
        severity,
        status,
        disposition,
        assignee: p(&["/assignedTo"]),
        tenant_id: tenant_id.clone(),
        entities,
        summary,
        raw_json: redact_json_value(row),
        occurred_at: json_rfc3339_at(row, &["/createdDateTime", "/lastUpdateDateTime"]),
        updated_at: Utc::now(),
        source_label: "Microsoft Defender XDR".into(),
        source_category: "edr".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "endpoint_process".into(),
            endpoint: Some(EndpointEvidence {
                hostname: host,
                classification: cls.clone(),
                ..EndpointEvidence::default()
            }),
            facts: vec![
                ev_fact("Tenant", tenant_id, "overview"),
                ev_fact("Classification", cls, "triage"),
                ev_fact("Determination", p(&["/determination"]), "triage"),
            ],
            observables,
            ..NormalizedAlertEvidence::default()
        }),
        fingerprint: fp,
        ..AlertQueueItem::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_defender_incident_row_maps_critical_and_other_severities() {
        for (raw, expected) in [
            ("critical", "critical"),
            ("Critical", "critical"),
            ("high", "high"),
            ("medium", "medium"),
            ("low", "low"),
            ("informational", "info"),
            ("unknown", "medium"),
        ] {
            let row = json!({
                "id": "inc-100",
                "displayName": "Test Incident",
                "severity": raw,
                "status": "active",
                "classification": "truePositive"
            });
            let alert = parse_defender_incident_row(&row, "ws_1", "tenant-a");
            assert_eq!(
                alert.severity, expected,
                "expected Defender severity {raw:?} -> {expected:?}"
            );
        }
    }
}
