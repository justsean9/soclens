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
    let mut push_obs = |kind: &str, val: &str, role: &str, detail: &str| {
        let clean = val.trim();
        if clean.is_empty() {
            return;
        }
        if !entities
            .iter()
            .any(|e: &String| e.eq_ignore_ascii_case(clean))
        {
            entities.push(clean.to_string());
        }
        if !observables
            .iter()
            .any(|o: &NormalizedObservable| o.value.eq_ignore_ascii_case(clean))
        {
            observables.push(NormalizedObservable {
                kind: kind.into(),
                value: clean.to_string(),
                role: role.into(),
                reputation: "unknown".into(),
                detail: detail.into(),
            });
        }
    };
    push_obs("host", &host, "endpoint", "Defender XDR device");
    let mut mitre_techniques: Vec<String> = Vec::new();
    let mut proc_name = String::new();
    let mut cmd_line = String::new();
    let mut user_name = String::new();
    let mut file_sha256 = String::new();
    if let Some(alerts) = row.get("alerts").and_then(Value::as_array) {
        for al in alerts.iter().take(10) {
            if let Some(techs) = al.get("mitreTechniques").and_then(Value::as_array) {
                for t in techs.iter().filter_map(Value::as_str) {
                    if !mitre_techniques.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                        mitre_techniques.push(t.to_string());
                    }
                }
            }
            if let Some(evs) = al.get("evidence").and_then(Value::as_array) {
                for ev in evs.iter().take(24) {
                    if let Some(d) = ev.get("deviceDnsName").and_then(Value::as_str) {
                        push_obs("host", d, "endpoint", "Defender device");
                    }
                    if let Some(ip) = ev.get("ipAddress").and_then(Value::as_str) {
                        push_obs("ip", ip, "network", "Defender IP evidence");
                    }
                    if let Some(u) = ev
                        .pointer("/userAccount/userPrincipalName")
                        .or_else(|| ev.pointer("/userAccount/accountName"))
                        .and_then(Value::as_str)
                    {
                        if user_name.is_empty() {
                            user_name = u.to_string();
                        }
                        push_obs("user", u, "actor", "Defender user");
                    }
                    if let Some(fnm) = ev
                        .pointer("/fileDetails/fileName")
                        .or_else(|| ev.pointer("/imageFile/fileName"))
                        .and_then(Value::as_str)
                    {
                        if proc_name.is_empty() {
                            proc_name = fnm.to_string();
                        }
                        push_obs("process", fnm, "process", "Defender file/process");
                    }
                    if let Some(sh) = ev
                        .pointer("/fileDetails/sha256")
                        .or_else(|| ev.pointer("/imageFile/sha256"))
                        .and_then(Value::as_str)
                    {
                        if file_sha256.is_empty() {
                            file_sha256 = sh.to_string();
                        }
                        push_obs("hash", sh, "artifact", "Defender SHA-256");
                    }
                    if cmd_line.is_empty() {
                        if let Some(cmd) = ev.get("processCommandLine").and_then(Value::as_str) {
                            cmd_line = cmd.to_string();
                        }
                    }
                    if let Some(url) = ev.get("url").and_then(Value::as_str) {
                        push_obs("url", &redact_secrets(url), "network", "Defender URL");
                    }
                }
            }
        }
    }
    for t in &mitre_techniques {
        push_obs("mitre_technique", t, "technique", "MITRE ATT&CK");
    }
    let fb = format!("Defender XDR incident ({severity}, status={status}, classification={cls})");
    let summary = redact_secrets(&or_def(&p(&["/description"]), &fb));
    let fp = compute_alert_fingerprint(
        &AlertSource::MicrosoftDefenderXdr,
        &tenant_id,
        &[&ext_id, &title],
    );
    let mut facts = Vec::new();
    if !cls.is_empty() {
        facts.push(ev_fact("Classification", cls.clone(), "triage"));
    }
    let det = p(&["/determination"]);
    if !det.is_empty() {
        facts.push(ev_fact("Determination", det, "triage"));
    }
    if !mitre_techniques.is_empty() {
        facts.push(ev_fact("MITRE", mitre_techniques.join(", "), "siem"));
    }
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
            endpoint: (!host.is_empty()
                || !proc_name.is_empty()
                || !cmd_line.is_empty()
                || !user_name.is_empty())
            .then(|| EndpointEvidence {
                hostname: host,
                username: user_name,
                process_name: proc_name,
                command_line: redact_secrets(&cmd_line),
                sha256: file_sha256,
                classification: cls,
                ..EndpointEvidence::default()
            }),
            facts,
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
