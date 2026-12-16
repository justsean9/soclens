//! ServiceNow JSON row parsers and status/severity normalizers across
//! ITSM Incidents, CSM Cases, Service Catalog RITMs, and SecOps SIRs.

use super::models::{
    ServiceNowAttachment, ServiceNowCi, ServiceNowGroup, ServiceNowIncident,
    ServiceNowJournalEntry, ServiceNowUser,
};
use super::query::{build_snow_record_url, snow_disp, snow_val};
use crate::email_util::redact_json_value;
use crate::provider::compute_alert_fingerprint;
use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::Value;
use soclens_core::ioc::{extract_iocs, IocKind};
use soclens_core::redaction::redact_secrets;
use soclens_core::{
    AlertQueueItem, AlertSource, EvidenceFact, NormalizedAlertEvidence, NormalizedObservable,
};

pub fn normalize_snow_severity(priority: &str, impact: &str, urgency: &str) -> String {
    match priority.trim().to_ascii_lowercase().as_str() {
        "1" | "1 - critical" | "critical" => return "critical".into(),
        "2" | "2 - high" | "high" => return "high".into(),
        "3" | "3 - moderate" | "moderate" | "medium" => return "medium".into(),
        "4" | "4 - low" | "low" => return "low".into(),
        "5" | "5 - planning" | "planning" | "info" => return "info".into(),
        _ => {}
    }
    let imp = impact.trim().parse::<u8>().unwrap_or(3);
    let urg = urgency.trim().parse::<u8>().unwrap_or(3);
    match imp.saturating_add(urg) {
        0..=2 => "critical",
        3 => "high",
        4 => "medium",
        _ => "low",
    }
    .into()
}

pub fn normalize_snow_status(table: &str, state: &str, label: &str) -> String {
    let st = state.trim();
    let lbl = label.trim().to_ascii_lowercase();
    match table {
        "sn_si_incident" => match st {
            "10" => "new",
            "16" | "18" | "19" | "20" => "in_progress",
            "100" => "resolved",
            "3" => "closed",
            "7" => "cancelled",
            _ => match lbl.as_str() {
                "draft" => "new",
                "closed" => "closed",
                "cancelled" | "canceled" => "cancelled",
                "review" => "resolved",
                _ => "in_progress",
            },
        },
        "sn_customerservice_case" => match st {
            "1" => "new",
            "10" => "in_progress",
            "18" => "on_hold",
            "6" => "resolved",
            "3" => "closed",
            "7" => "cancelled",
            _ => match lbl.as_str() {
                "new" => "new",
                "awaiting info" | "on hold" => "on_hold",
                "resolved" => "resolved",
                "closed" => "closed",
                "cancelled" | "canceled" => "cancelled",
                _ => "in_progress",
            },
        },
        "sc_req_item" => match st {
            "-5" => "on_hold",
            "1" => "new",
            "2" => "in_progress",
            "3" | "4" => "closed",
            "7" => "cancelled",
            _ => match lbl.as_str() {
                "pending" => "on_hold",
                "open" => "new",
                "closed complete" | "closed incomplete" => "closed",
                "closed skipped" | "cancelled" | "canceled" => "cancelled",
                _ => "in_progress",
            },
        },
        "change_request" => match st {
            "-5" => "new",
            "-4" | "-2" | "-1" => "in_progress",
            "-3" => "on_hold",
            "0" => "resolved",
            "3" => "closed",
            "4" => "cancelled",
            _ => match lbl.as_str() {
                "new" | "draft" => "new",
                "authorize" | "on hold" => "on_hold",
                "review" => "resolved",
                "closed" => "closed",
                "cancelled" | "canceled" => "cancelled",
                _ => "in_progress",
            },
        },
        _ => match st {
            "1" => "new",
            "2" => "in_progress",
            "3" => "on_hold",
            "6" => "resolved",
            "7" => "closed",
            "8" => "cancelled",
            _ => match lbl.as_str() {
                "new" => "new",
                "on hold" => "on_hold",
                "resolved" => "resolved",
                "closed" => "closed",
                "cancelled" | "canceled" => "cancelled",
                _ => "in_progress",
            },
        },
    }
    .into()
}

fn parse_snow_timestamp(raw: &str) -> DateTime<Utc> {
    let t = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(t) {
        return dt.with_timezone(&Utc);
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S") {
        return DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc);
    }
    Utc::now()
}

pub fn parse_servicenow_incident(row: &Value, table: &str, base_url: &str) -> ServiceNowIncident {
    let sys_id = snow_val(row, "sys_id");
    let url = build_snow_record_url(base_url, table, &sys_id);
    let account = snow_disp(row, "account");
    let raw_company = snow_disp(row, "company");
    let req_company = {
        let flat = snow_disp(row, "requested_for.company");
        if !flat.is_empty() {
            flat
        } else {
            row.get("requested_for")
                .map(|v| snow_disp(v, "company"))
                .unwrap_or_default()
        }
    };
    let company = if !raw_company.is_empty() {
        raw_company
    } else if !account.is_empty() {
        account.clone()
    } else {
        req_company
    };
    let contact = snow_disp(row, "contact");
    let requested_for = snow_disp(row, "requested_for");
    let requested_by = snow_disp(row, "requested_by");
    let raw_caller = snow_disp(row, "caller_id");
    let caller_id = if !raw_caller.is_empty() {
        raw_caller
    } else if !contact.is_empty() {
        contact.clone()
    } else if !requested_for.is_empty() {
        requested_for.clone()
    } else {
        requested_by
    };
    let resolution_code = snow_disp(row, "resolution_code");
    let raw_close = snow_disp(row, "close_code");
    let close_code = if !raw_close.is_empty() {
        raw_close
    } else {
        resolution_code.clone()
    };
    let raw_change_type = snow_val(row, "type");
    let change_type = if !raw_change_type.is_empty() {
        raw_change_type
    } else {
        snow_val(row, "change_type")
    };
    ServiceNowIncident {
        sys_id,
        number: snow_disp(row, "number"),
        table: table.to_string(),
        short_description: redact_secrets(&snow_disp(row, "short_description")),
        description: redact_secrets(&snow_disp(row, "description")),
        state: snow_val(row, "state"),
        state_label: snow_disp(row, "state"),
        priority: snow_val(row, "priority"),
        impact: snow_val(row, "impact"),
        urgency: snow_val(row, "urgency"),
        category: snow_disp(row, "category"),
        subcategory: snow_disp(row, "subcategory"),
        contact_type: snow_disp(row, "contact_type"),
        assignment_group: snow_disp(row, "assignment_group"),
        assigned_to: snow_disp(row, "assigned_to"),
        caller_id,
        cmdb_ci: snow_disp(row, "cmdb_ci"),
        company,
        account,
        contact,
        product: snow_disp(row, "product"),
        close_code,
        resolution_code,
        close_notes: redact_secrets(&snow_disp(row, "close_notes")),
        request_number: snow_disp(row, "request"),
        cat_item: snow_disp(row, "cat_item"),
        requested_for,
        stage: snow_disp(row, "stage"),
        change_type,
        justification: redact_secrets(&snow_disp(row, "justification")),
        backout_plan: redact_secrets(&snow_disp(row, "backout_plan")),
        implementation_plan: redact_secrets(&snow_disp(row, "implementation_plan")),
        test_plan: redact_secrets(&snow_disp(row, "test_plan")),
        risk_impact_analysis: redact_secrets(&snow_disp(row, "risk_impact_analysis")),
        created_on: snow_val(row, "sys_created_on"),
        updated_on: snow_val(row, "sys_updated_on"),
        url,
    }
}

fn fact(label: &str, value: impl Into<String>, group: &str) -> EvidenceFact {
    EvidenceFact {
        label: label.into(),
        value: value.into(),
        group: group.into(),
    }
}

pub fn parse_servicenow_incident_to_alert(
    row: &Value,
    table: &str,
    base_url: &str,
    workspace_id: &str,
) -> AlertQueueItem {
    let inc = parse_servicenow_incident(row, table, base_url);
    let ext_id = if !inc.sys_id.is_empty() {
        inc.sys_id.clone()
    } else if !inc.number.is_empty() {
        inc.number.clone()
    } else {
        "unknown".into()
    };
    let title = if !inc.number.is_empty() && !inc.short_description.is_empty() {
        format!("[{}] {}", inc.number, inc.short_description)
    } else if !inc.short_description.is_empty() {
        inc.short_description.clone()
    } else {
        format!("ServiceNow {table} {ext_id}")
    };
    let tenant_id = if inc.company.is_empty() {
        "global".into()
    } else {
        inc.company.clone()
    };
    let severity = normalize_snow_severity(&inc.priority, &inc.impact, &inc.urgency);
    let status = normalize_snow_status(table, &inc.state, &inc.state_label);
    let combined = format!("{}\n{}", inc.short_description, inc.description);
    let mut entities = Vec::new();
    for val in [
        &inc.number,
        &inc.cmdb_ci,
        &inc.assigned_to,
        &inc.account,
        &inc.request_number,
    ] {
        if !val.is_empty() && !entities.contains(val) {
            entities.push(val.clone());
        }
    }
    let mut observables = Vec::new();
    for ioc in extract_iocs(&combined).into_iter().take(24) {
        if !entities.contains(&ioc.value) {
            entities.push(ioc.value.clone());
        }
        let kind = match ioc.kind {
            IocKind::Ipv4 => "ip",
            IocKind::Sha256 => "sha256",
            IocKind::Sha1 => "sha1",
            IocKind::Md5 => "md5",
            IocKind::Domain => "domain",
            IocKind::Url => "url",
            IocKind::Cve => "cve",
            IocKind::Email => "email",
        };
        observables.push(NormalizedObservable {
            kind: kind.into(),
            value: ioc.value,
            role: "indicator".into(),
            reputation: "unknown".into(),
            detail: format!("Extracted from ServiceNow {table}"),
        });
    }
    let mut facts = vec![
        fact("Table", table, "itsm"),
        fact("Ticket Number", &inc.number, "itsm"),
        fact("Priority", &inc.priority, "itsm"),
        fact("Assignment Group", &inc.assignment_group, "itsm"),
    ];
    for (lbl, val, grp) in [
        ("Account", &inc.account, "itsm"),
        ("Contact", &inc.contact, "itsm"),
        ("Product", &inc.product, "asset"),
        ("Catalog Item", &inc.cat_item, "itsm"),
        ("Parent Request", &inc.request_number, "itsm"),
        ("Change Type", &inc.change_type, "itsm"),
        ("CMDB CI", &inc.cmdb_ci, "asset"),
        ("Ticket URL", &inc.url, "itsm"),
    ] {
        if !val.is_empty() {
            facts.push(fact(lbl, val, grp));
        }
    }
    let summary = if inc.description.is_empty() {
        inc.short_description.clone()
    } else {
        inc.description.chars().take(500).collect()
    };
    let fp_parts = [table, inc.number.as_str(), inc.short_description.as_str()];
    let fingerprint = compute_alert_fingerprint(&AlertSource::ServiceNow, &tenant_id, &fp_parts);
    AlertQueueItem {
        id: format!("snow_{ext_id}"),
        workspace_id: workspace_id.into(),
        source: AlertSource::ServiceNow,
        external_id: ext_id,
        title: redact_secrets(&title),
        severity,
        status,
        disposition: "undetermined".into(),
        assignee: inc.assigned_to,
        tenant_id,
        entities,
        summary: redact_secrets(&summary),
        raw_json: redact_json_value(row),
        occurred_at: parse_snow_timestamp(&inc.created_on),
        updated_at: parse_snow_timestamp(&inc.updated_on),
        unread: true,
        source_label: "ServiceNow".into(),
        source_category: "itsm".into(),
        evidence: Some(NormalizedAlertEvidence {
            ui_card_type: "generic_kv".into(),
            facts,
            observables,
            ..NormalizedAlertEvidence::default()
        }),
        fingerprint,
        ..AlertQueueItem::default()
    }
}

pub(crate) fn parse_journal_entry(r: &Value) -> ServiceNowJournalEntry {
    ServiceNowJournalEntry {
        sys_id: snow_val(r, "sys_id"),
        element: snow_val(r, "element"),
        value: redact_secrets(&snow_val(r, "value")),
        created_by: snow_disp(r, "sys_created_by"),
        created_on: snow_val(r, "sys_created_on"),
    }
}

pub(crate) fn parse_ci(r: &Value) -> ServiceNowCi {
    ServiceNowCi {
        sys_id: snow_val(r, "sys_id"),
        name: snow_disp(r, "name"),
        sys_class_name: snow_disp(r, "sys_class_name"),
        ip_address: snow_val(r, "ip_address"),
        fqdn: snow_val(r, "fqdn"),
        host_name: snow_val(r, "host_name"),
        os: snow_disp(r, "os"),
        install_status: snow_disp(r, "install_status"),
        operational_status: snow_disp(r, "operational_status"),
        environment: snow_disp(r, "environment"),
        owned_by: snow_disp(r, "owned_by"),
        support_group: snow_disp(r, "support_group"),
    }
}

pub(crate) fn parse_user(r: &Value) -> ServiceNowUser {
    ServiceNowUser {
        sys_id: snow_val(r, "sys_id"),
        user_name: snow_val(r, "user_name"),
        name: snow_disp(r, "name"),
        first_name: snow_val(r, "first_name"),
        last_name: snow_val(r, "last_name"),
        email: snow_val(r, "email"),
        active: !snow_val(r, "active").eq_ignore_ascii_case("false"),
        title: snow_val(r, "title"),
        department: snow_disp(r, "department"),
        company: snow_disp(r, "company"),
        phone: snow_val(r, "phone"),
    }
}

pub(crate) fn parse_group(r: &Value) -> ServiceNowGroup {
    ServiceNowGroup {
        sys_id: snow_val(r, "sys_id"),
        name: snow_disp(r, "name"),
        description: redact_secrets(&snow_val(r, "description")),
        email: snow_val(r, "email"),
        manager: snow_disp(r, "manager"),
        active: !snow_val(r, "active").eq_ignore_ascii_case("false"),
    }
}

pub(crate) fn parse_attachment(
    body: &Value,
    table: &str,
    clean_id: String,
    safe_file: String,
    mime: &str,
) -> ServiceNowAttachment {
    let res = body.get("result").unwrap_or(&Value::Null);
    let resp_file = snow_val(res, "file_name");
    ServiceNowAttachment {
        sys_id: snow_val(res, "sys_id"),
        file_name: if resp_file.is_empty() {
            safe_file
        } else {
            redact_secrets(&resp_file)
        },
        table_name: table.into(),
        table_sys_id: clean_id,
        content_type: mime.into(),
        size_bytes: snow_val(res, "size_bytes").parse::<u64>().unwrap_or(0),
    }
}
