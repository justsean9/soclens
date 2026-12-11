//! Live ServiceNow `sys_choice` hydration with child-overrides-`task` inheritance,
//! cascading `dependent_value` preservation, and verified OOTB fallback choices.

use super::auth::ServiceNowConnector;
use super::models_extended::ServiceNowChoice;
use super::query::{is_optional_table_error, result_array, snow_val, validate_servicenow_table};
use crate::transport::HttpJsonTransport;
use crate::ConnectorError;
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use std::collections::{BTreeMap, HashSet};

const CHOICE_FIELDS: &str =
    "sys_id,name,element,value,label,dependent_value,sequence,inactive,language";
const CHOICE_ELEMENTS: &str =
    "state,category,subcategory,contact_type,priority,urgency,impact,close_code,resolution_code,type,risk";

fn mk_choice(value: &str, label: &str, dep: &str, seq: i32, table: &str) -> ServiceNowChoice {
    ServiceNowChoice {
        value: value.into(),
        label: label.into(),
        dependent_value: dep.into(),
        sequence: seq,
        source_table: table.into(),
    }
}

/// Verified OOTB fallback choices used only when live `sys_choice` is empty or ACL-restricted.
pub(crate) fn ootb_fallback_choices(table: &str) -> BTreeMap<String, Vec<ServiceNowChoice>> {
    let mut map = BTreeMap::new();
    let scale = || {
        vec![
            mk_choice("1", "1 - High", "", 1, "task"),
            mk_choice("2", "2 - Medium", "", 2, "task"),
            mk_choice("3", "3 - Low", "", 3, "task"),
        ]
    };
    map.insert("impact".into(), scale());
    map.insert("urgency".into(), scale());
    map.insert(
        "priority".into(),
        vec![
            mk_choice("1", "1 - Critical", "", 1, "task"),
            mk_choice("2", "2 - High", "", 2, "task"),
            mk_choice("3", "3 - Moderate", "", 3, "task"),
            mk_choice("4", "4 - Low", "", 4, "task"),
            mk_choice("5", "5 - Planning", "", 5, "task"),
        ],
    );
    map.insert(
        "contact_type".into(),
        vec![
            mk_choice("web", "Web", "", 1, table),
            mk_choice("email", "Email", "", 2, table),
            mk_choice("phone", "Phone", "", 3, table),
            mk_choice("chat", "Chat", "", 4, table),
            mk_choice("self-service", "Self-service", "", 5, table),
        ],
    );
    match table {
        "sn_customerservice_case" => {
            map.insert(
                "state".into(),
                vec![
                    mk_choice("1", "New", "", 1, table),
                    mk_choice("10", "Open", "", 2, table),
                    mk_choice("18", "Awaiting Info", "", 3, table),
                    mk_choice("6", "Resolved", "", 4, table),
                    mk_choice("3", "Closed", "", 5, table),
                    mk_choice("7", "Cancelled", "", 6, table),
                ],
            );
            map.insert(
                "category".into(),
                vec![
                    mk_choice("product", "Product", "", 1, table),
                    mk_choice("technical", "Technical", "", 2, table),
                    mk_choice("security", "Security", "", 3, table),
                    mk_choice("billing", "Billing", "", 4, table),
                    mk_choice("question", "Question", "", 5, table),
                ],
            );
            map.insert(
                "resolution_code".into(),
                vec![
                    mk_choice("Solved (Permanently)", "Solved (Permanently)", "", 1, table),
                    mk_choice("Solved (Workaround)", "Solved (Workaround)", "", 2, table),
                    mk_choice("False Positive", "False Positive", "", 3, table),
                    mk_choice(
                        "Not Solved (Not Reproducible)",
                        "Not Solved (Not Reproducible)",
                        "",
                        4,
                        table,
                    ),
                ],
            );
        }
        "sc_req_item" => {
            map.insert(
                "state".into(),
                vec![
                    mk_choice("-5", "Pending", "", 1, table),
                    mk_choice("1", "Open", "", 2, table),
                    mk_choice("2", "Work in Progress", "", 3, table),
                    mk_choice("3", "Closed Complete", "", 4, table),
                    mk_choice("4", "Closed Incomplete", "", 5, table),
                    mk_choice("7", "Closed Skipped", "", 6, table),
                ],
            );
        }
        "sn_si_incident" => {
            map.insert(
                "state".into(),
                vec![
                    mk_choice("10", "Draft", "", 1, table),
                    mk_choice("16", "Analysis", "", 2, table),
                    mk_choice("18", "Contain", "", 3, table),
                    mk_choice("19", "Eradicate", "", 4, table),
                    mk_choice("20", "Recover", "", 5, table),
                    mk_choice("100", "Review", "", 6, table),
                    mk_choice("3", "Closed", "", 7, table),
                    mk_choice("7", "Cancelled", "", 8, table),
                ],
            );
            map.insert(
                "close_code".into(),
                vec![
                    mk_choice("Solved (Permanently)", "Solved (Permanently)", "", 1, table),
                    mk_choice("False Positive", "False Positive", "", 2, table),
                ],
            );
        }
        "change_request" => {
            map.insert(
                "state".into(),
                vec![
                    mk_choice("-5", "New", "", 1, table),
                    mk_choice("-4", "Assess", "", 2, table),
                    mk_choice("-3", "Authorize", "", 3, table),
                    mk_choice("-2", "Scheduled", "", 4, table),
                    mk_choice("-1", "Implement", "", 5, table),
                    mk_choice("0", "Review", "", 6, table),
                    mk_choice("3", "Closed", "", 7, table),
                    mk_choice("4", "Cancelled", "", 8, table),
                ],
            );
            map.insert(
                "type".into(),
                vec![
                    mk_choice("standard", "Standard", "", 1, table),
                    mk_choice("normal", "Normal", "", 2, table),
                    mk_choice("emergency", "Emergency", "", 3, table),
                ],
            );
            map.insert(
                "category".into(),
                vec![
                    mk_choice("hardware", "Hardware", "", 1, table),
                    mk_choice("software", "Software", "", 2, table),
                    mk_choice("network", "Network", "", 3, table),
                    mk_choice("security", "Security", "", 4, table),
                    mk_choice("other", "Other", "", 5, table),
                ],
            );
            map.insert(
                "risk".into(),
                vec![
                    mk_choice("2", "High", "", 1, table),
                    mk_choice("3", "Moderate", "", 2, table),
                    mk_choice("4", "Low", "", 3, table),
                ],
            );
            map.insert(
                "close_code".into(),
                vec![
                    mk_choice("successful", "Successful", "", 1, table),
                    mk_choice("successful_issues", "Successful with issues", "", 2, table),
                    mk_choice("unsuccessful", "Unsuccessful", "", 3, table),
                ],
            );
        }
        _ => {
            map.insert(
                "state".into(),
                vec![
                    mk_choice("1", "New", "", 1, table),
                    mk_choice("2", "In Progress", "", 2, table),
                    mk_choice("3", "On Hold", "", 3, table),
                    mk_choice("6", "Resolved", "", 4, table),
                    mk_choice("7", "Closed", "", 5, table),
                    mk_choice("8", "Cancelled", "", 6, table),
                ],
            );
            map.insert(
                "category".into(),
                vec![
                    mk_choice("inquiry", "Inquiry / Help", "", 1, table),
                    mk_choice("software", "Software", "", 2, table),
                    mk_choice("hardware", "Hardware", "", 3, table),
                    mk_choice("network", "Network", "", 4, table),
                    mk_choice("database", "Database", "", 5, table),
                ],
            );
            map.insert(
                "close_code".into(),
                vec![
                    mk_choice("Solved (Permanently)", "Solved (Permanently)", "", 1, table),
                    mk_choice("Solved (Workaround)", "Solved (Workaround)", "", 2, table),
                    mk_choice("False Positive", "False Positive", "", 3, table),
                ],
            );
        }
    }
    map
}

/// Resolve `sys_choice` rows with ServiceNow child-overrides-`task` inheritance per element.
pub(crate) fn resolve_table_choices(
    rows: &[Value],
    target_table: &str,
) -> BTreeMap<String, Vec<ServiceNowChoice>> {
    let mut grouped: BTreeMap<String, Vec<ServiceNowChoice>> = BTreeMap::new();
    for r in rows {
        if snow_val(r, "inactive").eq_ignore_ascii_case("true") {
            continue;
        }
        let lang = snow_val(r, "language");
        if !lang.is_empty() && !lang.eq_ignore_ascii_case("en") {
            continue;
        }
        let elem = snow_val(r, "element").to_ascii_lowercase();
        let name = snow_val(r, "name").to_ascii_lowercase();
        if elem.is_empty() || (name != target_table && name != "task") {
            continue;
        }
        let value = snow_val(r, "value");
        let label = snow_val(r, "label");
        if value.is_empty() && label.is_empty() {
            continue;
        }
        let seq = snow_val(r, "sequence").parse::<i32>().unwrap_or(0);
        grouped.entry(elem).or_default().push(ServiceNowChoice {
            value: value.clone(),
            label: if label.is_empty() {
                value
            } else {
                redact_secrets(&label)
            },
            dependent_value: snow_val(r, "dependent_value"),
            sequence: seq,
            source_table: name,
        });
    }
    let mut resolved = BTreeMap::new();
    for (elem, entries) in grouped {
        let has_child = entries.iter().any(|c| c.source_table == target_table);
        let mut filtered: Vec<ServiceNowChoice> = entries
            .into_iter()
            .filter(|c| {
                if has_child {
                    c.source_table == target_table
                } else {
                    c.source_table == "task"
                }
            })
            .collect();
        filtered.sort_by(|a, b| {
            a.sequence
                .cmp(&b.sequence)
                .then_with(|| a.label.cmp(&b.label))
        });
        let mut seen = HashSet::new();
        filtered.retain(|c| seen.insert((c.value.clone(), c.dependent_value.clone())));
        if !filtered.is_empty() {
            resolved.insert(elem, filtered);
        }
    }
    for (elem, fallback) in ootb_fallback_choices(target_table) {
        resolved.entry(elem).or_insert(fallback);
    }
    resolved
}

impl ServiceNowConnector {
    pub(crate) async fn fetch_table_choices_strict_with_auth(
        &self,
        tx: &dyn HttpJsonTransport,
        base: &str,
        auth: &str,
        table: &str,
    ) -> Result<BTreeMap<String, Vec<ServiceNowChoice>>, ConnectorError> {
        let valid_table = validate_servicenow_table(table)?;
        let fq = format!(
            "nameIN{valid_table},task^elementIN{CHOICE_ELEMENTS}^inactive=false^ORinactiveISEMPTY^ORDERBYsequence"
        );
        let q = [
            ("sysparm_query", fq.as_str()),
            ("sysparm_fields", CHOICE_FIELDS),
            ("sysparm_limit", "500"),
            ("sysparm_display_value", "false"),
            ("sysparm_exclude_reference_link", "true"),
        ];
        let body = self.table_get(tx, base, "sys_choice", auth, &q).await?;
        Ok(resolve_table_choices(result_array(&body), valid_table))
    }

    pub async fn fetch_table_choices_with(
        &self,
        tx: &dyn HttpJsonTransport,
        table: &str,
    ) -> Result<BTreeMap<String, Vec<ServiceNowChoice>>, ConnectorError> {
        let valid_table = validate_servicenow_table(table)?;
        let base = self.config.validated_base_url()?;
        let auth = self.resolve_auth(tx, &base).await?;
        match self
            .fetch_table_choices_strict_with_auth(tx, &base, &auth, valid_table)
            .await
        {
            Ok(choices) => Ok(choices),
            Err(err) if is_optional_table_error(&err) => Ok(ootb_fallback_choices(valid_table)),
            Err(err) => Err(err),
        }
    }
}
