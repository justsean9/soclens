//! Hardened ServiceNow table allowlists, `sysparm_query` sanitization,
//! `sysparm_display_value=all` parsing, and closing-note formatting.

use crate::http_client::{validate_and_encode_path_segment, validate_outbound_url};
use crate::ConnectorError;
use serde_json::Value;
use soclens_core::redaction::redact_secrets;
use std::net::{Ipv4Addr, Ipv6Addr};
use url::Host;

pub const SNOW_RECORD_TABLES: &[&str] = &[
    "incident",
    "sn_customerservice_case",
    "sc_req_item",
    "sn_si_incident",
    "change_request",
];

pub const SNOW_REFERENCE_TABLES: &[&str] = &[
    "customer_account",
    "core_company",
    "customer_contact",
    "sys_user",
    "cmdb_model",
    "sys_user_group",
    "cmdb_ci",
    "sc_cat_item",
    "sc_request",
    "sys_choice",
    "sys_journal_field",
    "alm_asset",
    "service_entitlement",
    "ast_contract",
    "csm_consumer",
];

/// Validate a primary ServiceNow ticket/record table against the compile-time allowlist.
/// Fails closed on empty or non-allowlisted table names.
pub fn validate_servicenow_table(raw: &str) -> Result<&'static str, ConnectorError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "incident" => Ok("incident"),
        "sn_customerservice_case" => Ok("sn_customerservice_case"),
        "sc_req_item" => Ok("sc_req_item"),
        "sn_si_incident" => Ok("sn_si_incident"),
        "change_request" => Ok("change_request"),
        other => Err(ConnectorError::GuardBlocked(format!(
            "Unsupported ServiceNow table '{other}'; allowed: incident, sn_customerservice_case, sc_req_item, sn_si_incident, change_request."
        ))),
    }
}

/// Validate a read-only ServiceNow reference/hydration table against the compile-time allowlist.
pub fn validate_servicenow_reference_table(raw: &str) -> Result<&'static str, ConnectorError> {
    let norm = raw.trim().to_ascii_lowercase();
    SNOW_REFERENCE_TABLES
        .iter()
        .copied()
        .find(|allowed| *allowed == norm)
        .ok_or_else(|| {
            ConnectorError::GuardBlocked(format!(
                "Unsupported ServiceNow reference table '{norm}'."
            ))
        })
}

/// Detect invisible Unicode format/tag characters, line/paragraph separators, and BiDi controls.
pub fn is_forbidden_invisible_unicode(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}

fn check_no_ctrl_or_bidi(raw: &str, label: &str) -> Result<(), ConnectorError> {
    if raw.chars().any(char::is_control) {
        return Err(ConnectorError::GuardBlocked(format!(
            "ServiceNow {label} cannot contain control characters."
        )));
    }
    if raw.chars().any(is_forbidden_invisible_unicode) {
        return Err(ConnectorError::GuardBlocked(format!(
            "ServiceNow {label} cannot contain invisible or BiDi Unicode characters."
        )));
    }
    Ok(())
}

/// Fail-closed sanitizer for free-text ServiceNow `sysparm_query` LIKE operands.
/// Rejects control chars, BiDi/invisible Unicode, and `javascript:`/`^NQ`/`RLQUERY`/`SUBQUERY`
/// both BEFORE and AFTER stripping `^`, `@`, `%`, `*` metacharacters, and caps length to 128 chars.
pub fn sanitize_snow_query_term(raw: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    check_no_ctrl_or_bidi(trimmed, "query term")?;
    let low = trimmed.to_ascii_lowercase();
    for forbidden in ["javascript:", "^nq", "rlquery", "subquery"] {
        if low.contains(forbidden) {
            return Err(ConnectorError::GuardBlocked(format!(
                "ServiceNow query term contains forbidden directive '{forbidden}'."
            )));
        }
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| !matches!(c, '^' | '@' | '%' | '*' | '\r' | '\n'))
        .take(128)
        .collect();
    let clean_low = clean.to_ascii_lowercase();
    for forbidden in ["javascript:", "rlquery", "subquery"] {
        if clean_low.contains(forbidden) {
            return Err(ConnectorError::GuardBlocked(format!(
                "ServiceNow query term reconstructed forbidden directive '{forbidden}'."
            )));
        }
    }
    Ok(clean.trim().to_string())
}

/// Fail-closed sanitizer for exact-equality `sys_user` identity lookups (`user_name` or `email`).
/// Preserves valid email `'@'` characters while rejecting encoded-query metacharacters (`^`, `=`,
/// `!`, `~`, `;`, `*`, `%`), control/whitespace/BiDi chars, and ServiceNow script/subquery directives.
pub fn sanitize_snow_exact_identity(raw: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    check_no_ctrl_or_bidi(trimmed, "exact identity")?;
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(ConnectorError::GuardBlocked(
            "ServiceNow exact identity must be 1..=128 characters.".into(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '^' | '=' | '!' | '~' | ';' | '*' | '%'))
    {
        return Err(ConnectorError::GuardBlocked(
            "ServiceNow exact identity contains forbidden query or whitespace characters.".into(),
        ));
    }
    let low = trimmed.to_ascii_lowercase();
    for forbidden in ["javascript:", "rlquery", "subquery"] {
        if low.contains(forbidden) {
            return Err(ConnectorError::GuardBlocked(format!(
                "ServiceNow exact identity contains forbidden directive '{forbidden}'."
            )));
        }
    }
    Ok(trimmed.to_string())
}

/// Strict 32-character hexadecimal ServiceNow `sys_id` validator.
pub fn validate_snow_hex_sys_id(raw: &str) -> Result<String, ConnectorError> {
    let t = raw.trim();
    check_no_ctrl_or_bidi(t, "sys_id")?;
    if t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(t.to_ascii_lowercase())
    } else {
        Err(ConnectorError::GuardBlocked(
            "ServiceNow sys_id must be a 32-character hexadecimal GUID.".into(),
        ))
    }
}

/// Strict ServiceNow ticket number validator (`^[A-Za-z0-9_-]{3,40}$`).
pub fn validate_snow_ticket_number(raw: &str) -> Result<String, ConnectorError> {
    let t = raw.trim();
    check_no_ctrl_or_bidi(t, "ticket number")?;
    if (3..=40).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Ok(t.to_string())
    } else {
        Err(ConnectorError::GuardBlocked(
            "ServiceNow ticket number must match ^[A-Za-z0-9_-]{3,40}$.".into(),
        ))
    }
}

/// Backward-compatible path-segment validator for ServiceNow record IDs or ticket numbers.
pub fn validate_snow_sys_id(raw: &str) -> Result<String, ConnectorError> {
    check_no_ctrl_or_bidi(raw, "identifier")?;
    let encoded = validate_and_encode_path_segment(raw)?;
    if raw.contains('^') {
        return Err(ConnectorError::GuardBlocked(
            "ServiceNow identifier contains forbidden query delimiter '^'.".into(),
        ));
    }
    Ok(encoded)
}

/// Fail-closed validator for optional ServiceNow `extra_fields` keys.
/// Strictly allows only custom `u_*` columns (`^u_[a-z0-9_]{1,62}$`) to block privileged
/// lifecycle, approval, audit, or system column injection (`state`, `active`, `approval`, etc.).
pub fn validate_extra_field_name(raw: &str) -> Result<&str, ConnectorError> {
    if raw.len() < 3 || raw.len() > 64 || raw != raw.trim() {
        return Err(ConnectorError::GuardBlocked(
            "ServiceNow extra_fields key must be a 3..=64 char lowercase 'u_*' custom column."
                .into(),
        ));
    }
    if !raw.starts_with("u_") {
        return Err(ConnectorError::GuardBlocked(format!(
            "ServiceNow extra_fields key '{raw}' is forbidden; only custom 'u_*' columns are allowed."
        )));
    }
    let valid_chars = raw.as_bytes()[2..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_');
    if !valid_chars {
        return Err(ConnectorError::GuardBlocked(format!(
            "Invalid ServiceNow custom field name '{raw}'; must match ^u_[a-z0-9_]{{1,62}}$."
        )));
    }
    Ok(raw)
}

/// Validate Service Catalog variable submission keys (`^[A-Za-z_][A-Za-z0-9_]{0,63}$`).
pub fn validate_catalog_var_name(raw: &str) -> Result<&str, ConnectorError> {
    if raw.is_empty() || raw.len() > 64 || raw != raw.trim() {
        return Err(ConnectorError::GuardBlocked(
            "ServiceNow catalog variable name must be 1..=64 identifier chars.".into(),
        ));
    }
    let bytes = raw.as_bytes();
    let valid_chars = (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !valid_chars || raw.eq_ignore_ascii_case("javascript") {
        return Err(ConnectorError::GuardBlocked(format!(
            "Invalid ServiceNow catalog variable name '{raw}'."
        )));
    }
    Ok(raw)
}

/// Sanitize attachment file names against path traversal, control chars, and BiDi overrides.
pub fn sanitize_attachment_filename(raw: &str) -> Result<String, ConnectorError> {
    let t = raw.trim();
    if t.is_empty()
        || t.contains("..")
        || t.contains('/')
        || t.contains('\\')
        || t.chars().any(char::is_control)
        || t.chars().any(is_forbidden_invisible_unicode)
    {
        return Err(ConnectorError::GuardBlocked(
            "ServiceNow attachment filename contains forbidden path, control, or Unicode characters."
                .into(),
        ));
    }
    let clean: String = t
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(128)
        .collect();
    let final_name = clean.trim_matches('.');
    if final_name.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "ServiceNow attachment filename is empty after sanitization.".into(),
        ));
    }
    Ok(final_name.to_string())
}

fn scalar_to_trimmed_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

/// Parse BOTH `sysparm_display_value=all` (`{"value": "...", "display_value": "..."}`)
/// and plain scalar values into `(raw_value, display_value)`.
pub fn extract_dv_pair(row: &Value, key: &str) -> (String, String) {
    match row.get(key) {
        Some(Value::Object(obj)) => {
            let val = obj
                .get("value")
                .map(scalar_to_trimmed_string)
                .unwrap_or_default();
            let disp = obj
                .get("display_value")
                .map(scalar_to_trimmed_string)
                .unwrap_or_default();
            match (val.is_empty(), disp.is_empty()) {
                (false, false) => (val, disp),
                (false, true) => (val.clone(), val),
                (true, false) => (disp.clone(), disp),
                (true, true) => (String::new(), String::new()),
            }
        }
        Some(other) => {
            let s = scalar_to_trimmed_string(other);
            (s.clone(), s)
        }
        None => (String::new(), String::new()),
    }
}

pub(crate) fn snow_val(row: &Value, key: &str) -> String {
    extract_dv_pair(row, key).0
}

pub(crate) fn snow_disp(row: &Value, key: &str) -> String {
    extract_dv_pair(row, key).1
}

/// Build the canonical redacted source-portal closing note:
/// `"{Description}. Escalated via {CASENUMBER}"`.
pub fn format_escalated_closing_note(
    ai_description: &str,
    fallback_description: &str,
    snow_number: &str,
) -> String {
    let raw_desc = if !ai_description.trim().is_empty() {
        ai_description.trim()
    } else if !fallback_description.trim().is_empty() {
        fallback_description.trim()
    } else {
        "Alert escalated to ServiceNow"
    };
    let redacted_desc = redact_secrets(raw_desc);
    let trimmed_desc = redacted_desc
        .trim()
        .trim_end_matches(|c: char| c.is_whitespace() || c == '.');
    let clean_desc = if trimmed_desc.is_empty() {
        "Alert escalated to ServiceNow"
    } else {
        trimmed_desc
    };
    let clean_num = redact_secrets(snow_number.trim());
    let clean_num = clean_num.trim();
    if clean_num.is_empty() {
        clean_desc.to_string()
    } else {
        redact_secrets(&format!("{clean_desc}. Escalated via {clean_num}"))
    }
}

pub(crate) fn require_term(query: &str, msg: &str) -> Result<String, ConnectorError> {
    let term = sanitize_snow_query_term(query)?;
    if term.is_empty() {
        return Err(ConnectorError::GuardBlocked(msg.into()));
    }
    Ok(term)
}

pub(crate) fn result_array(body: &Value) -> &[Value] {
    body.get("result")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

pub(crate) fn kv(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).into(), (*v).into()))
        .collect()
}

pub(crate) fn is_optional_table_error(err: &ConnectorError) -> bool {
    matches!(
        err,
        ConnectorError::Upstream {
            status: 400 | 403 | 404,
            ..
        }
    )
}

/// Build a safely validated/percent-encoded ServiceNow `nav_to.do` record URL.
/// Validates `table` internally via `validate_servicenow_table` (plus `"sc_request"` for catalog orders)
/// and fails closed to an empty string on any non-allowlisted table name.
pub(crate) fn build_snow_record_url(base_url: &str, table: &str, sys_id: &str) -> String {
    let id = sys_id.trim();
    if base_url.is_empty() || id.is_empty() {
        return String::new();
    }
    let trimmed_table = table.trim();
    if trimmed_table.is_empty() {
        return String::new();
    }
    let safe_table = match validate_servicenow_table(trimmed_table) {
        Ok(t) => t,
        Err(_) if trimmed_table.eq_ignore_ascii_case("sc_request") => "sc_request",
        Err(_) => return String::new(),
    };
    let safe_id = validate_snow_hex_sys_id(id)
        .or_else(|_| validate_snow_sys_id(id))
        .unwrap_or_else(|_| {
            percent_encoding::utf8_percent_encode(id, percent_encoding::NON_ALPHANUMERIC)
                .to_string()
        });
    format!("{base_url}/nav_to.do?uri={safe_table}.do?sys_id={safe_id}")
}

fn is_blocked_snow_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || o[0] == 0
        || o == [100, 100, 100, 200]
        || o == [168, 63, 129, 16]
}

fn is_blocked_snow_v6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_blocked_snow_v4(v4);
    }
    if let Some(v4) = v6.to_ipv4() {
        return is_blocked_snow_v4(v4);
    }
    let seg = v6.segments();
    let is_ipv4_translated =
        seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0xffff && seg[5] == 0;
    let is_nat64_wk = seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0;
    if is_ipv4_translated || is_nat64_wk {
        let v4 = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_blocked_snow_v4(v4);
    }
    let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
    let is_aws_imds_v6 = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
    let is_nat64_local = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001;
    let is_6to4 = seg[0] == 0x2002;
    let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
    v6.is_unspecified()
        || v6.is_multicast()
        || is_link_local
        || is_aws_imds_v6
        || is_nat64_local
        || is_6to4
        || is_teredo
}

pub fn validate_servicenow_url(raw: &str, label: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.chars().any(is_forbidden_invisible_unicode) {
        return Err(ConnectorError::GuardBlocked(format!(
            "ServiceNow {label} cannot contain invisible or BiDi Unicode characters."
        )));
    }
    let parsed = validate_outbound_url(trimmed)?;
    let has_at_in_authority = trimmed
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|auth| auth.contains('@'));
    if !parsed.username().is_empty() || parsed.password().is_some() || has_at_in_authority {
        return Err(ConnectorError::GuardBlocked(format!(
            "ServiceNow {label} must not embed credentials."
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConnectorError::GuardBlocked(format!(
            "ServiceNow {label} must not contain query strings or URL fragments."
        )));
    }
    match parsed.host() {
        Some(Host::Ipv4(v4)) if is_blocked_snow_v4(v4) => {
            return Err(ConnectorError::GuardBlocked(format!(
                "ServiceNow {label} targets a blocked link-local/metadata/unspecified IP address."
            )));
        }
        Some(Host::Ipv6(v6)) if is_blocked_snow_v6(v6) => {
            return Err(ConnectorError::GuardBlocked(format!(
                "ServiceNow {label} targets a blocked link-local/metadata/unspecified IPv6 address."
            )));
        }
        Some(Host::Domain(domain)) => {
            let norm = domain.trim_end_matches('.').to_ascii_lowercase();
            if matches!(
                norm.as_str(),
                "metadata.google.internal" | "metadata.goog" | "metadata" | "instance-data"
            ) {
                return Err(ConnectorError::GuardBlocked(format!(
                    "ServiceNow {label} targets a blocked cloud metadata hostname."
                )));
            }
        }
        None => {
            return Err(ConnectorError::GuardBlocked(format!(
                "ServiceNow {label} must include a valid host."
            )));
        }
        _ => {}
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_snow_record_url_validates_table_and_fails_closed_on_invalid_tables() {
        let base = "https://acme.service-now.example.com";
        let id = "11223344556677889900aabbccddeeff";
        assert_eq!(
            build_snow_record_url(base, "incident", id),
            format!("{base}/nav_to.do?uri=incident.do?sys_id={id}")
        );
        assert_eq!(
            build_snow_record_url(base, "CHANGE_REQUEST", id),
            format!("{base}/nav_to.do?uri=change_request.do?sys_id={id}")
        );
        assert_eq!(
            build_snow_record_url(base, "sc_request", id),
            format!("{base}/nav_to.do?uri=sc_request.do?sys_id={id}")
        );
        for bad_table in [
            "",
            "sys_user",
            "sys_user_password",
            "../incident",
            "incident&uri=javascript:alert(1)",
            "incident.do?foo=bar",
        ] {
            assert!(
                build_snow_record_url(base, bad_table, id).is_empty(),
                "expected empty URL for disallowed table {bad_table:?}"
            );
        }
    }
}
