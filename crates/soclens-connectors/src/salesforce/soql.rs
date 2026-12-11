//! Bounded read-only SOQL query guard, identifier validation, and safe filter builder.

use super::models::SalesforceCaseFilter;
use crate::servicenow::is_forbidden_invisible_unicode;
use crate::ConnectorError;

pub const MAX_SOQL_LEN: usize = 4096;
pub const DEFAULT_SOQL_LIMIT: usize = 50;
pub const MAX_SOQL_LIMIT: usize = 200;
const MAX_SOQL_OFFSET: usize = 2000;
const MAX_FILTER_TERM_LEN: usize = 128;

pub const ALLOWED_SOQL_OBJECTS: &[&str] =
    &["Case", "CaseComment", "Account", "Contact", "User", "Group"];

const FORBIDDEN_SOQL_KEYWORDS: &[&str] = &[
    "INSERT", "UPDATE", "UPSERT", "DELETE", "MERGE", "UNDELETE", "DROP", "ALTER", "CREATE",
    "TRUNCATE", "EXEC", "EXECUTE", "GRANT", "REVOKE", "FOR", "UNION", "INTO", "CALL", "SET",
    "LOCK", "FIND", "SOSL",
];

/// Validate a 15- or 18-character ASCII alphanumeric Salesforce record ID.
pub fn validate_sf_id(raw: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if !(trimmed.len() == 15 || trimmed.len() == 18)
        || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "Invalid Salesforce record ID '{}'; expected 15 or 18 ASCII alphanumeric characters.",
            trimmed.chars().take(32).collect::<String>()
        )));
    }
    Ok(trimmed.to_string())
}

/// Validate a Salesforce field name for custom extra_fields on Case writes.
pub fn validate_sf_field_name(raw: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 80 {
        return Err(ConnectorError::GuardBlocked(
            "Invalid Salesforce field name length.".into(),
        ));
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphabetic()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "Invalid Salesforce field identifier '{trimmed}'."
        )));
    }
    Ok(trimmed.to_string())
}

/// Escape a string literal for safe embedding inside single-quoted SOQL strings.
pub fn escape_soql_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() || is_forbidden_invisible_unicode(ch) {
            continue;
        }
        match ch {
            '\'' => out.push_str("\\'"),
            '\\' => out.push_str("\\\\"),
            _ => out.push(ch),
        }
    }
    out
}

/// Validate an ISO-8601 / RFC 3339 timestamp literal (`YYYY-MM-DDThh:mm:ssZ`) for SOQL date filters.
pub fn validate_soql_datetime(raw: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 35
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_ascii_whitespace() || is_forbidden_invisible_unicode(c))
        || chrono::DateTime::parse_from_rfc3339(trimmed).is_err()
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "Invalid SOQL datetime filter '{}'; expected RFC 3339 timestamp (e.g. 2026-01-01T00:00:00Z).",
            trimmed.chars().take(32).collect::<String>()
        )));
    }
    Ok(trimmed.to_string())
}

/// Enforce strictly read-only, bounded SOQL (`SELECT ... FROM <allowlisted> ... LIMIT <= 200`).
pub fn validate_readonly_soql(raw: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "SOQL query cannot be empty.".into(),
        ));
    }
    if trimmed.len() > MAX_SOQL_LEN {
        return Err(ConnectorError::GuardBlocked(format!(
            "SOQL query exceeds maximum length ({MAX_SOQL_LEN} chars)."
        )));
    }
    if trimmed.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || is_forbidden_invisible_unicode(c)
    }) {
        return Err(ConnectorError::GuardBlocked(
            "SOQL query contains forbidden control or invisible Unicode characters.".into(),
        ));
    }
    // Strip string literals when inspecting structural tokens, comments, and keywords.
    let stripped = strip_soql_single_quoted_literals(trimmed)?;
    if stripped.contains(';') {
        return Err(ConnectorError::GuardBlocked(
            "Semicolons / multi-statement SOQL queries are forbidden.".into(),
        ));
    }
    if stripped.contains("/*") || stripped.contains("*/") || stripped.contains("--") {
        return Err(ConnectorError::GuardBlocked(
            "Comments are forbidden in SOQL queries.".into(),
        ));
    }

    let tokens: Vec<String> = stripped
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_uppercase())
        .collect();
    if tokens.first().map(String::as_str) != Some("SELECT") {
        return Err(ConnectorError::GuardBlocked(
            "Only read-only SELECT SOQL queries are permitted.".into(),
        ));
    }
    if tokens.iter().filter(|t| t.as_str() == "SELECT").count() != 1 {
        return Err(ConnectorError::GuardBlocked(
            "Nested SELECT subqueries are forbidden in read-only SOQL queries.".into(),
        ));
    }
    if tokens.iter().filter(|t| t.as_str() == "FROM").count() != 1 {
        return Err(ConnectorError::GuardBlocked(
            "SOQL query must contain exactly one FROM clause.".into(),
        ));
    }
    for kw in FORBIDDEN_SOQL_KEYWORDS {
        if tokens.iter().any(|t| t == kw) {
            return Err(ConnectorError::GuardBlocked(format!(
                "Mutating or forbidden SOQL keyword '{kw}' is blocked."
            )));
        }
    }
    let from_pos = tokens.iter().position(|t| t == "FROM").ok_or_else(|| {
        ConnectorError::GuardBlocked("SOQL query must contain a FROM clause.".into())
    })?;
    let target_obj = tokens.get(from_pos + 1).ok_or_else(|| {
        ConnectorError::GuardBlocked("SOQL FROM clause is missing target SObject.".into())
    })?;
    if !ALLOWED_SOQL_OBJECTS
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(target_obj))
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "SOQL target SObject '{target_obj}' is not in the read-only allowlist."
        )));
    }

    // Enforce bounded LIMIT <= MAX_SOQL_LIMIT with at most an optional bounded OFFSET.
    let limit_positions: Vec<usize> = tokens
        .iter()
        .enumerate()
        .filter_map(|(i, t)| (t == "LIMIT").then_some(i))
        .collect();
    if limit_positions.len() > 1 {
        return Err(ConnectorError::GuardBlocked(
            "SOQL query may specify at most one LIMIT clause.".into(),
        ));
    }
    if let Some(&limit_pos) = limit_positions.first() {
        if tokens[..limit_pos].iter().any(|t| t == "OFFSET") {
            return Err(ConnectorError::GuardBlocked(
                "SOQL OFFSET must appear only after a bounded LIMIT clause.".into(),
            ));
        }
        let num_tok = tokens.get(limit_pos + 1).ok_or_else(|| {
            ConnectorError::GuardBlocked("SOQL LIMIT clause requires an integer value.".into())
        })?;
        let n: usize = num_tok.parse().map_err(|_| {
            ConnectorError::GuardBlocked(format!("Invalid SOQL LIMIT '{num_tok}'."))
        })?;
        if n == 0 || n > MAX_SOQL_LIMIT {
            return Err(ConnectorError::GuardBlocked(format!(
                "SOQL LIMIT {n} out of allowed bounds (1..={MAX_SOQL_LIMIT})."
            )));
        }
        let trailing = &tokens[limit_pos + 2..];
        match trailing {
            [] => {}
            [kw, off_tok] if kw == "OFFSET" => {
                let off: usize = off_tok.parse().map_err(|_| {
                    ConnectorError::GuardBlocked(format!("Invalid SOQL OFFSET '{off_tok}'."))
                })?;
                if off > MAX_SOQL_OFFSET {
                    return Err(ConnectorError::GuardBlocked(format!(
                        "SOQL OFFSET {off} exceeds maximum ({MAX_SOQL_OFFSET})."
                    )));
                }
            }
            _ => {
                return Err(ConnectorError::GuardBlocked(
                    "Unexpected trailing clauses after SOQL LIMIT.".into(),
                ));
            }
        }
        Ok(trimmed.to_string())
    } else {
        if tokens.iter().any(|t| t == "OFFSET") {
            return Err(ConnectorError::GuardBlocked(
                "SOQL OFFSET clause requires an explicit bounded LIMIT.".into(),
            ));
        }
        Ok(format!("{trimmed} LIMIT {DEFAULT_SOQL_LIMIT}"))
    }
}

fn strip_soql_single_quoted_literals(input: &str) -> Result<String, ConnectorError> {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_quote = false;
    while let Some(c) = chars.next() {
        if in_quote {
            if c == '\\' {
                let _ = chars.next();
            } else if c == '\'' {
                in_quote = false;
                out.push(' ');
            }
        } else if c == '\'' {
            in_quote = true;
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    if in_quote {
        return Err(ConnectorError::GuardBlocked(
            "Unterminated string literal in SOQL query.".into(),
        ));
    }
    Ok(out)
}

fn validate_filter_term(raw: &str, field: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim();
    if trimmed.chars().count() > MAX_FILTER_TERM_LEN {
        return Err(ConnectorError::GuardBlocked(format!(
            "Salesforce filter '{field}' exceeds maximum length ({MAX_FILTER_TERM_LEN})."
        )));
    }
    Ok(escape_soql_literal(trimmed))
}

/// Build a safe, bounded SOQL query for `Case` search from structured UI/AI filters.
pub fn build_case_filter_soql(filter: &SalesforceCaseFilter) -> Result<String, ConnectorError> {
    let mut clauses: Vec<String> = Vec::new();

    if let Some(status) = filter
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        clauses.push(format!(
            "Status = '{}'",
            validate_filter_term(status, "status")?
        ));
    }
    if let Some(priority) = filter
        .priority
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        clauses.push(format!(
            "Priority = '{}'",
            validate_filter_term(priority, "priority")?
        ));
    }
    if let Some(owner_id) = filter
        .owner_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let id = validate_sf_id(owner_id)?;
        clauses.push(format!("OwnerId = '{id}'"));
    }
    if let Some(account_id) = filter
        .account_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let id = validate_sf_id(account_id)?;
        clauses.push(format!("AccountId = '{id}'"));
    }
    if let Some(ctype) = filter
        .case_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        clauses.push(format!(
            "Type = '{}'",
            validate_filter_term(ctype, "case_type")?
        ));
    }
    if let Some(origin) = filter
        .origin
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        clauses.push(format!(
            "Origin = '{}'",
            validate_filter_term(origin, "origin")?
        ));
    }
    if let Some(after) = filter
        .created_after
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let dt = validate_soql_datetime(after)?;
        clauses.push(format!("CreatedDate >= {dt}"));
    }
    if let Some(before) = filter
        .created_before
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let dt = validate_soql_datetime(before)?;
        clauses.push(format!("CreatedDate <= {dt}"));
    }
    if let Some(kw) = filter
        .keyword
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let escaped = validate_filter_term(kw, "keyword")?
            .replace('%', "\\%")
            .replace('_', "\\_");
        clauses.push(format!(
            "(Subject LIKE '%{escaped}%' OR CaseNumber LIKE '%{escaped}%')"
        ));
    }

    let limit = filter
        .limit
        .unwrap_or(DEFAULT_SOQL_LIMIT)
        .clamp(1, MAX_SOQL_LIMIT);
    let where_part = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    let query = format!(
        "SELECT Id, CaseNumber, Subject, Description, Status, Priority, Origin, Type, Reason, OwnerId, Owner.Name, AccountId, Account.Name, ContactId, Contact.Name, CreatedDate, LastModifiedDate, IsClosed FROM Case{where_part} ORDER BY LastModifiedDate DESC LIMIT {limit}"
    );
    validate_readonly_soql(&query)
}
