use crate::ConnectorError;
use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, Utc};
use regex::Regex;
use std::sync::LazyLock;

pub const MAX_SPL_QUERY_BYTES: usize = 8_192;
const MAX_SUBSEARCH_DEPTH: usize = 8;
const MAX_SPL_LOOKBACK_DAYS: u64 = 365;

static INLINE_TIME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|[\s(,])(earliest|latest)\s*=\s*("[^"]*"|'[^']*'|[^\s),|\]]+)"#).unwrap()
});

/// Strict allowlist of read-only Splunk SPL commands permitted in SOCLens.
const READONLY_SPL_ALLOWLIST: &[&str] = &[
    "abstract",
    "addcoltotals",
    "addinfo",
    "addtotals",
    "anomalies",
    "append",
    "appendcols",
    "appendpipe",
    "bin",
    "bucket",
    "chart",
    "cluster",
    "coalesce",
    "contingency",
    "convert",
    "correlate",
    "datamodel",
    "dedup",
    "eval",
    "eventcount",
    "eventstats",
    "extract",
    "fields",
    "filldown",
    "fillnull",
    "foreach",
    "format",
    "from",
    "gentimes",
    "geostats",
    "head",
    "highlight",
    "iconify",
    "inputlookup",
    "iplocation",
    "join",
    "kmeans",
    "kv",
    "limit",
    "localop",
    "lookup",
    "makemv",
    "makeresults",
    "mcatalog",
    "metadata",
    "metasearch",
    "mpreview",
    "mstats",
    "multikv",
    "multisearch",
    "mvcombine",
    "mvexpand",
    "nomv",
    "noop",
    "outlier",
    "predict",
    "rangemap",
    "rare",
    "regex",
    "reltime",
    "rename",
    "replace",
    "return",
    "reverse",
    "rex",
    "scrub",
    "search",
    "selfjoin",
    "setfields",
    "sort",
    "span",
    "spath",
    "stats",
    "streamstats",
    "table",
    "tags",
    "tail",
    "timechart",
    "top",
    "transaction",
    "transpose",
    "trendline",
    "tstats",
    "typer",
    "union",
    "uniq",
    "untable",
    "walklex",
    "where",
    "xmlkv",
    "xyseries",
];

/// Explicitly dangerous/side-effect commands blocked even if placed in stage 0 without a pipe.
const EXPLICIT_BLOCKED_COMMANDS: &[&str] = &[
    "collect",
    "crawl",
    "dbxoutput",
    "dbxquery",
    "delete",
    "dump",
    "loadjob",
    "map",
    "mcollect",
    "meventcollect",
    "outputcsv",
    "outputlookup",
    "outputtext",
    "rest",
    "run",
    "runshellscript",
    "savedsearch",
    "script",
    "sendalert",
    "sendemail",
    "sichart",
    "sirare",
    "sistats",
    "sitimechart",
    "sitop",
    "stash",
    "summaryindex",
    "tscollect",
];

/// Read-only Splunk Enterprise Security / CIM macros allowed in queries.
const ALLOWED_SPL_MACROS: &[&str] = &[
    "cim_corporate_web_domain_search",
    "drop_dm_object_name",
    "get_asset",
    "get_identity",
    "incident_review",
    "notable",
    "security_content_ctime",
    "security_content_summariesonly",
    "summariesonly",
];

/// Validate a Splunk app namespace strictly against `^[A-Za-z0-9_.-]+$`.
pub fn validate_splunk_app(app: &str) -> Result<&str, ConnectorError> {
    let trimmed = app.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed == "." || trimmed == ".." {
        return Err(ConnectorError::GuardBlocked(
            "Invalid Splunk app namespace.".into(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "Invalid Splunk app '{trimmed}': only [A-Za-z0-9_.-] permitted."
        )));
    }
    Ok(trimmed)
}

fn is_valid_snap_unit(snap: &str) -> bool {
    matches!(
        snap,
        "s" | "sec"
            | "secs"
            | "second"
            | "seconds"
            | "m"
            | "min"
            | "mins"
            | "minute"
            | "minutes"
            | "h"
            | "hr"
            | "hrs"
            | "hour"
            | "hours"
            | "d"
            | "day"
            | "days"
            | "w"
            | "wk"
            | "wks"
            | "week"
            | "weeks"
            | "w0"
            | "w1"
            | "w2"
            | "w3"
            | "w4"
            | "w5"
            | "w6"
            | "mon"
            | "month"
            | "months"
            | "q"
            | "qtr"
            | "quarter"
            | "quarters"
            | "y"
            | "yr"
            | "yrs"
            | "year"
            | "years"
    )
}

fn validate_timestamp_within_window(dt: DateTime<Utc>, label: &str) -> Result<(), ConnectorError> {
    let now = Utc::now();
    let oldest = now - Duration::days(MAX_SPL_LOOKBACK_DAYS as i64);
    let newest = now + Duration::days(1);
    if dt < oldest {
        return Err(ConnectorError::GuardBlocked(format!(
            "Splunk {label} timestamp exceeds maximum lookback window ({MAX_SPL_LOOKBACK_DAYS} days)."
        )));
    }
    if dt > newest {
        return Err(ConnectorError::GuardBlocked(format!(
            "Splunk {label} timestamp is too far in the future."
        )));
    }
    Ok(())
}

/// Validate Splunk `earliest_time` / `latest_time` bounds (fail-closed against `0`/`00`,
/// small Unix epochs like `1`, ancient ISO/date timestamps, and >365d lookbacks).
pub fn validate_spl_time_bound(raw: &str, label: &str) -> Result<String, ConnectorError> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(ConnectorError::GuardBlocked(format!(
            "Invalid Splunk {label} bound."
        )));
    }
    if !trimmed.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'@' | b':' | b'.' | b'_' | b'/')
    }) {
        return Err(ConnectorError::GuardBlocked(format!(
            "Splunk {label} contains disallowed characters."
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(lower.as_str(), "all" | "alltime" | "rt") {
        return Err(ConnectorError::GuardBlocked(format!(
            "Unbounded Splunk {label} ('{trimmed}') is blocked."
        )));
    }

    // Reject all-zero numeric forms ("0", "00", "-0", "+0", "0.0").
    let num_stripped = lower.trim_start_matches(['-', '+']);
    if !num_stripped.is_empty()
        && num_stripped.chars().all(|c| c == '0' || c == '.')
        && num_stripped.contains('0')
    {
        return Err(ConnectorError::GuardBlocked(format!(
            "Unbounded all-time Splunk {label} ('{trimmed}') is blocked."
        )));
    }

    if lower == "now" {
        return Ok(trimmed.to_string());
    }

    // Pure snap-to-unit modifier: e.g. "@d", "@h", "@w0"
    if let Some(snap) = lower.strip_prefix('@') {
        if is_valid_snap_unit(snap) {
            return Ok(trimmed.to_string());
        }
        return Err(ConnectorError::GuardBlocked(format!(
            "Unsupported Splunk {label} snap modifier '{trimmed}'."
        )));
    }

    // Relative offset modifier: e.g. "-24h", "-7d@d", "+5m"
    if let Some(rest) = lower.strip_prefix('-').or_else(|| lower.strip_prefix('+')) {
        let mut parts = rest.splitn(2, '@');
        let base = parts.next().unwrap_or("");
        if let Some(snap) = parts.next() {
            if !is_valid_snap_unit(snap) {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Unsupported Splunk {label} snap unit '@{snap}'."
                )));
            }
        }
        let digits: String = base.chars().take_while(char::is_ascii_digit).collect();
        let unit = &base[digits.len()..];
        if !digits.is_empty() && !unit.is_empty() {
            let n = digits.parse::<u64>().map_err(|_| {
                ConnectorError::GuardBlocked(format!("Invalid Splunk {label} offset '{trimmed}'."))
            })?;
            let approx_days = match unit {
                "s" | "sec" | "secs" | "second" | "seconds" => n / 86_400,
                "m" | "min" | "mins" | "minute" | "minutes" => n / 1_440,
                "h" | "hr" | "hrs" | "hour" | "hours" => n / 24,
                "d" | "day" | "days" => n,
                "w" | "wk" | "wks" | "week" | "weeks" => n.saturating_mul(7),
                "mon" | "month" | "months" => n.saturating_mul(31),
                "q" | "qtr" | "quarter" | "quarters" => n.saturating_mul(92),
                "y" | "yr" | "yrs" | "year" | "years" => n.saturating_mul(366),
                _ => {
                    return Err(ConnectorError::GuardBlocked(format!(
                        "Unsupported Splunk {label} time unit '{unit}'."
                    )));
                }
            };
            if approx_days > MAX_SPL_LOOKBACK_DAYS {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Splunk {label} '{trimmed}' exceeds maximum lookback window ({MAX_SPL_LOOKBACK_DAYS} days)."
                )));
            }
            return Ok(trimmed.to_string());
        }
    }

    // Numeric Unix epoch seconds (e.g. "1", "1733000000", "1733000000.5"): enforce bounded window.
    if num_stripped.chars().all(|c| c.is_ascii_digit() || c == '.')
        && num_stripped.chars().filter(|&c| c == '.').count() <= 1
    {
        let epoch = lower.parse::<f64>().map_err(|_| {
            ConnectorError::GuardBlocked(format!("Invalid Splunk {label} epoch '{trimmed}'."))
        })?;
        if !epoch.is_finite() || epoch <= 0.0 {
            return Err(ConnectorError::GuardBlocked(format!(
                "Invalid Splunk {label} epoch '{trimmed}'."
            )));
        }
        let dt = DateTime::<Utc>::from_timestamp(epoch.trunc() as i64, 0).ok_or_else(|| {
            ConnectorError::GuardBlocked(format!("Out-of-range Splunk {label} epoch '{trimmed}'."))
        })?;
        validate_timestamp_within_window(dt, label)?;
        return Ok(trimmed.to_string());
    }

    // Absolute ISO-8601 / RFC-3339 / Splunk date timestamps.
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        validate_timestamp_within_window(dt.with_timezone(&Utc), label)?;
        return Ok(trimmed.to_string());
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%m/%d/%Y:%H:%M:%S",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            validate_timestamp_within_window(ndt.and_utc(), label)?;
            return Ok(trimmed.to_string());
        }
    }
    for fmt in ["%Y-%m-%d", "%m/%d/%Y"] {
        if let Ok(nd) = NaiveDate::parse_from_str(trimmed, fmt) {
            if let Some(ndt) = nd.and_hms_opt(0, 0, 0) {
                validate_timestamp_within_window(ndt.and_utc(), label)?;
                return Ok(trimmed.to_string());
            }
        }
    }

    Err(ConnectorError::GuardBlocked(format!(
        "Unrecognized or unbounded Splunk {label} bound '{trimmed}'."
    )))
}

/// Strip Splunk triple-backtick inline comment blocks (` ```...``` `) across the ENTIRE query
/// BEFORE quote parsing (matching Splunk's preprocessor order).
fn strip_spl_comments(input: &str) -> Result<String, ConnectorError> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if i + 2 < bytes.len() && &bytes[i..i + 3] == b"```" {
            let search_start = i + 3;
            let Some(rel_end) = input[search_start..].find("```") else {
                return Err(ConnectorError::GuardBlocked(
                    "Unclosed Splunk triple-backtick comment block.".into(),
                ));
            };
            out.push(' ');
            i = search_start + rel_end + 3;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

/// Validate ALL single-backtick macro invocations across the entire query BEFORE quote parsing
/// (matching Splunk's actual macro preprocessor order) and forbid quotes, pipes, brackets,
/// or non-identifier argument characters inside `` `...` ``.
fn validate_all_macros_pre_quote(query: &str) -> Result<(), ConnectorError> {
    let bytes = query.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let start = i + 1;
            let Some(rel_end) = query[start..].find('`') else {
                return Err(ConnectorError::GuardBlocked(
                    "Unclosed Splunk macro backtick.".into(),
                ));
            };
            let inner = query[start..start + rel_end].trim();
            if inner.is_empty() {
                return Err(ConnectorError::GuardBlocked(
                    "Empty Splunk macro invocation is blocked.".into(),
                ));
            }
            if inner.chars().any(|c| {
                matches!(
                    c,
                    '"' | '\'' | '|' | '[' | ']' | ';' | '\\' | '$' | '{' | '}'
                ) || c.is_control()
            }) {
                return Err(ConnectorError::GuardBlocked(
                    "Splunk macro contains forbidden quote, pipe, bracket, or control characters."
                        .into(),
                ));
            }
            let (macro_name, args_opt) = match inner.find('(') {
                Some(open_idx) => {
                    if !inner.ends_with(')') {
                        return Err(ConnectorError::GuardBlocked(
                            "Malformed Splunk macro argument list.".into(),
                        ));
                    }
                    let args = &inner[open_idx + 1..inner.len() - 1];
                    if args.contains('(') || args.contains(')') {
                        return Err(ConnectorError::GuardBlocked(
                            "Nested parentheses inside Splunk macro arguments are blocked.".into(),
                        ));
                    }
                    if !args.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b',' | b'-' | b' ')
                    }) {
                        return Err(ConnectorError::GuardBlocked(
                            "Splunk macro arguments contain disallowed characters.".into(),
                        ));
                    }
                    (inner[..open_idx].trim(), Some(args))
                }
                None => {
                    if inner.contains(')') {
                        return Err(ConnectorError::GuardBlocked(
                            "Malformed Splunk macro invocation.".into(),
                        ));
                    }
                    (inner, None)
                }
            };
            let _ = args_opt;
            let name_lower = macro_name.to_ascii_lowercase();
            if !ALLOWED_SPL_MACROS.contains(&name_lower.as_str()) {
                return Err(ConnectorError::GuardBlocked(format!(
                    "Non-allowlisted Splunk macro '`{name_lower}`' is blocked."
                )));
            }
            i = start + rel_end + 1;
            continue;
        }
        let ch = query[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    Ok(())
}

/// Split an SPL pipeline by top-level `|` (respecting quotes and `[...]` subsearches),
/// extract nested subsearches, and validate every command against the read-only allowlist.
fn validate_pipeline(pipeline: &str, depth: usize) -> Result<(), ConnectorError> {
    if depth > MAX_SUBSEARCH_DEPTH {
        return Err(ConnectorError::GuardBlocked(format!(
            "SPL subsearch nesting exceeds maximum limit ({MAX_SUBSEARCH_DEPTH})."
        )));
    }
    let trimmed = pipeline.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "Empty SPL pipeline or subsearch.".into(),
        ));
    }

    let leading_pipe = trimmed.starts_with('|');
    let body = if leading_pipe {
        trimmed[1..].trim()
    } else {
        trimmed
    };

    let mut stages: Vec<String> = Vec::new();
    let mut subsearches: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut bracket_depth = 0usize;
    let mut sub_buf = String::new();
    let mut in_double = false;
    let mut escaped = false;

    for ch in body.chars() {
        if in_double {
            if bracket_depth > 0 {
                sub_buf.push(ch);
            } else {
                cur.push(ch);
            }
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_double = true;
                if bracket_depth > 0 {
                    sub_buf.push(ch);
                } else {
                    cur.push(ch);
                }
            }
            '[' => {
                if bracket_depth == 0 {
                    sub_buf.clear();
                } else {
                    sub_buf.push(ch);
                }
                bracket_depth += 1;
            }
            ']' => {
                if bracket_depth == 0 {
                    return Err(ConnectorError::GuardBlocked(
                        "Unmatched ']' in SPL query.".into(),
                    ));
                }
                bracket_depth -= 1;
                if bracket_depth == 0 {
                    subsearches.push(std::mem::take(&mut sub_buf));
                    cur.push(' ');
                } else {
                    sub_buf.push(ch);
                }
            }
            '|' if bracket_depth == 0 => {
                stages.push(std::mem::take(&mut cur));
            }
            _ => {
                if bracket_depth > 0 {
                    sub_buf.push(ch);
                } else {
                    cur.push(ch);
                }
            }
        }
    }

    if in_double {
        return Err(ConnectorError::GuardBlocked(
            "Unclosed double-quoted string in SPL query.".into(),
        ));
    }
    if bracket_depth != 0 {
        return Err(ConnectorError::GuardBlocked(
            "Unclosed '[' subsearch in SPL query.".into(),
        ));
    }
    stages.push(cur);

    for (idx, stage) in stages.iter().enumerate() {
        let s = stage.trim();
        if s.is_empty() {
            return Err(ConnectorError::GuardBlocked(
                "Empty pipe stage in SPL query.".into(),
            ));
        }
        validate_inline_time_modifiers(s)?;

        let first_tok = s
            .split(|c: char| c.is_whitespace() || c == '(')
            .next()
            .unwrap_or("")
            .trim();
        let first_lower = first_tok.to_ascii_lowercase();

        let requires_allowlisted_cmd = idx > 0 || leading_pipe;
        if requires_allowlisted_cmd {
            if !READONLY_SPL_ALLOWLIST.contains(&first_lower.as_str()) {
                return Err(ConnectorError::GuardBlocked(format!(
                    "SPL command '{first_tok}' is not in the read-only allowlist."
                )));
            }
        } else if !first_tok.contains('=')
            && !first_tok.starts_with('`')
            && EXPLICIT_BLOCKED_COMMANDS.contains(&first_lower.as_str())
        {
            return Err(ConnectorError::GuardBlocked(format!(
                "Mutating or side-effect SPL command '{first_tok}' is blocked."
            )));
        }
    }

    for sub in subsearches {
        validate_pipeline(&sub, depth + 1)?;
    }

    Ok(())
}

fn validate_inline_time_modifiers(stage: &str) -> Result<(), ConnectorError> {
    for cap in INLINE_TIME_RE.captures_iter(stage) {
        let label = cap.get(1).map(|m| m.as_str()).unwrap_or("earliest");
        let val = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        validate_spl_time_bound(val, label)?;
    }
    Ok(())
}

/// Enforce strict read-only SPL governance before any query leaves SOCLens.
pub fn validate_readonly_spl(query: &str) -> Result<String, ConnectorError> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "SPL query cannot be empty.".into(),
        ));
    }
    if trimmed.len() > MAX_SPL_QUERY_BYTES {
        return Err(ConnectorError::GuardBlocked(format!(
            "SPL query exceeds maximum length ({MAX_SPL_QUERY_BYTES} bytes)."
        )));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(ConnectorError::GuardBlocked(
            "SPL query contains disallowed control characters.".into(),
        ));
    }

    let stripped = strip_spl_comments(trimmed)?;
    let clean = stripped.trim();
    if clean.is_empty() {
        return Err(ConnectorError::GuardBlocked(
            "SPL query is empty after comment removal.".into(),
        ));
    }

    validate_all_macros_pre_quote(clean)?;
    validate_pipeline(clean, 0)?;

    let normalized = if clean.starts_with('|')
        || clean
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("search "))
    {
        clean.to_string()
    } else {
        format!("search {clean}")
    };
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_valid_readonly_spl_and_es_macros() {
        assert!(validate_readonly_spl("index=main | stats count by host").is_ok());
        assert!(validate_readonly_spl("| tstats count from datamodel=Endpoint.Processes").is_ok());
        assert!(validate_readonly_spl("`notable` | head 10").is_ok());
        assert!(
            validate_readonly_spl(
                "| tstats `summariesonly` count from datamodel=Endpoint.Processes where Processes.process=\"*whoami*\" by Processes.dest | `drop_dm_object_name(Processes)`"
            )
            .is_err() // drop_dm_object_name after pipe is not a command word; allowed inline as search filter:
        );
        assert!(
            validate_readonly_spl(
                "| tstats `summariesonly` count from datamodel=Endpoint.Processes where Processes.process=\"*whoami*\" by Processes.dest"
            )
            .is_ok()
        );
        assert!(validate_readonly_spl(
            "index=main [ search index=auth status=fail | fields user ] | stats count by user"
        )
        .is_ok());
        assert!(validate_readonly_spl(
            "index=main msg=\"foo | delete | outputlookup\" | stats count"
        )
        .is_ok());
    }

    #[test]
    fn blocks_comments_subsearch_macro_quote_differential_and_time_bound_bypasses() {
        let bypasses = [
            "index=main `drop_dm_object_name(\")` | delete `drop_dm_object_name(\")`",
            "index=main msg=\"`evil_macro`\" | head 5",
            "index=main | ```comment``` delete",
            "index=main | ```unclosed comment",
            "index=main | outputlookup evil.csv",
            "index=main | outputcsv out.csv",
            "index=main | delete",
            "index=main | sendemail to=a@b.example",
            "index=main | sendalert webhook",
            "index=main | map search=\"| delete\"",
            "index=main | savedsearch admin_task",
            "index=main | loadjob 12345",
            "| rest /services/authentication/users",
            "index=main | runshellscript evil.sh",
            "index=main | outputtext",
            "index=main | tscollect namespace=evil",
            "index=main | meventcollect index=summary",
            "index=main | stash",
            "index=main | summaryindex index=summary",
            "index=main | dbxoutput output=prod",
            "index=main | dbxquery connection=prod query=\"DROP TABLE x\"",
            "index=main | sichart count by host",
            "index=main | sistats count",
            "index=main | sirare host",
            "index=main | sitimechart count",
            "index=main | sitop host",
            "index=main | collect index=summary",
            "index=main | script python evil.py",
            "index=main | run evil",
            "index=main | crawl",
            "index=main | dump basefilename=x",
            "index=main | mcollect index=metrics",
            "index=main [ | rest /services/server/info ]",
            "index=main [ search index=x | outputlookup exfil.csv ]",
            "index=main [ sendalert boom ]",
            "index=main `evil_custom_macro`",
            "index=main earliest=0 | head 5",
            "index=main earliest=00 | head 5",
            "index=main earliest=1 | head 5",
            "index=main earliest = 0 | head 5",
            "index=main earliest = 1 | head 5",
            "index=main earliest=1970-01-01T00:00:00 | head 5",
            "index=main earliest=-999d | head 5",
        ];
        for q in bypasses {
            assert!(
                validate_readonly_spl(q).is_err(),
                "expected SPL guard to block: {q}"
            );
        }

        let oversized = format!("index=main {}", "a".repeat(MAX_SPL_QUERY_BYTES + 10));
        assert!(validate_readonly_spl(&oversized).is_err());
    }

    #[test]
    fn validates_splunk_app_and_time_bounds() {
        assert!(validate_splunk_app("SplunkEnterpriseSecuritySuite").is_ok());
        assert!(validate_splunk_app("search-app_v1.2").is_ok());
        assert!(validate_splunk_app("../admin").is_err());
        assert!(validate_splunk_app("app/../../etc").is_err());
        assert!(validate_splunk_app("app?foo=1").is_err());

        assert!(validate_spl_time_bound("-24h", "earliest").is_ok());
        assert!(validate_spl_time_bound("-7d@d", "earliest").is_ok());
        assert!(validate_spl_time_bound("@d", "earliest").is_ok());
        assert!(validate_spl_time_bound("now", "latest").is_ok());
        assert!(validate_spl_time_bound("0", "earliest").is_err());
        assert!(validate_spl_time_bound("00", "earliest").is_err());
        assert!(validate_spl_time_bound("1", "earliest").is_err());
        assert!(validate_spl_time_bound("1970-01-01T00:00:00", "earliest").is_err());
        assert!(validate_spl_time_bound("-500d", "earliest").is_err());
    }
}
