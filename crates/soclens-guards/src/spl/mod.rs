mod time_bounds;

pub use time_bounds::validate_spl_time_bound;

use crate::GuardError;
use time_bounds::{has_trailing_time_key, validate_inline_time_modifiers};

pub const MAX_SPL_QUERY_BYTES: usize = 8_192;
const MAX_SUBSEARCH_DEPTH: usize = 8;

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
    "expandtoken",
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
pub fn validate_splunk_app(app: &str) -> Result<&str, GuardError> {
    let trimmed = app.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed == "." || trimmed == ".." {
        return Err(GuardError::QueryBlocked(
            "Invalid Splunk app namespace.".into(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(GuardError::QueryBlocked(format!(
            "Invalid Splunk app '{trimmed}': only [A-Za-z0-9_.-] permitted."
        )));
    }
    Ok(trimmed)
}

/// Strip Splunk triple-backtick inline comment blocks (` ```...``` `) across the ENTIRE query
/// BEFORE quote parsing (matching Splunk's preprocessor order).
fn strip_spl_comments(input: &str) -> Result<String, GuardError> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if i + 2 < bytes.len() && &bytes[i..i + 3] == b"```" {
            let search_start = i + 3;
            let Some(rel_end) = input[search_start..].find("```") else {
                return Err(GuardError::QueryBlocked(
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
fn validate_all_macros_pre_quote(query: &str) -> Result<(), GuardError> {
    let bytes = query.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let start = i + 1;
            let Some(rel_end) = query[start..].find('`') else {
                return Err(GuardError::QueryBlocked(
                    "Unclosed Splunk macro backtick.".into(),
                ));
            };
            let inner = query[start..start + rel_end].trim();
            if inner.is_empty() {
                return Err(GuardError::QueryBlocked(
                    "Empty Splunk macro invocation is blocked.".into(),
                ));
            }
            if inner.chars().any(|c| {
                matches!(
                    c,
                    '"' | '\'' | '|' | '[' | ']' | ';' | '\\' | '$' | '{' | '}'
                ) || c.is_control()
            }) {
                return Err(GuardError::QueryBlocked(
                    "Splunk macro contains forbidden quote, pipe, bracket, or control characters."
                        .into(),
                ));
            }
            let (macro_name, args_opt) = match inner.find('(') {
                Some(open_idx) => {
                    if !inner.ends_with(')') {
                        return Err(GuardError::QueryBlocked(
                            "Malformed Splunk macro argument list.".into(),
                        ));
                    }
                    let args = &inner[open_idx + 1..inner.len() - 1];
                    if args.contains('(') || args.contains(')') {
                        return Err(GuardError::QueryBlocked(
                            "Nested parentheses inside Splunk macro arguments are blocked.".into(),
                        ));
                    }
                    if !args.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b',' | b'-' | b' ')
                    }) {
                        return Err(GuardError::QueryBlocked(
                            "Splunk macro arguments contain disallowed characters.".into(),
                        ));
                    }
                    (inner[..open_idx].trim(), Some(args))
                }
                None => {
                    if inner.contains(')') {
                        return Err(GuardError::QueryBlocked(
                            "Malformed Splunk macro invocation.".into(),
                        ));
                    }
                    (inner, None)
                }
            };
            let _ = args_opt;
            let name_lower = macro_name.to_ascii_lowercase();
            if !ALLOWED_SPL_MACROS.contains(&name_lower.as_str()) {
                return Err(GuardError::QueryBlocked(format!(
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
fn validate_pipeline(pipeline: &str, depth: usize) -> Result<(), GuardError> {
    if depth > MAX_SUBSEARCH_DEPTH {
        return Err(GuardError::QueryBlocked(format!(
            "SPL subsearch nesting exceeds maximum limit ({MAX_SUBSEARCH_DEPTH})."
        )));
    }
    let trimmed = pipeline.trim();
    if trimmed.is_empty() {
        return Err(GuardError::QueryBlocked(
            "Empty SPL pipeline or subsearch.".into(),
        ));
    }

    let leading_pipe = trimmed.starts_with('|');
    let body = if leading_pipe {
        trimmed[1..].trim()
    } else {
        trimmed
    };

    let mut stages: Vec<(String, bool)> = Vec::new();
    let mut stage_had_subsearch = false;
    let mut subsearches: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut bracket_depth = 0usize;
    let mut sub_buf = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut outside_bs_run = 0usize;
    let mut single_bs_run = 0usize;

    let push_ch = |bd: usize, sb: &mut String, c: &mut String, ch: char| {
        if bd > 0 {
            sb.push(ch);
        } else {
            c.push(ch);
        }
    };
    let in_search_ctx = |bd: usize, c: &str, sb: &str, st_empty: bool| -> bool {
        let seg = if bd > 0 {
            sb.rsplit('|').next().unwrap_or("")
        } else {
            c
        };
        let head = seg
            .trim_start()
            .split(|x: char| x.is_whitespace() || x == '(')
            .next()
            .unwrap_or("");
        if head.eq_ignore_ascii_case("search") {
            return true;
        }
        if bd == 0 {
            return st_empty && !leading_pipe;
        }
        !sb.contains('|')
            && !READONLY_SPL_ALLOWLIST
                .iter()
                .any(|&cmd| cmd != "search" && head.eq_ignore_ascii_case(cmd))
    };

    for ch in body.chars() {
        match quote {
            Some('"') => {
                push_ch(bracket_depth, &mut sub_buf, &mut cur, ch);
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    quote = None;
                }
            }
            Some('\'') => {
                if matches!(ch, '"' | '|' | '[' | ']' | '`' | '\r' | '\n') {
                    return Err(GuardError::QueryBlocked(
                        "Quotes, pipes, subsearches, backticks, and newlines inside single-quoted SPL tokens are blocked.".into(),
                    ));
                }
                if single_bs_run > 0 && ch == '\'' {
                    return Err(GuardError::QueryBlocked(
                        "Escaped single quotes inside single-quoted SPL tokens are blocked.".into(),
                    ));
                }
                single_bs_run = if ch == '\\' { single_bs_run + 1 } else { 0 };
                push_ch(bracket_depth, &mut sub_buf, &mut cur, ch);
                if ch == '\'' {
                    quote = None;
                }
            }
            _ => {
                if outside_bs_run > 0 && matches!(ch, '"' | '\'' | '[' | ']' | '|') {
                    return Err(GuardError::QueryBlocked(
                        "Escaped quote or delimiter outside string literal is blocked in read-only SPL.".into(),
                    ));
                }
                if ch == '\\' {
                    outside_bs_run += 1;
                    push_ch(bracket_depth, &mut sub_buf, &mut cur, ch);
                    continue;
                }
                outside_bs_run = 0;
                match ch {
                    '"' => {
                        quote = Some('"');
                        push_ch(bracket_depth, &mut sub_buf, &mut cur, ch);
                    }
                    '\'' if !in_search_ctx(bracket_depth, &cur, &sub_buf, stages.is_empty()) => {
                        quote = Some('\'');
                        push_ch(bracket_depth, &mut sub_buf, &mut cur, ch);
                    }
                    '[' => {
                        if bracket_depth == 0 {
                            if has_trailing_time_key(&cur) {
                                return Err(GuardError::QueryBlocked(
                                    "Subsearch expressions are not permitted for earliest=/latest= time modifiers.".into(),
                                ));
                            }
                            stage_had_subsearch = true;
                            sub_buf.clear();
                        } else {
                            sub_buf.push(ch);
                        }
                        bracket_depth += 1;
                    }
                    ']' => {
                        if bracket_depth == 0 {
                            return Err(GuardError::QueryBlocked(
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
                        stages.push((
                            std::mem::take(&mut cur),
                            std::mem::take(&mut stage_had_subsearch),
                        ));
                    }
                    _ => push_ch(bracket_depth, &mut sub_buf, &mut cur, ch),
                }
            }
        }
    }

    if quote.is_some() {
        return Err(GuardError::QueryBlocked(
            "Unclosed quoted string in SPL query.".into(),
        ));
    }
    if escaped || outside_bs_run > 0 {
        return Err(GuardError::QueryBlocked(
            "Trailing escape character in SPL query.".into(),
        ));
    }
    if bracket_depth != 0 {
        return Err(GuardError::QueryBlocked(
            "Unclosed '[' subsearch in SPL query.".into(),
        ));
    }
    stages.push((cur, stage_had_subsearch));

    for (idx, (stage, had_subsearch)) in stages.iter().enumerate() {
        let s = stage.trim();
        if s.is_empty() {
            return Err(GuardError::QueryBlocked(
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
                return Err(GuardError::QueryBlocked(format!(
                    "SPL command '{first_tok}' is not in the read-only allowlist."
                )));
            }
        } else if depth > 0 {
            let safe_subsearch_head = first_tok.contains('=')
                || s.starts_with('(')
                || s.starts_with('"')
                || s.starts_with('\'')
                || s.starts_with('`')
                || s.starts_with('*')
                || READONLY_SPL_ALLOWLIST.contains(&first_lower.as_str());
            if !safe_subsearch_head || EXPLICIT_BLOCKED_COMMANDS.contains(&first_lower.as_str()) {
                return Err(GuardError::QueryBlocked(format!(
                    "Subsearch command '{first_tok}' is not permitted in read-only SPL."
                )));
            }
        } else if !first_tok.contains('=')
            && !first_tok.starts_with('`')
            && EXPLICIT_BLOCKED_COMMANDS.contains(&first_lower.as_str())
        {
            return Err(GuardError::QueryBlocked(format!(
                "Mutating or side-effect SPL command '{first_tok}' is blocked."
            )));
        }

        if (requires_allowlisted_cmd || depth > 0) && first_lower == "expandtoken" {
            if *had_subsearch {
                return Err(GuardError::QueryBlocked(
                    "Subsearch expressions are not permitted in 'expandtoken' arguments.".into(),
                ));
            }
            if s.contains('`') {
                return Err(GuardError::QueryBlocked(
                    "Macros are not permitted in 'expandtoken' arguments.".into(),
                ));
            }
        }
    }

    for sub in subsearches {
        validate_pipeline(&sub, depth + 1)?;
    }

    Ok(())
}

/// Enforce strict read-only SPL governance before any query leaves SOCLens.
pub fn validate_readonly_spl(query: &str) -> Result<String, GuardError> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(GuardError::QueryBlocked(
            "SPL query cannot be empty.".into(),
        ));
    }
    if trimmed.len() > MAX_SPL_QUERY_BYTES {
        return Err(GuardError::QueryBlocked(format!(
            "SPL query exceeds maximum length ({MAX_SPL_QUERY_BYTES} bytes)."
        )));
    }
    if trimmed.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            || matches!(
                c,
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{E0000}'..='\u{E007F}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2060}'
                    | '\u{FEFF}'
            )
    }) {
        return Err(GuardError::QueryBlocked(
            "SPL query contains disallowed control or invisible characters.".into(),
        ));
    }

    let stripped = strip_spl_comments(trimmed)?;
    let clean = stripped.trim();
    if clean.is_empty() {
        return Err(GuardError::QueryBlocked(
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
            .is_err()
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
            "index=main `drop_dm_object_name(\") ` | delete `drop_dm_object_name(\") `",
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
