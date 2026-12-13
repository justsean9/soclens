use soclens_guards::grafana::{
    validate_readonly_logql, validate_readonly_promql, MAX_LOGQL_LEN, MAX_PROMQL_LEN,
};
use soclens_guards::spl::{validate_readonly_spl, validate_spl_time_bound, MAX_SPL_QUERY_BYTES};
use soclens_guards::tools::is_forbidden_mutating_method;

#[test]
fn spl_guard_piped_quote_escape_macros_trailing_backslash_bidi_and_exact_bounds() {
    // Piped single-quote escape cannot hide `outputcsv`
    assert!(
        validate_readonly_spl(r#"search index=main | eval x='foo\' | outputcsv evil.csv"#).is_err()
    );

    // Macro allowlist vs unapproved macro
    assert!(validate_readonly_spl("`notable` | head 5").is_ok());
    assert!(validate_readonly_spl("`evil_custom_macro` | head 5").is_err());

    // Trailing backslash rejected
    assert!(validate_readonly_spl("index=main \\").is_err());

    // BiDi isolates (U+2066..U+2069) & Unicode Tag chars (U+E0000..U+E007F) rejected
    assert!(validate_readonly_spl("search index=main \u{2066}evil\u{2069}").is_err());
    assert!(validate_readonly_spl("search index=main \u{E0001}hidden").is_err());

    // Normalized output preserves read-only search and strips comments
    let norm = validate_readonly_spl("```comment``` index=main earliest=-15m | head 10").unwrap();
    assert!(norm.contains("index=main") && !norm.contains("```comment```"));

    // Exact MAX_SPL_QUERY_BYTES bound
    let prefix = "search index=main ";
    let at_max = format!("{prefix}{}", "a".repeat(MAX_SPL_QUERY_BYTES - prefix.len()));
    assert!(validate_readonly_spl(&at_max).is_ok());
    let over_max = format!("{at_max}a");
    assert!(validate_readonly_spl(&over_max).is_err());
}

#[test]
fn spl_time_bounds_logql_regex_bombs_exact_bounds_and_hyphenated_tools() {
    // Time bounds: recent Unix epoch & RFC3339 ok; expired (>365d) & far-future rejected
    let recent_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(3600);
    assert!(validate_spl_time_bound(&recent_epoch.to_string(), "earliest").is_ok());
    assert!(validate_spl_time_bound("2026-12-01T00:00:00Z", "earliest").is_ok());
    assert!(validate_spl_time_bound("1000000000", "earliest").is_err());
    assert!(validate_spl_time_bound("99999999999", "latest").is_err());

    // LogQL backtick & quoted pipeline regex quantifier bombs rejected
    assert!(validate_readonly_logql(r#"{app="auth"} |~ `a{100000}`"#).is_err());
    assert!(validate_readonly_logql(r#"{app="auth"} |~ `(a{50}){50}`"#).is_err());
    assert!(validate_readonly_logql(r#"{app="auth"} |~ "(a{50}){50}""#).is_err());

    // Exact MAX_LOGQL_LEN & MAX_PROMQL_LEN bounds
    let l_prefix = r#"{app="auth"} |= ""#;
    let l_ok = format!(
        "{l_prefix}{}\"",
        "x".repeat(MAX_LOGQL_LEN - l_prefix.len() - 1)
    );
    assert_eq!(l_ok.len(), MAX_LOGQL_LEN);
    assert!(validate_readonly_logql(&l_ok).is_ok());
    let l_over = format!("{l_prefix}{}\"", "x".repeat(MAX_LOGQL_LEN - l_prefix.len()));
    assert!(validate_readonly_logql(&l_over).is_err());

    let p_prefix = r#"up{job=""#;
    let p_ok = format!(
        "{p_prefix}{}\"}}",
        "x".repeat(MAX_PROMQL_LEN - p_prefix.len() - 2)
    );
    assert_eq!(p_ok.len(), MAX_PROMQL_LEN);
    assert!(validate_readonly_promql(&p_ok).is_ok());
    let p_over = format!(
        "{p_prefix}{}\"}}",
        "x".repeat(MAX_PROMQL_LEN - p_prefix.len() - 1)
    );
    assert_eq!(p_over.len(), MAX_PROMQL_LEN + 1);
    assert!(validate_readonly_promql(&p_over).is_err());

    // Hyphenated mutating tool names rejected
    assert!(is_forbidden_mutating_method("grafana-delete"));
    assert!(is_forbidden_mutating_method("webhook-dispatch"));
    assert!(is_forbidden_mutating_method("webhook-create"));
    assert!(is_forbidden_mutating_method("snow-create"));
    assert!(!is_forbidden_mutating_method("osint_lookup_ioc"));
}
