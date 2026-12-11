use soclens_guards::{
    validate_instance_slug, validate_loki_window, validate_org_id, validate_prom_range_window,
    validate_readonly_logql, validate_readonly_promql, validate_unix_secs, GuardError,
    DEFAULT_LOKI_LIMIT, MAX_LOGQL_LEN, MAX_LOKI_LIMIT, MAX_LOKI_RANGE_SECS, MAX_PROMQL_LEN,
    MAX_PROM_RANGE_SECS, MAX_UNIX_SECS,
};

fn assert_logql_blocked(expr: &str) {
    let res = validate_readonly_logql(expr);
    assert!(
        matches!(res, Err(GuardError::QueryBlocked(_))),
        "expected GuardError::QueryBlocked for LogQL: {expr:?}, got: {res:?}"
    );
}

fn assert_promql_blocked(expr: &str) {
    let res = validate_readonly_promql(expr);
    assert!(
        matches!(res, Err(GuardError::QueryBlocked(_))),
        "expected GuardError::QueryBlocked for PromQL: {expr:?}, got: {res:?}"
    );
}

#[test]
fn logql_blocks_wildcard_selectors_and_cardinality_or_regex_bombs() {
    let wildcard_and_unbounded = [
        "{}",
        r#"{job=""}"#,
        r#"{job!="dev"}"#,
        r#"{job!~"dev"}"#,
        r#"{job=~".*"}"#,
        r#"{job=~".+"}"#,
        r#"{job=~".*?"}"#,
        r#"{job=~".+?"}"#,
        r#"{job=~".{0,}"}"#,
        r#"{job=~".{1,}"}"#,
        r#"{job=~"[\s\S]*"}"#,
        r#"{job=~"[\d\D]+"}"#,
        r#"{job=~"[\w\W]*"}"#,
        r#"{job=~"[^]*"}"#,
        r#"{job=~"^.*$"}"#,
        r#"{job=~"\A.+\z"}"#,
        r#"{job=~"(?i).*"}"#,
        r#"{job=~"(?:.+)"}"#,
        r#"{job=~"auth|.*"}"#,
        r#"{job=~"auth|"}"#,
        r#"{job=~"[a-zA-Z0-9_./:-]+"}"#,
        // Missing selector or second unbounded selector
        "count_over_time(no_selector[5m])",
        r#"count_over_time({job="auth"}[5m]) + count_over_time({}[5m])"#,
        r#"count_over_time({job="auth"}[5m]) + count_over_time({env!="dev"}[5m])"#,
    ];
    for q in wildcard_and_unbounded {
        assert_logql_blocked(q);
    }

    // Oversized regex / NFA-DFA complexity bombs & invalid regex syntax
    // (tested as sole matcher, secondary matcher, negative matcher, and pipeline line filter)
    let regex_bombs = [
        r#"{job=~"a{100000}"}"#,
        r#"{job=~"(a|b){1000}"}"#,
        r#"{job=~"(a{50}){50}"}"#,
        r#"{job="auth", pod=~"a{100000}"}"#,
        r#"{job="auth", pod!~"(a|b){1000}"}"#,
        r#"{job="auth", pod=~"[unclosed"}"#,
        r#"{job="auth"} |~ "a{100000}""#,
        r#"{job="auth"} !~ "(a|b){1000}""#,
        r#"{job="auth"} |~ "[unclosed""#,
        r#"count_over_time({job="auth"} |~ "a{100000}" [5m])"#,
    ];
    for q in regex_bombs {
        assert_logql_blocked(q);
    }
}

#[test]
fn logql_blocks_malformed_syntax_control_chars_and_oversized_queries() {
    let malformed = [
        "",
        "   \n\t  ",
        "# comment only",
        "# line 1\n# line 2",
        r#"{job="auth""#,
        r#"{job="auth"}}"#,
        r#"{job="auth"]"#,
        r#"rate({job="auth"}[5m)"#,
        r#"{job="unterminated}"#,
        "{job='unterminated}",
        "{job=`unterminated}",
        "{job=\"line1\nline2\"}",
        r#"{123="bad"}"#,
        r#"{job=="auth"}"#,
        "{job=auth}",
        r#"{job="auth" env="prod"}"#,
        "{job=}",
        "{job=\"auth\"} \0",
        "{job=\"auth\"} \x07",
        "{job=\"auth\"} \u{200B}",
        "{job=\"auth\"} \u{202E}",
        "\u{FEFF}{job=\"auth\"}",
    ];
    for q in malformed {
        assert_logql_blocked(q);
    }

    let oversized = format!(r#"{{job="auth"}} |= "{}""#, "x".repeat(MAX_LOGQL_LEN));
    assert_logql_blocked(&oversized);
}

#[test]
fn promql_blocks_cardinality_bombs_regex_bombs_and_malformed_syntax() {
    let blocked = [
        "",
        "   ",
        "# comment only",
        "{}",
        r#"{job!="dev"}"#,
        r#"{job!~"dev"}"#,
        r#"{job=~".*"}"#,
        r#"{__name__=~".*"}"#,
        r#"{__name__=~".+"}"#,
        r#"{__name__=~"up|.*"}"#,
        r#"{__name__=""}"#,
        r#"{__name__!="up"}"#,
        r#"{__name__!~"up"}"#,
        r#"{__name__!="", job="api"}"#,
        // PromQL keywords cannot masquerade as metric names
        "sum{}",
        r#"sum{job!="dev"}"#,
        r#"by{job!="dev"}"#,
        r#"or{job!="dev"}"#,
        // Regex complexity bombs & invalid syntax even with metric prefix
        r#"http_requests_total{job="api", path=~"a{100000}"}"#,
        r#"http_requests_total{path!~"(a|b){1000}"}"#,
        r#"http_requests_total{path=~"[unclosed"}"#,
        // Malformed delimiters, strings, control/invisible chars
        r#"rate(http_requests_total{job="api"}[5m)"#,
        r#"http_requests_total{job="api""#,
        r#"http_requests_total{job="api"}}"#,
        r#"http_requests_total{job="unterminated}"#,
        "up \0",
        "up \u{200B}",
        "up \u{202E}",
    ];
    for q in blocked {
        assert_promql_blocked(q);
    }

    let oversized = format!("up + {}", "1+".repeat(MAX_PROMQL_LEN / 2 + 10));
    assert_promql_blocked(&oversized);
}

#[test]
fn blocks_path_traversal_mutating_endpoints_and_excessive_time_or_step_bounds() {
    // Instance slug path traversal, HTTP verb/endpoint injection, and bad chars
    for bad_slug in [
        "",
        "   ",
        ".",
        "..",
        "../admin",
        "prod/../../api/v1/admin",
        "POST /api/v1/admin/tsdb/delete_series",
        "prod?delete=true",
        "prod#frag",
        "prod%2fadmin",
        "Prod-Upper",
        "-leading-dash",
        "_leading_underscore",
        "prod\0null",
        &"a".repeat(33),
    ] {
        assert!(
            matches!(
                validate_instance_slug(bad_slug),
                Err(GuardError::QueryBlocked(_))
            ),
            "expected invalid instance slug: {bad_slug:?}"
        );
    }

    // Org ID traversal / injection / zero / overflow
    for bad_org in [
        "0",
        "-1",
        "1/../2",
        "1?org=2",
        "1;DROP",
        "abc",
        "1 2",
        &"9".repeat(17),
    ] {
        assert!(
            matches!(validate_org_id(bad_org), Err(GuardError::QueryBlocked(_))),
            "expected invalid org_id: {bad_org:?}"
        );
    }

    // Unix timestamp bounds
    for bad_ts in [0, -1, i64::MIN, MAX_UNIX_SECS + 1, i64::MAX] {
        assert!(matches!(
            validate_unix_secs(bad_ts, "ts"),
            Err(GuardError::QueryBlocked(_))
        ));
    }

    // Loki window bounds (max 7d, positive, end > start, no overflow)
    let base_s = 1_700_000_000i64;
    let base_ns = base_s * 1_000_000_000;
    assert!(validate_loki_window(0, base_ns, 100).is_err());
    assert!(validate_loki_window(base_ns, base_ns, 100).is_err());
    assert!(validate_loki_window(base_ns + 1, base_ns, 100).is_err());
    assert!(validate_loki_window(base_ns, i64::MAX, 100).is_err());
    assert!(validate_loki_window(
        base_ns,
        (base_s + MAX_LOKI_RANGE_SECS + 1) * 1_000_000_000,
        100
    )
    .is_err());
    // Limit clamping
    assert_eq!(
        validate_loki_window(base_ns, (base_s + 60) * 1_000_000_000, 0)
            .unwrap()
            .2,
        DEFAULT_LOKI_LIMIT
    );
    assert_eq!(
        validate_loki_window(base_ns, (base_s + 60) * 1_000_000_000, 999_999)
            .unwrap()
            .2,
        MAX_LOKI_LIMIT
    );

    // Prometheus range window (max 30d, step > 0, <= 1000 points)
    assert!(validate_prom_range_window(base_s, base_s, 60).is_err());
    assert!(validate_prom_range_window(base_s + 10, base_s, 60).is_err());
    assert!(validate_prom_range_window(base_s, base_s + MAX_PROM_RANGE_SECS + 1, 3600).is_err());
    assert!(validate_prom_range_window(base_s, base_s + 3600, 0).is_err());
    assert!(validate_prom_range_window(base_s, base_s + 3600, -15).is_err());
    // 3600s / 3s = 1200 points > 1000
    assert!(validate_prom_range_window(base_s, base_s + 3600, 3).is_err());
}

#[test]
fn allows_legitimate_readonly_logql_and_promql_queries() {
    let valid_logql = [
        r#"{job="auth", env="prod"} |= "failed login" != "healthcheck""#,
        r#"{app=~"api|gateway", namespace="soc"} | json | status >= 500"#,
        r#"sum by (host) (rate({job="syslog", severity="error"} |~ "(denied|blocked)" [5m]))"#,
        r#"count_over_time({job="nginx"} | logfmt | latency > 1s [15m])"#,
        "{job=`auth`, env='prod'} |= `user=\"admin\"`",
        r#"# SOC hunt for brute force
{job="sshd"} |= "Failed password""#,
    ];
    for q in valid_logql {
        assert!(
            validate_readonly_logql(q).is_ok(),
            "expected legitimate LogQL to pass: {q:?}"
        );
    }

    let valid_promql = [
        "up",
        r#"sum by (service) (rate(http_requests_total{job="api", status=~"5.."}[5m]))"#,
        r#"histogram_quantile(0.95, sum(rate(http_request_duration_seconds_bucket{env="prod"}[5m])) by (le))"#,
        r#"topk(10, increase(auth_failures_total{tenant="alpha"}[1h]))"#,
        r#"{__name__=~"http_requests_.*", job="gateway"}"#,
        r#"http_requests_total{job="api", env=~""}"#,
    ];
    for q in valid_promql {
        assert!(
            validate_readonly_promql(q).is_ok(),
            "expected legitimate PromQL to pass: {q:?}"
        );
    }

    let base_s = 1_700_000_000i64;
    assert!(validate_instance_slug("prod-eu_1").is_ok());
    assert_eq!(validate_org_id("").unwrap(), None);
    assert_eq!(validate_org_id("42").unwrap().as_deref(), Some("42"));
    assert!(
        validate_loki_window(base_s * 1_000_000_000, (base_s + 3600) * 1_000_000_000, 250).is_ok()
    );
    assert!(validate_prom_range_window(base_s, base_s + 3600, 15).is_ok());
}

#[test]
fn logql_and_promql_block_go_string_escape_wildcard_and_regex_bypasses() {
    for bad_logql in [
        r#"{job=~"\x2e\x2a"}"#,
        r#"{job=~"\u002e\u002b"}"#,
        r#"{job=~"\U0000002e\U0000002a"}"#,
        r#"{job=~"\056\052"}"#,
        r#"{job="\x20"}"#,
        r#"{job="\u0020\t"}"#,
        r#"{job="\x00"}"#,
        r#"{job="\000"}"#,
        r#"{job="\u200B"}"#,
        r#"{job="\U000E0001"}"#,
        r#"{app="nginx"} |~ "\x61\x7b100000\x7d""#,
        r#"{app="nginx"} |~ "\u0061\u007b100000\u007d""#,
        r#"{app="nginx", pod=~"\x61\x7b100000\x7d"}"#,
        r#"{job="\xZZ"}"#,
        r#"{job="\u123"}"#,
        r#"{job="\378"}"#,
        r#"{job="\xff"}"#,
        r#"{job="\s"}"#,
    ] {
        assert_logql_blocked(bad_logql);
    }

    for bad_promql in [
        r#"{job=~"\x2e\x2a"}"#,
        r#"{__name__=~"\u002e\u002b"}"#,
        r#"{job="\040"}"#,
        r#"http_requests_total{path=~"\u0061\u007b100000\u007d"}"#,
    ] {
        assert_promql_blocked(bad_promql);
    }

    assert!(validate_readonly_logql(r#"{app="auth\x2dgw"} |= "401""#).is_ok());
    assert!(validate_readonly_logql(r#"{app=~"caf\u00e9|bar"}"#).is_ok());
    assert!(validate_readonly_promql(r#"up{job="api\x2d1"}"#).is_ok());
}

#[test]
fn logql_and_promql_block_pipeline_eq_tilde_empty_match_and_escape_mutations() {
    for bad_logql in [
        r#"{app="nginx"} | json | path =~ "a{100000}""#,
        r#"{app="nginx"} | logfmt | line =~ "(a{50}){50}""#,
        r#"{app="nginx"} | json | path =~ "\x61\x7b100000\x7d""#,
        r#"{app="nginx"} | json | path =~ "[unclosed""#,
        r#"{job=~"a*"}"#,
        r#"{job=~"(?:auth)?"}"#,
        r#"{job=~"[a-z]{0,4}"}"#,
        r#"{job="\xe2\x80\x8b"}"#,
        r#"{job="\342\200\213"}"#,
        r#"{job="\400"}"#,
        r#"{job="\uD800"}"#,
        r#"{job="\u0000"}"#,
        r#"{job="\x1é"}"#,
    ] {
        assert_logql_blocked(bad_logql);
    }

    for bad_promql in [r#"{job=~"a*"}"#, r#"{__name__=~"(?:up)?", job!="x"}"#] {
        assert_promql_blocked(bad_promql);
    }

    assert!(
        validate_readonly_logql(r#"{app="nginx"} | json | path =~ "/api/v[12]/users""#).is_ok()
    );
}
