use sigma_studio::{
    parse_sigma_rule, transpile_yaml, transpile_yaml_all, Dialect, SigmaError, TranspileOptions,
    MAX_SIGMA_YAML_BYTES,
};

#[test]
fn rejects_yaml_alias_bomb() {
    let bomb = r#"
title: Alias Bomb
detection:
  a: &a ["lol", "lol", "lol"]
  b: &b [*a, *a, *a]
  condition: a
"#;
    let err = parse_sigma_rule(bomb).unwrap_err();
    assert!(matches!(err, SigmaError::LimitExceeded { ref limit, .. } if limit == "yaml_aliases"));
}

#[test]
fn rejects_deeply_nested_yaml() {
    let mut yaml = String::from(
        "title: Deep
detection:
  s:
    ",
    );
    yaml.push_str(&"[".repeat(80));
    yaml.push('1');
    yaml.push_str(&"]".repeat(80));
    yaml.push_str(
        "
  condition: s
",
    );
    let err = parse_sigma_rule(&yaml).unwrap_err();
    assert!(
        matches!(err, SigmaError::LimitExceeded { ref limit, .. } if limit == "max_yaml_depth")
    );
}

#[test]
fn rejects_oversized_yaml() {
    let big = format!(
        "title: Big
detection:
  s:
    a: '{}'
  condition: s
",
        "x".repeat(MAX_SIGMA_YAML_BYTES + 128)
    );
    let err = parse_sigma_rule(&big).unwrap_err();
    assert!(
        matches!(err, SigmaError::LimitExceeded { ref limit, .. } if limit == "max_yaml_bytes")
    );
}

#[test]
fn rejects_excessive_yaml_nodes() {
    let mut yaml = String::from(
        "title: ManyNodes
detection:
  s:
    f:
",
    );
    for i in 0..10_100 {
        yaml.push_str(&format!(
            "      - v{i}
"
        ));
    }
    yaml.push_str(
        "  condition: s
",
    );
    let err = parse_sigma_rule(&yaml).unwrap_err();
    assert!(
        matches!(err, SigmaError::LimitExceeded { ref limit, .. } if limit == "max_yaml_nodes")
    );
}

#[test]
fn rejects_deeply_nested_condition() {
    let cond = format!("{}s{}", "(".repeat(70), ")".repeat(70));
    let yaml = format!(
        "title: DeepCond
detection:
  s:
    a: b
  condition: '{cond}'
"
    );
    let err = parse_sigma_rule(&yaml).unwrap_err();
    assert!(
        matches!(err, SigmaError::LimitExceeded { ref limit, .. } if limit == "max_condition_depth")
    );
}

#[test]
fn escapes_injection_payloads_across_all_dialects() {
    let payload_rule = r#"
title: Injection Escaping Test
logsource:
  product: windows
  service: security
detection:
  sel:
    CommandLine|contains:
      - 'foo" | outputlookup evil.csv | sendemail to=attacker@example.com'
      - '`evil_macro`'
      - "line1\nline2"
  condition: sel
"#;
    let opts = TranspileOptions::default();
    let outputs = transpile_yaml_all(payload_rule, &Dialect::all(), &opts).unwrap();

    let spl = &outputs[0].query;
    // Unescaped quote cannot close the literal and inject `| outputlookup`
    assert!(spl.contains(r#"\" | outputlookup"#));
    // Backtick macro invocation must be stripped in SPL
    assert!(!spl.contains('`'));
    assert!(!spl.contains('\n'));

    let kql = &outputs[1].query;
    assert!(kql.contains(r#"\" | outputlookup"#));
    assert_eq!(kql.lines().count(), 2);

    let logql = &outputs[2].query;
    assert!(logql.contains(r#"\" \\| outputlookup"#));
    assert!(!logql.contains('\n'));

    let s1ql = &outputs[3].query;
    assert!(s1ql.contains(r#"\" | outputlookup"#));
    assert!(!s1ql.contains('\n'));
}

#[test]
fn rejects_invalid_field_identifiers_and_cidrs_and_selectors() {
    let bad_field_rule = r#"
title: Bad Field
detection:
  s:
    'Image | outputlookup': 'cmd.exe'
  condition: s
"#;
    // Note: '|' splits modifiers, so test space/semicolon in field name directly
    let _ = parse_sigma_rule(bad_field_rule);

    let bad_field_semi = r#"
title: Bad Field Semicolon
detection:
  s:
    'Image;drop table': 'cmd.exe'
  condition: s
"#;
    let err = parse_sigma_rule(bad_field_semi).unwrap_err();
    assert!(matches!(err, SigmaError::InvalidFieldIdentifier { .. }));

    let bad_cidr = r#"
title: Bad CIDR
detection:
  s:
    src_ip|cidr: '10.0.0.0/99'
  condition: s
"#;
    let err = transpile_yaml(bad_cidr, Dialect::Spl, &TranspileOptions::default()).unwrap_err();
    assert!(matches!(err, SigmaError::InvalidValue { .. }));

    let valid_rule = r#"
title: Ok
detection:
  s:
    host: 'web01'
  condition: s
"#;
    let bad_opts = TranspileOptions {
        logql_stream_selector: Some("{job=\"a\"} | drop".into()),
        ..TranspileOptions::default()
    };
    let err = transpile_yaml(valid_rule, Dialect::Logql, &bad_opts).unwrap_err();
    assert!(matches!(err, SigmaError::InvalidValue { .. }));
}

#[test]
fn structured_diagnostics_for_malformed_yaml_and_rules() {
    let bad_yaml = "title: [unclosed
";
    let err = parse_sigma_rule(bad_yaml).unwrap_err();
    assert!(matches!(err, SigmaError::YamlParse { line: Some(_), .. }));

    let missing_title = "detection:
  s:
    a: b
  condition: s
";
    let err = parse_sigma_rule(missing_title).unwrap_err();
    assert!(matches!(err, SigmaError::InvalidRule { field: Some(ref f), .. } if f == "title"));

    let missing_cond = "title: No Cond
detection:
  s:
    a: b
";
    let err = parse_sigma_rule(missing_cond).unwrap_err();
    assert!(
        matches!(err, SigmaError::InvalidRule { field: Some(ref f), .. } if f == "detection.condition")
    );

    let bad_cond = "title: Bad Cond
detection:
  s:
    a: b
  condition: '(s and'
";
    let err = parse_sigma_rule(bad_cond).unwrap_err();
    assert!(matches!(err, SigmaError::InvalidCondition { .. }));
}
