use soclens_sigma::{transpile_yaml, Dialect, TranspileOptions, MAX_CONDITION_TOKENS};

#[test]
fn sigma_studio_options_injection_trailing_backslash_nul_tokens_and_numeric_negation() {
    let basic_rule = r#"title: Studio Mutation Test
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    EventID|gte: 4688
    ParentImage|endswith: '\'
  filter:
    EventID|lt: 5000
  condition: selection and not filter
"#;

    let out = transpile_yaml(basic_rule, Dialect::Spl, &TranspileOptions::default())
        .expect("studio transpile should succeed");
    assert!(out.query.contains("EventID>=4688"));
    assert!(out.query.contains("NOT (EventID<5000)"));

    // NUL byte in rule value rejected or sanitized safely
    let nul_rule = "title: Nul\nlogsource:\n  product: windows\ndetection:\n  selection:\n    Image: \"cmd\\u0000.exe\"\n  condition: selection\n";
    let nul_res = transpile_yaml(nul_rule, Dialect::Spl, &TranspileOptions::default());
    if let Ok(o) = nul_res {
        assert!(!o.query.contains('\0'), "NUL byte leaked into SPL");
    }

    // Condition exceeding MAX_CONDITION_TOKENS rejected
    let mut tok_cond = String::from("selection");
    for _ in 0..=MAX_CONDITION_TOKENS {
        tok_cond.push_str(" and selection");
    }
    let over_tokens = format!(
        "title: TooManyTokens\nlogsource:\n  product: windows\ndetection:\n  selection:\n    EventID: 1\n  condition: {tok_cond}\n"
    );
    assert!(
        transpile_yaml(&over_tokens, Dialect::Spl, &TranspileOptions::default()).is_err(),
        "exceeding MAX_CONDITION_TOKENS must fail closed"
    );

    // Malicious field mapping injection in TranspileOptions must be rejected
    let mut opts = TranspileOptions::default();
    opts.field_mappings
        .insert("EventID".into(), "EventID | outputcsv /tmp/evil.csv".into());
    assert!(
        transpile_yaml(basic_rule, Dialect::Spl, &opts).is_err(),
        "TranspileOptions field mapping injection must fail closed"
    );
}
