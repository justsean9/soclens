use proptest::prelude::*;
use soclens_sigma::parser::{parse_condition, MAX_SIGMA_YAML_BYTES};
use soclens_sigma::{
    convert_sigma_yaml, export_directory_to_splunk, parse_sigma_collection, sanitize_bucket_name,
    transpile_yaml_all, validate_field_identifier, Dialect, SigmaConversionProfile,
    TranspileOptions,
};
use std::fs;
use tempfile::TempDir;

/// Verify every double-quoted literal in emitted S1QL has balanced quotes with no unescaped
/// quote breakout and no embedded CR/LF line breaks.
fn assert_s1ql_quotes_balanced(s1ql: &str) {
    assert!(
        !s1ql.contains('\r') && !s1ql.contains('\n'),
        "S1QL output must never contain CR/LF: {s1ql}"
    );
    let mut in_str = false;
    let mut backslashes = 0usize;
    for ch in s1ql.chars() {
        if !in_str {
            if ch == '"' {
                in_str = true;
                backslashes = 0;
            }
            continue;
        }
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            if backslashes.is_multiple_of(2) {
                in_str = false;
            }
            backslashes = 0;
        } else {
            backslashes = 0;
        }
    }
    assert!(
        !in_str,
        "Unbalanced or broken-out quote literal in S1QL output: {s1ql}"
    );
}

#[test]
fn sigma_rejects_deep_yaml_and_condition_recursion_and_oversized_docs() {
    let profile = SigmaConversionProfile::default();

    for depth in [65usize, 80, 128, 256] {
        let yaml = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        assert!(
            parse_sigma_collection(&yaml).is_err(),
            "YAML array depth {depth} must fail closed"
        );
    }

    for depth in [66usize, 90, 120] {
        let mut block = String::new();
        for lvl in 0..depth {
            block.push_str(&"  ".repeat(lvl));
            block.push_str("k:\n");
        }
        block.push_str(&"  ".repeat(depth));
        block.push_str("v\n");
        assert!(
            parse_sigma_collection(&block).is_err(),
            "YAML block map depth {depth} must fail closed"
        );

        let flow = format!("{}{}{}", "{a: ".repeat(depth), "1", "}".repeat(depth));
        assert!(
            parse_sigma_collection(&flow).is_err(),
            "YAML flow map depth {depth} must fail closed"
        );
    }

    for depth in [65usize, 72, 128] {
        let parens = format!("{}selection{}", "(".repeat(depth), ")".repeat(depth));
        assert!(parse_condition(&parens).is_err());
        let nots = format!("{}selection", "not ".repeat(depth));
        assert!(parse_condition(&nots).is_err());
        let mixed = format!("{}selection{}", "not (".repeat(depth), ")".repeat(depth));
        assert!(parse_condition(&mixed).is_err());
    }
    let too_many_tokens = vec!["selection"; 1_100].join(" or ");
    assert!(parse_condition(&too_many_tokens).is_err());

    for extra in [1usize, 4096] {
        let pad = "a".repeat(MAX_SIGMA_YAML_BYTES + extra);
        let big = format!("title: Big\ndetection:\n  sel:\n    Image: '{pad}'\n  condition: sel\n");
        assert!(convert_sigma_yaml(&big, &profile).is_err());
    }

    // Valid baseline rule at moderate nesting MUST succeed (non-tautological check).
    let valid_cond = format!("{}sel{}", "(".repeat(16), ")".repeat(16));
    assert!(parse_condition(&valid_cond).is_ok());
    let valid_yaml = "title: Benign Process Check\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel:\n    Image|endswith: 'whoami.exe'\n  condition: sel\n";
    let compiled = convert_sigma_yaml(valid_yaml, &profile).expect("valid Sigma must compile");
    assert_eq!(compiled.len(), 1);
    assert!(compiled[0].spl.contains("whoami.exe"));
    assert!(compiled[0].s1ql.contains("whoami.exe"));
}

#[test]
fn sigma_rejects_malicious_field_identifiers_across_all_backends() {
    let base_profile = SigmaConversionProfile::default();
    let long_field = "a".repeat(129);
    let malicious_fields = [
        "Image|injectedmod",
        "host;delete",
        "user\" OR 1=1",
        "field with space",
        "field(x)",
        "field[0]",
        "field=1",
        "field`notable`",
        "field$var",
        "field/sub",
        "field\\sub",
        "..",
        ".",
        "field\ninjected",
        "field\0null",
        "field*wild",
        "field>1",
        long_field.as_str(),
    ];

    for bad in malicious_fields {
        assert!(validate_field_identifier(bad).is_err());

        let escaped_key = serde_json::to_string(bad).unwrap();
        let yaml = format!(
            "title: Field Test\ndetection:\n  sel:\n    {escaped_key}: 'val'\n  condition: sel\n"
        );
        if bad.contains('|') {
            // In Sigma YAML, '|' separates the field identifier from modifiers; unknown modifiers
            // must never leak into compiled SPL, CIM tstats, or S1QL output.
            if let Ok(outs) = convert_sigma_yaml(&yaml, &base_profile) {
                for out in outs {
                    assert!(
                        !out.spl.contains("injectedmod")
                            && !out.s1ql.contains("injectedmod")
                            && !out.cim_tstats.contains("injectedmod")
                    );
                }
            }
        } else {
            assert!(
                convert_sigma_yaml(&yaml, &base_profile).is_err(),
                "Malicious YAML field '{bad:?}' must be rejected"
            );
        }

        let clean_yaml =
            "title: Map Test\ndetection:\n  sel:\n    Image: 'cmd.exe'\n  condition: sel\n";
        let mut mapped_profile = base_profile.clone();
        mapped_profile.field_map.insert("Image".into(), bad.into());
        assert!(convert_sigma_yaml(clean_yaml, &mapped_profile).is_err());

        let mut table_profile = base_profile.clone();
        table_profile.table_fields = vec![bad.into()];
        assert!(convert_sigma_yaml(clean_yaml, &table_profile).is_err());

        let mut tenant_profile = base_profile.clone();
        tenant_profile.tenant_field = Some(bad.into());
        assert!(convert_sigma_yaml(clean_yaml, &tenant_profile).is_err());

        let bad_rule_fields = format!(
            "title: Fields Test\nfields:\n  - {escaped_key}\ndetection:\n  sel:\n    Image: 'cmd.exe'\n  condition: sel\n"
        );
        assert!(convert_sigma_yaml(&bad_rule_fields, &base_profile).is_err());
    }

    for good in [
        "CommandLine",
        "Processes.process_path",
        "user-id_1",
        "_time",
    ] {
        assert!(validate_field_identifier(good).is_ok());
    }
}

#[test]
fn sigma_s1ql_escapes_backslashes_quotes_and_newlines_without_breakout() {
    let profile = SigmaConversionProfile::default();
    let payloads = [
        r#"foo\" OR true"#,
        r#"foo\\" OR event.raw contains "pwn"#,
        r#"a\\\"b"#,
        r#"C:\Windows\System32\"#,
        "line1\r\nline2\nline3",
        r#"\\\"""\\\"#,
        r#""quoted" and \trailing\\"#,
    ];

    for payload in payloads {
        let json_val = serde_json::to_string(payload).unwrap();
        let yaml = format!(
            "title: Escape Test\ndetection:\n  kw:\n    - {json_val}\n  fm:\n    CommandLine|contains: {json_val}\n  re_fm:\n    Image|re: {json_val}\n  condition: kw or fm or re_fm\n"
        );
        let outputs = convert_sigma_yaml(&yaml, &profile).expect("safe escaping must succeed");
        let s1ql = &outputs[0].s1ql;
        assert_s1ql_quotes_balanced(s1ql);
        if payload.ends_with('\\') {
            assert!(
                s1ql.contains(r#"\\""#),
                "Trailing backslash must be doubled before closing quote: {s1ql}"
            );
        }
    }
}

#[test]
fn sigma_savedsearches_neutralizes_ini_injection_and_bucket_traversal() {
    let profile = SigmaConversionProfile {
        stanza_prefix: "SOCLens]\n[evil_prefix]\naction.script = 1\n".into(),
        suppress_fields: vec![
            "host\n[injected_suppress]\naction.script = 1".into(),
            "user]\r\nsearch = | delete".into(),
        ],
        cron_schedule: "*/5 * * * *\n[cron_inject]".into(),
        earliest_time: "-15m\r\naction.run = 1".into(),
        latest_time: "now\x07[bad]".into(),
        suppress_period: "1h\n[period_inject]".into(),
        security_domain: "endpoint]\n[dom_inject".into(),
        ..Default::default()
    };

    let yaml = "title: \"Alert]\\n[injected_title]\\naction.script = 1\"\n\
                id: \"id-1\\n[injected_id]\"\n\
                description: \"Desc\\r\\n[injected_desc]\\nsearch = | delete\"\n\
                tags:\n  - \"attack.t1059\\n[injected_tag]\"\n\
                detection:\n  sel:\n    CommandLine: \"x\\n[injected_spl]\\naction.script = 1\"\n  condition: sel\n";

    let out = convert_sigma_yaml(yaml, &profile).expect("INI sanitization must succeed");
    let stanza = &out[0].savedsearch_stanza;
    assert!(!stanza.contains('\r'));
    assert!(!stanza.chars().any(|c| c.is_control() && c != '\n'));

    let lines: Vec<&str> = stanza.lines().collect();
    assert!(lines.len() >= 15);
    assert!(lines[0].starts_with('[') && lines[0].ends_with(']'));
    assert_eq!(lines.iter().filter(|l| l.starts_with('[')).count(), 1);
    for kv in &lines[1..] {
        assert!(!kv.starts_with("action.script") && !kv.starts_with("action.run"));
        assert!(
            kv.contains(" = "),
            "Expected key = value INI line, got: {kv}"
        );
    }

    let traversal_buckets = [
        "../../etc/passwd",
        "../../../tmp/escape",
        "/abs/path/evil",
        r"a\b\c",
        "foo\0bar",
        "..",
        ".",
        "///",
        r"..\..\windows\system32",
        "bucket;rm -rf /",
        &"x".repeat(150),
    ];
    for raw in traversal_buckets {
        let safe = sanitize_bucket_name(raw);
        assert!(!safe.is_empty() && safe.len() <= 64);
        assert!(safe
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'));
    }

    let tmp = TempDir::new().unwrap();
    let in_dir = tmp.path().join("rules");
    let out_dir = tmp.path().join("exports");
    fs::create_dir_all(&in_dir).unwrap();
    fs::write(
        in_dir.join("sample.yml"),
        "title: Bucket Test\ndetection:\n  sel:\n    Image: 'whoami.exe'\n  condition: sel\n",
    )
    .unwrap();

    for payload in traversal_buckets {
        let exp_profile = SigmaConversionProfile {
            split_by_index: true,
            index_override: Some(payload.to_string()),
            ..Default::default()
        };
        let report = export_directory_to_splunk(&in_dir, &out_dir, &exp_profile).unwrap();
        assert_eq!(report.exported_rules, 1);
        let canonical_out = fs::canonicalize(&out_dir).unwrap();
        for gen in &report.generated_files {
            let gp = fs::canonicalize(gen).unwrap();
            assert_eq!(gp.parent(), Some(canonical_out.as_path()));
            let fname = gp.file_name().unwrap().to_string_lossy();
            assert!(fname.starts_with("savedsearches_") && fname.ends_with(".conf"));
        }
    }
    let top_entries: Vec<String> = fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(top_entries.len(), 2);
}

#[test]
fn sigma_blocks_yaml_alias_billion_laughs_and_neutralizes_spl_backticks() {
    let profile = SigmaConversionProfile::default();

    // Exponential YAML anchor/alias bomb (depth <= 10, <500 bytes raw, 10^8+ expanded nodes).
    let billion_laughs = "\
title: Alias Bomb\n\
a: &a [x, x, x, x, x, x, x, x, x, x]\n\
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n\
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n\
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n\
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]\n\
f: &f [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]\n\
g: &g [*f, *f, *f, *f, *f, *f, *f, *f, *f, *f]\n\
h: &h [*g, *g, *g, *g, *g, *g, *g, *g, *g, *g]\n\
detection:\n\
  sel:\n\
    Image: 'cmd.exe'\n\
  condition: sel\n";
    assert!(
        parse_sigma_collection(billion_laughs).is_err(),
        "YAML alias billion-laughs bomb must fail closed immediately"
    );

    let simple_alias = "\
title: Simple Alias\n\
defaults: &d 'cmd.exe'\n\
detection:\n\
  sel:\n\
    Image: *d\n\
  condition: sel\n";
    assert!(
        parse_sigma_collection(simple_alias).is_err(),
        "YAML aliases must be rejected fail-closed"
    );

    // Backticks inside Sigma values must be neutralized so Splunk never expands macros in strings.
    let backtick_yaml = r#"title: Backtick Literal Rule
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    CommandLine|contains: 'prefix`notable`suffix'
  condition: sel
"#;
    let outputs = convert_sigma_yaml(backtick_yaml, &profile)
        .expect("valid backtick Sigma YAML must compile");
    for out in outputs {
        assert!(
            !out.spl.contains('`'),
            "Emitted SPL must neutralize backticks in string literals: {}",
            out.spl
        );
    }
    // Whitespace-only Sigma titles must be rejected fail-closed.
    let whitespace_title_yaml = "\
title: '   '\n\
logsource:\n\
  product: windows\n\
  category: process_creation\n\
detection:\n\
  sel:\n\
    CommandLine|contains: 'aA'\n\
  condition: sel\n";
    assert!(
        convert_sigma_yaml(whitespace_title_yaml, &profile).is_err(),
        "Whitespace-only Sigma title must be rejected fail-closed"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn proptest_sigma_and_studio_compile_valid_yaml_safely(
        title in "[a-zA-Z0-9][a-zA-Z0-9 _-]{2,31}",
        val in "[a-zA-Z0-9_./\\\\:-]{2,32}",
        modifier_idx in 0usize..3,
    ) {
        let modifier = ["contains", "startswith", "endswith"][modifier_idx];
        let yaml = format!(
            "title: '{}'\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel:\n    CommandLine|{modifier}: '{}'\n  condition: sel\n",
            title.replace('\'', "''"),
            val.replace('\'', "''")
        );

        let profile = SigmaConversionProfile::default();
        let compiled = convert_sigma_yaml(&yaml, &profile)
            .expect("structurally valid Sigma YAML must compile in soclens-sigma");
        prop_assert_eq!(compiled.len(), 1);
        assert_s1ql_quotes_balanced(&compiled[0].s1ql);
        prop_assert!(!compiled[0].spl.contains('`'));

        let studio_out = transpile_yaml_all(
            &yaml,
            &[Dialect::Spl, Dialect::S1ql],
            &TranspileOptions::default(),
        )
        .expect("structurally valid Sigma YAML must compile in soclens-sigma");
        prop_assert_eq!(studio_out.len(), 2);
        assert_s1ql_quotes_balanced(&studio_out[1].query);
    }

    #[test]
    fn proptest_sigma_arbitrary_yaml_never_panics(raw in "\\PC{0,256}") {
        let parsed = parse_sigma_collection(&raw);
        if raw.trim().is_empty() {
            prop_assert!(parsed.is_err());
        } else if let Ok(rules) = parsed {
            prop_assert!(!rules.is_empty());
        }

        let transpiled = transpile_yaml_all(&raw, &[Dialect::Spl], &TranspileOptions::default());
        if raw.trim().is_empty() {
            prop_assert!(transpiled.is_err());
        } else if let Ok(outs) = transpiled {
            prop_assert_eq!(outs.len(), 1);
            prop_assert!(!outs[0].query.contains('`'));
        }
    }
}
