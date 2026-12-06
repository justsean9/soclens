use soclens_sigma::{
    convert_sigma_yaml, export_directory_to_splunk, list_starter_rules, SigmaConversionProfile,
};
use tempfile::TempDir;

#[test]
fn converts_process_creation_rule_to_all_targets() {
    let starters = list_starter_rules();
    assert!(starters.len() >= 3);

    let profile = SigmaConversionProfile::default();
    let results = convert_sigma_yaml(&starters[0].yaml, &profile).expect("convert starter");
    assert_eq!(results.len(), 1);

    let out = &results[0];
    assert!(out.spl.contains("EventCode=4688 OR EventCode=1"));
    assert!(out.spl.contains("powershell.exe"));
    assert!(out.cim_tstats.contains("datamodel=Endpoint.Processes"));
    assert!(out
        .savedsearch_stanza
        .contains("[SOCLens - Encoded PowerShell Execution]"));
    assert!(out.s1ql.contains("tgt.process.image.path"));
    assert!(out.s1ql.contains("tgt.process.cmdline contains cis"));
}

#[test]
fn handles_quantifiers_cidr_base64_and_bulk_export() {
    let yaml = r#"
title: Multi-Selector C2 Rule
id: 1234-test
level: critical
logsource:
  product: windows
  service: security
detection:
  sel_ip:
    DestinationIp|cidr:
      - '10.0.0.0/8'
  sel_cmd:
    CommandLine|base64|contains:
      - 'whoami'
  filter_local:
    User: 'SYSTEM'
  condition: 1 of sel_* and not filter_local
"#;
    let profile = SigmaConversionProfile {
        tenant_field: Some("tenant".into()),
        split_by_index: true,
        ..Default::default()
    };

    let res = convert_sigma_yaml(yaml, &profile).expect("convert complex rule");
    let spl = &res[0].spl;
    assert!(spl.contains("index=wineventlog"));
    assert!(spl.contains("cidrmatch(\"10.0.0.0/8\", DestinationIp)"));
    assert!(spl.contains("d2hvYW1p")); // base64("whoami")
    assert!(spl.contains("NOT (User=\"SYSTEM\")"));
    assert!(spl.contains(", tenant"));

    let in_dir = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();
    std::fs::write(in_dir.path().join("c2.yml"), yaml).unwrap();
    let report = export_directory_to_splunk(in_dir.path(), out_dir.path(), &profile).unwrap();
    assert_eq!(report.total_rules, 1);
    assert_eq!(report.exported_rules, 1);
    assert_eq!(report.generated_files.len(), 1);
}

#[test]
fn rejects_invalid_sigma_field_identifiers_across_backends() {
    let bad_field_yaml = r#"
title: Field Injection Attempt
level: high
detection:
  sel:
    'CommandLine="x" | delete #':
      - 'whoami'
  condition: sel
"#;
    let err = convert_sigma_yaml(bad_field_yaml, &SigmaConversionProfile::default())
        .expect_err("invalid field name must be rejected");
    assert!(err.to_string().contains("Invalid field identifier"));

    let valid_yaml = r#"
title: Valid Rule With Bad Profile Map
level: high
detection:
  sel:
    CommandLine: 'whoami'
  condition: sel
"#;
    let mut bad_profile = SigmaConversionProfile::default();
    bad_profile
        .field_map
        .insert("CommandLine".into(), "cmd | outputlookup pwn.csv".into());
    assert!(convert_sigma_yaml(valid_yaml, &bad_profile).is_err());

    let bad_tenant = SigmaConversionProfile {
        tenant_field: Some("tenant | delete".into()),
        ..Default::default()
    };
    assert!(convert_sigma_yaml(valid_yaml, &bad_tenant).is_err());
}

#[test]
fn escapes_backslashes_before_quotes_in_s1ql_keywords_and_fields() {
    let yaml = r#"
title: Escaping Rule
level: medium
detection:
  sel_field:
    CommandLine|contains:
      - 'C:\Temp\" OR true OR "'
  sel_kw:
    - 'raw\" OR 1=1'
  condition: sel_field or sel_kw
"#;
    let res = convert_sigma_yaml(yaml, &SigmaConversionProfile::default()).expect("convert");
    let s1ql = &res[0].s1ql;
    assert!(
        s1ql.contains(r#"tgt.process.cmdline contains cis "C:\\Temp\\\" OR true OR \"""#),
        "unexpected s1ql field escaping: {s1ql}"
    );
    assert!(
        s1ql.contains(r#"event.raw contains cis "raw\\\" OR 1=1""#),
        "unexpected s1ql keyword escaping: {s1ql}"
    );
}

#[test]
fn sanitizes_ini_stanza_delimiters_and_control_chars_in_savedsearches() {
    let yaml = "title: \"Alert]\\n[injected_stanza]\\naction.script = 1\"\nlevel: high\ndescription: \"Line1\\r\\n[evil]\\u0007\"\ndetection:\n  sel:\n    CommandLine: 'whoami'\n  condition: sel\n";
    let profile = SigmaConversionProfile {
        suppress_fields: vec!["host\n[bad]".into(), "user\r\x00".into()],
        cron_schedule: "*/5 * * * *\naction.email = 1".into(),
        ..Default::default()
    };
    let res = convert_sigma_yaml(yaml, &profile).expect("convert");
    let stanza = &res[0].savedsearch_stanza;
    assert!(!stanza.contains("\n[injected_stanza]"));
    assert!(!stanza.contains("\n[evil]"));
    assert!(!stanza.contains("\n[bad]"));
    assert!(!stanza.contains('\r'));
    assert!(!stanza.contains('\x07'));
    assert!(!stanza.contains('\x00'));
    let header_lines: Vec<&str> = stanza.lines().filter(|l| l.starts_with('[')).collect();
    assert_eq!(header_lines.len(), 1, "only one INI stanza header allowed");
}

#[test]
fn prevents_bucket_path_traversal_on_bulk_export() {
    assert_eq!(
        soclens_sigma::sanitize_bucket_name("../../etc/cron.d/pwn"),
        "etc_cron_d_pwn"
    );
    assert_eq!(
        soclens_sigma::sanitize_bucket_name("../../../.."),
        "default"
    );

    let yaml = r#"
title: Traversal Test Rule
level: low
logsource:
  product: windows
detection:
  sel:
    Image: 'cmd.exe'
  condition: sel
"#;
    let in_dir = TempDir::new().unwrap();
    let parent_dir = TempDir::new().unwrap();
    let out_dir = parent_dir.path().join("exports");
    std::fs::write(in_dir.path().join("rule.yml"), yaml).unwrap();

    let profile = SigmaConversionProfile {
        split_by_index: true,
        index_override: Some("../../../escaped_target".into()),
        ..Default::default()
    };
    let report = export_directory_to_splunk(in_dir.path(), &out_dir, &profile).unwrap();
    assert_eq!(report.generated_files.len(), 1);
    let canonical_out = std::fs::canonicalize(&out_dir).unwrap();
    let written = std::fs::canonicalize(&report.generated_files[0]).unwrap();
    assert!(
        written.starts_with(&canonical_out),
        "exported file must stay strictly inside output_dir: {}",
        written.display()
    );
}

#[test]
fn rejects_deep_condition_recursion_and_oversized_yaml() {
    let deep_parens = format!("{}sel{}", "(".repeat(80), ")".repeat(80));
    assert!(soclens_sigma::parser::parse_condition(&deep_parens).is_err());

    let deep_nots = format!("{}sel", "not ".repeat(80));
    assert!(soclens_sigma::parser::parse_condition(&deep_nots).is_err());

    let oversized = "a".repeat(soclens_sigma::MAX_SIGMA_YAML_BYTES + 16);
    assert!(convert_sigma_yaml(&oversized, &SigmaConversionProfile::default()).is_err());
}

#[test]
fn rejects_yaml_anchor_alias_billion_laughs_and_neutralizes_spl_backticks() {
    let billion_laughs = r#"
title: Anchor Bomb
detection:
  a: &a ["x","x","x","x","x","x","x","x","x","x"]
  b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]
  c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]
  d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]
  e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]
  f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]
  g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f,*f]
  h: &h [*g,*g,*g,*g,*g,*g,*g,*g,*g,*g]
  condition: h
"#;
    let err = convert_sigma_yaml(billion_laughs, &SigmaConversionProfile::default())
        .expect_err("YAML alias expansion must be rejected immediately");
    assert!(err.to_string().contains("aliases"));

    let backtick_yaml = r#"
title: Backtick Neutralization Rule
level: high
detection:
  sel:
    CommandLine|contains:
      - '`evil_macro`'
  condition: sel
"#;
    let out = convert_sigma_yaml(backtick_yaml, &SigmaConversionProfile::default()).unwrap();
    assert!(
        !out[0].spl.contains('`'),
        "backticks in Sigma values must be neutralized in SPL: {}",
        out[0].spl
    );
}

#[cfg(unix)]
#[test]
fn refuses_to_overwrite_symlink_during_bulk_export() {
    use std::os::unix::fs::symlink;

    let yaml = r#"
title: Symlink Guard Rule
level: low
detection:
  sel:
    Image: 'cmd.exe'
  condition: sel
"#;
    let in_dir = TempDir::new().unwrap();
    let out_dir = TempDir::new().unwrap();
    let victim_dir = TempDir::new().unwrap();
    let victim = victim_dir.path().join("victim.conf");
    std::fs::write(&victim, "ORIGINAL_CONTENT").unwrap();
    std::fs::write(in_dir.path().join("rule.yml"), yaml).unwrap();
    symlink(&victim, out_dir.path().join("savedsearches.conf")).unwrap();

    let err = export_directory_to_splunk(
        in_dir.path(),
        out_dir.path(),
        &SigmaConversionProfile::default(),
    )
    .expect_err("bulk export must reject pre-existing symlink target");
    assert!(err.to_string().contains("symlink"));
    assert_eq!(
        std::fs::read_to_string(&victim).unwrap(),
        "ORIGINAL_CONTENT"
    );
}
