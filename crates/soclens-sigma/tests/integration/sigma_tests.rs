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
    assert!(spl.contains("DestinationIp=\"10.0.0.0/8\""));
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

#[test]
fn converts_all_starter_rules_across_all_four_backends_and_sysmon_pipelines() {
    let starters = list_starter_rules();
    assert!(
        starters.len() >= 9,
        "expected >= 9 starter rules after migration, got {}",
        starters.len()
    );

    let default_profile = SigmaConversionProfile::default();
    let sysmon_profile = SigmaConversionProfile {
        pipeline: "splunk_windows_sysmon".into(),
        ..Default::default()
    };

    for entry in &starters {
        for profile in [&default_profile, &sysmon_profile] {
            let results = convert_sigma_yaml(&entry.yaml, profile)
                .unwrap_or_else(|e| panic!("failed to convert {}: {e}", entry.source_path));
            assert_eq!(results.len(), 1);
            let out = &results[0];
            assert!(!out.spl.is_empty(), "empty SPL for {}", entry.source_path);
            assert!(
                !out.cim_tstats.is_empty(),
                "empty CIM tstats for {}",
                entry.source_path
            );
            assert!(
                !out.savedsearch_stanza.is_empty(),
                "empty savedsearch for {}",
                entry.source_path
            );
            assert!(!out.s1ql.is_empty(), "empty S1QL for {}", entry.source_path);
        }
    }

    // Verify specific Sysmon EventCode, CIM Registry, Linux auditd, and AWS CloudTrail routing.
    let ps = starters
        .iter()
        .find(|s| s.source_path == "starter://powershell_encoded.yml")
        .unwrap();
    let ps_out = &convert_sigma_yaml(&ps.yaml, &sysmon_profile).unwrap()[0];
    assert!(ps_out.spl.contains("EventCode=1"));
    assert!(ps_out.spl.contains("OriginalFileName"));
    assert!(ps_out.spl.contains("/ec "));

    let auditd = starters
        .iter()
        .find(|s| s.source_path == "starter://linux_auditd_cron_persistence.yml")
        .unwrap();
    let auditd_out = &convert_sigma_yaml(&auditd.yaml, &default_profile).unwrap()[0];
    assert!(auditd_out.spl.contains("index=auditd"));

    let ct = starters
        .iter()
        .find(|s| s.source_path == "starter://aws_cloudtrail_stop_logging.yml")
        .unwrap();
    assert!(ct.mitre_tags.iter().any(|t| t == "attack.t1562.008"));
    let ct_out = &convert_sigma_yaml(&ct.yaml, &default_profile).unwrap()[0];
    assert!(ct_out.spl.contains("index=aws"));

    let def = starters
        .iter()
        .find(|s| s.source_path == "starter://windows_defender_firewall_tampering.yml")
        .unwrap();
    let def_out = &convert_sigma_yaml(&def.yaml, &sysmon_profile).unwrap()[0];
    assert!(def_out
        .spl
        .contains("(EventCode=12 OR EventCode=13 OR EventCode=14)"));
    assert!(def_out.cim_tstats.contains("datamodel=Endpoint.Registry"));
    assert!(def_out.cim_tstats.contains("Registry.registry_path"));
    assert!(def_out.s1ql.contains("registry.keyPath"));

    let lolbin = starters
        .iter()
        .find(|s| s.source_path == "starter://lolbin_outbound_network.yml")
        .unwrap();
    let lolbin_out = &convert_sigma_yaml(&lolbin.yaml, &sysmon_profile).unwrap()[0];
    assert!(lolbin_out.spl.contains("EventCode=3"));
    assert!(lolbin_out
        .cim_tstats
        .contains("datamodel=Network_Traffic.All_Traffic"));
}

#[test]
fn injects_sysmon_eventcodes_for_extended_categories_and_sourcetype() {
    let sysmon_profile = SigmaConversionProfile {
        pipeline: "splunk_windows_sysmon".into(),
        ..Default::default()
    };
    let cases = [
        ("process_termination", "EventCode=5"),
        ("driver_load", "EventCode=6"),
        ("image_load", "EventCode=7"),
        ("create_remote_thread", "EventCode=8"),
        ("process_access", "EventCode=10"),
        ("file_event", "EventCode=11"),
        ("create_stream_hash", "EventCode=15"),
        ("pipe_created", "(EventCode=17 OR EventCode=18)"),
        (
            "wmi_event",
            "(EventCode=19 OR EventCode=20 OR EventCode=21)",
        ),
        ("dns_query", "EventCode=22"),
        ("file_delete", "(EventCode=23 OR EventCode=26)"),
        ("process_tampering", "EventCode=25"),
    ];
    for (category, expected_ec) in cases {
        let yaml = format!(
            "title: Test {category}\nlevel: medium\nlogsource:\n  product: windows\n  service: sysmon\n  category: {category}\ndetection:\n  sel:\n    Image|endswith: '\\\\cmd.exe'\n  condition: sel\n"
        );
        let out = &convert_sigma_yaml(&yaml, &sysmon_profile).unwrap()[0];
        assert!(
            out.spl.contains(expected_ec),
            "expected {expected_ec} for {category}, got: {}",
            out.spl
        );
        assert!(
            out.spl
                .contains("sourcetype=\"XmlWinEventLog:Microsoft-Windows-Sysmon/Operational\""),
            "expected sysmon sourcetype for {category}, got: {}",
            out.spl
        );
    }
}

#[test]
fn s1ql_supports_all_sigma_modifiers_and_all_9_starters_compile_semantically() {
    // MEDIUM-9: Verify EndsWith, StartsWith, Windash, Base64, Base64Offset, Cidr, Exists in S1QL
    let yaml = r#"
title: Comprehensive Modifier Rule
id: 9999-mod-test
level: high
logsource:
  category: process_creation
  product: windows
detection:
  sel_end:
    Image|endswith: '\powershell.exe'
  sel_start:
    ParentImage|startswith: 'C:\Windows\System32\'
  sel_wd:
    CommandLine|contains|windash: ' -nop '
  sel_b64:
    CommandLine|base64: 'whoami'
  sel_b64off:
    CommandLine|base64offset: 'cmd.exe'
  sel_cidr:
    DestinationIp|cidr: '198.51.100.0/24'
  sel_exists_true:
    User|exists: true
  sel_exists_false:
    Hashes|exists: false
  condition: sel_end and sel_start and sel_wd and sel_b64 and sel_b64off and sel_cidr and sel_exists_true and sel_exists_false
"#;
    let out = &convert_sigma_yaml(yaml, &SigmaConversionProfile::default()).unwrap()[0];
    let s1ql = &out.s1ql;
    assert!(
        s1ql.contains(r#"tgt.process.image.path endswith cis "\\powershell.exe""#),
        "expected endswith cis in S1QL: {s1ql}"
    );
    assert!(
        s1ql.contains(r#"src.process.image.path startswith cis "C:\\Windows\\System32\\""#),
        "expected startswith cis in S1QL: {s1ql}"
    );
    assert!(
        s1ql.contains(r#"tgt.process.cmdline contains cis " -nop ""#)
            && s1ql.contains(r#"tgt.process.cmdline contains cis " /nop ""#),
        "expected windash expansion in S1QL: {s1ql}"
    );
    assert!(
        s1ql.contains(r#"tgt.process.cmdline contains "d2hvYW1p""#),
        "expected base64 contains in S1QL: {s1ql}"
    );
    assert!(
        s1ql.contains(r#"tgt.process.cmdline contains "Y21kLmV4Z""#)
            && s1ql.contains(r#"tgt.process.cmdline contains "NtZC5leG""#)
            && s1ql.contains(r#"tgt.process.cmdline contains "jbWQuZXhl""#),
        "expected base64offset variants in S1QL: {s1ql}"
    );
    assert!(
        s1ql.contains(r#"dst.ip.address = "198.51.100.0/24""#),
        "expected CIDR predicate in S1QL: {s1ql}"
    );
    assert!(
        s1ql.contains("tgt.process.user exists"),
        "expected exists operator in S1QL: {s1ql}"
    );
    assert!(
        s1ql.contains("NOT (tgt.file.sha256 exists)"),
        "expected negated exists operator in S1QL: {s1ql}"
    );

    // Verify all 9 starter rules compile to semantically valid S1QL and CIM tstats
    let starters = list_starter_rules();
    assert_eq!(starters.len(), 9);
    let profile = SigmaConversionProfile::default();
    for entry in &starters {
        let out = &convert_sigma_yaml(&entry.yaml, &profile).unwrap()[0];
        let tstats_head = out.cim_tstats.split("| where").next().unwrap_or("");
        assert!(
            !tstats_head.contains("regex ") && !tstats_head.contains("cidrmatch("),
            "invalid tstats where predicate in {}: {}",
            entry.source_path,
            out.cim_tstats
        );
        match entry.source_path.as_str() {
            "starter://powershell_encoded.yml" => {
                assert!(out.s1ql.contains("endswith cis"));
                assert!(out.s1ql.contains("/enc "));
                assert!(out.cim_tstats.contains("datamodel=Endpoint.Processes"));
                assert!(out.cim_tstats.contains("Processes.process_path"));
            }
            "starter://lsass_dump.yml" => {
                assert!(out
                    .s1ql
                    .contains(r#"tgt.process.image.path endswith cis "\\rundll32.exe""#));
                assert!(out.s1ql.contains(" AND "));
                assert!(out.cim_tstats.contains("datamodel=Endpoint.Processes"));
            }
            "starter://suspicious_dns_tunnel.yml" => {
                let expected_dns = format!(r#"event.dns.request endswith cis ".ngrok.{}""#, "io");
                assert!(out.s1ql.contains(&expected_dns));
                assert!(out.cim_tstats.contains("datamodel=Network_Resolution.DNS"));
                assert!(out.cim_tstats.contains("DNS.query"));
            }
            "starter://linux_auditd_cron_persistence.yml" => {
                assert!(out.s1ql.contains("contains cis"));
                assert!(out.cim_tstats.contains("datamodel=Endpoint.Filesystem"));
                assert!(out.cim_tstats.contains("Filesystem.file_path"));
            }
            "starter://aws_cloudtrail_stop_logging.yml" => {
                let expected_src = format!("eventSource = \"cloudtrail.amazonaws.{}\"", "com");
                assert!(out.s1ql.contains(&expected_src));
                assert!(out.cim_tstats.contains("datamodel=Change.All_Changes"));
                assert!(out.cim_tstats.contains("All_Changes.command"));
            }
            "starter://windows_defender_firewall_tampering.yml" => {
                // LOW-6: attack.t1562.004 present
                assert!(entry.mitre_tags.iter().any(|t| t == "attack.t1562.004"));
                assert!(out
                    .s1ql
                    .contains(r#"registry.keyPath endswith cis "\\EnableFirewall""#));
                assert!(out.cim_tstats.contains("datamodel=Endpoint.Registry"));
            }
            "starter://ifeo_appcompat_persistence.yml" => {
                assert!(out
                    .s1ql
                    .contains(r#"registry.keyPath endswith cis "\\Debugger""#));
                assert!(out.cim_tstats.contains("datamodel=Endpoint.Registry"));
            }
            "starter://lolbin_outbound_network.yml" => {
                assert!(out
                    .s1ql
                    .contains(r#"tgt.process.image.path endswith cis "\\certutil.exe""#));
                assert!(out
                    .cim_tstats
                    .contains("datamodel=Network_Traffic.All_Traffic"));
                assert!(
                    !out.cim_tstats.contains("Processes.process_path"),
                    "Network_Traffic.All_Traffic must NOT emit Processes.process_path: {}",
                    out.cim_tstats
                );
                assert!(
                    out.cim_tstats.contains("All_Traffic.app="),
                    "Network_Traffic.All_Traffic must map Image to All_Traffic.app: {}",
                    out.cim_tstats
                );
            }
            "starter://sysinternals_eula_acceptance.yml" => {
                // LOW-6: aligned with attack.t1588.002
                assert!(entry.mitre_tags.iter().any(|t| t == "attack.t1588.002"));
                assert!(out
                    .s1ql
                    .contains(r#"registry.keyPath endswith cis "\\EulaAccepted""#));
                assert!(out.cim_tstats.contains("datamodel=Endpoint.Registry"));
            }
            other => panic!("unexpected starter rule: {other}"),
        }
    }
}

#[test]
fn cim_tstats_emits_valid_post_where_for_regex_and_cidr_without_invalid_tstats_where() {
    // MEDIUM-9: |re and |cidr must NOT emit `regex` or `cidrmatch()` inside `tstats where`.
    let yaml = r#"
title: Regex and CIDR CIM Test
id: 9999-cim-re-cidr
level: high
logsource:
  category: network_connection
  product: windows
detection:
  sel_net:
    DestinationIp|cidr:
      - '198.51.100.0/24'
  sel_app:
    Image|re:
      - '(?i)\\(curl|wget)\.exe$'
  filter_port:
    DestinationPort: 443
  condition: sel_net and sel_app and not filter_port
"#;
    let out = &convert_sigma_yaml(yaml, &SigmaConversionProfile::default()).unwrap()[0];
    let tstats = &out.cim_tstats;
    let (before_post_where, after_post_where) = tstats
        .split_once(" | where ")
        .unwrap_or_else(|| panic!("expected post-tstats `| where` clause, got: {tstats}"));

    assert!(
        before_post_where.contains("datamodel=Network_Traffic.All_Traffic"),
        "expected Network_Traffic.All_Traffic: {tstats}"
    );
    assert!(
        !before_post_where.contains("cidrmatch(") && !before_post_where.contains("regex "),
        "tstats where must NOT contain cidrmatch() or regex: {before_post_where}"
    );
    assert!(
        before_post_where.contains("where NOT (All_Traffic.dest_port=\"443\")"),
        "native conjunct should stay in tstats where: {before_post_where}"
    );
    assert!(
        before_post_where.contains("All_Traffic.dest_ip")
            && before_post_where.contains("All_Traffic.app"),
        "fields referenced in post-where must be projected in `by`: {before_post_where}"
    );
    assert!(
        after_post_where.contains("cidrmatch(\"198.51.100.0/24\", 'All_Traffic.dest_ip')"),
        "expected valid eval cidrmatch in post-where: {after_post_where}"
    );
    assert!(
        after_post_where.contains("match('All_Traffic.app',"),
        "expected valid eval match() in post-where (not `regex`): {after_post_where}"
    );
    assert!(
        !after_post_where.contains("regex "),
        "post-where must use match(), never `regex `: {after_post_where}"
    );
}

#[test]
fn cim_like_single_escapes_and_savedsearches_preserves_spl_brackets_and_numeric_modifiers() {
    let yaml = r#"
title: Numeric & Escaped LIKE Rule
logsource:
  product: windows
  category: process_creation
detection:
  sel:
    Image|re: 'cmd\\.exe'
    CommandLine|contains: 'foo%bar_baz\qux'
    ParentProcessId|gt: 100
    ProcessId|lte: 999
  condition: sel
"#;
    let out = &convert_sigma_yaml(yaml, &SigmaConversionProfile::default()).unwrap()[0];

    // CIM like() must single-escape %, _, and \ (never double-escape to \\%)
    assert!(
        out.cim_tstats
            .contains(r#"like('Processes.process', "%foo\%bar\_baz\\qux%")"#),
        "CIM like() double-escaped or failed to escape: {}",
        out.cim_tstats
    );

    // Numeric comparison modifiers must render across SPL, CIM, and S1QL
    assert!(
        out.spl.contains("tonumber(ParentProcessId)>100"),
        "spl={}",
        out.spl
    );
    assert!(
        out.spl.contains("tonumber(ProcessId)<=999"),
        "spl={}",
        out.spl
    );
    assert!(
        out.cim_tstats.contains("ParentProcessId>100") && out.cim_tstats.contains("ProcessId<=999"),
        "cim={}",
        out.cim_tstats
    );
    assert!(
        out.s1ql.contains("ParentProcessId > 100"),
        "s1ql={}",
        out.s1ql
    );
    assert!(out.s1ql.contains("ProcessId <= 999"), "s1ql={}", out.s1ql);

    // savedsearches.conf must preserve [ and ] in SPL (regex char classes & subsearches)
    // while still stripping newlines/control chars to block INI stanza injection.
    let bracket_rule = &convert_sigma_yaml(
        "title: Bracket SPL\ndetection:\n  sel:\n    CommandLine|re: 'cmd_[0-9]+'\n  condition: sel\n",
        &SigmaConversionProfile::default(),
    )
    .unwrap()[0];
    assert!(
        bracket_rule.savedsearch_stanza.contains("search = ")
            && bracket_rule.savedsearch_stanza.contains("[0-9]"),
        "savedsearches.conf stripped valid SPL brackets: {}",
        bracket_rule.savedsearch_stanza
    );
}
