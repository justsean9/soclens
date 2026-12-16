use soclens_sigma::{
    available_pipelines, parse_sigma_collection, parse_sigma_rule, transpile_rule, transpile_yaml,
    transpile_yaml_all, Dialect, LogqlParser, SigmaError, SigmaRule, TranspileOptions,
    TranspileOutput,
};
use std::collections::BTreeMap;

const WINDOWS_POWERSHELL_RULE: &str = r#"
title: Suspicious Encoded PowerShell Execution
id: 11111111-2222-3333-4444-555555555555
status: test
description: Detects PowerShell executing encoded commands
author: Security Team
date: 2026-01-15
logsource:
  product: windows
  category: process_creation
detection:
  selection_img:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_cli:
    CommandLine|contains|windash:
      - '-enc'
  filter_benign:
    User|startswith: 'NT AUTHORITY\'
  condition: selection_img and selection_cli and not filter_benign
fields:
  - Image
  - CommandLine
  - User
falsepositives:
  - Administrative automation scripts
level: high
tags:
  - attack.execution
  - attack.t1059.001
"#;

const LINUX_SHELL_RULE: &str = r#"
title: Linux Reverse Shell Command
id: 22222222-3333-4444-5555-666666666666
status: experimental
logsource:
  product: linux
  category: process_creation
detection:
  selection_a:
    Image|endswith: '/bash'
    CommandLine|contains|all:
      - '/dev/tcp/'
      - '>&'
  selection_b:
    Image|endswith: '/nc'
    CommandLine|contains: '-e /bin/sh'
  condition: 1 of selection_*
level: critical
tags:
  - attack.execution
  - attack.t1059.004
"#;

const CLOUD_AWS_RULE: &str = r#"
title: AWS CloudTrail Suspicious External Role Assumption
id: 33333333-4444-5555-6666-777777777777
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventName: AssumeRole
    errorCode|exists: false
    responseElements_bytes|gt: 4096
    statusCode|lte: 299
  filter_internal:
    sourceIPAddress|cidr:
      - '10.0.0.0/8'
      - '192.0.2.0/24'
  condition: selection and not filter_internal
level: medium
tags:
  - attack.privilege_escalation
"#;

const WEB_REGEX_B64_RULE: &str = r#"
title: Web Shell Regex and Base64 Payload
id: 44444444-5555-6666-7777-888888888888
logsource:
  category: webserver
detection:
  sel_re:
    cs_uri_query|re|i: '(union\s+select|etc/passwd)'
  sel_b64:
    cs_body|base64offset:
      - 'whoami'
  sel_cased:
    cs_method|cased: 'POST'
  condition: sel_cased and (sel_re or sel_b64)
level: high
"#;

#[test]
fn golden_windows_rule_all_dialects() {
    let opts = TranspileOptions::default();
    let outputs = transpile_yaml_all(WINDOWS_POWERSHELL_RULE, &Dialect::all(), &opts)
        .expect("windows rule transpiles");
    assert_eq!(outputs.len(), 4);

    assert_eq!(
        outputs[0].query,
        r#"index=windows (((Image="*\\powershell.exe" OR Image="*\\pwsh.exe") AND (CommandLine="*-enc*" OR CommandLine="*/enc*")) AND NOT (User="NT AUTHORITY\\*"))"#
    );
    assert_eq!(
        outputs[1].query,
        r#"SecurityEvent
| where (((Image endswith "\\powershell.exe" or Image endswith "\\pwsh.exe") and (CommandLine contains "-enc" or CommandLine contains "/enc")) and not (Account startswith "NT AUTHORITY\\"))"#
    );
    assert_eq!(
        outputs[2].query,
        r#"{product="windows", category="process_creation"} | json | (((Image =~ "(?i).*\\\\powershell\\.exe" or Image =~ "(?i).*\\\\pwsh\\.exe") and (CommandLine =~ "(?i).*\\-enc.*" or CommandLine =~ "(?i).*/enc.*")) and User !~ "(?i)NT AUTHORITY\\\\.*")"#
    );
    assert_eq!(
        outputs[3].query,
        r#"(((tgt.process.image.path endswith cis "\\powershell.exe" OR tgt.process.image.path endswith cis "\\pwsh.exe") AND (tgt.process.cmdline contains cis "-enc" OR tgt.process.cmdline contains cis "/enc")) AND NOT (tgt.process.user startswith cis "NT AUTHORITY\\"))"#
    );
}

#[test]
fn golden_linux_rule_quantifier_and_all_modifier() {
    let opts = TranspileOptions::default();
    let spl = transpile_yaml(LINUX_SHELL_RULE, Dialect::Spl, &opts).unwrap();
    assert_eq!(
        spl.query,
        r#"index=linux ((Image="*/bash" AND (CommandLine="*/dev/tcp/*" AND CommandLine="*>&*")) OR (Image="*/nc" AND CommandLine="*-e /bin/sh*"))"#
    );

    let kql = transpile_yaml(LINUX_SHELL_RULE, Dialect::Kql, &opts).unwrap();
    assert_eq!(
        kql.query,
        "Syslog
| where ((Image endswith \"/bash\" and (CommandLine contains \"/dev/tcp/\" and CommandLine contains \">&\")) or (Image endswith \"/nc\" and CommandLine contains \"-e /bin/sh\"))"
    );

    let logql = transpile_yaml(LINUX_SHELL_RULE, Dialect::Logql, &opts).unwrap();
    assert!(logql
        .query
        .starts_with("{product=\"linux\", category=\"process_creation\"} | json | "));
    assert!(logql.query.contains(" and "));
    assert!(logql.query.contains(" or "));

    let s1ql = transpile_yaml(LINUX_SHELL_RULE, Dialect::S1ql, &opts).unwrap();
    assert!(s1ql
        .query
        .contains("tgt.process.image.path endswith cis \"/bash\""));
    assert!(s1ql.query.contains("tgt.process.cmdline contains cis \"/dev/tcp/\" AND tgt.process.cmdline contains cis \">&\""));
}

#[test]
fn golden_cloud_aws_cidr_exists_and_numeric_modifiers() {
    let opts = TranspileOptions::default();
    let spl = transpile_yaml(CLOUD_AWS_RULE, Dialect::Spl, &opts).unwrap();
    assert_eq!(
        spl.query,
        r#"index=aws ((eventName="AssumeRole" AND NOT errorCode=* AND responseElements_bytes>4096 AND statusCode<=299) AND NOT ((sourceIPAddress="10.0.0.0/8" OR sourceIPAddress="192.0.2.0/24")))"#
    );

    let kql = transpile_yaml(CLOUD_AWS_RULE, Dialect::Kql, &opts).unwrap();
    assert_eq!(
        kql.query,
        "AWSCloudTrail
| where ((eventName =~ \"AssumeRole\" and isnull(errorCode) and responseElements_bytes > 4096 and statusCode <= 299) and not ((ipv4_is_in_range(sourceIPAddress, \"10.0.0.0/8\") or ipv4_is_in_range(sourceIPAddress, \"192.0.2.0/24\"))))"
    );

    let logql = transpile_yaml(CLOUD_AWS_RULE, Dialect::Logql, &opts).unwrap();
    // De Morgan pushdown turns `not (cidr1 or cidr2)` into `(cidr1 != ip(...) and cidr2 != ip(...))`
    assert!(!logql.query.contains("not ("));
    assert!(logql.query.contains(
        "sourceIPAddress != ip(\"10.0.0.0/8\") and sourceIPAddress != ip(\"192.0.2.0/24\")"
    ));
    assert!(logql.query.contains("responseElements_bytes > 4096"));
    assert!(logql.query.contains("statusCode <= 299"));

    let s1ql = transpile_yaml(CLOUD_AWS_RULE, Dialect::S1ql, &opts).unwrap();
    assert!(s1ql.query.contains("NOT (errorCode exists)"));
    assert!(s1ql.query.contains("responseElements_bytes > 4096"));
    assert!(s1ql.warnings.iter().any(|w| w.code == "lossy_translation"));
}

#[test]
fn golden_web_regex_base64offset_and_cased() {
    let opts = TranspileOptions::default();
    let spl = transpile_yaml(WEB_REGEX_B64_RULE, Dialect::Spl, &opts).unwrap();
    // Uses `| where` because `re` and `cased` are present
    assert!(spl.query.starts_with("index=* | where "));
    assert!(spl.query.contains("cs_method==\"POST\""));
    assert!(spl
        .query
        .contains(r#"match(cs_uri_query, "(?i)(union\\s+select|etc/passwd)")"#));
    assert!(spl.query.contains("d2hvYW1p"));

    let kql = transpile_yaml(WEB_REGEX_B64_RULE, Dialect::Kql, &opts).unwrap();
    assert!(kql.query.starts_with(
        "CommonSecurityLog
| where "
    ));
    assert!(kql.query.contains(r#"cs_method == "POST""#));
    assert!(kql
        .query
        .contains(r#"cs_uri_query matches regex "(?i)(union\\s+select|etc/passwd)""#));
    assert!(kql.query.contains(r#"cs_body contains_cs "d2hvYW1p""#));

    let logql = transpile_yaml(WEB_REGEX_B64_RULE, Dialect::Logql, &opts).unwrap();
    assert!(logql.query.contains(r#"cs_method = "POST""#));
    assert!(logql
        .query
        .contains(r#"cs_uri_query =~ "(?i)(union\\s+select|etc/passwd)""#));
    assert!(logql.query.contains("d2hvYW1p"));

    let s1ql = transpile_yaml(WEB_REGEX_B64_RULE, Dialect::S1ql, &opts).unwrap();
    assert!(s1ql
        .query
        .contains(r#"cs_uri_query matches "(?i)(union\\s+select|etc/passwd)""#));
    assert!(s1ql.query.contains("cs_body contains \"d2hvYW1p\""));
    assert!(s1ql.warnings.iter().any(|w| w.code == "lossy_translation"));
}

#[test]
fn pipeline_and_custom_field_mapping_overrides() {
    let mut opts = TranspileOptions {
        pipeline: Some("defender_xdr".into()),
        ..TranspileOptions::default()
    };
    let kql = transpile_yaml(WINDOWS_POWERSHELL_RULE, Dialect::Kql, &opts).unwrap();
    assert!(kql.query.starts_with(
        "DeviceProcessEvents
| where "
    ));
    assert!(kql.query.contains("FolderPath endswith"));
    assert!(kql.query.contains("ProcessCommandLine contains"));

    let mut spl_map = BTreeMap::new();
    spl_map.insert("Image".into(), "proc_path".into());
    opts.pipeline = Some("splunk_cim".into());
    opts.dialect_field_mappings.insert(Dialect::Spl, spl_map);
    opts.include_table_fields = true;
    let spl = transpile_yaml(WINDOWS_POWERSHELL_RULE, Dialect::Spl, &opts).unwrap();
    assert!(spl.query.contains("proc_path="));
    assert!(spl.query.contains("Processes.process="));
    assert!(spl
        .query
        .ends_with(" | table proc_path, Processes.process, Processes.user"));

    assert!(available_pipelines().contains(&"splunk_cim"));
    assert!(available_pipelines().contains(&"defender_xdr"));
}

#[test]
fn multi_doc_maplist_all_of_them_and_warnings() {
    let yaml = r#"
title: Rule With MapList and Unknown Modifier
logsource:
  product: linux
detection:
  sel1:
    - proc|unknownmod: 'curl'
      arg|gte: 1
    - proc: 'wget'
  sel2:
    - 'evil_keyword'
  condition: all of them
---
title: Second Rule
detection:
  s1:
    host: 'web01'
  condition: s1 and missing_sel
"#;
    let rules = parse_sigma_collection(yaml).unwrap();
    assert_eq!(rules.len(), 2);

    let opts = TranspileOptions {
        logql_parser: LogqlParser::Logfmt,
        ..TranspileOptions::default()
    };
    let out0 = transpile_rule(&rules[0], Dialect::Logql, &opts).unwrap();
    assert!(out0.query.contains(" | logfmt | "));
    assert!(out0.warnings.iter().any(|w| w.code == "unknown_modifier"));
    assert!(out0.warnings.iter().any(|w| w.code == "lossy_translation"));

    let out1 = transpile_rule(&rules[1], Dialect::Kql, &opts).unwrap();
    assert!(out1.warnings.iter().any(|w| w.code == "unknown_selection"));
}

#[test]
fn public_types_serde_roundtrip() {
    let rule: SigmaRule = parse_sigma_rule(WINDOWS_POWERSHELL_RULE).unwrap();
    let rule_json = serde_json::to_string(&rule).unwrap();
    let rule_back: SigmaRule = serde_json::from_str(&rule_json).unwrap();
    assert_eq!(rule, rule_back);
    assert_eq!(
        rule.mitre_tags(),
        vec!["attack.execution", "attack.t1059.001"]
    );

    let opts = TranspileOptions::default();
    let out: TranspileOutput = transpile_rule(&rule, Dialect::Spl, &opts).unwrap();
    let out_json = serde_json::to_string(&out).unwrap();
    let out_back: TranspileOutput = serde_json::from_str(&out_json).unwrap();
    assert_eq!(out, out_back);

    let err = SigmaError::InvalidCondition {
        message: "bad".into(),
        position: Some(4),
    };
    let err_json = serde_json::to_string(&err).unwrap();
    let err_back: SigmaError = serde_json::from_str(&err_json).unwrap();
    assert_eq!(err, err_back);
}

#[test]
fn s1ql_harmonized_field_mappings_cover_all_sentinelone_dv_fields() {
    let yaml = r#"
title: S1QL Harmonized Fields
detection:
  sel:
    QueryResults: '1.2.3.4'
    TargetObject: 'HKLM\Software\Run'
    Details: 'calc.exe'
    SourceImage: 'C:\Windows\cmd.exe'
    TargetImage: 'C:\Windows\notepad.exe'
    ImageLoaded: 'C:\evil.dll'
    PipeName: '\evilpipe'
    Hashes: 'abcd1234'
    SourceIp: '192.0.2.10'
  condition: sel
"#;
    let out = transpile_yaml(yaml, Dialect::S1ql, &TranspileOptions::default()).unwrap();
    for expected in [
        "event.dns.response",
        "registry.keyPath",
        "registry.value",
        "src.process.image.path",
        "tgt.process.image.path",
        "module.path",
        "namedPipe.name",
        "tgt.file.sha256",
        "src.ip.address",
    ] {
        assert!(
            out.query.contains(expected),
            "expected S1QL field '{expected}' in query: {}",
            out.query
        );
    }
}
