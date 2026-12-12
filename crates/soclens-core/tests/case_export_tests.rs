use soclens_core::case_export::{
    build_redacted_case_export, sanitize_export_filename, CaseExportFormat, CaseExportInput,
    CaseExportNote,
};

fn sample_input_with_secrets(aws_canary: &str) -> CaseExportInput {
    CaseExportInput {
        scope_type: "queue".into(),
        scope_id: "../../etc/passwd".into(),
        title: "Encoded PowerShell with Bearer supersecrettoken1234567890".into(),
        severity: "critical".into(),
        status: "open".into(),
        disposition: "true_positive".into(),
        source: "splunk_es".into(),
        tenant: "tenant-alpha".into(),
        analyst: "alice".into(),
        timestamp: "2026-12-11T19:00:00Z".into(),
        summary: format!("Detected {aws_canary} in command line"),
        entities: vec!["192.0.2.55".into(), "drop.malicious.example".into()],
        mitre_techniques: vec!["T1059.001".into()],
        notes: vec![CaseExportNote {
            author: "alice".into(),
            timestamp: "2026-12-11T19:05:00Z".into(),
            body: "Splunk token: Splunk abcdef1234567890abcdef".into(),
        }],
    }
}

#[test]
fn case_export_redacts_canary_secrets_across_md_ocsf_stix_and_sanitizes_filename() {
    let aws_canary = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
    let input = sample_input_with_secrets(&aws_canary);
    assert_eq!(
        sanitize_export_filename("../../etc/passwd", "md"),
        "soclens-etc_passwd.md"
    );

    for fmt in [
        CaseExportFormat::Markdown,
        CaseExportFormat::OcsfJson,
        CaseExportFormat::Stix2Json,
    ] {
        let out = build_redacted_case_export(&input, fmt);
        assert!(!out.filename.contains(".."));
        assert!(!out.filename.contains('/'));
        assert!(!out.content.contains("supersecrettoken1234567890"));
        assert!(!out.content.contains(&aws_canary));
        assert!(!out.content.contains("abcdef1234567890abcdef"));
        assert!(out.redaction_count >= 1);
    }

    let ocsf = build_redacted_case_export(&input, CaseExportFormat::OcsfJson);
    let ocsf_val: serde_json::Value = serde_json::from_str(&ocsf.content).expect("valid ocsf json");
    assert_eq!(ocsf_val["class_uid"], 2001);
    assert_eq!(ocsf_val["metadata"]["version"], "1.3.0");

    let stix = build_redacted_case_export(&input, CaseExportFormat::Stix2Json);
    let stix_val: serde_json::Value = serde_json::from_str(&stix.content).expect("valid stix json");
    assert_eq!(stix_val["type"], "bundle");
    assert_eq!(stix_val["objects"][0]["spec_version"], "2.1");
    let bundle_id = stix_val["id"].as_str().expect("bundle id");
    let incident_id = stix_val["objects"][0]["id"].as_str().expect("incident id");
    assert!(bundle_id.starts_with("bundle--"));
    assert!(incident_id.starts_with("incident--"));

    let stix_repeat = build_redacted_case_export(&input, CaseExportFormat::Stix2Json);
    let stix_repeat_val: serde_json::Value =
        serde_json::from_str(&stix_repeat.content).expect("valid stix json repeat");
    assert_eq!(stix_repeat_val["id"].as_str(), Some(bundle_id));
    assert_eq!(
        stix_repeat_val["objects"][0]["id"].as_str(),
        Some(incident_id)
    );
}
