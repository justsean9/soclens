use chrono::{Duration, Utc};
use serde_json::json;
use soclens_core::entity_map::{
    extract_entities_and_edges_from_alert, extract_entities_from_knowledge,
    require_explicit_entity_tenant, try_extract_entities_and_edges_from_alert,
    try_extract_entities_from_knowledge, try_make_edge_id, try_make_entity_id, EntityKind,
};
use soclens_core::splunk_catalog::{
    build_catalog_response, build_tstats_discovery_spl, is_silent_source, tag_cim_data_models,
    validate_splunk_index_name, validate_splunk_source_name, validate_splunk_sourcetype_name,
    SplunkCatalogRecord, SplunkIndexRecord, SplunkSourceRecord, SplunkSourcetypeRecord,
    TenantKnowledgeSummary, SILENT_SOURCE_THRESHOLD_SECS,
};
use soclens_core::static_context::{normalize_static_entry, StaticContextEntry, StaticContextKind};
use soclens_core::{AlertQueueItem, AlertSource, SocLearningEntry};

#[test]
fn require_explicit_entity_tenant_rejects_blank_whitespace_and_global_variants() {
    for bad in [
        "",
        "   ",
        "\t\n",
        "global",
        "GLOBAL",
        "Global",
        "  gLoBaL  ",
        "tenant\0a",
        "tenant\u{200B}a",
        "tenant\u{202E}a",
    ] {
        let err = require_explicit_entity_tenant(bad)
            .expect_err(&format!("tenant `{bad:?}` must be rejected fail-closed"));
        assert!(!err.is_empty());
    }

    let oversized = "t".repeat(129);
    assert!(require_explicit_entity_tenant(&oversized).is_err());

    assert_eq!(
        require_explicit_entity_tenant("  tenant-alpha  ").unwrap(),
        "tenant-alpha"
    );
    assert_eq!(
        require_explicit_entity_tenant("Contoso-Prod").unwrap(),
        "Contoso-Prod"
    );
}

#[test]
fn try_make_entity_and_edge_ids_reject_global_and_blank_tenants() {
    for bad in ["", "   ", "global", "GLOBAL"] {
        assert!(try_make_entity_id(EntityKind::Host, bad, "ws-01.corp.example").is_err());
        assert!(try_make_edge_id(bad, "host:a", "runs_process", "process:b").is_err());
    }

    let id_a = try_make_entity_id(EntityKind::Host, "tenant-a", "ws-01.corp.example").unwrap();
    let id_b = try_make_entity_id(EntityKind::Host, "tenant-b", "ws-01.corp.example").unwrap();
    assert_ne!(id_a, id_b);
    assert!(id_a.starts_with("host:"));

    let edge_a = try_make_edge_id("tenant-a", &id_a, "runs_process", "process:ps").unwrap();
    let edge_b = try_make_edge_id("tenant-b", &id_a, "runs_process", "process:ps").unwrap();
    assert_ne!(edge_a, edge_b);
}

#[test]
fn extractor_rejects_global_and_blank_tenants_while_static_context_preserves_global() {
    for bad in ["", "   ", "global", "GLOBAL"] {
        let alert = AlertQueueItem {
            id: "a1".into(),
            source: AlertSource::SplunkEs,
            title: "Suspicious PowerShell".into(),
            severity: "high".into(),
            tenant_id: bad.into(),
            entities: vec!["ws-01.corp.example".into(), "192.0.2.10".into()],
            raw_json: json!({ "host": "ws-01.corp.example", "dest_ip": "192.0.2.10" }),
            ..AlertQueueItem::default()
        };
        assert!(try_extract_entities_and_edges_from_alert(&alert).is_err());
        let compat = extract_entities_and_edges_from_alert(&alert);
        assert!(
            compat.entities.is_empty() && compat.edges.is_empty(),
            "compat wrapper must fail closed with empty graph for `{bad:?}`"
        );

        let entry = SocLearningEntry {
            id: "l1".into(),
            tenant_id: bad.into(),
            category: "benign_tool".into(),
            title: "Authorized Scanner".into(),
            lesson: "192.0.2.10 runs Nessus".into(),
            ..SocLearningEntry::default()
        };
        assert!(try_extract_entities_from_knowledge(&entry).is_err());
        let compat_k = extract_entities_from_knowledge(&entry);
        assert!(compat_k.entities.is_empty() && compat_k.edges.is_empty());
    }

    // Static reference context preserves "global" strictly for shared SOC reference docs.
    let sc = normalize_static_entry(StaticContextEntry {
        tenant_id: "global".into(),
        kind: StaticContextKind::AuthorizedTool,
        key: "nessus".into(),
        title: "Authorized Scanner".into(),
        body: "Global approved vulnerability scanner.".into(),
        ..StaticContextEntry::default()
    })
    .expect("soc_static_context must still allow global");
    assert_eq!(sc.tenant_id, "global");
}

#[test]
fn splunk_catalog_validators_reject_injection_and_control_chars() {
    for bad_index in [
        "",
        "   ",
        "main\n| delete",
        "main\0evil",
        "main;outputcsv",
        "main\" OR index=\"*",
        "main' OR 1=1",
        "main`summariesonly`",
        "main|table *",
        "../etc",
        "foo..bar",
        "main*",
        "main with space",
        "main:colon",
        "main\u{200B}",
        &"a".repeat(129),
    ] {
        assert!(
            validate_splunk_index_name(bad_index).is_err(),
            "expected index `{bad_index:?}` to be rejected"
        );
    }

    assert_eq!(
        validate_splunk_index_name("wineventlog").unwrap(),
        "wineventlog"
    );
    assert_eq!(validate_splunk_index_name("_audit").unwrap(), "_audit");
    assert_eq!(
        validate_splunk_index_name("sec-prod_01").unwrap(),
        "sec-prod_01"
    );

    for bad_st in [
        "",
        "   ",
        "pan:traffic\0",
        "pan:traffic\r\n| delete",
        "pan:traffic\" OR 1=1",
        "pan:traffic'bad",
        "pan:traffic`macro`",
        "pan:traffic|stats count",
        "pan:traffic;drop",
        "win..event",
        "a//b",
        "win\\sys",
        "bad*",
        "has space",
        "st\u{202E}evil",
        &"s".repeat(129),
    ] {
        assert!(
            validate_splunk_sourcetype_name(bad_st).is_err(),
            "expected sourcetype `{bad_st:?}` to be rejected"
        );
    }

    assert_eq!(
        validate_splunk_sourcetype_name("XmlWinEventLog:Microsoft-Windows-Sysmon/Operational")
            .unwrap(),
        "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
    );
    assert_eq!(
        validate_splunk_sourcetype_name("pan:traffic").unwrap(),
        "pan:traffic"
    );

    for bad_src in [
        "src\0bad",
        "src|delete",
        "src\"quote",
        "src;semi",
        "src`macro`",
        "src/../escape",
        "src\nnewline",
        &"x".repeat(257),
    ] {
        assert!(
            validate_splunk_source_name(bad_src).is_err(),
            "expected source `{bad_src:?}` to be rejected"
        );
    }
    assert_eq!(validate_splunk_source_name("").unwrap(), "");
    assert_eq!(
        validate_splunk_source_name("/var/log/auth.log").unwrap(),
        "/var/log/auth.log"
    );
}

#[test]
fn tstats_discovery_spl_is_readonly_and_rejects_bad_lookbacks_or_indexes() {
    let base_spl = build_tstats_discovery_spl(&[], "").unwrap();
    assert_eq!(
        base_spl,
        "| tstats summariesonly=true count min(_time) max(_time) dc(host) by index sourcetype"
    );
    soclens_guards::validate_readonly_spl(&base_spl).unwrap();

    let scoped_spl =
        build_tstats_discovery_spl(&["network".into(), "wineventlog".into()], "-7d").unwrap();
    assert!(
        scoped_spl.starts_with("| tstats summariesonly=true count min(_time) max(_time) dc(host)")
    );
    assert!(scoped_spl.contains("index=\"network\""));
    assert!(scoped_spl.contains("index=\"wineventlog\""));
    assert!(scoped_spl.contains("earliest=-7d"));
    assert!(scoped_spl.ends_with("by index sourcetype"));
    soclens_guards::validate_readonly_spl(&scoped_spl).unwrap();

    assert!(build_tstats_discovery_spl(&["ok".into(), "bad|delete".into()], "-7d").is_err());
    assert!(build_tstats_discovery_spl(&["ok".into()], "   ").is_err());
    assert!(build_tstats_discovery_spl(&["ok".into()], "-7d | delete").is_err());
    assert!(build_tstats_discovery_spl(&["ok".into()], "0").is_err());

    let too_many: Vec<String> = (0..65).map(|i| format!("idx_{i}")).collect();
    assert!(build_tstats_discovery_spl(&too_many, "-24h").is_err());
}

#[test]
fn silent_source_threshold_cim_tagging_and_catalog_rollup_work_accurately() {
    let now = Utc::now();
    assert!(!is_silent_source(
        Some(now - Duration::seconds(SILENT_SOURCE_THRESHOLD_SECS)),
        now
    ));
    assert!(is_silent_source(
        Some(now - Duration::seconds(SILENT_SOURCE_THRESHOLD_SECS + 1)),
        now
    ));
    assert!(is_silent_source(None, now));

    let sysmon_cim = tag_cim_data_models(
        "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
        "windows",
    );
    assert!(sysmon_cim.contains(&"Endpoint.Processes".to_string()));
    assert!(sysmon_cim.contains(&"Endpoint.Filesystem".to_string()));

    let fw_cim = tag_cim_data_models("pan:traffic", "network");
    assert!(fw_cim.contains(&"Network_Traffic".to_string()));

    let dns_cim = tag_cim_data_models("zeek:dns", "dns");
    assert!(dns_cim.contains(&"Network_Resolution".to_string()));

    let auth_cim = tag_cim_data_models("okta:system", "identity");
    assert!(auth_cim.contains(&"Authentication".to_string()));

    let rows = vec![
        SplunkCatalogRecord {
            tenant_id: "tenant-alpha".into(),
            instance_id: "splunk-a".into(),
            index_name: "wineventlog".into(),
            sourcetype: "WinEventLog:Security".into(),
            source: "WinEventLog:Security".into(),
            event_count: 1000,
            host_count: 12,
            first_seen_at: Some(now - Duration::days(3)),
            last_seen_at: Some(now - Duration::minutes(5)),
            cim_data_models: Vec::new(),
            updated_at: now,
        },
        SplunkCatalogRecord {
            tenant_id: "tenant-alpha".into(),
            instance_id: "splunk-a".into(),
            index_name: "network".into(),
            sourcetype: "pan:traffic".into(),
            source: "udp:514".into(),
            event_count: 50,
            host_count: 2,
            first_seen_at: Some(now - Duration::days(5)),
            last_seen_at: Some(now - Duration::hours(30)),
            cim_data_models: Vec::new(),
            updated_at: now,
        },
    ];

    let full = build_catalog_response(
        "tenant-alpha",
        &rows,
        now,
        None,
        false,
        "| tstats summariesonly=true count min(_time) max(_time) dc(host) by index sourcetype"
            .into(),
    )
    .unwrap();
    assert_eq!(full.total_indexes, 2);
    assert_eq!(full.total_sourcetypes, 2);
    assert_eq!(full.total_sources, 2);
    assert_eq!(full.silent_sources, 1);
    assert!(full.cim_data_models.contains(&"Authentication".to_string()));
    assert!(full
        .cim_data_models
        .contains(&"Network_Traffic".to_string()));

    let silent =
        build_catalog_response("tenant-alpha", &rows, now, None, true, String::new()).unwrap();
    assert_eq!(silent.indexes.len(), 1);
    let idx: &SplunkIndexRecord = &silent.indexes[0];
    assert_eq!(idx.index, "network");
    let st: &SplunkSourcetypeRecord = &idx.sourcetypes[0];
    assert_eq!(st.sourcetype, "pan:traffic");
    let src: &SplunkSourceRecord = &st.sources[0];
    assert!(src.silent);

    // Ensure TenantKnowledgeSummary shape is exported and serializable.
    let summary = TenantKnowledgeSummary {
        tenant_id: "tenant-alpha".into(),
        entity_count: 3,
        learning_count: 1,
        static_context_count: 2,
        open_suggestion_count: 1,
        index_count: 2,
        sourcetype_count: 2,
        silent_sources: 1,
        last_seen_at: Some(now),
    };
    let v = serde_json::to_value(&summary).unwrap();
    assert_eq!(v["silent_sources"], 1);
}
