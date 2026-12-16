use chrono::Utc;
use serde_json::json;
use soclens_core::entity_map::{
    classify_entity_value, compute_learning_fingerprint, extract_entities_and_edges_from_alert,
    extract_entities_from_knowledge, extract_predicates_from_text, EntityKind,
};
use soclens_core::{AlertQueueItem, AlertSource, SocLearningEntry};

#[test]
fn classifies_ips_processes_service_accounts_tickets_and_mitre_accurately() {
    assert_eq!(
        classify_entity_value("192.0.2.10", Some("host")),
        Some((EntityKind::Ip, "192.0.2.10".into(), None))
    );
    assert_eq!(
        classify_entity_value(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            None
        ),
        Some((
            EntityKind::Process,
            "powershell.exe".into(),
            Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into())
        ))
    );
    assert_eq!(
        classify_entity_value("svc-nessus-prod", Some("user")),
        Some((EntityKind::ServiceAccount, "svc-nessus-prod".into(), None))
    );
    assert_eq!(
        classify_entity_value("CONTOSO\\jdoe", Some("user")),
        Some((
            EntityKind::User,
            "jdoe".into(),
            Some("CONTOSO\\jdoe".into())
        ))
    );
    assert_eq!(
        classify_entity_value("CHG0001001", None),
        Some((EntityKind::ChangeTicket, "CHG0001001".into(), None))
    );
    assert_eq!(
        classify_entity_value("T1059.001", None),
        Some((EntityKind::MitreTechnique, "T1059.001".into(), None))
    );
}

#[test]
fn extracts_full_entities_and_edges_from_purple_team_alerts() {
    let encoded_ps = AlertQueueItem {
        id: "pt-art-01".into(),
        workspace_id: "ws_default".into(),
        source: AlertSource::SplunkEs,
        external_id: "art-01".into(),
        title: "Atomic Red Team: Encoded PowerShell Download Cradle".into(),
        severity: "high".into(),
        status: "new".into(),
        disposition: "undetermined".into(),
        tenant_id: "purple-team-lab".into(),
        summary: "Synthetic T1059.001 encoded PowerShell execution contacting 192.0.2.55.".into(),
        raw_json: json!({
            "events": [{
                "host": "ws-01.corp.example",
                "payload": {
                    "ParentImage": "C:\\Windows\\System32\\WINWORD.EXE",
                    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "CommandLine": "powershell.exe -NoP -Enc SQBFAFgA",
                    "User": "CONTOSO\\jdoe",
                    "dest_ip": "192.0.2.55"
                }
            }]
        }),
        occurred_at: Utc::now(),
        updated_at: Utc::now(),
        ..AlertQueueItem::default()
    };

    let graph = extract_entities_and_edges_from_alert(&encoded_ps);
    assert!(graph
        .entities
        .iter()
        .any(|e| e.entity_type == EntityKind::Host && e.canonical_name == "ws-01.corp.example"));
    assert!(graph
        .entities
        .iter()
        .any(|e| e.entity_type == EntityKind::Process && e.canonical_name == "powershell.exe"));
    assert!(graph
        .entities
        .iter()
        .any(|e| e.entity_type == EntityKind::Process && e.canonical_name == "winword.exe"));
    assert!(graph
        .entities
        .iter()
        .any(|e| e.entity_type == EntityKind::User && e.canonical_name == "jdoe"));
    assert!(graph
        .entities
        .iter()
        .any(|e| e.entity_type == EntityKind::Ip && e.canonical_name == "192.0.2.55"));
    assert!(graph
        .entities
        .iter()
        .any(|e| e.entity_type == EntityKind::MitreTechnique && e.canonical_name == "T1059.001"));

    assert!(graph.edges.iter().any(|e| e.rel_type == "spawned_process"));
    assert!(graph.edges.iter().any(|e| e.rel_type == "runs_process"));
    assert!(graph.edges.iter().any(|e| e.rel_type == "logged_on_host"));
    assert!(graph.edges.iter().any(|e| e.rel_type == "uses_ip"));

    let decoy = AlertQueueItem {
        id: "pt-decoy-12".into(),
        source: AlertSource::SplunkEs,
        title: "Benign Decoy: Authorized Vulnerability Scanner Sweep".into(),
        severity: "low".into(),
        tenant_id: "purple-team-lab".into(),
        raw_json: json!({
            "events": [{
                "host": "scanner-01.corp.example",
                "payload": {
                    "src_ip": "192.0.2.10",
                    "service_account": "svc-nessus-prod",
                    "change_ticket": "CHG0001001"
                }
            }]
        }),
        ..AlertQueueItem::default()
    };
    let decoy_graph = extract_entities_and_edges_from_alert(&decoy);
    assert!(decoy_graph
        .entities
        .iter()
        .any(|e| e.entity_type == EntityKind::ServiceAccount
            && e.canonical_name == "svc-nessus-prod"));
    assert!(decoy_graph
        .entities
        .iter()
        .any(|e| e.entity_type == EntityKind::ChangeTicket && e.canonical_name == "CHG0001001"));
    assert!(decoy_graph
        .edges
        .iter()
        .any(|e| e.rel_type == "authorized_by"));
}

#[test]
fn extracts_predicates_and_learning_entities_and_fingerprint() {
    let text = "Authorized Veeam.Backup.Agent.exe on srv-backup-14.corp.example during 02:00Z-04:00Z under CHG0001001 from 192.0.2.10";
    let preds = extract_predicates_from_text(text);
    assert!(preds.contains(&"process=veeam.backup.agent.exe".to_string()));
    assert!(preds.contains(&"change_ticket=chg0001001".to_string()));
    assert!(preds.contains(&"ip=192.0.2.10".to_string()));
    assert!(preds.contains(&"window=02:00z-04:00z".to_string()));

    let fp1 = compute_learning_fingerprint(
        "purple-team-lab",
        "benign_tool",
        "Backup",
        "Veeam runs at 02:00Z",
    );
    let fp2 = compute_learning_fingerprint(
        "purple-team-lab",
        "benign_tool",
        "  backup ",
        "veeam   runs at 02:00z",
    );
    assert_eq!(fp1, fp2);

    let entry = SocLearningEntry {
        id: "lrn_1".into(),
        tenant_id: "purple-team-lab".into(),
        category: "benign_tool".into(),
        title: "Authorized Backup".into(),
        lesson: text.into(),
        ..SocLearningEntry::default()
    };
    let kg = extract_entities_from_knowledge(&entry);
    assert!(kg
        .entities
        .iter()
        .any(|e| e.entity_type == EntityKind::Process
            && e.canonical_name == "veeam.backup.agent.exe"));
    assert!(kg
        .entities
        .iter()
        .any(|e| e.entity_type == EntityKind::ChangeTicket && e.canonical_name == "CHG0001001"));
}
