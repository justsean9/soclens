use serde_json::json;
use soclens_connectors::splunk::parse_es_notable_row;

#[test]
fn excludes_splunk_infra_hosts_while_preserving_victim_hosts() {
    for infra_host in [
        "splunk-dev",
        "splunk-dev.corp.example",
        "sh-01",
        "sh-02.corp.example",
        "idx-01",
        "idx-west-03.corp.example",
        "cm-01.corp.example",
        "hf-01.corp.example",
        "uf-01.corp.example",
        "ds-01.corp.example",
    ] {
        let row = json!({
            "event_id": format!("evt-{infra_host}"),
            "rule_title": "Suspicious Activity",
            "urgency": "high",
            "status": "1",
            "host": infra_host,
            "src": "192.0.2.10",
            "dest": "fin-ws-42.corp.example",
            "dvc": "edr-gw-01.corp.example",
            "user": "alice"
        });
        let item = parse_es_notable_row(&row, "ws_default", &[]);
        assert!(
            !item
                .entities
                .iter()
                .any(|e| e.eq_ignore_ascii_case(infra_host)),
            "Splunk infra host `{infra_host}` leaked into entities: {:?}",
            item.entities
        );
        assert!(item.entities.iter().any(|e| e == "192.0.2.10"));
        assert!(item.entities.iter().any(|e| e == "fin-ws-42.corp.example"));
        assert!(item.entities.iter().any(|e| e == "edr-gw-01.corp.example"));
        assert!(item.entities.iter().any(|e| e == "alice"));
        let ev = item.evidence.as_ref().expect("evidence");
        assert_ne!(
            ev.network.as_ref().unwrap().src_host.to_ascii_lowercase(),
            infra_host.to_ascii_lowercase()
        );
    }
}

#[test]
fn excludes_configured_splunk_server_hostname_and_splunk_server_field() {
    let row = json!({
        "event_id": "evt-custom-server",
        "rule_title": "Lateral Movement",
        "urgency": "high",
        "status": "1",
        "host": "siem-search-09.corp.example",
        "splunk_server": "siem-search-09.corp.example",
        "dest": "app-srv-01.corp.example",
        "src": "ws-laptop-07.corp.example",
        "dvc": "fw-perimeter-02.corp.example",
        "process_name": "powershell.exe"
    });
    let item = parse_es_notable_row(&row, "ws_default", &[]);
    assert!(!item
        .entities
        .iter()
        .any(|e| e.eq_ignore_ascii_case("siem-search-09.corp.example")));
    assert!(item.entities.iter().any(|e| e == "app-srv-01.corp.example"));
    assert!(item
        .entities
        .iter()
        .any(|e| e == "ws-laptop-07.corp.example"));
    assert!(item
        .entities
        .iter()
        .any(|e| e == "fw-perimeter-02.corp.example"));
    assert!(item.entities.iter().any(|e| e == "powershell.exe"));
    let ep = item
        .evidence
        .as_ref()
        .and_then(|ev| ev.endpoint.as_ref())
        .expect("endpoint evidence");
    assert!(!ep
        .hostname
        .eq_ignore_ascii_case("siem-search-09.corp.example"));

    // Also excludes configured server host passed via `_splunk_server_host` (URL or hostname).
    let row_url = json!({
        "event_id": "evt-custom-server-url",
        "rule_title": "Suspicious Login",
        "urgency": "high",
        "status": "1",
        "host": "siem-core-node.corp.example",
        "_splunk_server_host": "https://siem-core-node.corp.example:8089",
        "dest": "app-srv-01.corp.example"
    });
    let item_url = parse_es_notable_row(&row_url, "ws_default", &[]);
    assert!(!item_url
        .entities
        .iter()
        .any(|e| e.eq_ignore_ascii_case("siem-core-node.corp.example")));
    assert!(item_url
        .entities
        .iter()
        .any(|e| e == "app-srv-01.corp.example"));
}

#[test]
fn preserves_real_endpoint_in_dest_src_dvc_even_with_prefix_overlap() {
    let row = json!({
        "event_id": "evt-victim-preserved",
        "rule_title": "Endpoint Alert",
        "urgency": "medium",
        "status": "1",
        "host": "splunk-dev",
        "src": "ds-workstation-1.corp.example",
        "dest": "sh-app-victim.corp.example",
        "dvc": "cm-branch-gw.corp.example"
    });
    let item = parse_es_notable_row(&row, "ws_default", &[]);
    assert!(!item.entities.iter().any(|e| e == "splunk-dev"));
    assert!(item
        .entities
        .iter()
        .any(|e| e == "ds-workstation-1.corp.example"));
    assert!(item
        .entities
        .iter()
        .any(|e| e == "sh-app-victim.corp.example"));
    assert!(item
        .entities
        .iter()
        .any(|e| e == "cm-branch-gw.corp.example"));
}
