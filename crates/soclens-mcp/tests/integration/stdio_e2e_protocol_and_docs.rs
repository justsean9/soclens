use super::common;

use common::{run_cli_oneshot, McpClientHarness};
use serde_json::{json, Value};
use soclens_mcp::{McpConfig, DEFAULT_MCP_TOOLS};
use std::io::Write;
use std::path::Path;

fn extract_fenced_json_blocks(markdown: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut in_json = false;
    let mut current = String::new();
    for raw_line in markdown.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if !in_json {
            if trimmed == "```json" {
                in_json = true;
                current.clear();
            }
        } else if trimmed == "```" {
            blocks.push(current.clone());
            in_json = false;
        } else {
            current.push_str(line);
            current.push('\n');
        }
    }
    assert!(!in_json, "Unclosed ```json fenced block in README.md");
    blocks
}

#[tokio::test]
async fn e2e_initialize_handshake_notifications_ping_and_tools_list() {
    let mut client = McpClientHarness::spawn(&[], &[]).await;

    let init_2024 = client.initialize(1, "2024-11-05").await;
    assert_eq!(init_2024["jsonrpc"], "2.0");
    assert_eq!(init_2024["id"], 1);
    assert_eq!(init_2024["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init_2024["result"]["serverInfo"]["name"], "soclens-mcp");
    assert_eq!(
        init_2024["result"]["capabilities"]["tools"]["listChanged"],
        false
    );

    let init_2025 = client.initialize(2, "2025-03-26").await;
    assert_eq!(init_2025["result"]["protocolVersion"], "2025-03-26");

    let init_fallback = client.initialize(3, "1999-01-01").await;
    assert_eq!(init_fallback["result"]["protocolVersion"], "2024-11-05");

    // Notifications must emit zero stdout frames before the next response.
    client
        .notify(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await;
    client
        .notify(json!({"jsonrpc": "2.0", "method": "notifications/cancelled"}))
        .await;
    let ping = client
        .request(json!({"jsonrpc": "2.0", "id": 99, "method": "ping"}))
        .await;
    assert_eq!(ping["id"], 99);
    assert_eq!(ping["result"], json!({}));

    let mut expected_tools: Vec<&str> = DEFAULT_MCP_TOOLS.to_vec();
    expected_tools.sort_unstable();

    let list = client
        .request(json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}))
        .await;
    let tools = list["result"]["tools"]
        .as_array()
        .expect("tools array in tools/list");
    assert_eq!(tools.len(), expected_tools.len());
    let listed_names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(listed_names, expected_tools);
    for tool in tools {
        assert!(!tool["description"].as_str().unwrap_or("").is_empty());
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    }

    // Verify CLI --list-tools parity.
    let cli_out = run_cli_oneshot(&["--list-tools"], &[]);
    assert!(cli_out.status.success(), "--list-tools failed");
    assert!(
        cli_out.stderr.is_empty(),
        "unexpected stderr from --list-tools: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let cli_tools: Vec<Value> =
        serde_json::from_slice(&cli_out.stdout).expect("valid JSON from --list-tools");
    let cli_names: Vec<&str> = cli_tools
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(cli_names, expected_tools);

    let (status, stderr_text) = client.shutdown().await;
    assert!(status.success(), "soclens-mcp did not exit cleanly");
    let mut events = Vec::new();
    for line in stderr_text.lines().filter(|l| !l.trim().is_empty()) {
        let rec: Value =
            serde_json::from_str(line).expect("every stderr audit line must be valid JSON");
        assert_eq!(rec["component"], "soclens-mcp");
        events.push(rec["event"].as_str().unwrap_or("").to_string());
    }
    for expected in [
        "server_started",
        "mcp_initialize",
        "mcp_initialized",
        "mcp_cancelled",
        "tools_list",
        "server_stopped",
    ] {
        assert!(
            events.iter().any(|e| e == expected),
            "missing '{expected}' audit event in stderr: {events:?}"
        );
    }
}

#[tokio::test]
async fn readme_json_config_snippets_are_valid_and_loadable() {
    let readme_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md");
    let readme = std::fs::read_to_string(&readme_path).expect("read crates/soclens-mcp/README.md");
    let json_blocks = extract_fenced_json_blocks(&readme);
    assert!(
        json_blocks.len() >= 4,
        "expected at least 4 JSON blocks in README.md, found {}",
        json_blocks.len()
    );

    let mut client_snippet_count = 0usize;
    let mut standalone_config_count = 0usize;

    for (idx, raw) in json_blocks.iter().enumerate() {
        let parsed: Value = serde_json::from_str(raw)
            .unwrap_or_else(|e| panic!("README JSON block #{} invalid ({e}):\n{raw}", idx + 1));
        let obj = parsed.as_object().expect("JSON block must be an object");
        if let Some(servers) = obj.get("mcpServers").and_then(Value::as_object) {
            client_snippet_count += 1;
            let entry = servers
                .get("soclens")
                .and_then(Value::as_object)
                .expect("mcpServers snippet must define 'soclens'");
            assert!(
                entry
                    .get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty()),
                "mcpServers.soclens.command must be a non-empty string"
            );
            assert!(entry.get("args").is_some_and(Value::is_array));
            assert!(entry.get("env").is_some_and(Value::is_object));
        } else if obj.contains_key("splunk") {
            standalone_config_count += 1;
            let mut tmp = tempfile::NamedTempFile::new().expect("temp config file");
            tmp.write_all(raw.as_bytes()).expect("write temp config");
            let cfg = McpConfig::from_file_and_env(Some(tmp.path()))
                .expect("README standalone config JSON must load cleanly");
            assert!(cfg.splunk.as_ref().is_some_and(|s| s.verify_ssl));
            assert!(cfg.loki.as_ref().is_some_and(|l| l.verify_ssl));
            assert!(cfg.prometheus.as_ref().is_some_and(|p| p.verify_ssl));

            let path_str = tmp.path().to_str().unwrap().to_string();
            let mut client = McpClientHarness::spawn(&["--config", &path_str], &[]).await;
            let init = client.initialize(1, "2024-11-05").await;
            assert_eq!(init["result"]["serverInfo"]["name"], "soclens-mcp");
            let (status, _) = client.shutdown().await;
            assert!(status.success());
        }
    }

    assert!(
        client_snippet_count >= 3,
        "expected >= 3 mcpServers JSON snippets in README.md, got {client_snippet_count}"
    );
    assert_eq!(
        standalone_config_count, 1,
        "expected 1 standalone soclens-mcp config JSON snippet in README.md"
    );

    // Verify Hermes Agent YAML snippet is present and structurally complete.
    let yaml_start = readme
        .find("```yaml\n")
        .expect("README.md must contain a ```yaml Hermes snippet");
    let yaml_body = &readme[yaml_start + "```yaml\n".len()..];
    let yaml_end = yaml_body
        .find("\n```")
        .expect("Hermes YAML block must be properly closed");
    let hermes_yaml = &yaml_body[..yaml_end];
    for required in [
        "mcp_servers:",
        "soclens:",
        "command: \"soclens-mcp\"",
        "SOCLENS_SPLUNK_URL:",
        "SOCLENS_LOKI_URL:",
        "SOCLENS_PROMETHEUS_URL:",
    ] {
        assert!(
            hermes_yaml.contains(required),
            "Hermes YAML block missing '{required}'"
        );
    }
}
