#![allow(dead_code)]

use serde_json::{json, Value};
use std::process::{ExitStatus, Output, Stdio};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;

/// Subprocess client harness driving the compiled `soclens-mcp` binary over stdio.
pub struct McpClientHarness {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr_task: JoinHandle<String>,
}

impl McpClientHarness {
    /// Spawn `soclens-mcp` with a sanitized environment (`NO_PROXY` loopback bypass) and piped stdio.
    pub async fn spawn(args: &[&str], envs: &[(&str, &str)]) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_soclens-mcp"));
        cmd.args(args);
        cmd.env_clear();
        cmd.env("NO_PROXY", "127.0.0.1,localhost");
        cmd.env("no_proxy", "127.0.0.1,localhost");
        for (k, v) in envs {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().expect("spawn soclens-mcp");
        let stdin = child.stdin.take().expect("child stdin");
        let stdout = BufReader::new(child.stdout.take().expect("child stdout"));
        let mut stderr = child.stderr.take().expect("child stderr");

        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf).await;
            String::from_utf8_lossy(&buf).into_owned()
        });

        Self {
            child,
            stdin: Some(stdin),
            stdout,
            stderr_task,
        }
    }

    /// Write a raw newline-terminated JSON-RPC line to child `stdin`.
    pub async fn send_raw(&mut self, line: &str) {
        let stdin = self
            .stdin
            .as_mut()
            .expect("stdin already closed before send_raw");
        stdin
            .write_all(line.as_bytes())
            .await
            .expect("write raw line to soclens-mcp stdin");
        stdin
            .write_all(b"\n")
            .await
            .expect("write newline to soclens-mcp stdin");
        stdin.flush().await.expect("flush soclens-mcp stdin");
    }

    /// Read and parse a single newline-delimited JSON-RPC frame from child `stdout`.
    pub async fn read_response(&mut self) -> Value {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(10), self.stdout.read_line(&mut line))
            .await
            .expect("timed out waiting for soclens-mcp stdout frame")
            .expect("failed reading soclens-mcp stdout");
        assert!(
            n > 0,
            "unexpected EOF on soclens-mcp stdout while waiting for JSON-RPC response"
        );
        serde_json::from_str::<Value>(line.trim_end_matches(['\r', '\n'])).unwrap_or_else(|e| {
            panic!("invalid JSON on soclens-mcp stdout ({e}): {line:?}");
        })
    }

    /// Send a JSON-RPC request frame and await its matching response frame.
    pub async fn request(&mut self, msg: Value) -> Value {
        self.send_raw(&msg.to_string()).await;
        self.read_response().await
    }

    /// Send a JSON-RPC notification frame (expects zero stdout response).
    pub async fn notify(&mut self, msg: Value) {
        self.send_raw(&msg.to_string()).await;
    }

    /// Perform the MCP `initialize` handshake.
    pub async fn initialize(&mut self, id: i64, protocol_version: &str) -> Value {
        self.request(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": protocol_version,
                "clientInfo": {
                    "name": "soclens-mcp-e2e",
                    "version": "1.0.0"
                }
            }
        }))
        .await
    }

    /// Invoke an MCP tool via `tools/call`.
    pub async fn call_tool(&mut self, id: i64, name: &str, arguments: Value) -> Value {
        self.request(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }))
        .await
    }

    /// Close child `stdin` (EOF), wait for clean exit, and return `(ExitStatus, stderr)`.
    pub async fn shutdown(mut self) -> (ExitStatus, String) {
        drop(self.stdin.take());
        let status = tokio::time::timeout(Duration::from_secs(5), self.child.wait())
            .await
            .expect("timed out waiting for soclens-mcp exit")
            .expect("wait on soclens-mcp child failed");
        let stderr_text = self
            .stderr_task
            .await
            .expect("stderr collector task panicked");
        (status, stderr_text)
    }
}

/// Extract and parse the JSON payload embedded in `result.content[0].text`.
pub fn parse_tool_payload(resp: &Value) -> Value {
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing result.content[0].text in response: {resp}"));
    serde_json::from_str::<Value>(text).unwrap_or_else(|e| {
        panic!("invalid JSON in tool response text ({e}): {text}");
    })
}

/// Execute `soclens-mcp` as a one-shot CLI process with a sanitized environment.
pub fn run_cli_oneshot(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_soclens-mcp"));
    cmd.args(args);
    cmd.env_clear();
    cmd.env("NO_PROXY", "127.0.0.1,localhost");
    cmd.env("no_proxy", "127.0.0.1,localhost");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("execute soclens-mcp one-shot CLI")
}
