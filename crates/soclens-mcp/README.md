# `soclens-mcp`

Standalone, fail-closed, strictly read-only **Model Context Protocol (MCP)** stdio server for Security Operations workflows. It exposes SOCLens's deterministic query guardrails and read-only Splunk, Grafana Loki, and Prometheus/Mimir adapters over newline-delimited JSON-RPC 2.0 (`2024-11-05` and `2025-03-26`) with **zero listening network ports**.

## Exposed Read-Only Tools

All tool calls are gated fail-closed through `soclens_guards::ReadOnlyToolRegistry` and `soclens-guards` query validators before any HTTP request is constructed:

| Tool | Purpose | Upstream Endpoint | Network I/O |
| :--- | :--- | :--- | :--- |
| `spl_readonly_guard` | Validate Splunk SPL syntax, time bounds, and app namespace locally | None | None |
| `splunk_search` | Execute read-only Splunk oneshot search | `POST /servicesNS/nobody/{app}/search/jobs/oneshot` (or `/services/search/jobs/oneshot`) | Outbound HTTPS (loopback HTTP allowed for local testing) |
| `grafana_loki_query` | Execute bounded LogQL range queries (requires concrete positive stream selector) | `GET /loki/api/v1/query_range` | Outbound HTTPS (loopback HTTP allowed) |
| `grafana_loki_labels` | List Loki label names or values for one validated label | `GET /loki/api/v1/labels` / `/loki/api/v1/label/{name}/values` | Outbound HTTPS (loopback HTTP allowed) |
| `grafana_promql_query` | Execute PromQL instant or bounded range queries (max 1,000 points) | `GET /api/v1/query` / `/api/v1/query_range` | Outbound HTTPS (loopback HTTP allowed) |
| `grafana_promql_labels` | List Prometheus label names or values for one validated label | `GET /api/v1/labels` / `/api/v1/label/{name}/values` | Outbound HTTPS (loopback HTTP allowed) |

## Build & Install

From the repository root:

```bash
# Build optimized standalone binary at target/release/soclens-mcp
cargo build --release -p soclens-mcp

# Optional: install onto PATH (~/.cargo/bin/soclens-mcp)
cargo install --path crates/soclens-mcp

# Inspect the allowlisted tool catalog (JSON on stdout, exit 0)
soclens-mcp --list-tools
```

Run the offline unit and subprocess stdio integration test suite (backed by local `wiremock` servers):

```bash
cargo test -p soclens-mcp
```

## Configuration & Environment Variables

`soclens-mcp` reads an optional JSON file (`--config <path>` CLI flag or `SOCLENS_MCP_CONFIG` env var) overlaid by environment variables. **Environment variables always take precedence over JSON file fields** (per-datasource env vars take priority over global `SOCLENS_MCP_*` env vars, which take priority over per-datasource and global JSON file fields). Unknown keys in JSON config files fail closed at startup. Unconfigured backends fail closed (`datasource_not_configured`) without affecting other configured tools.

### Global Limits & Transport

| Variable | Default | Bounds / Behavior |
| :--- | :--- | :--- |
| `SOCLENS_MCP_CONFIG` | Unset | Optional JSON config file path (`--config <path>` overrides when passed) |
| `SOCLENS_MCP_TIMEOUT_SECS` | `30` | Upstream HTTP request timeout (`1..=120` seconds) |
| `SOCLENS_MCP_MAX_ROWS` | `500` | Maximum result rows/series per query (`1..=1000`; `grafana_loki_query` caps `limit` at `500`) |
| `SOCLENS_MCP_MAX_RESPONSE_BYTES` | `524288` | Maximum upstream response & MCP output bytes (`1024..=2097152`) |
| `SOCLENS_MCP_CA_BUNDLE` | Unset | Optional PEM CA bundle path for internal/self-signed PKI |
| `SOCLENS_MCP_HTTPS_PROXY` / `HTTPS_PROXY` | Unset | Optional proxy URL (`https://`, `http://`, `socks5://`, `socks5h://`; SSRF-validated) |
| `SOCLENS_MCP_VERIFY_SSL` | `true` | Must stay `true`; `false`/`0`/`no` fails closed at startup |

### Datasource Environment Variables

Primary `SOCLENS_*` variables take precedence over unprefixed aliases (`SPLUNK_*`, `LOKI_*`, `PROMETHEUS_*`).

| Backend | Variables |
| :--- | :--- |
| **Splunk** | `SOCLENS_SPLUNK_URL` / `SPLUNK_URL` (required to enable), `SOCLENS_SPLUNK_TOKEN` / `SPLUNK_TOKEN` (Bearer), `SOCLENS_SPLUNK_USERNAME` + `SOCLENS_SPLUNK_PASSWORD` (Basic auth fallback), `SOCLENS_SPLUNK_APP`, `SOCLENS_SPLUNK_CA_BUNDLE`, `SOCLENS_SPLUNK_TIMEOUT_SECS`, `SOCLENS_SPLUNK_VERIFY_SSL` |
| **Loki** | `SOCLENS_LOKI_URL` / `LOKI_URL` (required to enable), `SOCLENS_LOKI_TOKEN` (Bearer), `SOCLENS_LOKI_API_KEY` (`X-API-Key`), `SOCLENS_LOKI_USERNAME` + `SOCLENS_LOKI_PASSWORD` (Basic auth), `SOCLENS_LOKI_TENANT_ID` (`X-Scope-OrgID`), `SOCLENS_LOKI_CA_BUNDLE`, `SOCLENS_LOKI_TIMEOUT_SECS`, `SOCLENS_LOKI_VERIFY_SSL` |
| **Prometheus / Mimir** | `SOCLENS_PROMETHEUS_URL` / `PROMETHEUS_URL` (required to enable), `SOCLENS_PROMETHEUS_TOKEN` (Bearer), `SOCLENS_PROMETHEUS_API_KEY` (`X-API-Key`), `SOCLENS_PROMETHEUS_USERNAME` + `SOCLENS_PROMETHEUS_PASSWORD` (Basic auth), `SOCLENS_PROMETHEUS_TENANT_ID` (`X-Scope-OrgID`), `SOCLENS_PROMETHEUS_CA_BUNDLE`, `SOCLENS_PROMETHEUS_TIMEOUT_SECS`, `SOCLENS_PROMETHEUS_VERIFY_SSL` |

### Optional JSON Config File (`--config` / `SOCLENS_MCP_CONFIG`)

Store dedicated config files outside git with `chmod 600`:

```json
{
  "timeout_secs": 30,
  "max_rows": 250,
  "max_response_bytes": 524288,
  "splunk": {
    "url": "https://splunk.example.com:8089",
    "token": "replace-with-splunk-token",
    "app": "search"
  },
  "loki": {
    "url": "https://loki.example.com",
    "token": "replace-with-loki-token",
    "tenant_id": "soc-prod"
  },
  "prometheus": {
    "url": "https://prometheus.example.com",
    "api_key": "replace-with-prom-api-key"
  }
}
```

## Security Model

- **Fail-Closed Tool Registry:** Only the 6 canonical read-only tools are registered. Unknown names, case variants, whitespace-padded names, and mutating tools (e.g., `grafana_delete_dashboard`, `splunk_delete_index`) are rejected with JSON-RPC `-32602` (`unknown_tool` / `forbidden_tool`). Every tool `inputSchema` sets `"additionalProperties": false`, and unexpected argument properties are rejected at runtime (`invalid_arguments`).
- **Deterministic Pre-Network Query Guards:** `validate_readonly_spl`, `validate_readonly_logql`, `validate_readonly_promql`, time-window bounds, and URL path-segment encoding execute **before** backend dispatch or HTTP calls. Blocked queries (such as `| delete`, `| outputlookup`, `| rest`, wildcard LogQL `{app=~".*"}`, or PromQL `{__name__=~".+"}`) make **zero** outbound HTTP requests.
- **Read-Only Posture:** Loki and Prometheus adapters issue HTTP `GET` requests only; Splunk executes `/search/jobs/oneshot` read-only searches with bounded `count` and time bounds (`earliest_time="0"` / all-time is blocked).
- **Hardened Outbound HTTP & TLS:** Uses `reqwest` with `rustls-tls` (`TLS >= 1.2`), `redirect::Policy::none()` (3xx redirects fail closed so auth headers never leak), remote `https://`-only URL validation (plaintext `http://` is permitted strictly on loopback `localhost` / `127.0.0.1` / `::1`), and mandatory `verify_ssl = true` (use `ca_bundle` for internal PKI).
- **Stdio Stream & Credential Hygiene:** `stdout` emits only JSON-RPC 2.0 frames (notifications emit zero output), while `stderr` carries structured JSON audit logs scrubbed by `SecretScrubber`. Secrets are held in `zeroize::Zeroizing` buffers and redacted from upstream errors, logs, and query results.

---

## MCP Client Configuration Snippets

Replace `soclens-mcp` with the absolute binary path (for example `~/.cargo/bin/soclens-mcp` or `%USERPROFILE%\.cargo\bin\soclens-mcp.exe`) if the binary is not on your GUI client's `PATH`. Omit any datasource env vars you do not use; only configured backends are enabled.

### Hermes Agent (`~/.hermes/config.yaml`)

Add under `mcp_servers` in `~/.hermes/config.yaml` and keep secrets in `chmod 600 ~/.hermes/.env`:

```yaml
mcp_servers:
  soclens:
    command: "soclens-mcp"
    args: []
    env:
      SOCLENS_SPLUNK_URL: "https://splunk.example.com:8089"
      SOCLENS_SPLUNK_TOKEN: "${env:SPLUNK_TOKEN}"
      SOCLENS_SPLUNK_APP: "search"
      SOCLENS_LOKI_URL: "https://loki.example.com"
      SOCLENS_LOKI_TOKEN: "${env:LOKI_TOKEN}"
      SOCLENS_LOKI_TENANT_ID: "soc-prod"
      SOCLENS_PROMETHEUS_URL: "https://prometheus.example.com"
      SOCLENS_PROMETHEUS_API_KEY: "${env:PROMETHEUS_API_KEY}"
```

### Claude Desktop

Edit `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows), then restart Claude Desktop. Because Claude Desktop does not expand shell `${VAR}` placeholders, supply values directly or pass `["--config", "/path/to/soclens-mcp.json"]` (`chmod 600`) with an empty `"env": {}`:

```json
{
  "mcpServers": {
    "soclens": {
      "command": "soclens-mcp",
      "args": [],
      "env": {
        "SOCLENS_SPLUNK_URL": "https://splunk.example.com:8089",
        "SOCLENS_SPLUNK_TOKEN": "replace-with-splunk-token",
        "SOCLENS_SPLUNK_APP": "search",
        "SOCLENS_LOKI_URL": "https://loki.example.com",
        "SOCLENS_LOKI_TOKEN": "replace-with-loki-token",
        "SOCLENS_PROMETHEUS_URL": "https://prometheus.example.com",
        "SOCLENS_PROMETHEUS_API_KEY": "replace-with-prom-api-key"
      }
    }
  }
}
```

### Claude Code

Register via the Claude Code CLI:

```bash
claude mcp add --transport stdio soclens \
  --env SOCLENS_SPLUNK_URL=https://splunk.example.com:8089 \
  --env SOCLENS_SPLUNK_TOKEN="$SPLUNK_TOKEN" \
  --env SOCLENS_LOKI_URL=https://loki.example.com \
  --env SOCLENS_LOKI_TOKEN="$LOKI_TOKEN" \
  --env SOCLENS_PROMETHEUS_URL=https://prometheus.example.com \
  --env SOCLENS_PROMETHEUS_API_KEY="$PROMETHEUS_API_KEY" \
  -- soclens-mcp
```

Or add to project `.mcp.json` (or `~/.claude.json` for user scope), where Claude Code supports `${VAR}` expansion:

```json
{
  "mcpServers": {
    "soclens": {
      "type": "stdio",
      "command": "soclens-mcp",
      "args": [],
      "env": {
        "SOCLENS_SPLUNK_URL": "https://splunk.example.com:8089",
        "SOCLENS_SPLUNK_TOKEN": "${SPLUNK_TOKEN}",
        "SOCLENS_SPLUNK_APP": "search",
        "SOCLENS_LOKI_URL": "https://loki.example.com",
        "SOCLENS_LOKI_TOKEN": "${LOKI_TOKEN}",
        "SOCLENS_PROMETHEUS_URL": "https://prometheus.example.com",
        "SOCLENS_PROMETHEUS_API_KEY": "${PROMETHEUS_API_KEY}"
      }
    }
  }
}
```

### Gemini CLI (`~/.gemini/settings.json` or `.gemini/settings.json`)

Add `soclens` under `mcpServers`, then verify tool discovery inside Gemini CLI with `/mcp list`:

```json
{
  "mcpServers": {
    "soclens": {
      "command": "soclens-mcp",
      "args": [],
      "env": {
        "SOCLENS_SPLUNK_URL": "https://splunk.example.com:8089",
        "SOCLENS_SPLUNK_TOKEN": "${SPLUNK_TOKEN}",
        "SOCLENS_SPLUNK_APP": "search",
        "SOCLENS_LOKI_URL": "https://loki.example.com",
        "SOCLENS_LOKI_TOKEN": "${LOKI_TOKEN}",
        "SOCLENS_PROMETHEUS_URL": "https://prometheus.example.com",
        "SOCLENS_PROMETHEUS_API_KEY": "${PROMETHEUS_API_KEY}"
      }
    }
  }
}
```

### Generic Stdio MCP Client (`--config` Mode)

For any standard stdio MCP host, spawn `soclens-mcp` with `--config` pointing to a `chmod 600` JSON file (avoids placing tokens in process launch arguments):

```json
{
  "mcpServers": {
    "soclens": {
      "command": "soclens-mcp",
      "args": [
        "--config",
        "/etc/soclens/soclens-mcp.json"
      ],
      "env": {}
    }
  }
}
```

---

## Quick Smoke Test & Troubleshooting

Verify `initialize` and `tools/list` directly over stdio (stdout prints JSON-RPC frames; stderr logs redacted JSON audit events):

```bash
printf '%s\n%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | cargo run --release --quiet -p soclens-mcp
```

(If you built directly without a custom `CARGO_TARGET_DIR`, you can also pipe straight into `./target/release/soclens-mcp`.)

- **Internal / Self-Signed TLS:** Never set `verify_ssl = false` (rejected fail-closed). Pass a PEM trust store via `SOCLENS_MCP_CA_BUNDLE` (or per-backend `*_CA_BUNDLE`).
- **Local Loopback Targets Behind a Corporate Proxy:** Export `NO_PROXY=127.0.0.1,localhost` and `no_proxy=127.0.0.1,localhost` so `http://127.0.0.1:...` or `http://localhost:...` backends bypass `HTTPS_PROXY`.
- **Stdout Corruption Checks:** `soclens-mcp` never prints logs to `stdout`; inspect `stderr` JSON events (`server_started`, `tools_call_denied`, `tools_call_error`) when diagnosing config or guard rejections.
