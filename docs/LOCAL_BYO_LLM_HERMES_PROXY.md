# Local BYO-LLM Dev Setup (`hermes proxy` / Google AI Ultra)

SOCLens v4.0 supports any **OpenAI-compatible** endpoint — including a hardened loopback `hermes proxy` (`local-llm-proxy.service`) backed by Google AI Ultra — for **opt-in local development and live E2E testing** without modifying SOCLens production defaults (`ConnectorSettings::default()` and `SETTING_SPECS` remain unchanged).

> [!CAUTION]
> **Governance & Data Handling (Non-ZDR / Unpaid Services Terms):**
> A local `hermes proxy` backed by Google AI Ultra operates under **Gemini API Unpaid Services Terms (non-ZDR)**. Use **synthetic / mock SOC data ONLY** (RFC 2606 domains such as `example.com` / `example.test` and RFC 5737 test IP blocks `198.51.100.0/24`, `203.0.113.0/24`). **Never** send real production alerts, customer identifiers, credentials, or sensitive telemetry through this local dev proxy.

---

## 1. Local `hermes proxy` Contract

SOCLens's outbound HTTP guard (`validate_outbound_url` / `is_loopback_host`) permits plaintext `http://` **strictly on loopback addresses** (`127.0.0.1`, `localhost`, `::1`) while continuing to fail closed on remote plaintext `http://` endpoints.

| Property | Value |
| :--- | :--- |
| **Host Base URL** | `http://127.0.0.1:8645/v1` (bare `http://127.0.0.1:8645` and pasted `/v1/chat/completions` or `/v1/models` suffixes are auto-normalized to `/v1`) |
| **Authentication** | `Authorization: Bearer <HERMES_PROXY_API_KEY>` loaded from `chmod 600 "$HOME/.hermes/proxy.env"` (kept outside git) |
| **Endpoints** | `GET /health` (unauthenticated), `GET /v1/models` (Bearer), `GET /v1/models/{id}` (Bearer), `POST /v1/chat/completions` (Bearer) |
| **Streaming & Features** | SSE streaming (`: keepalive` heartbeats, `delta.reasoning_content`, `delta.content`, incremental `delta.tool_calls`, `data: [DONE]`), structured JSON (`response_format: {"type": "json_object"}`), multi-turn native read-only tool calling, `reasoning_effort`, standard OpenAI JSON error envelopes |
| **SOCLens Client Timeout** | **90 seconds** per request (`connect_timeout: 15s`) |

### Advertised Models & Reasoning Effort

| Model ID | Supported `reasoning_effort` | Default | Local Dev Recommendation |
| :--- | :--- | :--- | :--- |
| `gemini-3.5-flash-lite` | `minimal`, `low`, `medium`, `high` | `low` | **Recommended default** for fast local dev & E2E (`low` / `medium`) |
| `gemini-flash-lite-latest` | `minimal`, `low`, `medium`, `high` | `low` | Fast moving alias matching Flash-Lite |
| `gemini-4-hydrogen` | `low`, `medium`, `high`, `xhigh` | `high` | Default balanced Gemini 4 coding & chat — use `low` or `medium` for interactive turns inside SOCLens's 90s timeout |
| `gemini-4-neon` | `low`, `medium`, `high`, `xhigh` | `high` | **Recommended** for deeper SOCLens triage & coding — set `reasoning_effort` to `low` or `medium` to stay well inside SOCLens's 90s client timeout |
| `gemini-4-carbon` | `low`, `medium`, `high` | `medium` | Deepest reasoning / complex analysis tier — use `low` or `medium` to stay within the 90s client timeout |

---

## 2. Desktop UI Settings Setup (`Alt+3` -> AI & LLM Settings)

To test the local proxy in the SOCLens Desktop UI without polluting your regular configuration:

1. **Isolate your dev profile** by launching SOCLens with a dedicated encrypted settings file (or a dedicated local dev workspace profile):
   ```bash
   export NO_PROXY="127.0.0.1,localhost"
   export no_proxy="127.0.0.1,localhost"
   export SOCLENS_SETTINGS_FILE="$HOME/.config/soclens/dev-hermes-proxy.enc.json"
   ```
2. Open **Settings (`Alt+3`) -> AI & LLM Settings** and configure:
   - **Default AI Provider (`rf_llm_provider`):** `openai`
   - **Custom LLM Base URL (`rf_llm_base_url`):** `http://127.0.0.1:8645/v1`
   - **Default AI / LLM Model (`rf_llm_model`):** `gemini-3.5-flash-lite` (or `gemini-4-neon`)
   - **AI Reasoning Effort (`rf_llm_reasoning_effort`):** `low` (or `medium`)
   - **LLM API Key (`rf_llm_api_key`):** paste the value of `HERMES_PROXY_API_KEY` from `"$HOME/.hermes/proxy.env"` (stored encrypted via OS keyring / local Argon2id vault — never saved as plaintext)
3. **Save Settings first**, then click **Discover / Probe Models**. SOCLens enforces origin-bound credential attachment (`can_attach_provider_key`), so the loopback endpoint must be saved before stored bearer keys are attached to `/v1/models` probes.

---

## 3. Running Opt-In Live E2E Tests (`cargo test`)

All standard `cargo test --workspace` tests run **100% offline with zero sockets**. Live proxy verification tests in `crates/soclens-ai/tests/live_e2e_byo_llm.rs` are `#[ignore]` by default and skip cleanly if no key environment variable is exported.

### Environment Variables (Opt-In Precedence)

| Setting | Environment Variable Precedence | Default When Omitted |
| :--- | :--- | :--- |
| **API Key** | `SOCLENS_E2E_LLM_API_KEY` -> `OPENAI_API_KEY` -> `HERMES_PROXY_API_KEY` | None (tests skip cleanly) |
| **Base URL** | `SOCLENS_E2E_LLM_BASE_URL` -> `OPENAI_BASE_URL` | `http://127.0.0.1:8645/v1` |
| **Model** | `SOCLENS_E2E_LLM_MODEL` | `gemini-3.5-flash-lite` |
| **Reasoning Effort** | `SOCLENS_E2E_LLM_REASONING_EFFORT` (set empty `""` to omit) | `low` |

### Exact Live E2E Command

```bash
# 1. Verify the local proxy is healthy on loopback (unauthenticated)
NO_PROXY=127.0.0.1,localhost curl -fsS http://127.0.0.1:8645/health

# 2. Load HERMES_PROXY_API_KEY from outside git and run all 4 opt-in live E2E tests
set -a
source "$HOME/.hermes/proxy.env"
set +a
export NO_PROXY="127.0.0.1,localhost"
export no_proxy="127.0.0.1,localhost"

cargo test -p soclens-ai --test live_e2e_byo_llm -- --ignored --nocapture
```

To test against `gemini-4-neon` with `medium` reasoning effort:

```bash
SOCLENS_E2E_LLM_MODEL=gemini-4-neon \
SOCLENS_E2E_LLM_REASONING_EFFORT=medium \
NO_PROXY=127.0.0.1,localhost \
cargo test -p soclens-ai --test live_e2e_byo_llm -- --ignored --nocapture
```

The live E2E suite exercises:
1. **Model discovery & auth guard** (`/v1` probe, bare loopback auto-normalization probe, all 5 advertised models, and HTTP 401 token-leak check).
2. **SSE streaming & Dual-Chat turn** (`stream_llm_completion` + `execute_dual_chat_turn` over TempDir SQLite with synthetic RFC 5737 / RFC 2606 prompts).
3. **Structured JSON alert triage** (`run_alert_triage` with `response_format: {"type": "json_object"}` on a synthetic Splunk ES alert).
4. **Native OpenAI multi-turn read-only tool calling** (`execute_dual_chat_turn_with_tools` with `local_search_soc_knowledge`, verifying `ToolTrace` and `ai_tool_call` forensic audit logs).

---

## 4. Operations, 7-Day Grant Re-Auth & Proxy Hygiene

- **7-Day OAuth Grant Expiry:** Google AI Ultra OAuth grants expire every ~7 days. If the local proxy returns authentication/upstream grant errors, re-authenticate on the host:
  ```bash
  hermes auth add google-ai-ultra
  ```
- **Bypassing Corporate / System Proxies for Loopback:** Always set `NO_PROXY=127.0.0.1,localhost` (and lowercase `no_proxy=127.0.0.1,localhost`) whenever an environment `HTTPS_PROXY` / `HTTP_PROXY` is configured so loopback requests to `127.0.0.1:8645` never get routed through an upstream corporate proxy.
- **Secret Permissions:** Keep `"$HOME/.hermes/proxy.env"` strictly `chmod 600` outside any git repository. Never commit `.env` files or paste real keys into `labs/e2e-free-soc/.env.example` or test fixtures.
