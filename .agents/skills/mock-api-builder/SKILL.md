---
name: mock-api-builder
description: Architectural guide and checklist for building or extending configurable, DB-derived, strictly pseudonymized local mock HTTP API servers for any external integration in SOCLens, including AI/DB real-data isolation, Admin Lab UI, CLI wiring, and leak-audit verification.
---

# Mock API Builder Skill (SOCLens Integrations)

Use this skill whenever adding a new fake/mock HTTP API endpoint (or extending Recorded Future / SentinelOne in `soclens/mock_api.py`) so the user can test live workflows and AI search safely **without the AI or mock session ever seeing real customer/production data**.

## Integration Map & Sibling Skills

| Integration Family | Real Client Module(s) | Status / Skill |
| :--- | :--- | :--- |
| **Recorded Future (RF)** | `soclens/client.py`, `soclens/watchlist.py`, `soclens/research.py` | Implemented in `soclens/mock_api.py` (`MockRFHTTPServer`) |
| **SentinelOne (S1)** | `soclens/sentinelone.py`, `soclens/s1_site_mapper.py` | Implemented in `soclens/mock_api.py` (`MockS1HTTPServer`) |
| **Splunk Core, ES & Mission Control** | `soclens/splunk.py`, `soclens/splunk_es.py` | Use [`mock-splunk-es-api`](../mock-splunk-es-api/SKILL.md) |
| **16 Passive OSINT Feeds (21 URLs)** | `soclens/osint.py` | Use [`mock-osint-feeds-api`](../mock-osint-feeds-api/SKILL.md) |
| **LLMs & Microsoft Copilot (7 providers)** | `soclens/llm.py`, `soclens/copilot.py` | Use [`mock-llm-copilot-api`](../mock-llm-copilot-api/SKILL.md) |
| **Secret Managers / PAM (5 backends)** | `soclens/secret_stores/*.py` | Use [`mock-secret-managers-api`](../mock-secret-managers-api/SKILL.md) |

## Core Design Invariants (Mandatory)

1. **Configurable Loopback HTTP Server (`MockEndpointConfig` + `ThreadingHTTPServer`)**
   - Always bind strictly to `127.0.0.1` or `localhost` (reject non-loopback hosts like `0.0.0.0`).
   - Support configuration fields:
     - `enabled` (`bool`), `host`, `port` (`0` = ephemeral auto-port), `api_token` (or credentials)
     - `require_auth` (`bool`), `latency_ms` (`int`, `0..5000`), `max_page_size` (`int`)
   - Capture bounded wire request logs (`requests_log`, deque `<= 250`) with timestamps, method, path, query, status, and duration — redacting secret auth headers before returning to UI.
   - Mirror real client pagination, filtering, auth headers, and stateful mutations (`POST`/`PUT`/`PATCH`/`DELETE`) so closeout/update flows reflect immediately in subsequent Queue refreshes and detail fetches.

2. **DB-Derived Pseudonymization & Zero-Leak Audit (`_EntityPseudonymizer`)**
   - Never pass raw production DB strings, notes, screenshots, usernames, domains, IPs, URLs, or hashes into mock payloads or images.
   - Seed an HMAC-based pseudonymizer fresh per generation and collect literals from `alert_snapshots` / `alerts_history` / mappings before synthesizing records:
     - Organizations -> `Meridian Financial XXXX` style names
     - Domains -> `dom-<hex>.sim-threat.invalid` (IOCs) or `brand-<hex>.sim-corp.test` (brands/targets)
     - Hostnames -> `{srv|wkstn}-sim-<hex>.ad.sim-corp.test`
     - IPv4/IPv6 -> RFC 5737 / `10.240.0.0/16` / RFC 3849 (`2001:db8::/32`) only
     - Emails -> `sim.user.<hex>@sim-corp.test`
     - Users -> `simuser_<hex>` / `SIMCORP\simuser_<hex>`
     - Hashes (MD5/SHA-1/SHA-256) -> deterministic HMAC hex of matching length (cross-record consistent!)
     - Filepaths / filenames -> `sim_sample_<hex>.<ext>` (preserving safe system binary names like `powershell.exe`, `cmd.exe`)
     - Binary screenshots/logos -> synthesize fresh minimal RGB PNG cards in Python (`zlib` + `struct`), never reuse real image bytes.
   - Remember Python `re.sub` safety: always pass a callable `lambda _m, _r=rep: _r` instead of a bare replacement string so Windows `\s` (`SIMCORP\simuser`) never raises `re.PatternError`.
   - Use compiled longest-first regex batches (frozen base batches + incremental delta batches) so large Postgres datasets synthesize in sub-second time.
   - Run `verify_clean_bundle()` over serialized leaf string values (skipping `images_b64` binary payloads and JSON schema key names) and assert `verified_clean == True` (`leaks_detected == 0`).

3. **Live Timestamp Shifting (`_TimestampShifter`)**
   - Preserve relative gaps between alerts while shifting `max(alert_ts)` to `now - 5m` (capped at `UTC now`) *before* deriving secondary timelines/notes so `last_24h` / `last_7d` UI Queue views show realistic active incidents immediately.

4. **Strict Runtime AI & Real-DB Isolation**
   - Point the isolated profile (`mock-lab`) either at an isolated PostgreSQL DB (e.g. `soclens_mock`) or SQLite (`<workspace>/.soclens_cache/mock_api/mock_soclens.db`) and enable `mock_ai_real_data_isolation=true`.
   - Always update `no_proxy` (and check `_is_loopback_url`) so corporate `http_proxy` / `https_proxy` never intercepts `127.0.0.1` traffic.
   - Inside `WebRuntimeState`, `SocAgentOrchestrator`, `agent_tools.py`, and `S1SiteResolver`:
     - When `is_mock_isolation_active()` is True:
       - Block fallback to non-mock/global `default` tokens and unmocked external integrations unless explicitly pointing at loopback.
       - If sharing a DB (`_is_real_db_blocked_for_ai()`), block `_gather_local_db_precheck()`, `soc_learnings` prompt injection, real `event_ai_panels`, real `alert_snapshots`, and `s1_site_mappings`, serving `local_search_alerts_history` / `local_lookup_ioc_sightings` strictly from the sanitized mock dataset.
   - Apply **Dual-Chat Parity** (see `.agents/skills/dual-chat-parity/SKILL.md`) so Free-Form Chat and Queue Triage display identical `Mock Isolation` indicators and obey the exact same isolation rules.

5. **UI, CLI & Static Invariants**
   - Never hardcode literal URL scheme strings in `soclens/web/static/` (`test_static_assets_are_100_percent_offline_and_secret_free` forbids `http://`, `https://`, `ws://`, `wss://` in static HTML/CSS/JS).
   - Expose start/stop/config/generate/inject/apply-profile/restore-profile routes behind Admin gating in `soclens/web/api_*.py` and CLI subcommands in `soclens/cli.py`.

## Verification Checklist

1. JS syntax (if web assets edited):
   `for f in soclens/web/static/*.js soclens/web/static/views/*.js; do node --check "$f" || exit 1; done`
2. Static & repository leak checks:
   `uv run python scripts/check_leaks.py`
3. Lint & tests:
   `uv run --with ruff ruff check soclens tests`
   `uv run --with pytest pytest tests/test_mock_api.py tests/test_web_launcher_and_static.py tests/test_web_server.py -v`
