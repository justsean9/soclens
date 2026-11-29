---
name: mock-splunk-es-api
description: Use this skill when creating or extending a configurable fake Splunk Core, Splunk Enterprise Security (ES), and Mission Control v2 API server for SOCLens testing, derived safely from DB alert snapshots without exposing real tenant data.
---

# Mock Splunk Core, Enterprise Security (ES) & Mission Control API Skill

Use this skill to build a DB-derived, configurable local HTTP mock server implementing the Splunk REST, Splunk Enterprise Security (ES), and Mission Control v2 endpoints consumed by `soclens/splunk.py`, `soclens/splunk_es.py`, and `soclens/splunk_rf_enrichment.py`.

## Reference Baseline

An existing offline test mock server lives in `MockSplunkHTTPServer` inside `tests/e2e_v28/mocks.py`. Promote and adapt its contract into a persistent, configurable DB-derived manager following `.agents/skills/mock-api-builder/SKILL.md`.

## Required Endpoints & Client Contract

### 1. Authentication, Server Info & Topology (`soclens/splunk.py`)
- `POST /services/auth/login` -> Returns `<response><sessionKey>sim-splunk-sess-...</sessionKey></response>` or JSON when `output_mode=json`. Accept either Bearer header or Basic/session auth when `require_auth=True`.
- `GET /services/server/info?output_mode=json` -> Returns `{"entry": [{"content": {"version": "10.0.0-sim", "serverName": "splunk-sim-01.ad.sim-corp.test"}}]}`.
- `GET /services/authentication/currentcontext?output_mode=json` -> Returns active analyst identity (`username`, `roles`, `capabilities`).
- `GET /services/authentication/users?output_mode=json&count=<n>` -> Returns synthetic analysts (`sim.analyst1`, `sim.tier2`, `sim.admin`) for owner dropdown hydration.
- `GET /services/data/indexes?output_mode=json&count=0` -> Returns synthetic index names (`notable`, `sim_edr`, `sim_dns`, `sim_cloud`, `sim_auth`).

### 2. Async Search Jobs (`soclens/splunk.py`, `soclens/agent_tools.py`, `soclens/sigma.py`)
- `POST /services/search/jobs` & `POST /servicesNS/nobody/{app}/search/jobs`
  - Parse `search` SPL parameter and time bounds (`earliest_time`, `latest_time`, `exec_mode`).
  - Handle read-only validation searches (`| head 1` / `tstats` / `saved/searches` checks) and filter in-memory synthetic events/notables by SPL keywords (`index=`, `sourcetype=`, IPs, domains, hashes, hostnames).
  - Return `{"sid": "sim-sid-..."}`.
- `GET /services/search/jobs/{sid}?output_mode=json` -> Return `{"entry": [{"content": {"isDone": True, "dispatchState": "DONE", "resultCount": N}}]}`.
- `GET /services/search/jobs/{sid}/results?output_mode=json&count=...&offset=...` -> Return `{"results": [...]}` matching sliced search results.
- `POST /services/search/jobs/{sid}/control` -> Handle `action=cancel` cleanly (`200 OK`).

### 3. Saved Searches & Correlation Rules (`soclens/splunk.py`, `soclens/splunk_es.py`)
- `GET /servicesNS/{owner}/{app}/saved/searches?output_mode=json&count=...` -> Return synthetic ES correlation searches (`alert_type`, `cron_schedule`, `search`, `disabled`, `action.notable`, `action.correlationsearch.enabled`).
- `POST /servicesNS/{owner}/{app}/saved/searches` & `POST /servicesNS/{owner}/{app}/saved/searches/{name}` -> Support cloning/creating/updating test rules (`disabled`, `cron_schedule`, SPL updates) in mock server state.
- `POST /servicesNS/{owner}/{app}/saved/searches/{name}/dispatch?output_mode=json` -> Trigger synthetic job and emit matching synthetic notable findings.

### 4. Splunk ES Notables, Config Hydration & KV Store (`soclens/splunk_es.py`)
- `GET /servicesNS/-/-/configs/conf-reviewstatuses?output_mode=json&count=0` (also fallback paths `/servicesNS/nobody/{app}/configs/conf-reviewstatuses` and `/services/configs/conf-reviewstatuses`):
  - Return status stanzas (`0` Unassigned/New, `1` New, `2` In Progress, `3` Pending, `4` Resolved, `5` Closed, `6` Escalated to Client - Malicious, `7` Escalated to Client - Benign/Sus), disposition stanzas, and `transitioner` stanzas enabling valid workflow transitions.
- `GET /servicesNS/-/-/configs/conf-incident_review?output_mode=json` & `conf-log_review?output_mode=json` -> Return valid review/comment requirement config stanzas.
- `POST /services/notable_update?output_mode=json` -> Update status/urgency/owner/disposition/comment on matching notable `ruleUIDs` (`event_id`) and record audit comment in mock state.
- `GET /servicesNS/nobody/SA-ThreatIntelligence/storage/collections/data/{collection}` & `POST ...` -> Maintain in-memory synthetic KV Store records (`incident_review_time`, etc.).
- `POST /services/alerts/modaction_adhoc?output_mode=json` & `GET /servicesNS/-/-/alerts/alert_actions` -> Simulate adaptive response invocations.

### 5. Mission Control v2 (`MC_V2_BASE_PATH = /servicesNS/nobody/missioncontrol/public/v2`)
- `GET .../findings`, `GET .../investigations`, `GET .../queues` -> Return synthetic findings/investigations aligned with ES notable state.
- `POST .../investigations/bulk_update` & investigation note endpoints -> Persist status/owner/disposition/notes across Mission Control and classic `notable` views.

## DB Data Synthesis & Pseudonymization Rules

1. **Source Reading (Read-Only):** Read `StorageManager.get_alerts_snapshot("es_notables")` and `list_recent_alerts_history(source="es_notables", limit=250)`.
2. **Fields to Pseudonymize Always:**
   - Index names & source/sourcetype custom tenant prefixes (`notable` stays generic; tenant-prefixed indexes map to `sim_idx_<hex>_<logsource>`)
   - Custom tenant fields configured in `splunk_es_tenant_field` / `splunk_es_custom_fields` -> map values via `pseudo.map_org` / `pseudo.map_tenant` / `pseudo.map_site_code`
   - Hosts (`host`, `dest`, `src`, `dvc`), users (`user`, `src_user`, `owner`), IPs (`src_ip`, `dest_ip`, `clientip`), domains/URLs, hashes, raw `_raw` event strings, and `event_id` / `rule_id`
3. **Shift Timestamps:** Shift `_time`, `firstTime`, `lastTime`, `update_time` uniformly to live UTC before exposing on `/services/search/jobs`.

## Wiring Into SOCLens Isolation Profiles

- Point `splunk_host` = `http://127.0.0.1:<port>`, `splunk_token` = synthetic mock token, `splunk_verify_ssl` = `"false"`, `splunk_instances` = `""`, and append `127.0.0.1,localhost,::1` to `no_proxy`.
- Notice `WebRuntimeState` already allows loopback `splunk_client` / `splunk_es_client` during `mock_ai_real_data_isolation=true` when `WebRuntimeState._is_loopback_url()` returns `True`!
- Clear any real custom tenant fields (`splunk_es_tenant_field`, `splunk_es_tenant_aliases`, `splunk_es_custom_fields`) on the isolated profile or map them solely to synthetic schema keys.

## Validation

- Verify `SplunkClient.test_connection()`, `list_indexes()`, `search()`, and `SplunkESClient.list_notables()`, `get_review_statuses()`, `update_notable()` against the running mock server.
- Run `verify_clean_bundle()` and confirm `leaks_detected == 0`.
- Run `uv run python scripts/check_leaks.py`, `uv run --with ruff ruff check soclens tests`, and `uv run --with pytest pytest tests/test_splunk.py tests/test_splunk_es.py tests/test_mock_api.py -v`.
