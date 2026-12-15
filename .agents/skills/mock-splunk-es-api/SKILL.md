---
name: mock-splunk-es-api
description: Pure-Rust in-memory trait and fixture mocking guide for Splunk Core, Splunk Enterprise Security (ES), and Mission Control v2 in SOCLens v4.0 (zero HTTP servers, zero listening ports).
---

# Pure-Rust Mock Splunk Core & ES Skill (`crates/soclens-connectors/src/splunk.rs`)

Use this skill when building or extending in-memory Rust mocks and fixtures for Splunk Core, Splunk Enterprise Security (ES), Mission Control, and Sigma-to-SPL validation tests in SOCLens v4.0.

> **ZERO-WEBSERVER INVARIANT:** Never create an HTTP server, `TcpListener`, or loopback port for Splunk tests. Inject a Pure-Rust in-memory trait or mock connector backed by `Arc<Mutex<MockSplunkState>>` (see `.agents/skills/mock-api-builder/SKILL.md`).

## In-Memory Mock State & Trait Surface

Model `MockSplunkState` as a pure-Rust struct holding deterministic synthetic data:
- **Topology & Identity:**
  - Server version (`"10.0.0-sim"`), server name (`"splunk-sim-01.ad.sim-corp.test"`).
  - Synthetic analysts (`sim.analyst1`, `sim.tier2`, `sim.admin`) and indexes (`notable`, `sim_edr`, `sim_dns`, `sim_cloud`, `sim_auth`).
- **Search Jobs & Oneshot Queries:**
  - Execute `validate_readonly_spl` **before** evaluating any synthetic query so mock tests validate both happy-path read-only SPL and negative mutating/obfuscated SPL rejections.
  - Filter in-memory synthetic event records by index, sourcetype, time window, and RFC 5737 / RFC 2606 IOC values (`198.51.100.42`, `dom-01.sim-threat.invalid`), returning deterministic result counts and paginated rows.
  - Support simulated job lifecycle states (`QUEUED` -> `RUNNING` -> `DONE`, plus `cancel`) and fault modes (`401`, `403`, `429`, timeout, invalid namespace rejection).
- **Saved Searches & ES Correlation Rules:**
  - In-memory map of correlation searches (`name`, `cron_schedule`, `search`, `disabled`, `action.notable`, `action.correlationsearch.enabled`) supporting read, clone, update, and synthetic dispatch assertions.
- **ES Notables, Review Statuses & Mission Control Findings:**
  - Synthetic review-status and disposition tables (`0` Unassigned through `7` Escalated) with valid transition checks.
  - Stateful notable/finding records shifted to live UTC timestamps (`Utc::now() - Duration::minutes(15)`), recording status, urgency, owner, disposition, and audit comments across both classic notable and Mission Control views.

## Mandatory Security & Negative Test Coverage

1. **Read-Only SPL Enforcement:** Verify mutating, alerting, scripting, REST-access, macro, and comment-obfuscated SPL inputs are rejected fail-closed before dispatch.
2. **Namespace & Path Safety:** Verify `splunk_app` / namespace parameters containing `/`, `..`, `%2f`, or control characters are rejected before URL construction.
3. **TLS & Redirect Defaults:** Verify default Splunk connector config enforces `verify_ssl = true`, `redirect::Policy::none()`, TLS >= 1.2, and never leaks auth headers across redirects.
4. **Tenant & Pseudonymization Hygiene:** Use exclusively RFC 2606 domains (`*.sim-corp.test`, `*.sim-threat.invalid`), RFC 5737 IPs, and synthetic tenant codes (`sim-tenant-a`, `sim-tenant-b`).

## Verification

```bash
cargo test -p soclens-connectors
cargo test -p soclens-sigma
cargo test -p soclens-arch-tests
cargo run --locked -p soclens-core --example leak_check
```
