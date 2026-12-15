# Pure-Rust Mock Splunk Core & ES (`crates/soclens-connectors/src/splunk.rs`)

Inject an in-memory trait / mock connector backed by `Arc<Mutex<MockSplunkState>>` with zero listening ports.

## In-Memory Mock State
- **Topology & Identity:** Server version `"10.0.0-sim"`, server name `"splunk-sim-01.ad.sim-corp.test"`, analysts (`sim.analyst1`, `sim.tier2`, `sim.admin`), indexes (`notable`, `sim_edr`, `sim_dns`, `sim_cloud`, `sim_auth`).
- **Search Jobs & Oneshot Queries:**
  - Execute `validate_readonly_spl` **before** evaluating any synthetic query so tests verify both read-only happy paths and mutating/obfuscated rejections.
  - Filter synthetic events by index, sourcetype, time window, and RFC 5737/2606 IOCs (`198.51.100.42`, `dom-01.sim-threat.invalid`); support `QUEUED` -> `RUNNING` -> `DONE`/`cancel` and fault modes (`401`, `403`, `429`, timeout, invalid namespace).
- **Saved Searches & ES Correlation Rules:** In-memory map supporting read, clone, update, and synthetic dispatch assertions.
- **ES Notables & Mission Control Findings:** Synthetic review-status/disposition tables (`0` Unassigned through `7` Escalated) with valid transition checks and live-relative UTC timestamps (`Utc::now() - Duration::minutes(15)`).

## Mandatory Negative Test Coverage
1. **Read-Only SPL Enforcement:** Mutating, alerting, scripting, REST-access, macro, and comment-obfuscated SPL inputs fail closed before dispatch.
2. **Namespace & Path Safety:** `splunk_app`/namespace containing `/`, `..`, `%2f`, or control chars rejected before URL construction.
3. **TLS & Redirect Defaults:** Default config enforces `verify_ssl = true`, `redirect::Policy::none()`, TLS >= 1.2, and never leaks auth headers across redirects.
4. **Tenant & Pseudonymization Hygiene:** Exclusively RFC 2606 domains (`*.sim-corp.test`, `*.sim-threat.invalid`), RFC 5737 IPs, and synthetic tenant codes (`sim-tenant-a`, `sim-tenant-b`).

```bash
cargo test -p soclens-connectors && cargo test -p soclens-sigma && cargo test -p soclens-arch-tests
cargo run --locked -p soclens-core --example leak_check
```
