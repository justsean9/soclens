# SOCLens Peer Build Pipeline Contract

**Schema Version:** `1.0`
**Scope:** Canonical shared invocation, preflight, JSON framing, exit code, path, and secret-hygiene contract for SOCLens cross-machine builds across `justdocker`, `justcatchy`, and `macbook` via `hermes peer run`.

---

## 1. Architecture & Node Roles

SOCLens builds and validates native Rust + Tauri v2 desktop artifacts across three peer nodes orchestrated through the Hermes Peer Runs API (`hermes peer run` / `status` / `stop`):

| Node | Role | Responsibilities |
| :--- | :--- | :--- |
| `justdocker` | Orchestrator | Resolves peer registry, runs preflight, dispatches worker runs with idempotency keys, aggregates JSON reports, never performs macOS signing. |
| `justcatchy` | Linux Worker | Runs Rust workspace checks/tests, React/UI checks/tests, and Linux Tauri v2 builds (`appimage`, `deb`) with WebKitGTK 4.1. |
| `macbook` | macOS ARM64 Worker | Runs Apple Silicon (`aarch64-apple-darwin`) Rust/UI tests, macOS Tauri v2 builds (`app`, `dmg`), and local keychain codesigning/verification. |

### `HERMES_HOME` Resolution Order

All orchestrator and preflight tooling resolves `$HERMES_HOME` deterministically in the following order:

1. Explicit `--hermes-home <PATH>` CLI flag.
2. `PEER_PIPELINE_HERMES_HOME` environment variable (if non-empty).
3. Active `HERMES_HOME` environment variable — **only if** `$HERMES_HOME/config.yaml` defines a non-empty `bot_peers:` mapping.
4. Fallback `~/.hermes`.

Peer definitions live in `$HERMES_HOME/config.yaml` under `bot_peers:`. Peer API keys live strictly in `$HERMES_HOME/.env` (or process environment) as `HERMES_PEER_<PEER_NAME_UPPER_UNDERSCORE>_KEY` (for example `HERMES_PEER_JUSTCATCHY_KEY`, `HERMES_PEER_MACBOOK_KEY`) and are never printed, logged, or serialized.

---

## 2. `hermes peer run` Invocation & No-Approval-Stall Rules

Every remote invocation from `justdocker` to `justcatchy` or `macbook` MUST obey these non-negotiable transport rules:

1. **Stdin Prompt Delivery & Explicit Argv:** Invoke `hermes peer run <peer> --json --idempotency-key <key>` via `subprocess.run(..., shell=False)` with the prompt delivered on `stdin`. Never pass credentials or prompts on CLI argv.
2. **Idempotency & Polling:** Every run MUST provide a validated `--idempotency-key` (`[A-Za-z0-9][A-Za-z0-9._-]{0,127}`, no `..`). Poll `hermes peer status <peer> <run_id> --json` until a terminal status (`completed`, `failed`, `stopped`, `cancelled`, `error`) is reached. Always validate the remote-returned `run_id` before passing it to `status` or `stop`.
3. **Timeout Cancellation:** If `--exec-timeout` expires before a terminal status, the caller MUST issue a best-effort `hermes peer stop <peer> <run_id> --json` so remote gateways never accumulate orphaned runs.
4. **No-Approval-Stall Rule:** Remote prompts MUST instruct workers to execute ONLY simple direct read-only commands (`command -v`, `pkg-config --exists`, `rustup target list --installed`, `xcode-select -p`, `security show-keychain-info`, `security find-identity -v -p codesigning`) or checked-in repo worker scripts.
   - **NEVER** send inline `python3 -c`, `subprocess`, `sh -c`, heredoc wrappers, or unescaped shell interpolation in remote prompts — those patterns trigger Hermes `exec_ask` interactive approval stalls and fail with `PEER_EXEC_BLOCKED (13)`.
5. **No HTTP Redirects on Probes:** Direct HTTP probes (`/health`, `/health/detailed`, `/v1/capabilities`, `/api/model/options`) MUST use a no-redirect handler (`NoRedirectHandler`) and TLS >= 1.2 for `https://`, sending `Authorization: Bearer` only to authenticated endpoints (never `/health`) so tokens never leak across origins.

---

## 3. Standardized Worker CLI Input Parameters

Downstream Linux (`justcatchy`) and macOS (`macbook`) worker runner scripts MUST accept this uniform CLI interface:

| Flag | Required | Values / Validation Rules |
| :--- | :--- | :--- |
| `--run-id` | Yes | `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`, no `..`, no leading `-`. |
| `--repo-url` | Optional | `https://` or `ssh://` / `git@` remote URL; no embedded plaintext passwords. |
| `--repo-dir` | Optional | Local repository checkout root (default: isolated worker cache dir). |
| `--git-ref` | Yes | `^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$`, no `..`, `//`, leading `-`, or `.lock` suffix. |
| `--git-commit` | Optional | Exact 7–40 lowercase hex SHA (`^[0-9a-fA-F]{7,40}$`) verified after checkout. |
| `--mode` | Yes | One of `full`, `fast-check`, `dry-run`. |
| `--bundles` | Optional | CSV subset of `app,dmg,deb,appimage,nsis` (validated via `validate_bundles`). |
| `--output-dir` | Yes | Writable directory for worker JSON result, redacted logs, and bundle manifest. |
| `--unsigned` | Optional | Boolean flag (`store_true`): allows unsigned macOS smoke builds (exit `0` with warning). |
| `--json` | Optional | Boolean flag (`store_true`): emit canonical JSON result to stdout. |

### Validation & Quoting Rules

- Reject all values containing ASCII control characters (`< 0x20`, `0x7F`), NUL bytes, whitespace, shell metacharacters, or a leading `-` (exit `USAGE_ERROR = 2`).
- Never construct shell command strings by interpolating CLI arguments; invoke git/cargo/npm/tauri via explicit argument lists (`shell=False`).

---

## 4. Canonical JSON Framing & Schemas (`schema_version: "1.0"`)

Remote agent replies MUST wrap their final structured JSON payload between exact sentinel lines:

```text
---PEER_PIPELINE_JSON_BEGIN---
{ ... }
---PEER_PIPELINE_JSON_END---
```

Parsers extract the last valid framed JSON object first and fall back to scanning for a bare JSON object only when markers are absent.

### 4.1 `peer_preflight_report`

```json
{
  "schema": "peer_preflight_report",
  "schema_version": "1.0",
  "timestamp_utc": "2026-12-10T17:30:00Z",
  "mode": "full",
  "hermes_home": "~/.hermes",
  "only": "all",
  "allow_unsigned": false,
  "require_bundles": ["appimage", "deb"],
  "exit_code": 0,
  "status": "ok",
  "nodes": {
    "linux": {
      "role": "linux",
      "peer": "justcatchy",
      "configured": true,
      "key_env": "HERMES_PEER_JUSTCATCHY_KEY",
      "key_present": true,
      "reachable": true,
      "auth_ok": true,
      "status": "ok",
      "exit_code": 0,
      "diagnostic": "All required prerequisites satisfied",
      "missing_required": [],
      "missing_optional": ["cargo_audit"],
      "warnings": [],
      "remediation": []
    }
  }
}
```

### 4.2 `peer_worker_result`

```json
{
  "schema": "peer_worker_result",
  "schema_version": "1.0",
  "run_id": "20261210T173000Z-abc123",
  "role": "macos",
  "peer": "macbook",
  "mode": "full",
  "git_ref": "feat/peer-build-pipeline",
  "git_commit": "5b2892b000000000000000000000000000000000",
  "exit_code": 0,
  "status": "ok",
  "unsigned": false,
  "duration_s": 142.5,
  "steps": [
    {"name": "git_sync", "status": "ok", "duration_s": 3.1},
    {"name": "ui_verify", "status": "ok", "duration_s": 28.4},
    {"name": "rust_verify", "status": "ok", "duration_s": 64.2},
    {"name": "tauri_bundle", "status": "ok", "duration_s": 41.8},
    {"name": "signing_verify", "status": "ok", "duration_s": 5.0}
  ],
  "artifacts": [
    {"bundle": "dmg", "filename": "SOCLens_4.0.0_aarch64.dmg", "sha256": "<64-hex>", "bytes": 18420123}
  ],
  "warnings": [],
  "errors": [],
  "log_relpath": "logs/worker.log"
}
```

### 4.3 `peer_pipeline_report` (Orchestrator Aggregate)

```json
{
  "schema": "peer_pipeline_report",
  "schema_version": "1.0",
  "run_id": "20261210T173000Z-abc123",
  "timestamp_utc": "2026-12-10T17:35:00Z",
  "git_ref": "feat/peer-build-pipeline",
  "git_commit": "5b2892b000000000000000000000000000000000",
  "mode": "full",
  "exit_code": 0,
  "status": "ok",
  "preflight": {"exit_code": 0, "status": "ok"},
  "workers": {
    "linux": {"peer": "justcatchy", "exit_code": 0, "status": "ok", "artifact_count": 2},
    "macos": {"peer": "macbook", "exit_code": 0, "status": "ok", "artifact_count": 2}
  },
  "warnings": [],
  "errors": []
}
```

---

## 5. Standardized Exit Code Table & Precedence

| Code | Symbol | Meaning |
| ---: | :--- | :--- |
| `0` | `OK` | All requested checks/builds succeeded. |
| `2` | `USAGE_ERROR` | Invalid CLI arguments, bad peer name/ref/commit/bundle, or output write error. |
| `10` | `PEER_UNCONFIGURED` | Peer missing from `$HERMES_HOME/config.yaml` (`bot_peers`) or missing `HERMES_PEER_<NAME>_KEY`. |
| `11` | `PEER_UNREACHABLE` | Connection refused, DNS failure, timeout, blocked HTTP redirect, or invalid base URL. |
| `12` | `PEER_AUTH_PENDING` | HTTP 401/403, `readiness.checks.model.status != "ok"`, or remote LLM provider OAuth (e.g. MacBook Google AI Ultra) unauthenticated. |
| `13` | `PEER_EXEC_BLOCKED` | `hermes peer run` failed, timed out, returned unparseable output, or stalled waiting on interactive approval (`exec_ask`). |
| `20` | `PREREQ_MISSING` | Missing required build/test toolchain, Linux WebKitGTK pkg-config library, bundle tool (`patchelf`/`dpkg-deb`), or macOS Xcode CLT / `aarch64-apple-darwin` target. |
| `21` | `SIGNING_PREREQ_MISSING` | macOS signing keychain locked or zero valid codesigning identities when signing is required (downgraded to warning + `0` with `--allow-unsigned`). |
| `30` | `GIT_SYNC_FAILED` | Worker failed to fetch, checkout, or verify requested `--git-ref` / `--git-commit`. |
| `31` | `BUILD_FAILED` | UI, Rust, or Tauri bundle compilation failed. |
| `32` | `TEST_FAILED` | Unit, integration, architecture, or leak-check test gate failed. |
| `33` | `SIGNING_VERIFY_FAILED` | Post-build `codesign --verify` or notarization/stapling check failed on macOS. |
| `40` | `PARTIAL_FAILURE` | Orchestrator observed mixed outcomes across parallel workers (some succeeded, others failed). |
| `41` | `TIMEOUT` | Overall pipeline wall-clock deadline exceeded. |

### Multi-Node Aggregation Precedence

- **Preflight (`aggregate_preflight_exit_code`):** Deterministic highest-severity priority:
  `10 (PEER_UNCONFIGURED) -> 12 (PEER_AUTH_PENDING) -> 11 (PEER_UNREACHABLE) -> 13 (PEER_EXEC_BLOCKED) -> 20 (PREREQ_MISSING) -> 21 (SIGNING_PREREQ_MISSING) -> 0 (OK)`.
- **Orchestrator Build Runs:** If every worker returns `0`, return `0`. If one worker fails and another succeeds, return `40 (PARTIAL_FAILURE)` while preserving each worker's exact exit code in `workers.<role>.exit_code`. If all targeted workers fail with the same exit code, propagate that exact code; if all fail with differing codes, return `40 (PARTIAL_FAILURE)` (or `41` on orchestrator timeout).

---

## 6. Log & Artifact Path Layout

Workers and the orchestrator MUST isolate build checkouts, logs, and reports outside tracked git working trees:

```text
# Orchestrator (justdocker)
~/.cache/soclens-peer-pipeline/runs/<run-id>/    # mode 0700
  preflight.json                                 # mode 0600
  pipeline-report.json                           # mode 0600
  workers/
    linux-result.json                            # mode 0600
    macos-result.json                            # mode 0600

# Workers (justcatchy, macbook)
~/.cache/soclens-peer-builds/<run-id>/           # mode 0700
  worktree/                                      # clean detached git worktree or clone at exact --git-commit
  out/
    worker-result.json                           # mode 0600
    logs/worker.log                              # mode 0600 (redacted)
    artifacts/                                   # copied bundles + SHA256SUMS.txt
```

- Create run directories with `0700` permissions and JSON/log outputs atomically with `0600` permissions (rejecting symlink destinations).
- Never mutate or leave untracked build artifacts inside a developer's primary working tree; always clean up temporary detached worktrees after copying outputs to `out/`.

---

## 7. Secret Hygiene & Redaction Rules

1. **Zero Secrets in Prompts, CLI Argv, Logs, or Tracked Files:** Never pass `HERMES_PEER_*_KEY`, GitHub tokens, or Apple signing/notarization credentials via CLI flags or `hermes peer run` prompts.
2. **Local-Only macOS Signing Material:** Apple Developer ID certificates, keychain passwords, and notarization API keys MUST live strictly in the macOS host's OS Keychain or local host environment — never transmitted over the peer API.
3. **Mandatory Output Redaction:** All error strings, diagnostics, and JSON reports MUST pass through `contract.redact_value()` before stdout emission or disk write. Redaction strips invisible/BiDi Unicode, PEM private key blocks, Bearer tokens, vendor API keys, URI embedded credentials, key/password assignments, and local host user home paths (normalizing them to `~/`).
4. **Placeholder & Network Hygiene:** Documentation, examples, and tests MUST use RFC 2606 / RFC 5737 addresses (`http://peer-linux.example.test:8642`, `http://peer-macos.example.test:8642`) and `~` / `$HOME` / `$HERMES_HOME` — never real Tailscale/LAN IPs or host user paths.

---

## 8. Per-Node Prerequisite Matrices & Running Preflight

### Linux Worker (`justcatchy`)

| Category | Prerequisites |
| :--- | :--- |
| **Required Core** | `git`, `rustc`, `cargo`, `node`, `npm` or `pnpm`, `pkg-config`, Tauri CLI (`cargo-tauri`, `tauri`, or repo `ui/node_modules/.bin/tauri`). |
| **Required `pkg-config` Libraries** | `webkit2gtk-4.1`, `javascriptcoregtk-4.1`, `gtk+-3.0`, `libsoup-3.0`, `librsvg-2.0`, `openssl`, `dbus-1`, and `ayatana-appindicator3-0.1` (or `appindicator3-0.1`). |
| **Bundle-Specific (`--require-bundles`)** | `patchelf` (required for `appimage`), `dpkg-deb` (required for `deb`). |
| **Optional Quality/Security** | `pnpm`, `rustfmt`, `clippy`, `cargo-audit`, `cargo-deny`, `gitleaks`, `gh` auth. |

### macOS ARM64 Worker (`macbook`)

| Category | Prerequisites |
| :--- | :--- |
| **Required Core** | Xcode CLT (`xcode-select -p`), `git`, `rustc`, `cargo`, `rustup` target `aarch64-apple-darwin`, `node`, `npm` or `pnpm`, Tauri CLI, `codesign`, `security`. |
| **Required Signing (unless `--allow-unsigned`)** | Unlocked signing keychain (`security show-keychain-info`) and `>= 1` valid codesigning identity (`security find-identity -v -p codesigning` — count only, never raw cert metadata). |
| **Bundle-Specific (`--require-bundles`)** | `hdiutil` (for `dmg`). |
| **Optional Quality/Security** | `pnpm`, `rustfmt`, `clippy`, `cargo-audit`, `cargo-deny`, `gitleaks`, `gh` auth. |

### Running `scripts/peer-pipeline/preflight.py`

```bash
# Local config and peer key sanity check (zero network calls)
python3 scripts/peer-pipeline/preflight.py --dry-run --json

# HTTP health, capabilities, and LLM OAuth auth probe only (no remote agent turns)
python3 scripts/peer-pipeline/preflight.py --skip-remote-exec

# Full preflight across Linux and macOS, requiring AppImage + deb on Linux
python3 scripts/peer-pipeline/preflight.py --require-bundles appimage,deb --output ~/.cache/soclens-peer-pipeline/preflight.json

# Allow unsigned macOS smoke validation while signing keychain is locked
python3 scripts/peer-pipeline/preflight.py --only macos --allow-unsigned --json
```

### Interpreting Common Diagnostics

- **Exit `10` (`PEER_UNCONFIGURED`):** Register the peer in `$HERMES_HOME/config.yaml` and store its key in `$HERMES_HOME/.env` via `hermes peer add <peer> --url http://peer-linux.example.test:8642 --key <API_SERVER_KEY>`.
- **Exit `11` (`PEER_UNREACHABLE`):** Verify the target gateway service is running, listening on the configured URL, and not returning HTTP redirects.
- **Exit `12` (`PEER_AUTH_PENDING`):** Either the peer rejected the Bearer API key (HTTP 401/403), `readiness.checks.model.status != "ok"`, or the remote LLM provider (for example MacBook Google AI Ultra OAuth sign-in) requires interactive login on that host.
- **Exit `13` (`PEER_EXEC_BLOCKED`):** The remote `hermes peer run` failed, timed out (and was cancelled via `hermes peer stop`), or stalled on interactive approval (`exec_ask`).
- **Exit `20` (`PREREQ_MISSING`) / `21` (`SIGNING_PREREQ_MISSING`):** Follow the per-node `remediation` entries emitted in the preflight report.
