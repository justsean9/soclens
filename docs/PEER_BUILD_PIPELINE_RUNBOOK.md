# SOCLens Cross-Machine Peer Build Pipeline Runbook

Operator runbook for running parallel Linux (`justcatchy`) and macOS ARM64 (`macbook`) SOCLens builds and test gates from `justdocker` via `hermes peer run`.

See `docs/PEER_BUILD_PIPELINE_CONTRACT.md` for full JSON schemas, validation rules, and exit code definitions.

---

## 1. Prerequisites

### Orchestrator (`justdocker`)
1. Python 3.10+ (stdlib only — no third-party Python packages required) and `hermes` CLI on `PATH`.
2. Target peers registered in `$HERMES_HOME/config.yaml` under `bot_peers:` and Bearer keys stored in `$HERMES_HOME/.env`:
   - `HERMES_PEER_JUSTCATCHY_KEY`
   - `HERMES_PEER_MACBOOK_KEY`
   ```bash
   hermes peer add justcatchy --url http://peer-linux.example.test:8642 --key <API_SERVER_KEY>
   hermes peer add macbook    --url http://peer-macos.example.test:8642 --key <API_SERVER_KEY>
   ```
3. `$HERMES_HOME` resolves automatically in order: `--hermes-home` → `PEER_PIPELINE_HERMES_HOME` → active `HERMES_HOME` (if it defines `bot_peers:`) → `~/.hermes`.

### Linux Worker (`justcatchy`)
- Rust toolchain (`rustc`, `cargo`, `rustfmt`, `clippy`), Node 22 + `npm`/`pnpm`, Tauri CLI, `pkg-config`, and WebKitGTK 4.1 dev headers (`webkit2gtk-4.1`, `javascriptcoregtk-4.1`, `gtk+-3.0`, `libsoup-3.0`, `librsvg-2.0`, `openssl`, `dbus-1`, `ayatana-appindicator3-0.1`).
- Optional bundle tools: `dpkg-deb` (`--linux-bundles deb`), `patchelf` (`--linux-bundles appimage`).

### macOS ARM64 Worker (`macbook`)
- Host awake, Hermes gateway running, and remote LLM provider authenticated (e.g. Google AI Ultra OAuth sign-in completed locally on `macbook`).
- Xcode Command Line Tools (`xcode-select -p`), Rust target `aarch64-apple-darwin`, Node 22 + `npm`/`pnpm`, Tauri CLI, `codesign`, `security`, `hdiutil`.
- **Signing material stays local to `macbook`**: unlock the macOS signing keychain locally (`security unlock-keychain`) with a valid Developer ID / codesigning identity. Never pass certificates, keychain passwords, or Apple credentials over `hermes peer run`.

---

## 2. Normal Execution

```bash
# 1. Dry-run validation (zero network calls; verifies local peer config, keys, and report layout)
python3 scripts/peer-pipeline/orchestrate.py --dry-run --git-ref dev

# 2. Fast-check across both Linux and macOS (UI + Rust tests, no desktop bundle packaging)
python3 scripts/peer-pipeline/orchestrate.py --git-ref dev --mode fast-check

# 3. Full parallel build + test + packaging across justcatchy and macbook
python3 scripts/peer-pipeline/orchestrate.py \
  --git-ref dev \
  --mode full \
  --linux-bundles deb \
  --macos-bundles app,dmg

# 4. Emit machine-readable consolidated JSON report to stdout
python3 scripts/peer-pipeline/orchestrate.py --git-ref dev --mode fast-check --json
```

---

## 3. Partial-Node & Degraded Runs

Use selective execution when one peer is offline or awaiting interactive sign-in (for example, while `macbook` Google AI Ultra OAuth sign-in is pending):

```bash
# Linux-only full build & test on justcatchy
python3 scripts/peer-pipeline/orchestrate.py \
  --only linux \
  --git-ref dev \
  --mode full \
  --linux-bundles deb

# macOS-only unsigned smoke build when signing keychain is locked
python3 scripts/peer-pipeline/orchestrate.py \
  --only macos \
  --git-ref dev \
  --mode full \
  --allow-unsigned

# Run both peers if healthy, but still build Linux if macbook fails preflight (returns exit 40 on partial)
python3 scripts/peer-pipeline/orchestrate.py \
  --only all \
  --git-ref dev \
  --mode fast-check \
  --continue-on-preflight-partial

# HTTP-only preflight (skip remote toolchain audit LLM turns before dispatching workers)
python3 scripts/peer-pipeline/orchestrate.py \
  --only linux \
  --git-ref dev \
  --skip-preflight-remote-exec
```

---

## 4. Reports, Logs, and Artifacts

Every orchestrator run creates an isolated `0700` directory with `0600` redacted JSON/log files outside the git working tree:

```text
# Orchestrator (justdocker)
~/.cache/soclens-peer-pipeline/runs/<run-id>/
  preflight.json              # Per-node preflight status and remediation
  pipeline-report.json        # Consolidated peer_pipeline_report (v1.0)
  workers/linux-result.json   # Redacted peer_worker_result from justcatchy
  workers/macos-result.json   # Redacted peer_worker_result from macbook
  logs/linux.log              # Actionable local summary + remote log pointer
  logs/macos.log              # Actionable local summary + remote log pointer

# Remote Workers (justcatchy / macbook)
~/.cache/soclens-peer-builds/<run-id>/out/
  worker-result.json
  logs/worker.log             # Full redacted command log
  artifacts/                  # Built .deb/.AppImage/.app/.dmg + SHA256SUMS.txt
```

---

## 5. Exit Codes & Troubleshooting

| Exit | Symbol | Likely Cause & Action |
| ---: | :--- | :--- |
| `0` | `OK` | All targeted peers passed preflight, build, tests, and signing verification. |
| `2` | `USAGE_ERROR` | Invalid CLI flag, git ref, commit SHA, bundle target, or symlink output destination. |
| `10` | `PEER_UNCONFIGURED` | Peer missing in `$HERMES_HOME/config.yaml` or `HERMES_PEER_<NAME>_KEY` missing in `.env`. |
| `11` | `PEER_UNREACHABLE` | Gateway offline, host asleep (`macbook`), DNS/network unreachable, or blocked HTTP redirect. |
| `12` | `PEER_AUTH_PENDING` | HTTP 401/403 Bearer mismatch, `readiness.checks.model != ok`, or remote LLM OAuth sign-in required on the peer host. |
| `13` | `PEER_EXEC_BLOCKED` | Remote `hermes peer run` failed, hit provider rate limit, returned unparseable output, or stalled on `exec_ask` approval. |
| `20` | `PREREQ_MISSING` | Required toolchain or Linux WebKitGTK / macOS Xcode CLT prerequisite missing. Check `preflight.json` `remediation`. |
| `21` | `SIGNING_PREREQ_MISSING` | macOS signing keychain locked or zero codesigning identities. Unlock keychain on `macbook` or pass `--allow-unsigned`. |
| `30`–`33` | `GIT_SYNC` / `BUILD` / `TEST` / `SIGNING_VERIFY_FAILED` | Worker stage failure. Inspect `logs/<role>.log` and `workers/<role>-result.json` on `justdocker`, then `~/.cache/soclens-peer-builds/<run-id>/out/logs/worker.log` on the failing peer. |
| `40` | `PARTIAL_FAILURE` | One peer succeeded while the other failed, or both failed with different exit codes. Check `Failure Attribution & Log Pointers` in stdout / `pipeline-report.json`. |
| `41` | `TIMEOUT` | Per-peer (`--peer-timeout`) or overall (`--pipeline-timeout`) deadline exceeded. `hermes peer stop` is issued automatically to prevent orphaned remote runs. |
