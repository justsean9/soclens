# SOCLens v4.0 — Native Slack/Discord-Style SOC Desktop App

SOCLens is a **single-executable, zero-webserver** native desktop workbench for Security Operations teams, built with **Tauri v2 (Rust core + React/TypeScript UI over in-memory IPC)**.

## Highlights
- **Slack / Discord Workspace UX**: Workspace rail, `#triage-queue`, `#general-hunt`, `@Persona` DMs, right-hand Alert Closeout & Multi-Tab AI Triage Drawer, `Ctrl/Cmd+K` quick switcher, configurable system tray, and native notifications.
- **Zero Exposed Webservers**: No localhost HTTP port, no browser tabs. All UI assets are bundled in-memory via `tauri://localhost` and communicate over typed Tauri IPC.
- **Native Rust Sigma Studio (`#sigma-studio` + `/sigma` + CLI)**: Instant offline conversion of Sigma YAML to **Splunk SPL**, **Splunk CIM `tstats`**, **Splunk ES `savedsearches.conf`**, and **SentinelOne S1QL**.
- **Local-First SQLite + Shared Team PostgreSQL**: Runs standalone out of the box on SQLite, or connects outbound to shared PostgreSQL (`LISTEN/NOTIFY`) for real-time team channels, typing presence, and queue sync.
- **Full SOC Stack**: Splunk Core/ES (with read-only SPL guard), SentinelOne, Recorded Future, 16 passive OSINT feeds, OpenAI/Anthropic/Gemini/Ollama + Microsoft Copilot, OS Keyring + `AES-256-GCM-SIV` vault + 5 PAM providers, and Global AI Kill Switch.

## Build & Run
```bash
npm --prefix ui ci
npm --prefix ui run build
cargo build --release -p soclens-app
./target/release/soclens            # Launch native desktop app
./target/release/soclens sigma --help # Run native Sigma CLI
```

## Verify
```bash
npm --prefix ui run typecheck && npm --prefix ui test
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
