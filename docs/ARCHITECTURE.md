# SOCLens Architecture: Decentralized Agentic SOC

SOCLens is designed around a simple premise that almost no commercial security tool adopts: **the analyst's workstation should be the sovereign control plane for enterprise security software**, not a third-party cloud SaaS broker.

Instead of shipping your SIEM credentials, EDR tokens, and alert data into a centralized vendor cloud to get AI triage, SOCLens runs **locally and peer-to-peer**:
- **Single-workstation mode:** Zero-config local SQLite (WAL + FTS5) with a localhost Starlette/Uvicorn Web UI and CLI.
- **Decentralized team mode:** Multiple analyst workstations connect to a **self-hosted PostgreSQL or MySQL database** to share unified triage queues, live streaming AI chats, presence indicators, institutional SOC knowledge, and forensic audit logs — with **no central SOCLens server or SaaS backend required**.

---

## 1. Inverted Client-Side Agentic Relay

Most cloud AI integrations (such as inbound MCP connectors or SaaS SOAR platforms) require external cloud services to hold credentials and reach *inbound* into your internal Splunk, SentinelOne, or Recorded Future APIs.

SOCLens **inverts the network direction**:

```mermaid
flowchart LR
    subgraph Workstation["Analyst Workstation (127.0.0.1 — Zero-EXE Python 3.12+)"]
        UI["Web UI (Edge/Chrome --app)\n6 Views • 32 Themes • SSE"]
        CLI["CLI (soclens)\n14 Subcommands"]
        Core["SOCLens Core\nStarlette / Uvicorn + 256-bit Token"]
        Orch["SocAgentOrchestrator\nDual-Chat • Kill Switch"]
        Reg["ReadOnlyToolRegistry\n32 Fail-Closed Tools + SPL Lexer"]
        Store["StorageManager\nSQLAlchemy 2.x (23 Tables)"]
        Vault["Encrypted Settings (AES-256-GCM)\n+ 5 PAM Secret Stores"]
    end

    subgraph Internal["Enterprise Security Stack (Outbound Only)"]
        Splunk["Splunk Core & Splunk ES\n(Mission Control v2 / ES 7.x)"]
        S1["SentinelOne EDR\n(Management API v2.1)"]
        RF["Recorded Future\n(22+ API Families)"]
        OSINT["16 Passive OSINT Feeds\n(13 Zero-Key + 3 Free-Key)"]
        PAM["PAM / Vaults\n(Vault, 1Password, Bitwarden,\nDelinea, Akeyless)"]
    end

    subgraph AI["Analyst-Chosen LLM / Copilot (Outbound Only)"]
        LocalLLM["Local LLM\n(Ollama / OpenAI-Compatible)"]
        CloudAI["Cloud / Copilot\n(OpenAI, Gemini, M365 Copilot,\nCopilot Studio, Security Copilot)"]
    end

    subgraph PeerDB["Optional Shared Team DB (Self-Hosted)"]
        PG["PostgreSQL (pg8000)\nor MySQL (PyMySQL)"]
    end

    UI <--> Core
    CLI <--> Core
    Core <--> Orch
    Orch <--> Reg
    Core <--> Store
    Core <--> Vault

    Reg -- "Read-Only HTTPS" --> Splunk
    Reg -- "Read-Only HTTPS" --> S1
    Reg -- "Read-Only HTTPS" --> RF
    Reg -- "Passive HTTPS" --> OSINT
    Vault -- "In-Memory Hydration" --> PAM

    Orch -- "Curated Context Only\n(Zero Inbound Access)" --> LocalLLM
    Orch -- "Curated Context Only\n(Zero Inbound Access)" --> CloudAI

    Store <--> PG
```

### Why This Matters
1. **Zero Inbound Attack Surface:** Cloud LLMs and Copilot endpoints **never** connect inbound to your SIEM, EDR, or internal network.
2. **Local Policy & Secret Sovereignty:** All 32 tools are enforced locally by `ReadOnlyToolRegistry` and `AIPolicyStore`. Secrets stay in your encrypted local `settings.json` or PAM vault and are hydrated strictly in memory.
3. **Model & Vendor Freedom:** Swap between air-gapped local Ollama models, OpenAI-compatible gateways, Gemini, or Microsoft Enterprise Copilot without rebuilding connectors or playbooks.

---

## 2. Decentralized Multi-Analyst Peer Sync

When a team points multiple SOCLens workstations at a shared self-hosted PostgreSQL (`pg8000`) or MySQL (`PyMySQL`) instance, workstations coordinate **peer-to-peer through the database** — no dedicated orchestrator server is needed:

```mermaid
sequenceDiagram
    participant A as Analyst A Workstation
    participant DB as Shared PostgreSQL (23 Tables)
    participant B as Analyst B Workstation

    A->>DB: Acquire distributed lease (sync_leases: alert_15m_poll)
    DB-->>A: Lease granted (Peer A polls Splunk ES / S1 / RF)
    A->>DB: Upsert alert_snapshots + alerts_history + ioc_sightings
    B->>DB: Check lease (active on Peer A -> skip duplicate API poll)
    B->>DB: Hydrate Unified Queue directly from DB

    A->>DB: Stream Queue Triage AI turn (chat_live_states + queue_item_chats)
    DB-->>B: Live SSE broadcast: typing indicator, tool trace & streaming tokens
    A->>DB: Stage AI-distilled takeaway (soc_learnings: status=pending)
    B->>DB: Review & approve takeaway -> active for all workstations
```

Key peer-coordination primitives in `soclens/storage.py`:
- **Distributed Polling Leases (`sync_leases`):** Peer-elected 15-minute fast poll (`scope="alert_15m_poll"`) with dynamic gap-recovery lookback, zero-change no-op skips, and adaptive backoff so 20 analysts don't hammer Splunk or SentinelOne with 20× identical polling requests.
- **Cross-Instance Live Presence & Streaming (`chat_live_states`):** Live typing indicators, active tool-execution traces, and token-by-token AI response streaming synchronized across workstations over SSE (`/api/chat/presence`, `chat_live_state`).
- **Shared Triage & Shareable Hunts:** Queue Triage Chats (`queue_item_chats`, `event_ai_panels`) are automatically shared per security event; Free-Form Threat Hunts (`freeform_threads`, `freeform_messages`) are private by default and shareable with the team in one click.
- **Institutional Memory (`soc_learnings`, `soc_learning_revisions`):** Approved false-positive baselines, Splunk index mappings, and distilled investigation takeaways are immediately available to every workstation's AI context.

---

## 3. Dual-Scope Credential Execution Policy

SOCLens strictly separates **background read-only visibility** from **analyst-attributed actions**:

| Execution Scope | Used For | Credential Source | Fallback Behavior |
|---|---|---|---|
| **`scope="global"`** | Cluster alert sync, queue refreshes, background preloading, read-only lookups | Admin-configured Global API credentials (or shared PAM references) | Never blocked by an individual analyst's expired personal token |
| **`scope="personal"`** | Mutating actions: closing Splunk ES notables, posting platform notes, assigning alerts to self, SentinelOne case actions | Analyst's own personal encrypted token (`user_credentials` / per-user profile) | **Zero fallback to global** — every write action is cleanly attributed to the individual analyst |

> [!IMPORTANT]
> The AI Agent (`SocAgentOrchestrator`) is **permanently locked to read-only tools** across both scopes. It can never invoke mutating remediation, host isolation, notable closure, or token-minting APIs.

---

## 4. Zero-EXE, Lightweight Local Runtime

SOCLens is built to run cleanly on Windows, Linux, and macOS with a minimal dependency footprint — no Electron apps, Node.js runtimes, Qt/PySide DLLs, or background OS services required:

- **Pure Python 3.12+ In-Process Server:** Starlette + Uvicorn bound strictly to `127.0.0.1` with a freshly generated **256-bit session bearer token** passed via URL fragment (`/#token=...`) and exchanged for an `HttpOnly` session cookie.
- **Zero External CDNs:** The entire 6-view Web UI (`soclens/web/static/`) is self-contained vanilla HTML, CSS, and JavaScript — zero npm builds, zero external fonts, zero CDN requests.
- **Native App-Mode Browser Shell:** `soclens web` automatically launches Microsoft Edge (`msedge.exe --app=...`) or Chrome (`--app=...`) for a frameless desktop experience with zero Electron/Chromium binary bloat.
- **No Resident OS Daemons:** Background alert preloading and 15-minute polling run in managed in-process daemon threads and shut down cleanly when SOCLens closes.

---

## 5. Unified Storage Architecture (`soclens/storage.py`)

SOCLens uses **SQLAlchemy 2.x** with multi-dialect support (`sqlite` WAL + FTS5 default, `postgres` via pure-Python `pg8000`, `mysql` via pure-Python `PyMySQL`, or custom DSNs) and 90-day configurable retention across **23 normalized tables**:

| Domain | Tables | Purpose |
|---|---|---|
| **Alert & IOC History** | `alert_snapshots`, `alerts_history`, `ioc_sightings`, `unique_events` | 24h unified queue cache, historical alert search, IOC sighting index, and deduplicated event tracking |
| **Dual-Chat & Live Sync** | `event_ai_panels`, `queue_item_chats`, `freeform_threads`, `freeform_messages`, `chat_live_states`, `sync_leases` | Collaborative per-event triage chats, ad-hoc threat hunts, cross-workstation live streaming/presence, and distributed polling leases |
| **SOC Knowledge Base** | `soc_learnings`, `soc_learning_revisions` | AI-distilled takeaways, FP baselines, environment facts, full revision history, and rollback snapshots |
| **Governance & Audit** | `audit_logs`, `ai_policies`, `admin_auth`, `admin_controlled_settings` | Immutable OCSF-mapped forensic audit trail, 32-tool allowlist policy, admin gate auth, and team-synced settings |
| **Identity & Workspace** | `user_profiles`, `user_credentials`, `s1_site_mappings`, `rf_user_mappings`, `ui_branding`, `workspace_layouts`, `schema_migrations` | Analyst identity, per-user encrypted personal tokens, SentinelOne site→tenant rules, Recorded Future user mappings, custom branding, and schema versioning |

**Security Invariant:** All alert payloads, AI panels, audit entries, and SOC learnings pass through `redact_sensitive_data()` before persistence. Local `settings.json` files and PAM vault references are never written to shared database tables.

---

## 6. Codebase Module Map

SOCLens uses focused domain subpackages paired with thin, backwards-compatible root facades:

```text
soclens/
├── cli.py                     # Facade → cli_commands/ (14-subcommand CLI entrypoint)
├── config.py                  # Facade → core_config/config/ (models, HTTP transport, resolvers, DB/logging)
├── settings.py                # Facade → core_config/settings/ (SETTING_SPECS, profiles, validators, resolution)
├── settings_crypto.py         # Facade → core_config/crypto/ (OS keystores + AES-256-GCM envelope)
├── storage.py                 # Facade → storage_repos/ (SQLAlchemy 2.x multi-dialect StorageManager, 23 tables)
├── storage_migrations.py      # Facade → storage_repos/migrations.py (schema migrations & Postgres LISTEN/NOTIFY)
├── alert_cache.py             # Facade → events/ (cache timeframes, item state reconciliation, AlertCacheStore)
├── event_tracker.py           # Facade → events/ (normalizers, EventAIStore, BackgroundTriageQueue)
├── knowledge_ai.py            # Facade → knowledge/ (tenant hygiene, synthesis, Splunk/S1/ticket scanners)
├── research.py                # Facade → intel_engines/research/ (target resolution, pivots, orchestrator, renderers)
├── sigma.py                   # Facade → intel_engines/sigma/ (config, field mappings, pySigma pipeline, export, REPL)
│
├── core_config/               # Modular configuration, settings catalog, and AES-256-GCM crypto
│   ├── config/                # models, http_transport, service_resolvers, ai_resolvers, secrets_db_logging
│   ├── settings/              # specs_catalog, store_profiles, validators_parsers, resolution
│   └── crypto/                # os_keystores (DPAPI/Keychain/SecretService/keyfile), envelope
├── storage_repos/             # Modular SQLAlchemy repositories, tables, and versioned migrations
├── events/                    # Unified event normalizers, AI panel store, triage queue, and alert cache
├── knowledge/                 # Tenant hygiene, AI lesson synthesis, and parallel Splunk/S1/ticket scanners
├── intel_engines/             # Threat-intel engines: research/ (RF + OSINT) and sigma/ (pySigma → Splunk)
├── connectors/                # BaseSecurityConnector registry & Splunk/Splunk ES/S1/RF connector packages
├── ai_providers/              # BaseAIProvider registry (Ollama, OpenAI-compatible, Anthropic, Gemini, Copilot)
├── agent/                     # Autonomous read-only ReAct orchestrator, 32-tool registry, audit, learning
├── cli_commands/              # Decomposed CLI parser & subcommand handlers
├── mock_lab/                  # DB-derived pseudonymized mock HTTP API servers & scenario lab
├── logos/                     # Brand logo extractor, pure-Python image validator, hash delta sync
├── secret_stores/             # 5 pluggable PAM providers (Vault, 1Password, Bitwarden, Delinea, Akeyless)
│
├── api_access.py              # SHA-256 credential-keyed 401/403 entitlement denial cache
├── ocsf.py                    # OCSF alert & forensic audit normalization
├── identity.py                # Cross-workstation analyst identity normalization
├── timezone.py                # Consistent display timezone engine (default America/New_York)
├── osint.py                   # 16 built-in passive OSINT modules (18 live feeds, zero extra deps)
├── watchlist.py               # Recorded Future 21 ListType watchlist manager
├── bundler.py                 # Air-gapped ZIP deployment packager
│
└── web/                       # Standalone Starlette/Uvicorn Web UI
    ├── app.py                 # ASGI app factory, static serving, 256-bit token auth middleware
    ├── launcher.py            # Frameless Edge/Chrome --app launcher
    ├── security.py            # Session cookies, CSRF, admin gate, loopback enforcement
    ├── runtime/               # Facade: state.py (WebRuntimeState, background preloaders, 15m lease poller)
    ├── sse.py                 # Server-Sent Events hub for live AI streaming & queue updates
    ├── ai_routes/             # Facade: api_ai.py (Dual-Chat streaming, Queue Triage, Free-Form Hunt, Knowledge)
    ├── workbenches/           # Facade: api_workbenches.py (Unified Queue, Closeout, Research, Splunk, S1, RF)
    ├── admin_routes/          # Facade: api_admin.py (Admin Workbench, AI Policy, Watchlists, Brand Sync, Branding)
    ├── settings_routes/       # Facade: api_settings.py (Settings, Encryption, PAM hydration, Profiles, DB test)
    ├── api_mock.py            # Admin Mock RF & S1 Lab control endpoints
    └── static/                # Zero-CDN offline HTML/CSS/JS (6 views + 32 WCAG AA themes)
```
