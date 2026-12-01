# SOCLens Agent Rules

## Mandatory Dual-Chat Feature Parity (Free-Form + Queue Triage)

SOCLens operates **two** primary interactive AI chat experiences:

1. **Free-Form Chat** (`Unbound Hunt / Chat`):
   - Backend: `soclens/web/ai_routes/` (facade `soclens/web/api_ai.py`: `/api/ai/chat/stream`, `/api/ai/threads*`), `soclens/storage_repos/` (facade `soclens/storage.py`: `freeform_*` tables/methods)
   - Frontend: `soclens/web/static/views/free_chat.js`, `soclens/web/static/index.html`
2. **Queue Triage Chats** (`Close-Out Queue` unified multi-tab AI triage per alert/notable):
   - Backend: `soclens/web/ai_routes/` (facade `soclens/web/api_ai.py`: `/api/ai/investigate`, `/api/queue/chats*`), `soclens/event_tracker.py`, `soclens/storage_repos/` (facade `soclens/storage.py`: `queue_item_chats*`)
   - Frontend: `soclens/web/static/views/queue_closeout.js` (and `soclens/web/static/views/queue/`), `soclens/web/static/index.html`

## Modular Architecture & Plugin Registries

SOCLens is organized into focused domain subpackages with backwards-compatible top-level facades:

- **Security Tool Connectors (`soclens/integrations/`)**: Implement `BaseSecurityConnector` (or `soclens.connectors` entry points) to auto-register encrypted settings, read-only AI tools, Unified Queue ingestion, REST actions (`/api/integrations*`), and `soclens doctor` checks. See `docs/EXTENDING_CONNECTORS_AND_AI.md`.
- **AI / LLM Providers (`soclens/ai_providers/`)**: Implement `BaseAIProvider` (or `soclens.ai_providers` entry points) to register custom chat/streaming/tool-calling transports alongside built-in Ollama, OpenAI-compatible, Anthropic Claude (`anthropic`), Gemini, and Microsoft Copilot providers.
- **Decomposed Core Subpackages**:
  - `soclens/cli_commands/` (facade `soclens/cli.py`), `soclens/storage_repos/` (facade `soclens/storage.py`), `soclens/agent/` & `soclens/agent/audit/` (facade `soclens/agent_audit.py`), `soclens/mock_lab/` (facade `soclens/mock_api.py`).
  - `soclens/web/runtime/` (`state.py`), `soclens/web/workbenches/` (`api_workbenches.py`), `soclens/web/ai_routes/` (`api_ai.py`), `soclens/web/settings_routes/` (`api_settings.py`), `soclens/web/admin_routes/` (`api_admin.py`).

**Rule:** Whenever you implement, modify, or fix ANY feature related to AI chat, streaming responses, live reasoning/thinking display, tool traces, cross-instance Postgres live sync (`chat_live_states` / `/api/chat/presence` / `chat_live_state` SSE), analyst identity/attribution, timezone formatting, copy/export/redaction, or chat UX controls, **always apply equivalent parity updates to BOTH Free-Form Chat and Queue Triage Chats in the same task** (unless the user explicitly narrows a change to only one chat surface).

Read `.agents/skills/dual-chat-parity/SKILL.md` before editing either chat system so no live-streaming, thinking, presence, or multi-user edge case is left behind on one side.

## Mandatory Knowledge & Platform Integration Parity

Whenever you add a new security platform integration (SIEM, EDR, SOAR, IAM, Email, Ticketing, etc.) or modify SOC self-learning, tenant detection, or false-positive baselining:

1. Wire read-only inventory/asset/app/exclusion/schedule discovery into `SplunkEnvironmentScanner`, `PassiveEnvironmentDiscoverer`, and `SOCLearningManager`.
2. Propagate `policy.env_tenant_fields` (configurable tenant keys, e.g., `tenant`, `customer`, `client`, plus user-configured custom keys) + `detect_unmapped_fields` across scanner probes, passive tool extraction, and both Free-Form + Queue Triage chat learning (`record_chat_turn_learning`).
3. Gate automated background API/search polling behind a dedicated per-integration opt-in toggle (`auto_<platform>_learning_enabled`) across `AIPolicyConfig`, `/api/ai/policy`, `/api/admin/ai-policy`, `knowledge_window.js`, `admin_workbench.js`, and `settings_policy.js`.

Read `.agents/skills/knowledge-integration-parity/SKILL.md` before adding or extending any platform connector or learning feature.

## Dependencies & Libraries

- **New Dependencies Allowed:** You are explicitly allowed to add and use any new Python, JavaScript/frontend, or build/packaging dependencies needed (such as official SDKs, authentication libraries, protocol clients, parsers, or test/build tools) whenever an established library is cleaner, safer, or more complete than hand-rolled stdlib-only code. Do **not** enforce "zero new dependencies" or "stdlib-only" rules.
- **Manifest, Lockfile & Offline Bundle Sync:** When adding or updating Python dependencies:
  1. Declare runtime packages in `pyproject.toml` (`[project.dependencies]`) and dev/packaging tools in `[project.optional-dependencies]` (`dev` / `packaging`).
  2. Refresh `uv.lock` and the local environment (`uv lock` and `uv sync --dev`, or `uv sync --all-extras`).
  3. Refresh hash-pinned CI/packaging requirement files whenever dependencies change:
     - `uv export --frozen --no-emit-project --extra dev --no-annotate -o .github/requirements/ci-dev.txt`
     - `uv export --frozen --no-emit-project --extra packaging --no-annotate -o .github/requirements/packaging.txt`
  4. Keep offline bundle metadata in sync (`wheelhouse/*.whl` is gitignored and built dynamically from `uv.lock` in `.github/workflows/release.yml`, while `wheelhouse/WHEELHOUSE_MANIFEST.json`, `wheelhouse/requirements.txt`, `wheelhouse/requirements-hashes.txt`, and root `requirements.txt` are tracked): run `python3 scripts/build_wheelhouse.py && cp wheelhouse/requirements.txt requirements.txt && python3 scripts/build_wheelhouse.py --verify` whenever runtime dependencies change.
- **Web UI Assets:** `tests/test_web_launcher_and_static.py` forbids external runtime CDN/internet URLs (`http://`, `https://`, `ws://`, `wss://`) in `soclens/web/static/`, so any new frontend JS/CSS libraries should be vendored/bundled locally under `soclens/web/static/`.

## Verification Standards

- **Mandatory Secrets & Leak Checker Before Commit / Push to `main`**:
  - Ensure `.githooks` is active (`git config core.hooksPath .githooks`) and explicitly run the repository secrets & anti-leak scanner BEFORE committing (`python3 scripts/check_leaks.py --staged`) and BEFORE pushing (`python3 scripts/check_leaks.py` and `uv run pytest tests/test_leak_guardrails.py`).
  - Never hardcode credentials, tokens, private keys, internal/customer domains, or org-specific identifiers (such as employer Splunk tenant field names) as built-in defaults in code, UI defaults, or documentation.
  - CI/CD enforces `scripts/check_leaks.py` automatically in `.github/workflows/leak-guard.yml` (push/PR + commit diff range), `.github/workflows/ci.yml`, and `.github/workflows/release.yml`.
- After JS edits: run `for f in soclens/web/static/*.js soclens/web/static/views/*.js; do node --check "$f" || exit 1; done`
- After Python edits: run `uv run ruff check soclens tests` and `uv run pytest` covering affected suites (including `tests/test_identity.py` and `tests/test_web_server.py`); add `--offline` only when intentionally verifying air-gapped behavior after dependencies are synced.
- Preserve unrelated working-tree edits from parallel tasks; inspect `git status --short` and stage only explicit files belonging to your change.
