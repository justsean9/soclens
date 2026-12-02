# SOCLens Agent Rules

## Mandatory Dual-Chat Feature Parity (Free-Form + Queue Triage)

SOCLens operates **two** primary interactive AI chat experiences:

1. **Free-Form Chat** (`Unbound Hunt / Chat`):
   - Backend: `soclens/web/ai_routes/` (facade `soclens/web/api_ai.py`: `/api/ai/chat/stream`, `/api/ai/threads*`), `soclens/storage_repos/` (facade `soclens/storage.py`: `freeform_*` tables/methods)
   - Frontend: `soclens/web/static/views/free_chat.js`, `soclens/web/static/index.html`
2. **Queue Triage Chats** (`Close-Out Queue` unified multi-tab AI triage per alert/notable):
   - Backend: `soclens/web/ai_routes/` (facade `soclens/web/api_ai.py`: `/api/ai/investigate`, `/api/queue/chats*`), `soclens/event_tracker.py`, `soclens/storage_repos/` (facade `soclens/storage.py`: `queue_item_chats*`)
   - Frontend: `soclens/web/static/views/queue_closeout.js` (and `soclens/web/static/views/queue/`), `soclens/web/static/index.html`

## Modular Architecture & Clean-Root Boundaries

SOCLens enforces a **4-entrypoint package root** (`soclens/__init__.py`, `soclens/__main__.py`, `soclens/cli.py`, `soclens/app_entry.py`) with all domain logic organized into canonical subpackages (verified by `tests/test_modular_architecture.py`):

- **Canonical Subpackages:**
  - `soclens/core_config/` (`config/`, `settings/`, `crypto/`), `soclens/platform/` (`api_access`, `http_async`, `identity`, `logging_bridge`, `perf`, `timezone`, `utils`), `soclens/ops/` (`bundler`, `doctor`).
  - `soclens/storage_repos/` (`manager`, `tables`, `migrations`, domain repos), `soclens/events/` (`normalizers`, `ai_panel_store`, `triage_queue`, `cache_store`, `filters`, `note_utils`, `ocsf`).
  - `soclens/connectors/` (`splunk/`, `splunk_es/`, `sentinelone/`, `recorded_future/`, `osint/`), `soclens/ai_providers/`, `soclens/copilot_runtime/`, `soclens/llm_runtime/`.
  - `soclens/agent/` (`orchestrator/`, `tools/`, `audit/`, `learning/`, `policy`, `guards`), `soclens/knowledge/`, `soclens/intel_engines/` (`research/`, `sigma/`), `soclens/logos/`, `soclens/secret_stores/`, `soclens/mock_lab/`, `soclens/cli_commands/`.
  - `soclens/web/` (`runtime/`, `workbenches/`, `ai_routes/`, `settings_routes/`, `admin_routes/`, `static/`).
- **DO / DON'T Architectural Boundaries:**
  - **DO** import directly from canonical subpackages (e.g., `from soclens.storage_repos import StorageManager`, `from soclens.connectors.splunk import SplunkClient`, `from soclens.core_config.config import get_splunk_config`).
  - **DO** keep modules target **<= 500 LOC** (strictly **<= 1,100 LOC**; `tests/test_modular_architecture.py` fails above 1,100 LOC).
  - **DO NOT** add new `.py` files or legacy compatibility shims to `soclens/` root; only the 4 entrypoints are permitted.
  - **DO NOT** import `soclens.web` from lower domain/storage/connector/platform layers (`connectors/`, `core_config/`, `platform/`, `events/`, `intel_engines/`, `storage_repos/`).
  - **Security Tool Connectors (`soclens/integrations/`):** Implement `BaseSecurityConnector` (or `soclens.connectors` entry points) to auto-register settings, read-only AI tools, Unified Queue ingestion, REST actions, and `soclens doctor` checks. See `docs/EXTENDING_CONNECTORS_AND_AI.md`.
  - **AI / LLM Providers (`soclens/ai_providers/`):** Implement `BaseAIProvider` (or `soclens.ai_providers` entry points) to register custom chat/streaming/tool-calling transports.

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
- After JS edits: run `uv run python scripts/dev.py js` (or `for f in soclens/web/static/*.js soclens/web/static/views/*.js; do node --check "$f" || exit 1; done`)
- After Python edits: run `uv run ruff check soclens tests scripts`, `uv run mypy soclens`, and `uv run pytest` covering affected suites (including `tests/test_modular_architecture.py`, `tests/test_identity.py`, and `tests/test_web_server.py`); add `--offline` only when intentionally verifying air-gapped behavior after dependencies are synced.
- Preserve unrelated working-tree edits from parallel tasks; inspect `git status --short` and stage only explicit files belonging to your change.
