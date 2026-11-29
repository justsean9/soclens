---
name: knowledge-integration-parity
description: Required integration checklist whenever adding or modifying a SOC platform connector, background scanner, chat learning hook, or tenant/false-positive extractor in SOCLens.
---

# SOC Knowledge & Integration Parity Skill

Follow this skill whenever adding a new security platform integration (EDR, SIEM, SOAR, IAM, Email, Cloud, Ticketing) or modifying SOCLens self-learning, tenant detection, or false-positive baselining.

## Architecture Principles

1. **Always-On Passive & Conversational Learning**:
   - Analysts should not have to toggle anything to learn from normal work.
   - Read-only tool outputs (`PassiveEnvironmentDiscoverer`), post-investigation takeaways (`record_post_investigation_takeaway`), zero-tool chat Q&A turns (`record_chat_turn_learning` / `synthesize_chat_turn_lesson`), and ticket history mining remain active across **both** Free-Form Chat and Queue Triage Chats (staged as `pending` in `learning_mode="manual"`, auto-promoted in `learning_mode="auto"`).
2. **Explicit Toggle for Background Integration Scanning**:
   - Autonomous background searches/API reviews against external systems MUST be gated by an explicit per-integration boolean toggle on `AIPolicyConfig` (e.g. `auto_splunk_learning_enabled`, `auto_s1_learning_enabled`, `auto_<platform>_learning_enabled`) alongside explicit manual Scan Now actions.
3. **Pure Factual AI-First Knowledge (No Speculation)**:
   - Lessons must be pure, concise, human-readable factual observations tied to concrete scope and discovered tenants (`draft_lesson_with_ai`, `synthesize_takeaway_lesson`, `synthesize_chat_turn_lesson`, `strip_speculative_recommendations`).
   - NEVER inject unsolicited `"Verification Check:"`, `"If unapproved..."`, `"Cross-reference..."` recommendations, raw tool execution dumps (`Corroborated via:...`), or internal tool names in tags.
   - Non-alert observations discovered during scans (not matching existing local alert history) MUST be staged as `status="pending"` (`force_pending=True`, tagged `non_alert_observation` + `needs_review`) for analyst review.
4. **Per-Tenant Knowledge Binding & Isolation**:
   - Every `soc_learnings` entry carries `tenant_id`, `tenant_field`, and `tenant_scope` (`"tenant"`, `"global"`, or `"unmapped"`), backed by the persistent `discovered_tenants` registry (`storage.upsert_discovered_tenant`).
   - Resolve bindings via `resolve_tenant_binding(...)` and backfill via `SOCLearningManager.reconcile_tenant_knowledge()`.
   - AI retrieval (`match_relevant_entries(..., tenant_id=...)` and `build_frozen_snapshot(..., tenant_id=...)`) MUST enforce strict cross-tenant isolation: tenant-scoped queries return only that tenant's entries plus `global` / `base_seed` entries, never another tenant's baselines.

## Mandatory Checklist for Every Platform Integration

1. **Read-Only Discovery Client (`soclens/<platform>.py`)**
   - Implement read-only enumeration methods (sites/orgs, endpoints/assets, installed applications/software inventory, exclusions/allowlists, service accounts/identities, recent benign/closed detections).
   - Gracefully return empty results (`[]`) on optional/permission-restricted endpoints (HTTP `403`/`404`/`405`/`501`).
   - Keep `READONLY_TOOL_NAMES` (strict 32-tool governance invariant) accurate and read-only.

2. **Configurable Tenant & Unmapped Data Detection (`soclens/knowledge_ai.py`)**
   - Accept `tenant_fields` (`policy.env_tenant_fields`, e.g., `tenant`, `customer`, `client`, `fi`, `org`, `bunit`, plus any user-configured custom field) across every scanner probe and extractor.
   - Pass ingested records through `extract_tenant_info(row, configured_fields=tenant_fields)` to bind discovered roles, schedules, indexes, and tools to their specific tenant/client.
   - Run `detect_unmapped_fields(keys, configured_fields=tenant_fields)` on observed schemas to surface unmapped tenant/grouping candidates in `report["unmapped_data"]` and passive discoveries.

3. **SOC Alert-Fatigue & False-Positive Baselines**
   - Actively map precision-scoped operational context (always paired with concrete tenant/index/host/account/time-window):
     - Concrete scope mapping first (e.g., Splunk `index -> sourcetypes`, never `index=*` wildcards; S1 `site/group -> endpoints & installed apps`).
     - Vulnerability scanners (Nessus/Tenable/Qualys/Rapid7) + recurring day/hour windows (`date_wday`/`date_hour`).
     - RMM & patch automation tools (SCCM, Intune, ConnectWise, Datto, Ninja, BigFix, Ansible).
     - Backup & replication infrastructure (Rubrik, Veeam, Commvault, Cohesity).
     - Privileged admin accounts vs service accounts vs jump hosts / approved egress proxies.
     - Exclusions, allowlists, approved software inventory, and repeatedly closed/benign alert rules.

4. **Policy, Backend State & API Wiring**
   - `soclens/agent_policy.py`: add `auto_<platform>_learning_enabled: bool = False` in `AIPolicyConfig` (`to_dict`, `from_dict`, `__post_init__`).
   - `soclens/knowledge_ai.py` & `soclens/agent_learning.py`: support `include_<platform>` and `tenant_fields` in `SplunkEnvironmentScanner.scan(...)`, `SOCLearningManager.run_environment_scan(...)`, and `PassiveEnvironmentDiscoverer.extract(...)`.
   - `soclens/agent_orchestrator.py`: pass `policy.env_tenant_fields` into system prompts (`_build_system_prompt`, `_build_chat_system_prompt`), `record_passive_discovery`, and `_record_takeaway_safe` / `record_chat_turn_learning`.
   - `soclens/web/state.py`, `soclens/web/api_ai.py`, `soclens/web/api_admin.py`: expose the toggle + `env_tenant_fields` in allowlists, `get_status_payload()`, `_maybe_trigger_round_robin_refresh`, `trigger_background_env_discovery`, and `ai_policy_updated` SSE events (setting `env_scan_started` accurately).

5. **UI & Dual-Chat Surfaces**
   - `soclens/web/static/views/knowledge_window.js`: add the integration's background-learning checkbox in the Controls Bar and surface its summary/unmapped data in `5. Env Map (Splunk, S1 & Tenants)`.
   - `soclens/web/static/views/admin_workbench.js` & `soclens/web/static/views/settings_policy.js`: include the toggle and `env_tenant_fields` in policy save/sync payloads.
   - Ensure both Free-Form Chat and Queue Triage Chats pass analyst context cleanly per `.agents/skills/dual-chat-parity/SKILL.md`.

6. **Guardrails & Tests**
   - All learned candidates and chat distillations MUST pass `PromptAndSecretGuard.scan_candidate()` and `redact_text()` before persistence.
   - Add unit & web API tests covering:
     - Read-only API enumeration + graceful error handling
     - Configured `env_tenant_fields` (generic defaults + user-configured custom keys) + unmapped field detection
     - Integration-specific toggle gating (off by default, does not fire unless enabled or manually scanned)
     - Zero-tool conversational learning + Dual-Chat parity
