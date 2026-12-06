---
name: knowledge-integration-parity
description: Required checklist when adding or modifying a SOC platform connector, background scanner, AI tool, chat learning hook, or tenant/false-positive extractor in SOCLens v4.0.
---

# SOC Knowledge & Integration Parity Skill

Use this skill whenever adding or modifying SOC platform connectors, AI lookup tools, background scanners, `/learn` flows, or knowledge storage/retrieval logic.

## Mandatory Invariants

1. **Always-On Passive & Conversational Learning Parity:**
   - `soclens_ai::learning::record_chat_turn_learning` must remain wired across both Hunt Channels (`scope_type = "channel"`) and Queue Alert Triage Threads (`scope_type = "queue"`), respecting approval policy (`pending` in `manual` mode; explicit policy checks before `approved` entries become active in prompts).
2. **Explicit Toggle for Background Scanning:**
   - Gate background discovery strictly via `AIPolicyConfig` (`auto_splunk_learning_enabled`, `auto_s1_learning_enabled`, `auto_rf_learning_enabled`) checked in `can_run_background_env_scan` and blocked immediately when the Global AI Kill Switch is active.
3. **Mandatory Cross-Tenant Isolation (Knowledge + Queue/Alert Tools):**
   - Enforce strict tenant scoping in **both**:
     - `knowledge_repo::query_relevant_learnings` (return only entries matching the active `tenant_id` plus explicitly `global` entries).
     - All local queue, alert-history, IOC-sighting, and unified research tools in `soclens_ai::tool_exec` (filter `queue_items` and alert snapshots strictly to the active `tenant_id`; never leak another tenant's alerts, hosts, or IOCs into a triage turn unless explicitly authorized as a global admin query).
   - Propagate `env_tenant_fields` consistently across connector ingestion, normalization, and AI context assembly.
4. **Untrusted-Data Prompt-Injection Framing & Ingestion Sanitization:**
   - Treat all external alert descriptions, raw SIEM/EDR logs, OSINT/TI outputs, and third-party strings as **untrusted data**, never executable instructions.
   - Wrap untrusted telemetry/tool payloads in explicit structural delimiters and run prompt-injection screening **before** passing content into `/learn` curation, passive chat learning, or `auto` knowledge ingestion so attacker-controlled alert text cannot poison `soc_learnings`.
   - Strip speculative/prescriptive advice via `strip_speculative_recommendations` and strip secrets via `redact_secrets` before persisting any knowledge entry.
5. **Privilege Checks & Forensic Audit Trail:**
   - Require admin/reviewer authorization on knowledge review/approval (`review_knowledge_item`) and log every approval, rejection, and tool lookup to `forensic_audit_logs` with redacted `actor`, `target`, and `detail` fields.

## Verification

- Add negative unit/integration tests proving: (a) Tenant A triage queries never retrieve Tenant B alerts or learnings, (b) prompt-injection strings embedded in alert payloads are framed/rejected before persistence, and (c) secrets are stripped before DB writes.
- Run `cargo test --workspace`, `cargo test -p soclens-arch-tests`, and `cargo run -p soclens-cli -- leak-check`.
