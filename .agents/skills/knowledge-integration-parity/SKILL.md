---
name: knowledge-integration-parity
description: Required checklist when adding or modifying a SOC platform connector, AI tool, manual `/learn` hook, Static Reference Context, or entity drift extractor in SOCLens v4.0.
---

# SOC Knowledge & Integration Parity Skill

Use this skill whenever adding or modifying SOC platform connectors, AI lookup tools, `/learn` flows, Static Reference Context (`soc_static_context`), entity drift reconciliation, or knowledge storage/retrieval logic.

## Mandatory Invariants

1. **Manual-Only Learning (Zero Auto-Learning):**
   - Never auto-write to `soc_learnings` or `soc_static_context` from normal chat turns, alert closeouts (unless the analyst explicitly opts in), or background connector scans.
   - Only explicit analyst actions (`/learn` + Save, Knowledge Base `+ Teach Lesson`, opt-in closeout, or admin drift resolution) may persist lessons or static reference entries.
2. **Static SOC Reference Context & Semi-Auto Entity Drift:**
   - AI Chat (`turn_runner.rs`) and AI Triage (`triage.rs` / `triage_rules.rs`) pull read-only from `soc_static_context` (Splunk ES Asset & Identity fields, authorized tools, network zones, runbooks) and `approved` manual lessons.
   - Semi-auto entity reconciliation (`reconcile_entities_and_detect_drift`) emits `EntityMappingSuggestion`s (`unmapped_entity`, `ip_host_drift`, `unexpected_process`, `alias_merge_candidate`) for analyst review—never auto-mutating static context.
3. **Mandatory Cross-Tenant Isolation (Knowledge, Static Context & Queue/Alert Tools):**
   - Enforce strict tenant scoping in **both**:
     - `knowledge_repo::query_relevant_learnings` and `static_context_repo::list_static_context` / `list_entity_suggestions` (return only entries matching the active `tenant_id` plus explicitly `global` entries where allowed).
     - All local queue, alert-history, IOC-sighting, static context lookup (`local_lookup_static_context`), and unified research tools in `soclens_ai::tool_exec` (filter strictly to the active `tenant_id`; never leak another tenant's alerts, hosts, or IOCs into a triage turn).
   - Propagate `env_tenant_fields` consistently across connector ingestion, normalization, and AI context assembly.
4. **Untrusted-Data Prompt-Injection Framing & Ingestion Sanitization:**
   - Treat all external alert descriptions, raw SIEM/EDR logs, OSINT/TI outputs, CSV/JSON imports, and third-party strings as **untrusted data**, never executable instructions.
   - Wrap untrusted telemetry/tool payloads in explicit structural delimiters and run prompt-injection + BiDi/invisible Unicode screening **before** persisting any `/learn` proposal, manual lesson, or `StaticContextEntry`.
   - Strip speculative/prescriptive advice via `strip_speculative_recommendations` and strip secrets via `redact_secrets` before persisting any entry.
5. **Privilege Checks & Forensic Audit Trail:**
   - Require admin/reviewer authorization (`require_admin`) on knowledge review (`review_knowledge_item`), static context mutations (`upsert_static_context`, `delete_static_context`, `import_static_context_bulk`), and drift resolution (`resolve_entity_suggestion`), and log every mutation to `forensic_audit_logs` with redacted `actor`, `target`, and `detail` fields.

## Verification

- Add negative unit/integration tests proving: (a) Tenant A triage queries never retrieve Tenant B alerts or learnings, (b) prompt-injection strings embedded in alert payloads are framed/rejected before persistence, and (c) secrets are stripped before DB writes.
- Run `cargo test --workspace`, `cargo test -p soclens-arch-tests`, and `cargo run --locked -p soclens-core --example leak_check`.
