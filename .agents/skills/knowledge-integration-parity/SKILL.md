---
name: knowledge-integration-parity
description: >-
  Use when adding or modifying a SOC platform connector, AI lookup tool, manual
  /learn flow, Static Reference Context (soc_static_context), entity drift
  reconciliation, or knowledge storage/retrieval in SOCLens.
---

# SOC Knowledge & Integration Parity

## Mandatory Invariants

1. **Manual-Only Learning (Zero Auto-Learning):**
   - Never auto-write to `soc_learnings` or `soc_static_context` from normal chat turns, alert closeouts (unless the analyst explicitly opts in), or background connector scans.
   - Only explicit analyst actions (`/learn` + Save, Knowledge Base `+ Teach Lesson`, opt-in closeout, or admin drift resolution) may persist lessons or static reference entries.
2. **Static SOC Reference Context & Semi-Auto Entity Drift:**
   - AI Chat (`turn_runner.rs`) and AI Triage (`triage.rs` / `triage_rules.rs`) pull read-only from `soc_static_context` (Splunk ES Asset & Identity, authorized tools, network zones, runbooks) and `approved` manual lessons.
   - Semi-auto entity reconciliation (`reconcile_entities_and_detect_drift`) emits `EntityMappingSuggestion`s (`unmapped_entity`, `ip_host_drift`, `unexpected_process`, `alias_merge_candidate`) for analyst review — never auto-mutating static context.
3. **Mandatory Cross-Tenant Isolation:**
   - Enforce strict `tenant_id` scoping in both `knowledge_repo::query_relevant_learnings` / `static_context_repo::list_static_context` / `list_entity_suggestions` AND all local queue, alert-history, IOC-sighting, static context lookup (`local_lookup_static_context`), and unified research tools in `soclens_ai::tool_exec`.
   - Propagate `env_tenant_fields` consistently across connector ingestion, normalization, and AI context assembly.
4. **Untrusted-Data Framing & Ingestion Sanitization:**
   - Treat all external alert descriptions, SIEM/EDR logs, OSINT/TI outputs, and CSV/JSON imports as **untrusted data**, never executable instructions.
   - Wrap untrusted payloads in explicit structural delimiters and run prompt-injection + BiDi/invisible Unicode screening, `strip_speculative_recommendations`, and `redact_secrets` before persisting any entry.
5. **Privilege Checks & Forensic Audit Trail:**
   - Require `require_admin` on `review_knowledge_item`, `upsert_static_context`, `delete_static_context`, `import_static_context_bulk`, and `resolve_entity_suggestion`, and append redacted entries to `forensic_audit_logs`.

## Verification
- Negative tests must prove: (a) Tenant A queries never retrieve Tenant B alerts or learnings, (b) prompt-injection strings in alert payloads are framed/rejected before persistence, and (c) secrets are stripped before DB writes.
- Run `cargo test --workspace`, `cargo test -p soclens-arch-tests`, and `cargo run --locked -p soclens-core --example leak_check`.
