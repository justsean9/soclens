# Agentic AI & SOC Knowledge Base

SOCLens integrates an **analyst-governed, strictly read-only agentic AI engine** (`SocAgentOrchestrator`) across both **Queue Triage Chats** and **AI Threat Hunt**. Unlike cloud SOAR bots that demand broad write permissions or inbound network access, SOCLens enforces **fail-closed read-only guardrails locally on the workstation**.

---

## 1. Strictly Read-Only Safety Model

Every AI investigation runs inside five layered guardrails:

1. **Fail-Closed 32-Tool Allowlist (`soclens/agent_tools.py`):** Only the 32 explicitly registered `ReadOnlyToolSpec` functions can ever be called by an LLM. Every mutating, remediation, host-isolation, notable-closing, exclusion-editing, or token-minting API method is excluded from the registry.
2. **Deterministic SPL Lexer (`splunk_search`):** Before any AI-generated Splunk SPL query is dispatched, a deterministic lexer validates the pipeline and **blocks mutating or side-effect commands** (such as `| delete`, `| outputlookup`, `| collect`, `| sendemail`, `| script`, `| run`, `| outputcsv`, etc.), recording a `policy_block` entry in the forensic audit log.
3. **Granular DB-Backed AI Policy (`soclens/agent_policy.py`):** Admins can toggle individual tools, per-source gates (`Splunk Core`, `Splunk ES`, `SentinelOne`, `Recorded Future`, `Watchlists & OSINT`, `Local DB & Knowledge`), `max_tool_steps`, `max_identical_tool_calls`, and `max_same_tool_failures`.
4. **Global AI Kill Switch (`KILL AI` / `F12`):** Immediately halts active AI runs and blocks new AI invocations across the Web UI and CLI (optionally persisted across restarts and synced via shared DB).
5. **Immutable Forensic Audit Trail (`soclens/agent_audit.py`):** Every prompt, tool call, argument, policy block, and outcome is redacted via `redact_sensitive_data()` and logged to `audit_logs` with OCSF event mapping.

---

## 2. Complete 32 Read-Only AI Tool Catalog

On **Turn 1**, `SocAgentOrchestrator` performs a **zero-API DB-first pre-check** against local alert history, IOC sightings, and approved SOC knowledge before reaching out to remote security APIs.

| Domain | Count | Tools |
|---|---|---|
| **Splunk Core & Splunk ES** | 10 | `splunk_search`, `splunk_list_indexes`, `splunk_list_saved_searches`, `splunk_es_list_notables`, `splunk_es_get_finding`, `splunk_es_list_investigations`, `splunk_es_list_risk_events`, `splunk_es_lookup_asset`, `splunk_es_lookup_identity`, `splunk_es_query_threat_intel` |
| **SentinelOne EDR** | 7 | `s1_list_threats`, `s1_get_threat_timeline`, `s1_list_cloud_alerts`, `s1_list_agents`, `s1_get_agent`, `s1_list_activities`, `s1_dv_query` |
| **Recorded Future** | 10 | `rf_search_alerts`, `rf_get_alert`, `rf_search_playbook_alerts`, `rf_get_playbook_alert`, `rf_lookup_ioc_or_cve`, `rf_search_analyst_notes`, `rf_soar_enrich`, `rf_links_search`, `rf_get_watchlists`, `rf_get_watchlist_entities` |
| **Passive OSINT & Unified Research** | 2 | `osint_enrich_target`, `unified_research_target` |
| **Local DB-First Memory & Knowledge** | 3 | `local_search_alerts_history`, `local_lookup_ioc_sightings`, `local_search_soc_knowledge` |

---

## 3. Supported LLM & Copilot Providers (7 Transports)

SOCLens lets you run **100% air-gapped local models**, **OpenAI-compatible / Gemini gateways**, or **Microsoft Enterprise Copilot** — and switch providers per chat thread or CLI call:

| Provider Key | Target | Notes |
|---|---|---|
| `ollama` | Local / LAN Ollama | Zero cloud egress; ideal for air-gapped or privacy-strict SOC environments |
| `openai` | OpenAI or OpenAI-compatible APIs | Works with OpenAI, Azure OpenAI, vLLM, LiteLLM, LM Studio, llama.cpp server |
| `gemini` | Google Gemini API | Native Gemini REST transport |
| `m365_copilot` | Microsoft 365 Copilot Chat | Token-first Graph Beta (`/copilot/conversations`, `/chatOverStream` SSE) — **no Entra ID App Registration required** |
| `copilot_studio` | Copilot Studio Direct-to-Engine | Native `POST` + SSE transport for Power Platform connection strings |
| `copilot_directline` | Copilot Studio Direct Line v3 | Web/Mobile channel token endpoint or Direct Line secret with watermark polling |
| `security_copilot` | Microsoft Security Copilot | Graph Beta `workspaces/{id}/sessions` → `prompts` → `evaluations` |

For full Microsoft Copilot token acquisition (`az_cli`, Graph Explorer, PAM hydration) and multi-agent JSON presets, see **[docs/MICROSOFT_COPILOT_GUIDE.md](MICROSOFT_COPILOT_GUIDE.md)**.

---

## 4. Dual-Chat Feature Parity

SOCLens maintains **strict feature parity** between its two interactive AI chat surfaces:

1. **AI Threat Hunt (`Alt+1` — Free-Form Chat):** Ad-hoc threat hunting threads (`freeform_threads` / `freeform_messages`), private by default with one-click team sharing.
2. **Queue Triage Chats (`Alt+2` — Unified Queue Closeout):** Multiple named, team-shared AI triage tabs attached directly to any Splunk ES, SentinelOne, or Recorded Future event (`queue_item_chats` / `event_ai_panels`).

Both surfaces share:
- Token-by-token **SSE streaming**, collapsible **Thinking Steps**, **Tool Usage** cards with Raw I/O inspection, and **Matched Findings** toggles (synced via `localStorage`, `BroadcastChannel`, and `/api/ui-prefs`).
- **Cross-instance PostgreSQL live presence** (`chat_live_states`) showing when another analyst is typing or streaming an AI run on the same thread/alert.
- **Direct `/learn <lesson>` capture** and AI-first knowledge drafting.

---

## 5. AI-First SOC Knowledge Base & Self-Learning

SOCLens turns investigations into structured, reviewable institutional memory (`soclens/agent_learning.py`, `soclens/knowledge_ai.py`, `soclens/agent_guards.py`):

- **AI-Distilled Takeaways:** After an investigation, `synthesize_takeaway_lesson()` distills findings into concise, human-readable lessons (false-positive baselines, triage runbooks, environment facts) rather than noisy raw tool stubs.
- **Governance Modes:** Choose `manual` (stage pending review in the **Knowledge** view `Alt+6`), `auto` (auto-approve), or `off`. Every lesson is scanned by `agent_guards.py` against prompt-injection patterns and tracks full revision history with one-click rollback.
- **Opt-In Passive Environment Discovery:** Background Splunk (`index -> sourcetype` mapping) and SentinelOne inventory scans are **explicitly opt-in** via dedicated toggles (`auto_splunk_learning_enabled`, `auto_s1_learning_enabled`) in AI Policy and Knowledge settings.
- **Configurable Tenant Auto-Detection:** Uses generic built-in defaults (`tenant`, `customer`, `client`, `fi`, `org`, `bunit`) via `env_tenant_fields` and automatically flags unmapped high-cardinality grouping fields as reviewable candidates without ever hardcoding organization-specific field names.
