"""Tests for SOCLens v3.2 Configurable Personas, SOUL.md import/export, and Dual-Chat parity."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from soclens.agent.audit import AuditLogStore
from soclens.agent.orchestrator import SocAgentOrchestrator
from soclens.agent.personas import BUILTIN_PERSONA_SEEDS, PersonaManager, SOCPersona
from soclens.agent.policy import AIPolicyConfig, AIPolicyStore
from soclens.agent.tools import build_default_readonly_registry
from soclens.storage_repos import DatabaseConfig, StorageManager
from soclens.web import create_app
from soclens.web.security import CSRF_HEADER_NAME
from tests.test_web_server import _call_asgi


class _FakePersonaLLMClient:
    def __init__(self) -> None:
        self.provider = "openai"
        self.model = "gpt-4.1"
        self.is_copilot_provider = False
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        system_prompt: str | None = None,
        tools: list[dict[str, Any]] | None = None,
        temperature: float | None = None,
        stream_callback: Any = None,
        thinking_callback: Any = None,
        status_callback: Any = None,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "messages": messages,
                "system_prompt": system_prompt or "",
                "tools": tools or [],
                "temperature": temperature,
            }
        )
        # On turn 1, try calling a tool outside untrusted_payload_auditor's scope
        if len(self.calls) == 1:
            return {
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_1",
                        "name": "splunk_search",
                        "arguments": {"spl": "index=sim_edr | head 1"},
                    }
                ],
                "model": "gpt-4.1",
                "provider": "openai",
                "done": True,
            }
        return {
            "content": "Persona audit completed safely.",
            "tool_calls": [],
            "model": "gpt-4.1",
            "provider": "openai",
            "done": True,
        }


def test_persona_seeding_persistence_markdown_roundtrip_and_no_chinese_llms(tmp_path: Path) -> None:
    stor = StorageManager(DatabaseConfig(backend="sqlite", sqlite_path=tmp_path / "p.db"))
    try:
        pm = PersonaManager(stor)
        personas = pm.list_personas()
        ids = {p.id for p in personas}
        assert ids == {
            "balanced_investigator",
            "tier1_rapid_triage",
            "deep_threat_hunter",
            "cti_adversary_profiler",
            "spl_detection_engineer",
            "untrusted_payload_auditor",
        }
        assert pm.get_default_persona().id == "balanced_investigator"

        # Ensure zero Chinese-origin LLM references in built-in seeds
        for seed in BUILTIN_PERSONA_SEEDS:
            blob = f"{seed.model_dump()}".lower()
            for banned in ("qwen", "deepseek", "glm-", "yi-", "baichuan", "ernie", "moonshot", "kimi"):
                assert banned not in blob

        # Analyst edit persists across re-seeding
        edited = pm.upsert_persona(
            {
                **pm.get_persona("tier1_rapid_triage").model_dump(),  # type: ignore[union-attr]
                "description": "Custom analyst-tuned Tier-1 description",
            }
        )
        assert edited.description == "Custom analyst-tuned Tier-1 description"
        pm._seeded_profiles.clear()
        pm.ensure_seeded()
        assert pm.get_persona("tier1_rapid_triage").description == "Custom analyst-tuned Tier-1 description"  # type: ignore[union-attr]

        # Reset restores built-in seed
        restored = pm.reset_builtin("tier1_rapid_triage")
        assert "8-step triage" in restored.description

        # SOUL.md / .hrdr/agents/*.md round-trip
        md = pm.export_markdown("cti_adversary_profiler")
        assert "---" in md
        assert "cti_adversary_profiler" in md
        parsed = SOCPersona.from_frontmatter_markdown(
            md.replace("id: cti_adversary_profiler", "id: cti_custom_clone").replace(
                "CTI & Adversary Profiler", "CTI Custom Clone"
            )
        )
        saved_clone = pm.upsert_persona(parsed)
        assert saved_clone.id == "cti_custom_clone"
        assert "rf_lookup_ioc_or_cve" in saved_clone.allowed_tools
    finally:
        stor.dispose()


def test_orchestrator_persona_policy_intersection_and_least_volatile_ordering(tmp_path: Path) -> None:
    stor = StorageManager(DatabaseConfig(backend="sqlite", sqlite_path=tmp_path / "orch_p.db"))
    try:
        pm = PersonaManager(stor)
        policy_store = AIPolicyStore(path=tmp_path / "ai_policy.json", storage=stor)
        # Disable osint_enrich_target in AI policy even though untrusted_payload_auditor lists it
        policy_store.save(
            AIPolicyConfig(
                disabled_tools=["osint_enrich_target"],
                max_tool_steps=20,
            )
        )
        audit_store = AuditLogStore(path=tmp_path / "audit.jsonl", storage=stor)
        reg = build_default_readonly_registry(storage=stor)
        fake_client = _FakePersonaLLMClient()
        orch = SocAgentOrchestrator(
            registry=reg,
            policy_store=policy_store,
            audit_store=audit_store,
            llm_client_factory=lambda: fake_client,  # type: ignore[arg-type,return-value]
            storage=stor,
            persona_manager=pm,
        )

        res = orch.investigate(
            event_key="splunk_es::default::notable-1",
            event_context="Suspicious encoded PowerShell on WKSTN-042",
            mode="full_investigation",
            persona_id="untrusted_payload_auditor",
        )
        assert res.status == "completed"
        assert len(fake_client.calls) == 2
        turn1 = fake_client.calls[0]
        # Policy disabled osint_enrich_target, and persona excludes splunk_search
        tool_names = {t["function"]["name"] for t in turn1["tools"]}
        assert "osint_enrich_target" not in tool_names
        assert "splunk_search" not in tool_names
        assert "local_search_alerts_history" in tool_names
        assert turn1["temperature"] == 0.1

        # Hallucinated out-of-scope splunk_search was blocked by persona_tool_scope
        assert any(b.get("rule") == "persona_tool_scope" for b in res.blocked_actions)

        # Least-volatile-first: static rules appear BEFORE persona block in system prompt
        sys_p = turn1["system_prompt"]
        idx_rules = sys_p.index("Rules:")
        idx_persona = sys_p.index("Persona Identity:")
        assert idx_rules < idx_persona
    finally:
        stor.dispose()


def test_personas_web_api_auth_and_dual_chat_persona_id_sync(tmp_path: Path) -> None:
    app = create_app(workspace_dir=tmp_path, bootstrap_token="persona-tok-123456", bound_port=8765)
    try:
        ex = asyncio.run(
            _call_asgi(app, "POST", "/api/auth/exchange", json_body={"token": "persona-tok-123456"})
        )
        assert ex.status == 200
        csrf = ex.json()["csrf_token"]
        cookie_hdr = ex.set_cookies[0].split(";", 1)[0]
        hdrs = {"Cookie": cookie_hdr, CSRF_HEADER_NAME: csrf}

        # Analyst can list personas
        listed = asyncio.run(_call_asgi(app, "GET", "/api/ai/personas", headers=hdrs))
        assert listed.status == 200
        assert len(listed.json()["personas"]) == 6

        # Analyst without Admin/Tier-2 unlock gets 403 on persona creation
        denied = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/ai/personas",
                headers=hdrs,
                json_body={"id": "custom_one", "display_name": "Custom One"},
            )
        )
        assert denied.status == 403

        # Free-Form thread + Queue chat both persist persona_id & chat_live_states syncs it
        t_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/ai/threads",
                headers=hdrs,
                json_body={"title": "Hunt 1", "persona_id": "deep_threat_hunter"},
            )
        )
        assert t_res.status == 200
        assert t_res.json()["thread"]["persona_id"] == "deep_threat_hunter"

        q_res = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/queue/chats",
                headers=hdrs,
                json_body={
                    "event_key": "es_notables::default::ev-1",
                    "chat_id": "q-1",
                    "title": "Hunter Tab",
                    "persona_id": "cti_adversary_profiler",
                },
            )
        )
        assert q_res.status == 200
        assert q_res.json()["chat"]["persona_id"] == "cti_adversary_profiler"

        pres = asyncio.run(
            _call_asgi(
                app,
                "POST",
                "/api/chat/presence",
                headers=hdrs,
                json_body={
                    "scope_type": "queue",
                    "scope_id": "es_notables::default::ev-1",
                    "sub_id": "q-1",
                    "typing": True,
                    "persona_id": "cti_adversary_profiler",
                },
            )
        )
        assert pres.status == 200
        assert pres.json()["states"][0]["payload"]["persona_id"] == "cti_adversary_profiler"
    finally:
        app.state.runtime.cleanup()
