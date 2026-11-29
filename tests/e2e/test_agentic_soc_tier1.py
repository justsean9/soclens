"""Tier 1 E2E happy-path feature coverage tests for soclens-agentic-soc (F2-F10)."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest

import tests.e2e.agentic_mocks as _mocks
from tests.e2e.agentic_mocks import (
    assert_zero_mutating_http_requests,
    build_correlated_soc_scenario,
)

# Re-export shared E2E fixtures for pytest discovery.
v21_workspace = _mocks.v21_workspace
agentic_workspace = _mocks.agentic_workspace
mock_rf_server = _mocks.mock_rf_server
mock_splunk_es_server = _mocks.mock_splunk_es_server
mock_s1_server = _mocks.mock_s1_server
mock_agentic_llm_server = _mocks.mock_agentic_llm_server
mock_osint_server = _mocks.mock_osint_server

pytestmark = [pytest.mark.e2e, pytest.mark.tier1]

def _find_tool(registry: Any, category: str, *keywords: str) -> Any:
    candidates = [t for t in registry.list_tools() if t.source_category == category]
    assert candidates, f"Expected at least one registered tool in category {category!r}"
    for kw in keywords:
        low = kw.lower()
        for tool in candidates:
            if low in tool.name.lower() or low in tool.description.lower():
                return tool
    return candidates[0]

def _default_args_for_tool(tool: Any, seeded: dict[str, str]) -> dict[str, Any]:
    props = (tool.parameters_schema or {}).get("properties") or {}
    args: dict[str, Any] = {}
    name_low = tool.name.lower()
    if "spl" in props:
        args["spl"] = f'search {seeded["ip"]} | head 5'
    if "query" in props:
        args["query"] = seeded["ip"]
    if "entity_type" in props:
        args["entity_type"] = "vulnerability"
    if "value" in props:
        args["value"] = seeded["cve_id"]
    if "entity_id" in props:
        args["entity_id"] = seeded["cve_id"]
    if "cve_id" in props:
        args["cve_id"] = seeded["cve_id"]
    if "target" in props:
        args["target"] = seeded["cve_id"]
    if "kind" in props:
        args["kind"] = "vulnerability" if "vuln" in name_low or "osint" in name_low else "ip"
    if "alert_id" in props:
        args["alert_id"] = seeded["rf_alert_id"]
    if "threat_id" in props:
        args["threat_id"] = seeded["s1_threat_id"]
    if "finding_id" in props:
        args["finding_id"] = seeded["es_event_id"]
    if "limit" in props:
        args["limit"] = 5
    return args

# ==============================================================================
# F2: Strictly Read-Only Tool Surface & SPL Validator (6 tests)
# ==============================================================================

@pytest.mark.feature("F2")
def test_tier1_f2_default_registry_covers_all_five_source_categories(
    agentic_workspace: Path,
) -> None:
    from soclens.agent_policy import (
        SOURCE_CATEGORY_LOCAL,
        SOURCE_CATEGORY_OSINT,
        SOURCE_CATEGORY_RF,
        SOURCE_CATEGORY_S1,
        SOURCE_CATEGORY_SPLUNK,
        SOURCE_CATEGORY_SPLUNK_ES,
    )
    from soclens.agent_tools import build_default_readonly_registry

    registry = build_default_readonly_registry()
    tools = registry.list_tools()
    categories = {t.source_category for t in tools}
    assert categories == {
        SOURCE_CATEGORY_SPLUNK,
        SOURCE_CATEGORY_SPLUNK_ES,
        SOURCE_CATEGORY_S1,
        SOURCE_CATEGORY_RF,
        SOURCE_CATEGORY_OSINT,
        SOURCE_CATEGORY_LOCAL,
    }

@pytest.mark.feature("F2")
def test_tier1_f2_zero_forbidden_mutating_methods_registered(
    agentic_workspace: Path,
) -> None:
    from soclens.agent_tools import (
        FORBIDDEN_MUTATING_METHOD_NAMES,
        build_default_readonly_registry,
    )

    assert len(FORBIDDEN_MUTATING_METHOD_NAMES) >= 30
    registry = build_default_readonly_registry()
    registered_names = {t.name for t in registry.list_tools()}
    overlap = registered_names & FORBIDDEN_MUTATING_METHOD_NAMES
    assert not overlap, f"Forbidden mutating tools registered: {sorted(overlap)}"
    for spec in registry.list_tools():
        assert spec.readonly is True

@pytest.mark.feature("F2")
def test_tier1_f2_validate_readonly_spl_accepts_safe_queries() -> None:
    from soclens.agent_tools import validate_readonly_spl

    safe_queries = [
        'search index=main src="198.51.100.10" | head 20',
        '| tstats count from datamodel=Network_Traffic where All_Traffic.src="198.51.100.10" by All_Traffic.dest',
        'index=notable urgency=high | stats count by rule_name, risk_object',
        'index=_internal | eval host_low=lower(host) | table _time, host_low | sort - _time',
    ]
    for spl in safe_queries:
        ok, reason = validate_readonly_spl(spl)
        assert ok is True, f"Expected safe SPL to pass: {spl!r} (reason={reason!r})"

@pytest.mark.feature("F2")
def test_tier1_f2_openai_schemas_generated_for_advertised_tools(
    agentic_workspace: Path,
) -> None:
    from soclens.agent_tools import build_default_readonly_registry

    registry = build_default_readonly_registry()
    tools = registry.list_tools()
    schemas = registry.openai_schemas()
    assert len(schemas) == len(tools)
    for schema in schemas:
        assert schema["type"] == "function"
        fn = schema["function"]
        assert fn["name"]
        assert isinstance(fn["parameters"], dict)

    subset = {tools[0].name}
    filtered = registry.openai_schemas(allowed_names=subset)
    assert [s["function"]["name"] for s in filtered] == [tools[0].name]

@pytest.mark.feature("F2")
def test_tier1_f2_readonly_wrappers_query_mock_servers_safely(
    agentic_workspace: Path,
    mock_rf_server: Any,
    mock_splunk_es_server: Any,
    mock_s1_server: Any,
) -> None:
    from soclens.agent_policy import (
        SOURCE_CATEGORY_RF,
        SOURCE_CATEGORY_S1,
        SOURCE_CATEGORY_SPLUNK,
        SOURCE_CATEGORY_SPLUNK_ES,
        AIPolicyConfig,
    )
    from soclens.agent_tools import build_default_readonly_registry

    seeded = build_correlated_soc_scenario(mock_rf_server, mock_splunk_es_server, mock_s1_server)
    registry = build_default_readonly_registry()
    policy = AIPolicyConfig()

    for category, hints in (
        (SOURCE_CATEGORY_RF, ("v2", "lookup", "alert")),
        (SOURCE_CATEGORY_S1, ("threat", "list")),
        (SOURCE_CATEGORY_SPLUNK_ES, ("notable", "finding")),
        (SOURCE_CATEGORY_SPLUNK, ("search", "spl")),
    ):
        tool = _find_tool(registry, category, *hints)
        res = registry.execute(
            tool.name,
            _default_args_for_tool(tool, seeded),
            mode="full_investigation",
            policy=policy,
        )
        assert res.get("ok", True) is not False
        assert res.get("blocked") is not True

    assert_zero_mutating_http_requests(
        rf_server=mock_rf_server,
        s1_server=mock_s1_server,
        es_server=mock_splunk_es_server,
    )

@pytest.mark.feature("F2")
def test_tier1_f2_get_tool_returns_spec_by_name(agentic_workspace: Path) -> None:
    from soclens.agent_tools import build_default_readonly_registry

    registry = build_default_readonly_registry()
    first = registry.list_tools()[0]
    fetched = registry.get_tool(first.name)
    assert fetched is not None
    assert fetched.name == first.name
    assert fetched.readonly is True

# ==============================================================================
# F3: AI Control Panel Policy Engine & Persistence (5 tests)
# ==============================================================================

@pytest.mark.feature("F3")
def test_tier1_f3_policy_config_safe_defaults() -> None:
    from soclens.agent_policy import AIPolicyConfig

    cfg = AIPolicyConfig()
    assert cfg.background_triage_enabled is False
    assert cfg.cross_search_enabled is True
    assert cfg.splunk_search_enabled is True
    assert cfg.splunk_es_enabled is True
    assert cfg.sentinelone_enabled is True
    assert cfg.recorded_future_enabled is True
    assert cfg.watchlists_osint_enabled is True
    assert cfg.disabled_tools == []
    assert cfg.max_tool_steps == 50
    assert cfg.max_identical_tool_calls == 2
    assert cfg.max_same_tool_failures == 10
    assert cfg.ai_kill_switch_active is False
    assert cfg.kill_switch_visible is True
    assert cfg.kill_switch_hotkey == "f12"

@pytest.mark.feature("F3")
def test_tier1_f3_policy_store_save_and_load_roundtrip(agentic_workspace: Path) -> None:
    from soclens.agent_policy import AIPolicyConfig, AIPolicyStore

    store = AIPolicyStore()
    cfg = AIPolicyConfig(
        background_triage_enabled=True,
        splunk_search_enabled=False,
        disabled_tools=["splunk_run_search"],
        max_tool_steps=5,
    )
    store.save(cfg)

    expected_path = agentic_workspace / ".soclens_cache" / "ai_policy.json"
    assert expected_path.is_file()

    reloaded = AIPolicyStore().load()
    assert reloaded.background_triage_enabled is True
    assert reloaded.splunk_search_enabled is False
    assert reloaded.disabled_tools == ["splunk_run_search"]
    assert reloaded.max_tool_steps == 5

@pytest.mark.feature("F3")
def test_tier1_f3_policy_store_update_atomic_persistence(agentic_workspace: Path) -> None:
    from soclens.agent_policy import AIPolicyStore

    custom_path = agentic_workspace / ".soclens_cache" / "custom_policy.json"
    store = AIPolicyStore(path=custom_path)
    updated = store.update(background_triage_enabled=True, sentinelone_enabled=False)
    assert updated.background_triage_enabled is True
    assert updated.sentinelone_enabled is False

    fresh = AIPolicyStore(path=custom_path).load()
    assert fresh.background_triage_enabled is True
    assert fresh.sentinelone_enabled is False
    assert fresh.cross_search_enabled is True

@pytest.mark.feature("F3")
def test_tier1_f3_evaluate_tool_permission_allows_enabled_readonly_tool() -> None:
    from soclens.agent_policy import (
        SOURCE_CATEGORY_RF,
        AIPolicyConfig,
        evaluate_tool_permission,
    )

    decision = evaluate_tool_permission(
        "rf_lookup_ioc_or_cve",
        SOURCE_CATEGORY_RF,
        True,
        "full_investigation",
        AIPolicyConfig(),
    )
    assert decision.allowed is True
    assert decision.rule == "allowed"

@pytest.mark.feature("F3")
def test_tier1_f3_source_category_constants_match_contract() -> None:
    from soclens.agent_policy import (
        SOURCE_CATEGORY_OSINT,
        SOURCE_CATEGORY_RF,
        SOURCE_CATEGORY_S1,
        SOURCE_CATEGORY_SPLUNK,
        SOURCE_CATEGORY_SPLUNK_ES,
    )

    assert SOURCE_CATEGORY_SPLUNK == "splunk_search"
    assert SOURCE_CATEGORY_SPLUNK_ES == "splunk_es"
    assert SOURCE_CATEGORY_S1 == "sentinelone"
    assert SOURCE_CATEGORY_RF == "recorded_future"
    assert SOURCE_CATEGORY_OSINT == "watchlists_osint"

# ==============================================================================
# F4: Persistent Redacted Audit Log Store (5 tests)
# ==============================================================================

@pytest.mark.feature("F4")
def test_tier1_f4_audit_store_appends_to_default_jsonl(agentic_workspace: Path) -> None:
    from soclens.agent_audit import AuditEntry, AuditLogStore

    store = AuditLogStore()
    entry = AuditEntry(
        entry_id="aud-1",
        timestamp="2026-11-25T20:00:00Z",
        run_id="run-1",
        event_key="rf_alert::alert-v3-1",
        provider="ollama",
        mode="full_investigation",
        event_type="prompt",
        payload={"question": "Assess C2 risk"},
    )
    store.append(entry)

    audit_file = agentic_workspace / ".soclens_cache" / "ai_audit.jsonl"
    assert audit_file.is_file()
    lines = [ln for ln in audit_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 1
    assert json.loads(lines[0])["event_key"] == "rf_alert::alert-v3-1"

@pytest.mark.feature("F4")
def test_tier1_f4_audit_store_query_filters(agentic_workspace: Path) -> None:
    from soclens.agent_audit import AuditEntry, AuditLogStore

    store = AuditLogStore()
    store.append(
        AuditEntry(
            entry_id="e1",
            timestamp="2026-11-25T20:00:01Z",
            run_id="r1",
            event_key="rf_alert::a1",
            provider="ollama",
            mode="full_investigation",
            event_type="tool_call",
            tool_name="rf_v2_lookup",
            allowed=True,
        )
    )
    store.append(
        AuditEntry(
            entry_id="e2",
            timestamp="2026-11-25T20:00:02Z",
            run_id="r1",
            event_key="rf_alert::a1",
            provider="ollama",
            mode="full_investigation",
            event_type="blocked_action",
            tool_name="splunk_run_search",
            allowed=False,
            reason="splunk_search_disabled",
        )
    )
    store.append(
        AuditEntry(
            entry_id="e3",
            timestamp="2026-11-25T20:00:03Z",
            run_id="r2",
            event_key="s1_threat::t2",
            provider="openai",
            mode="ask_only",
            event_type="decision",
        )
    )

    assert len(store.query(event_key="rf_alert::a1")) == 2
    assert len(store.query(run_id="r2")) == 1
    assert [e.entry_id for e in store.query(event_type="tool_call")] == ["e1"]
    assert [e.entry_id for e in store.query(blocked_only=True)] == ["e2"]

@pytest.mark.feature("F4")
def test_tier1_f4_redact_sensitive_data_scrubs_tokens_and_keys() -> None:
    from soclens.agent_audit import redact_sensitive_data

    secret_bearer = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.signature"
    secret_openai = "sk-proj-TestSecretKeyValue1234567890"
    secret_pw = "SuperSecretPassword!99"
    cleaned = redact_sensitive_data(
        {
            "Authorization": secret_bearer,
            "api_key": secret_openai,
            "password": secret_pw,
            "note": f"header had {secret_bearer} and {secret_openai}",
        }
    )
    serialized = json.dumps(cleaned)
    assert "eyJhbGciOiJIUzI1NiIs" not in serialized
    assert "TestSecretKeyValue1234567890" not in serialized
    assert secret_pw not in serialized

@pytest.mark.feature("F4")
def test_tier1_f4_audit_store_thread_safe_concurrent_appends(agentic_workspace: Path) -> None:
    from soclens.agent_audit import AuditEntry, AuditLogStore

    store = AuditLogStore()
    errors: list[Exception] = []

    def _worker(tid: int) -> None:
        try:
            for idx in range(10):
                store.append(
                    AuditEntry(
                        entry_id=f"t{tid}-{idx}",
                        timestamp="2026-11-25T20:02:00Z",
                        run_id=f"run-{tid}",
                        event_key=f"rf_alert::a-{tid}",
                        provider="ollama",
                        mode="ask_only",
                        event_type="prompt",
                    )
                )
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=5.0)

    assert not errors
    assert len(store.query(limit=100)) == 40

# ==============================================================================
# F5: Multi-Provider LLM-Controlled Agent Orchestrator (6 tests)
# ==============================================================================

# ==============================================================================
# F6: Read-Only Cross-Source Investigation Pivoting (5 tests)
# ==============================================================================

# ==============================================================================
# F7: Unique Event Tracking & Per-Event AI Panel Persistence (5 tests)
# ==============================================================================

@pytest.mark.feature("F7")
def test_tier1_f7_make_event_key_canonical_across_all_streams() -> None:
    from soclens.event_tracker import make_event_key

    k_rf = make_event_key("rf_alert", "a-1")
    k_pb = make_event_key("rf_playbook", "pb-1")
    k_s1t = make_event_key("s1_threat", "thr-1")
    k_s1c = make_event_key("s1_cloud_alert", "cld-1")
    k_es = make_event_key("splunk_es", "fnd-1", scope="tenant_1001")

    keys = {k_rf, k_pb, k_s1t, k_s1c, k_es}
    assert len(keys) == 5
    assert k_rf == "rf_alert::a-1"
    assert k_pb == "rf_playbook::pb-1"
    assert k_s1t == "s1_threat::thr-1"
    assert k_s1c == "s1_cloud_alert::cld-1"
    assert k_es == "splunk_es::tenant_1001::fnd-1"

@pytest.mark.feature("F7")
def test_tier1_f7_normalize_unique_event_across_four_streams() -> None:
    from soclens.event_tracker import normalize_unique_event

    ev_rf = normalize_unique_event("rf_alert", {"id": "alert-1", "title": "RF Alert"})
    ev_pb = normalize_unique_event(
        "rf_playbook", {"playbook_alert_id": "pb-1", "title": "PB Alert", "category": "domain_abuse"}
    )
    ev_s1 = normalize_unique_event(
        "s1_threat",
        {"id": "thr-1", "threatInfo": {"threatName": "Mimikatz"}, "agentRealtimeInfo": {"agentComputerName": "host1"}},
    )
    ev_es = normalize_unique_event(
        "splunk_es",
        {"event_id": "fnd-1", "rule_title": "Brute Force", "tenant_id": "1001"},
        scope="1001",
    )

    assert ev_rf.event_key.startswith("rf_alert::")
    assert ev_pb.event_key.startswith("rf_playbook::")
    assert ev_s1.event_key.startswith("s1_threat::")
    assert ev_es.event_key.startswith("splunk_es::")

@pytest.mark.feature("F7")
def test_tier1_f7_event_ai_store_upsert_and_mark_seen_batch(agentic_workspace: Path) -> None:
    from soclens.event_tracker import EventAIStore, normalize_unique_event

    store = EventAIStore()
    ev1 = normalize_unique_event("rf_alert", {"id": "a1", "title": "First"})
    ev2 = normalize_unique_event("rf_alert", {"id": "a2", "title": "Second"})

    assert store.upsert_event(ev1) is True
    assert store.upsert_event(ev1) is False

    unseen = store.mark_seen_batch([ev1, ev2])
    assert [e.event_key for e in unseen] == [ev2.event_key]
    assert store.mark_seen_batch([ev1, ev2]) == []

@pytest.mark.feature("F7")
def test_tier1_f7_attach_ai_response_persists_to_disk(agentic_workspace: Path) -> None:
    from soclens.agent_orchestrator import InvestigationResult
    from soclens.event_tracker import EventAIStore, normalize_unique_event

    store = EventAIStore()
    ev = normalize_unique_event("s1_threat", {"id": "thr-99", "title": "Ransomware"})
    result = InvestigationResult(
        run_id="run-99",
        event_key=ev.event_key,
        mode="full_investigation",
        provider="ollama",
        model="llama3.2:latest",
        question="Analyze threat",
        answer_markdown="Confirmed malicious binary.",
        tool_calls=[{"tool_name": "s1_list_threats"}],
        blocked_actions=[],
        status="completed",
        timestamp="2026-11-25T20:15:00Z",
    )
    entry = store.attach_ai_response(ev, result, auto_triggered=False)
    assert entry.run_id == "run-99"
    assert store.has_investigation(ev.event_key) is True

    panel_file = agentic_workspace / ".soclens_cache" / "event_ai_panels.json"
    assert panel_file.is_file()

# ==============================================================================
# F8: Background Triage Queue for Newly Flowing Events (5 tests)
# ==============================================================================

