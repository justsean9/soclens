"""Tier 3 pairwise cross-feature E2E tests for SOCLens v2.8 triage, queue, AI & dry-run workflows."""

from __future__ import annotations

import json
import threading
import time
from typing import Any

import pytest

from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import (
    READONLY_32_TOOLS,
    S1_FORBIDDEN_ACTIONS,
    S1_FORBIDDEN_VIEWS,
    parse_sse_events,
)

pytestmark = [pytest.mark.e2e, pytest.mark.tier3]


def _make_openai_tool_call(call_id: str, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {
            "name": name,
            "arguments": json.dumps(arguments),
        },
    }


def _collect_sse_events(resp_text: str) -> list[dict[str, Any]]:
    return parse_sse_events(resp_text)


# ---------------------------------------------------------------------------
# Pair 1: Free-Form chat (threads + matched_findings + chat/stream)
#         <-> Unified Queue (GET /api/queue)
#         <-> Splunk ES closing-schema + hybrid closeout + 3-4 line note + wire/fallback
# ---------------------------------------------------------------------------


@pytest.mark.feature("free_form_chat,unified_queue,splunk_es_closeout")
def test_pair1_freeform_matched_finding_to_queue_and_es_mc_v2_closeout(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Free-Form hunt thread surfaces matched ES finding -> Queue -> ES closing-schema + MC v2 closeout."""
    bundle = authed_v28_client
    client = bundle.client
    headers = bundle.headers
    splunk_mock = bundle.mocks["splunk"]
    llm_mock = bundle.mocks["llm"]

    # 1. Create persistent Free-Form thread
    thread_resp = client.post(
        "/api/ai/threads",
        json={
            "title": "PowerShell Hunt wkstn-01",
            "provider": "openai",
            "model": "qwen2.5-coder:7b",
        },
        headers=headers,
    )
    assert thread_resp.status_code == 200
    thread_body = thread_resp.json()
    assert thread_body["ok"] is True
    thread_id = thread_body["thread"]["id"]
    assert thread_id

    # 2. Queue OpenAI tool call -> splunk_es_list_notables, then final hunt answer
    llm_mock.queue_response(
        content="",
        reasoning_content="Checking Splunk ES findings for wkstn-01.example.test.",
        reasoning_chunks=["Checking Splunk ES findings for wkstn-01.example.test."],
        tool_calls=[
            _make_openai_tool_call(
                "call_es_1",
                "splunk_es_list_notables",
                {"limit": 10},
            )
        ],
    )
    llm_mock.queue_response(
        content="Matched Splunk ES finding es-fnd-001 on wkstn-01.example.test.",
        reasoning_content="Correlating ES finding metadata with host scope.",
        reasoning_chunks=["Correlating ES finding metadata with host scope."],
        chunks=["Matched Splunk ES finding ", "es-fnd-001 on wkstn-01.example.test."],
    )

    with client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={
            "thread_id": thread_id,
            "prompt": "Hunt PowerShell activity on wkstn-01.example.test over last 7 days",
            "enable_tools": True,
            "mode": "full_investigation",
        },
        headers=headers,
        timeout=15.0,
    ) as stream_resp:
        assert stream_resp.status_code == 200
        raw_sse = stream_resp.read().decode("utf-8")

    events = _collect_sse_events(raw_sse)
    event_types = [ev.get("event") for ev in events]
    assert "thinking" in event_types
    assert "tool" in event_types
    assert "done" in event_types

    done_ev = next(ev for ev in events if ev.get("event") == "done")["json"]
    assert done_ev["ok"] is True
    matched = done_ev.get("matched_findings") or []
    assert matched, "Expected matched_findings populated from splunk_es_list_notables tool output"
    assert any(
        "es-fnd-001" in str(m.get("native_id") or "") or "es-fnd-001" in str(m.get("event_key") or "")
        for m in matched
    )

    # Verify thread persisted user + assistant messages with matched_findings
    loaded_thread = client.get(f"/api/ai/threads/{thread_id}")
    assert loaded_thread.status_code == 200
    loaded_body = loaded_thread.json()
    assert loaded_body["ok"] is True
    msgs = loaded_body.get("messages") or loaded_body.get("thread", {}).get("messages") or []
    assert len(msgs) >= 2
    assert any(m.get("role") == "assistant" and m.get("matched_findings") for m in msgs)

    # 3. Verify finding is present in Unified Queue
    queue_resp = client.get("/api/queue?sources=splunk_es&refresh=1")
    assert queue_resp.status_code == 200
    queue_body = queue_resp.json()
    assert queue_body["ok"] is True
    es_items = [it for it in queue_body["items"] if it.get("source_kind") == "splunk_es"]
    assert es_items
    assert any("es-fnd-001" in str(it.get("native_id") or "") for it in es_items)

    # 4. Fetch dynamic ES closing schema
    schema_resp = client.get("/api/splunk-es/closing-schema?refresh=1")
    assert schema_resp.status_code == 200
    schema_body = schema_resp.json()
    assert schema_body["ok"] is True
    assert schema_body["statuses"]
    assert schema_body["dispositions"]

    # 5. Draft 3-4 line concise ticket note via Free-Form chat template
    note_lines_text = (
        "Trigger: Suspicious PowerShell encoded command on wkstn-01.example.test (TENANT_ALPHA).\n"
        "Evidence: Correlated Splunk ES finding es-fnd-001 with high risk score 85.\n"
        "Assessment: True Positive confirmed; analyst containment verified.\n"
        "Disposition: Closed in Mission Control v2 with audit note."
    )
    llm_mock.queue_response(
        content=note_lines_text,
        reasoning_content="Formatting strict 3-4 line plain-text closing note.",
        chunks=[note_lines_text],
    )
    with client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={
            "prompt": "Draft concise 3-4 line closing note for es-fnd-001",
            "template": "concise_ticket_note",
            "enable_tools": False,
            "mode": "ask_only",
        },
        headers=headers,
        timeout=15.0,
    ) as note_stream:
        assert note_stream.status_code == 200
        note_events = _collect_sse_events(note_stream.read().decode("utf-8"))

    note_done = next(ev for ev in note_events if ev.get("event") == "done")["json"]
    closing_note = str(note_done.get("short_note") or note_done.get("content") or "").strip()
    non_empty_lines = [ln for ln in closing_note.splitlines() if ln.strip()]
    assert 3 <= len(non_empty_lines) <= 4
    assert len(closing_note) <= 420

    # 6. Execute Splunk ES hybrid closeout + verify MC v2 wire calls
    close_resp = client.post(
        "/api/splunk-es/action",
        json={
            "record_ids": ["es-fnd-001@@notable@@1001"],
            "status": "5",
            "disposition": "disposition:1",
            "owner": "soc_analyst",
            "comment": closing_note,
            "create_investigation_note": True,
            "double_confirmed": True,
            "dry_run": False,
        },
        headers=headers,
    )
    assert close_resp.status_code == 200
    close_body = close_resp.json()
    assert close_body["ok"] is True

    bulk_reqs = splunk_mock.requests_for(
        "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        method="POST",
    )
    assert len(bulk_reqs) >= 1
    assert "es-fnd-001@@notable@@1001" in (bulk_reqs[-1]["json"].get("record_ids") or [])

    note_reqs = splunk_mock.requests_for(
        "/servicesNS/nobody/missioncontrol/public/v2/investigations/",
        method="POST",
    )
    assert any(
        r["path"].endswith("/notes") and closing_note in str((r.get("json") or {}).get("content") or "")
        for r in note_reqs
    )
    assert splunk_mock.state["findings"][0]["status"] in ("5", "Closed")


@pytest.mark.feature("splunk_es_closeout,unified_queue")
def test_pair1_es_closing_schema_fallback_and_es85_notable_update_closeout(
    authed_v28_client: V28ClientBundle,
) -> None:
    """When MC v2 and conf-incident_review return 404, closing-schema and ES closeout fall back to ES 8.5."""
    bundle = authed_v28_client
    client = bundle.client
    headers = bundle.headers
    splunk_mock = bundle.mocks["splunk"]

    splunk_mock.set_mc_v2_enabled(False)
    splunk_mock.set_incident_review_404_fallback(True)

    schema_resp = client.get("/api/splunk-es/closing-schema?refresh=1")
    assert schema_resp.status_code == 200
    schema_body = schema_resp.json()
    assert schema_body["ok"] is True
    assert schema_body["statuses"]
    assert schema_body["dispositions"]

    note_text = (
        "Trigger: PowerShell encoded command on wkstn-01.example.test.\n"
        "Evidence: Verified via Splunk ES 8.5 legacy notable fallback.\n"
        "Verdict: True Positive resolved and documented."
    )
    close_resp = client.post(
        "/api/splunk-es/action",
        json={
            "record_ids": ["es-fnd-001@@notable@@1001"],
            "status": "4",
            "disposition": "disposition:1",
            "owner": "soc_analyst",
            "comment": note_text,
            "create_investigation_note": True,
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert close_resp.status_code == 200
    assert close_resp.json()["ok"] is True

    notable_reqs = splunk_mock.requests_for("/services/notable_update", method="POST")
    assert len(notable_reqs) >= 1
    assert splunk_mock.state["findings"][0]["status"] == "4"
    assert splunk_mock.state["notes"].get("es-fnd-001@@notable@@1001")


# ---------------------------------------------------------------------------
# Pair 2: Unified Queue (GET /api/queue)
#         <-> S1 Case-Only close_case + permanent 403 lockdown
#         <-> MockS1HTTPServer.forbidden_requests() == [] + AI_AUDIT / API_ERROR logs
# ---------------------------------------------------------------------------


@pytest.mark.feature("unified_queue,sentinelone_case_only")
def test_pair2_queue_s1_case_only_closeout_threat_and_cloud_alert(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Queue surfaces S1 threats & cloud alerts; close_case closes both in Case-Only mode with zero forbidden S1 calls."""
    bundle = authed_v28_client
    client = bundle.client
    headers = bundle.headers
    s1_mock = bundle.mocks["s1"]

    queue_resp = client.get("/api/queue?sources=sentinelone&refresh=1")
    assert queue_resp.status_code == 200
    queue_items = queue_resp.json()["items"]
    native_ids = {str(it.get("native_id") or "") for it in queue_items}
    assert "s1-thr-001" in native_ids
    assert "s1-cld-001" in native_ids

    threat_close = client.post(
        "/api/sentinelone/action",
        json={
            "action": "close_case",
            "target_type": "threat",
            "ids": ["s1-thr-001"],
            "verdict": "true_positive",
            "status": "resolved",
            "note": (
                "Trigger: Trojan.Generic.Mock on wkstn-01.example.test.\n"
                "Evidence: Correlated process hash and C2 activity.\n"
                "Verdict: True Positive resolved under S1 Case-Only policy."
            ),
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert threat_close.status_code == 200
    assert threat_close.json()["ok"] is True

    assert len(s1_mock.requests_for("/web/api/v2.1/threats/analyst-verdict", method="POST")) == 1
    assert len(s1_mock.requests_for("/web/api/v2.1/threats/incident", method="POST")) >= 1
    assert len(s1_mock.requests_for("/web/api/v2.1/threats/notes", method="POST")) == 1
    assert s1_mock.state["threats"][0]["threatInfo"]["analystVerdict"] == "true_positive"
    assert s1_mock.state["threats"][0]["threatInfo"]["incidentStatus"] == "resolved"

    cloud_close = client.post(
        "/api/sentinelone/action",
        json={
            "action": "close_case",
            "target_type": "cloud_alert",
            "ids": ["s1-cld-001"],
            "verdict": "false_positive",
            "status": "resolved",
            "note": "Authorized Terraform IAM audit scan.",
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert cloud_close.status_code == 200
    assert cloud_close.json()["ok"] is True

    assert (
        len(
            s1_mock.requests_for(
                "/web/api/v2.1/cloud-detection/alerts/analyst-verdict",
                method="POST",
            )
        )
        == 1
    )
    assert (
        len(
            s1_mock.requests_for(
                "/web/api/v2.1/cloud-detection/alerts/incident",
                method="POST",
            )
        )
        >= 1
    )
    assert s1_mock.forbidden_requests() == []


@pytest.mark.feature("sentinelone_case_only,forensic_logs")
def test_pair2_s1_forbidden_mitigation_403_even_with_admin_and_forensic_capture(
    authed_admin_client: V28ClientBundle,
) -> None:
    """S1 forbidden actions & views return 403 blocked_by_policy=True even under --admin, zero wire calls, and forensic logs capture AI_AUDIT/API_ERROR."""
    bundle = authed_admin_client
    client = bundle.client
    headers = bundle.headers
    s1_mock = bundle.mocks["s1"]
    llm_mock = bundle.mocks["llm"]

    for forbidden_action in S1_FORBIDDEN_ACTIONS:
        resp = client.post(
            "/api/sentinelone/action",
            json={
                "action": forbidden_action,
                "ids": ["s1-thr-001"],
                "agent_ids": ["s1-agt-001"],
                "double_confirmed": True,
            },
            headers=headers,
        )
        assert resp.status_code == 403, f"Expected 403 for S1 action {forbidden_action!r}, got {resp.status_code}"
        body = resp.json()
        assert body["ok"] is False
        assert body.get("blocked_by_policy") is True

    for forbidden_view in S1_FORBIDDEN_VIEWS:
        view_resp = client.get(f"/api/sentinelone/{forbidden_view}")
        assert view_resp.status_code == 403, f"Expected 403 for S1 view {forbidden_view!r}"
        assert view_resp.json().get("blocked_by_policy") is True

    assert s1_mock.forbidden_requests() == []
    assert s1_mock.requests_for("/web/api/v2.1/agents/actions") == []
    assert s1_mock.requests_for("/web/api/v2.1/threats/mitigate") == []

    # Trigger an upstream S1 403 error on threats + an AI policy-blocked tool call to verify AI_AUDIT & API_ERROR capture
    s1_mock.queue_fault(
        "/web/api/v2.1/threats",
        403,
        {"errors": [{"code": 403001, "title": "Forbidden scope"}]},
        method="GET",
    )
    err_probe = client.get("/api/sentinelone/threats?live=1")
    assert err_probe.status_code in (200, 400, 403)

    client.patch(
        "/api/ai/policy",
        json={"disabled_tools": ["s1_list_threats"]},
        headers=headers,
    )
    llm_mock.queue_response(
        content="",
        tool_calls=[_make_openai_tool_call("call_s1_blk", "s1_list_threats", {"limit": 5})],
    )
    llm_mock.queue_response(content="Tool was blocked by policy.")
    with client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={"prompt": "Check S1 threats", "enable_tools": True, "mode": "full_investigation"},
        headers=headers,
        timeout=15.0,
    ) as chat_stream:
        assert chat_stream.status_code == 200
        chat_stream.read()

    forensic_resp = client.get("/api/logs/forensic?streams=AI_AUDIT,API_ERROR")
    assert forensic_resp.status_code == 200
    forensic_body = forensic_resp.json()
    assert forensic_body["ok"] is True
    streams_seen = {str(e.get("stream") or "") for e in forensic_body["entries"]}
    assert "AI_AUDIT" in streams_seen
    assert "API_ERROR" in streams_seen


# ---------------------------------------------------------------------------
# Pair 3: Unified Queue (GET /api/queue)
#         <-> RF Playbook / Classic / Case closeout (POST /api/rf/alerts/close)
#         <-> alert_cache immediate reflection + HTTP_WIRE forensic log capture
# ---------------------------------------------------------------------------


@pytest.mark.feature("unified_queue,rf_closeout")
def test_pair3_queue_rf_playbook_classic_case_closeout_and_cache_reflection(
    authed_v28_client: V28ClientBundle,
) -> None:
    """RF Playbook (no category= in PUT body), Classic, and Case closeout sync immediately to alert_cache & /api/queue."""
    bundle = authed_v28_client
    client = bundle.client
    headers = bundle.headers
    rf_mock = bundle.mocks["rf"]

    # Populate queue & cache from RF mocks
    q_before = client.get("/api/queue?sources=recorded_future&refresh=1")
    assert q_before.status_code == 200
    q_ids = {str(it.get("native_id") or "") for it in q_before.json()["items"]}
    assert "task:pb-dom-001" in q_ids
    assert "rf-alert-v3-1" in q_ids

    # 1. Playbook closeout -> PUT /playbook-alert/common/task:pb-dom-001 (MUST NOT include category= in body)
    pb_close = client.post(
        "/api/rf/alerts/close",
        json={
            "alert_kind": "playbook",
            "id": "task:pb-dom-001",
            "category": "domain_abuse",
            "status": "Dismissed",
            "priority": "Informational",
            "reopen": "Never",
            "note": "Parked domain with zero active MX/HTTP; dismissed.",
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert pb_close.status_code == 200
    assert pb_close.json()["ok"] is True
    pb_puts = rf_mock.requests_for("/playbook-alert/common/task%3Apb-dom-001", method="PUT")
    assert len(pb_puts) >= 1
    assert all("category" not in (r["json"] or {}) for r in pb_puts)
    assert pb_puts[-1]["json"]["status"] == "Dismissed"

    # 2. Classic alert closeout -> POST /alert/v2/update
    classic_close = client.post(
        "/api/rf/alerts/close",
        json={
            "alert_kind": "classic",
            "id": "rf-alert-v3-1",
            "status": "Dismissed",
            "note": "Verified benign scanner IP; dismissed.",
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert classic_close.status_code == 200
    assert classic_close.json()["ok"] is True
    v2_updates = rf_mock.requests_for("/alert/v2/update", method="POST")
    assert len(v2_updates) >= 1
    assert v2_updates[-1]["json"][0]["statusInPortal"] == "Dismissed"

    # 3. RF Case closeout -> PUT/POST /case/update
    case_close = client.post(
        "/api/rf/alerts/close",
        json={
            "alert_kind": "case",
            "id": "case-rf-1",
            "status": "Closed",
            "note": "RF case closed after triage.",
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert case_close.status_code == 200
    assert case_close.json()["ok"] is True
    assert rf_mock.state["cases"]["case-rf-1"]["status"] == "Closed"

    # 4. Immediate alert_cache reflection in /api/alerts & /api/queue without refresh=1
    pb_cache = client.get("/api/alerts?source=rf_playbook_24h")
    assert pb_cache.status_code == 200
    pb_items = pb_cache.json()["items"]
    assert any(
        str(it.get("playbook_alert_id") or it.get("id") or "") == "task:pb-dom-001"
        and str(it.get("status") or "") == "Dismissed"
        for it in pb_items
    )

    classic_cache = client.get("/api/alerts?source=rf_alerts_24h")
    assert classic_cache.status_code == 200
    classic_items = classic_cache.json()["items"]
    assert any(
        str(it.get("id") or "") == "rf-alert-v3-1"
        and str(it.get("statusInPortal") or it.get("status") or "") == "Dismissed"
        for it in classic_items
    )

    q_after = client.get("/api/queue?sources=recorded_future")
    assert q_after.status_code == 200
    q_after_items = q_after.json()["items"]
    pb_q = next(it for it in q_after_items if it.get("native_id") == "task:pb-dom-001")
    assert str(pb_q.get("status") or "").lower() == "dismissed"


@pytest.mark.feature("rf_closeout,forensic_logs")
def test_pair3_rf_closeout_captures_redacted_http_wire_in_forensic_logs(
    authed_admin_client: V28ClientBundle,
) -> None:
    """RF alert closeout writes redacted HTTP_WIRE entries visible in /api/logs/forensic without leaking tokens."""
    bundle = authed_admin_client
    client = bundle.client
    headers = bundle.headers

    resp = client.post(
        "/api/rf/alerts/close",
        json={
            "alert_kind": "classic",
            "id": "rf-alert-v3-1",
            "status": "Resolved",
            "note": "Resolved via wire audit test.",
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert resp.status_code == 200

    wire_resp = client.get("/api/logs/forensic?streams=HTTP_WIRE")
    assert wire_resp.status_code == 200
    raw_text = wire_resp.text
    assert "test-rf-token" not in raw_text

    body = wire_resp.json()
    assert body["ok"] is True
    wire_entries = [e for e in body["entries"] if e.get("stream") == "HTTP_WIRE"]
    assert wire_entries
    assert any(
        "/alert/v2/update"
        in str(
            (e.get("http_wire") or e.get("detail") or e).get("url_path")
            or (e.get("http_wire") or e.get("detail") or e).get("path")
            or e.get("module")
            or ""
        )
        and int((e.get("http_wire") or e.get("detail") or e).get("status_code") or 0) == 200
        for e in wire_entries
    )


# ---------------------------------------------------------------------------
# Pair 4: AI Kill Switch (POST /api/ai/kill-switch)
#         <-> /api/ai/chat/stream & /api/ai/investigate blocking & recovery
#         <-> SSE ai_policy_updated bus broadcast (GET /api/events/stream)
# ---------------------------------------------------------------------------


@pytest.mark.feature("ai_kill_switch,free_form_chat")
def test_pair4_kill_switch_blocks_chat_stream_and_investigate_then_recovers(
    authed_admin_client: V28ClientBundle,
) -> None:
    """Engaging Kill Switch halts /api/ai/chat/stream & /api/ai/investigate with zero LLM traffic, then recovers cleanly."""
    bundle = authed_admin_client
    client = bundle.client
    headers = bundle.headers
    llm_mock = bundle.mocks["llm"]

    engage = client.post("/api/ai/kill-switch", json={"active": True}, headers=headers)
    assert engage.status_code == 200
    assert engage.json()["ai_kill_switch_active"] is True
    assert client.get("/api/status").json()["ai_kill_switch_active"] is True

    before_llm_calls = len(llm_mock.requests_for("/v1/chat/completions"))

    inv_blocked = client.post(
        "/api/ai/investigate",
        json={
            "event_key": "splunk_es::default::es-fnd-001",
            "event_context": "Suspicious PowerShell on wkstn-01",
            "mode": "ask_only",
            "question": "Is this malicious?",
        },
        headers=headers,
    )
    assert inv_blocked.status_code in (200, 403, 423)
    inv_body = inv_blocked.json()
    if inv_blocked.status_code == 200:
        assert inv_body["result"]["status"] == "cancelled"
        assert "kill switch" in inv_body["result"]["answer_markdown"].lower()
    else:
        assert inv_body["ok"] is False

    with client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={"prompt": "Analyze 198.51.100.42", "enable_tools": True},
        headers=headers,
        timeout=10.0,
    ) as blocked_stream:
        blocked_raw = blocked_stream.read().decode("utf-8")

    assert len(llm_mock.requests_for("/v1/chat/completions")) == before_llm_calls
    if blocked_stream.status_code == 200:
        blocked_evs = _collect_sse_events(blocked_raw)
        assert any(
            "kill switch" in json.dumps(ev).lower() or ev.get("json", {}).get("status") == "cancelled"
            for ev in blocked_evs
        )
    else:
        assert blocked_stream.status_code in (403, 423)

    # Disengage Kill Switch and verify full recovery
    resume = client.post("/api/ai/kill-switch", json={"active": False}, headers=headers)
    assert resume.status_code == 200
    assert resume.json()["ai_kill_switch_active"] is False

    inv_ok = client.post(
        "/api/ai/investigate",
        json={
            "event_key": "splunk_es::default::es-fnd-001",
            "event_context": "Suspicious PowerShell on wkstn-01",
            "mode": "ask_only",
            "question": "Summarize alert",
        },
        headers=headers,
    )
    assert inv_ok.status_code == 200
    assert inv_ok.json()["ok"] is True
    assert inv_ok.json()["result"]["status"] == "completed"

    with client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={"prompt": "Summarize 198.51.100.42", "enable_tools": False, "mode": "ask_only"},
        headers=headers,
        timeout=10.0,
    ) as ok_stream:
        assert ok_stream.status_code == 200
        ok_evs = _collect_sse_events(ok_stream.read().decode("utf-8"))
    assert any(ev.get("event") == "done" and ev["json"].get("ok") is True for ev in ok_evs)
    assert len(llm_mock.requests_for("/v1/chat/completions")) > before_llm_calls


@pytest.mark.feature("ai_kill_switch,sse_bus")
def test_pair4_kill_switch_broadcasts_sse_ai_policy_updated_on_event_bus(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Toggling Kill Switch publishes ai_policy_updated onto the live /api/events/stream SSE bus."""
    bundle = authed_v28_client
    client = bundle.client
    headers = bundle.headers

    observed: list[dict[str, Any]] = []
    trigger_done = threading.Event()

    def _toggle_after_subscribe() -> None:
        time.sleep(0.15)
        try:
            client.post("/api/ai/kill-switch", json={"active": True}, headers=headers)
            client.post("/api/ai/kill-switch", json={"active": False}, headers=headers)
        finally:
            trigger_done.set()

    worker = threading.Thread(target=_toggle_after_subscribe, daemon=True)
    worker.start()

    buf: list[str] = []
    with client.stream("GET", "/api/events/stream", timeout=5.0) as sse_resp:
        assert sse_resp.status_code == 200
        for line in sse_resp.iter_lines():
            buf.append(line)
            if line == "":
                chunk = "\n".join(buf) + "\n"
                buf.clear()
                observed.extend(_collect_sse_events(chunk))
                if any(ev.get("event") == "ai_policy_updated" for ev in observed):
                    break

    worker.join(timeout=3.0)
    assert trigger_done.is_set()
    policy_evs = [ev for ev in observed if ev.get("event") == "ai_policy_updated"]
    assert policy_evs
    assert "ai_kill_switch_active" in policy_evs[0]["json"]


# ---------------------------------------------------------------------------
# Pair 5: 32-tool AIPolicyConfig (disabled_tools + learning_mode)
#         <-> /api/knowledge/learn (manual->pending vs auto->active)
#         <-> snapshot-preview & simulate-retrieval
# ---------------------------------------------------------------------------


@pytest.mark.feature("ai_policy,knowledge")
def test_pair5_ai_policy_32_tools_gate_and_learning_mode_manual_vs_auto(
    authed_admin_client: V28ClientBundle,
) -> None:
    """32-tool AIPolicyConfig blocks disabled tools in chat/stream while learning_mode controls pending vs active."""
    bundle = authed_admin_client
    client = bundle.client
    headers = bundle.headers
    rf_mock = bundle.mocks["rf"]
    llm_mock = bundle.mocks["llm"]

    pol_resp = client.get("/api/ai/policy")
    assert pol_resp.status_code == 200
    pol_body = pol_resp.json()
    assert set(pol_body["readonly_tools"]) == set(READONLY_32_TOOLS)
    assert len(pol_body["readonly_tools"]) == 35

    upd = client.patch(
        "/api/ai/policy",
        json={"disabled_tools": ["rf_soar_enrich"], "learning_mode": "manual"},
        headers=headers,
    )
    assert upd.status_code == 200
    assert upd.json()["policy"]["disabled_tools"] == ["rf_soar_enrich"]
    assert upd.json()["policy"]["learning_mode"] == "manual"

    # Attempt disabled tool call -> blocked by tool_disabled policy (not readonly_enforced), zero RF wire request, logged in AI_AUDIT
    llm_mock.queue_response(
        content="",
        tool_calls=[
            _make_openai_tool_call(
                "call_rf_blk",
                "rf_soar_enrich",
                {"iocs": {"ip": ["198.51.100.42"]}},
            )
        ],
    )
    llm_mock.queue_response(content="Proceeded without rf_soar_enrich.")
    with client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={"prompt": "Enrich 198.51.100.42", "enable_tools": True, "mode": "full_investigation"},
        headers=headers,
        timeout=15.0,
    ) as stream_resp:
        assert stream_resp.status_code == 200
        evs = _collect_sse_events(stream_resp.read().decode("utf-8"))

    assert rf_mock.requests_for("/soar/v3/enrichment") == []
    assert any(
        ev.get("event") == "tool"
        and ev["json"].get("kind") == "tool_blocked"
        and ev["json"].get("tool_name") == "rf_soar_enrich"
        and ev["json"].get("rule") == "tool_disabled"
        for ev in evs
    )

    audit_resp = client.get("/api/logs/forensic?streams=AI_AUDIT&blocked_only=1")
    assert audit_resp.status_code == 200
    blocked_entries = [
        (e, e.get("detail") or e)
        for e in audit_resp.json()["entries"]
        if ((e.get("detail") or e).get("tool_name") == "rf_soar_enrich" or e.get("module") == "rf_soar_enrich")
        and ((e.get("detail") or e).get("allowed") is False or e.get("blocked") is True)
    ]
    assert blocked_entries
    assert any(
        (
            ed.get("rule") == "tool_disabled"
            or (ed.get("payload") or {}).get("rule") == "tool_disabled"
            or "disabled" in str(ed.get("reason") or ed.get("message") or e.get("summary") or "").lower()
        )
        and "readonly_enforced" not in json.dumps(e)
        for e, ed in blocked_entries
    )

    # learning_mode == manual -> post-investigation AI takeaway is staged as pending
    llm_mock.queue_response(
        content="",
        tool_calls=[
            _make_openai_tool_call("call_spl_takeaway_1", "splunk_es_list_notables", {"limit": 5})
        ],
    )
    llm_mock.queue_response(
        content="TENANT_ALPHA jump host jump-01.corp.internal verified benign."
    )
    inv_manual = client.post(
        "/api/ai/investigate",
        json={
            "event_key": "splunk_es::default::es-manual-learn-1",
            "event_context": "Admin login from jump-01.corp.internal on TENANT_ALPHA",
            "mode": "full_investigation",
            "question": "Assess jump host activity",
        },
        headers=headers,
    )
    assert inv_manual.status_code == 200
    assert inv_manual.json()["result"]["status"] == "completed"

    pending_entries = client.get("/api/knowledge?status=pending&source=ai_takeaway").json()["entries"]
    assert any("jump-01.corp.internal" in str(e.get("content") or "") for e in pending_entries)
    assert all("Corroborated via:" not in str(e.get("content") or "") for e in pending_entries)

    # learning_mode == auto -> post-investigation AI takeaway is immediately active
    auto_upd = client.patch("/api/ai/policy", json={"learning_mode": "auto"}, headers=headers)
    assert auto_upd.status_code == 200
    llm_mock.queue_response(
        content="",
        tool_calls=[
            _make_openai_tool_call("call_spl_takeaway_2", "splunk_es_list_notables", {"limit": 5})
        ],
    )
    llm_mock.queue_response(
        content="TENANT_ALPHA scanner nessus-01.corp.internal verified authorized."
    )
    inv_auto = client.post(
        "/api/ai/investigate",
        json={
            "event_key": "splunk_es::default::es-auto-learn-1",
            "event_context": "Port scan from nessus-01.corp.internal on TENANT_ALPHA",
            "mode": "full_investigation",
            "question": "Assess vulnerability scanner traffic",
        },
        headers=headers,
    )
    assert inv_auto.status_code == 200
    assert inv_auto.json()["result"]["status"] == "completed"

    active_entries = client.get("/api/knowledge?status=active&source=ai_takeaway").json()["entries"]
    assert any("nessus-01.corp.internal" in str(e.get("content") or "") for e in active_entries)
    assert all(
        "splunk_es_list_notables" not in (e.get("tags") or [])
        for e in active_entries
    )


@pytest.mark.feature("ai_policy,knowledge")
def test_pair5_learning_mode_approval_flows_into_snapshot_preview_and_simulate_retrieval(
    authed_admin_client: V28ClientBundle,
) -> None:
    """Manual pending lessons remain excluded from retrieval/snapshot until approved & pinned."""
    bundle = authed_admin_client
    client = bundle.client
    headers = bundle.headers
    llm_mock = bundle.mocks["llm"]

    client.patch("/api/ai/policy", json={"learning_mode": "manual"}, headers=headers)

    llm_mock.queue_response(
        content="",
        tool_calls=[
            _make_openai_tool_call("call_es_stage", "splunk_es_list_notables", {"limit": 5})
        ],
    )
    llm_mock.queue_response(
        content="198.51.100.42 is the primary TENANT_ALPHA outbound proxy gateway."
    )
    inv_resp = client.post(
        "/api/ai/investigate",
        json={
            "event_key": "splunk_es::default::es-stage-proxy-1",
            "event_context": "Outbound connection to 198.51.100.42 from TENANT_ALPHA",
            "mode": "full_investigation",
            "question": "Verify outbound proxy gateway",
        },
        headers=headers,
    )
    assert inv_resp.status_code == 200
    assert inv_resp.json()["result"]["status"] == "completed"

    pending = client.get("/api/knowledge?status=pending&source=ai_takeaway").json()["entries"]
    entry = next(e for e in pending if "198.51.100.42" in str(e.get("content") or ""))
    entry_id = entry["id"]
    assert "es-stage-proxy-1" not in str(entry.get("title") or "")
    assert entry["status"] == "pending"

    # Pending entry must NOT appear in simulated retrieval or frozen snapshot
    sim_before = client.post(
        "/api/knowledge/simulate-retrieval",
        json={"query": "198.51.100.42 TENANT_ALPHA proxy"},
        headers=headers,
    )
    assert sim_before.status_code == 200
    assert entry_id not in json.dumps(sim_before.json())

    # Approve and Pin -> rebuild snapshot -> visible in snapshot-preview and simulate-retrieval
    assert client.post(f"/api/knowledge/{entry_id}/approve", json={}, headers=headers).status_code == 200
    assert client.post(f"/api/knowledge/{entry_id}/pin", json={"pinned": True}, headers=headers).status_code == 200

    snap_rebuild = client.post("/api/knowledge/snapshot-preview", json={}, headers=headers)
    assert snap_rebuild.status_code == 200
    snap_get = client.get("/api/knowledge/snapshot-preview")
    assert snap_get.status_code == 200
    snap_body = snap_get.json()
    assert snap_body["ok"] is True
    assert snap_body["max_chars"] == 2500
    assert snap_body["chars_used"] <= 2500
    assert entry_id in (snap_body.get("included_ids") or []) or "198.51.100.42" in str(
        snap_body.get("snapshot_text") or ""
    )

    sim_after = client.post(
        "/api/knowledge/simulate-retrieval",
        json={"query": "198.51.100.42 TENANT_ALPHA proxy", "max_chars": 2200, "limit": 8},
        headers=headers,
    )
    assert sim_after.status_code == 200
    sim_body = sim_after.json()
    assert sim_after.json()["ok"] is True
    assert entry_id in json.dumps(sim_body) or "198.51.100.42" in json.dumps(sim_body)


# ---------------------------------------------------------------------------
# Pair 6: Settings / --dry-run toggle (set_dry_run & authed_dry_run_client)
#         <-> S1 / Splunk ES / RF / Watchlist / ES-Detection dry_run previews
#         <-> ZERO upstream HTTP wire mutations
# ---------------------------------------------------------------------------


@pytest.mark.feature("dry_run,sentinelone_case_only,splunk_es_closeout,rf_closeout")
def test_pair6_admin_set_dry_run_toggle_prevents_all_closeout_wire_mutations(
    authed_admin_client: V28ClientBundle,
) -> None:
    """Enabling dry_run via /api/admin/dashboard forces preview-only responses across S1, Splunk ES & RF with zero wire mutations."""
    bundle = authed_admin_client
    client = bundle.client
    headers = bundle.headers

    toggle = client.post(
        "/api/admin/dashboard",
        json={"action": "set_dry_run", "dry_run": True},
        headers=headers,
    )
    assert toggle.status_code == 200
    assert toggle.json()["dry_run"] is True
    assert client.get("/api/status").json()["dry_run"] is True

    # S1 close_case (without explicit dry_run=True in body)
    s1_dry = client.post(
        "/api/sentinelone/action",
        json={
            "action": "close_case",
            "target_type": "threat",
            "ids": ["s1-thr-001"],
            "verdict": "false_positive",
            "status": "resolved",
            "note": "Dry-run note.",
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert s1_dry.status_code == 200
    assert s1_dry.json()["dry_run"] is True
    assert s1_dry.json().get("planned_calls")

    # Splunk ES action
    es_dry = client.post(
        "/api/splunk-es/action",
        json={
            "record_ids": ["es-fnd-001@@notable@@1001"],
            "status": "5",
            "disposition": "disposition:6",
            "owner": "soc_analyst",
            "comment": "Dry-run ES closeout.",
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert es_dry.status_code == 200
    es_body = es_dry.json()
    assert es_body["dry_run"] is True
    assert es_body.get("planned_endpoint") or es_body.get("planned_calls")

    # RF closeout
    rf_dry = client.post(
        "/api/rf/alerts/close",
        json={
            "alert_kind": "playbook",
            "id": "task:pb-dom-001",
            "status": "Dismissed",
            "note": "Dry-run RF closeout.",
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert rf_dry.status_code == 200
    assert rf_dry.json()["dry_run"] is True

    assert bundle.mocks["s1"].requests_for("/web/api/v2.1/threats/analyst-verdict") == []
    assert bundle.mocks["s1"].requests_for("/web/api/v2.1/threats/incident") == []
    assert bundle.mocks["s1"].requests_for("/web/api/v2.1/threats/notes") == []
    assert bundle.mocks["splunk"].requests_for("/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update") == []
    assert bundle.mocks["splunk"].requests_for("/services/notable_update") == []
    assert bundle.mocks["rf"].requests_for("/playbook-alert/common/", method="PUT") == []


@pytest.mark.feature("dry_run,rf_watchlists,es_detections")
def test_pair6_authed_dry_run_client_watchlists_and_es_detections_zero_wire_mutations(
    authed_dry_run_client: V28ClientBundle,
) -> None:
    """authed_dry_run_client returns dry_run previews for RF Watchlists and ES Detections with zero upstream mutations."""
    bundle = authed_dry_run_client
    client = bundle.client
    headers = bundle.headers
    rf_mock = bundle.mocks["rf"]
    splunk_mock = bundle.mocks["splunk"]

    for payload in (
        {"action": "create_list", "name": "DryRun List", "list_type": "entity", "double_confirmed": True},
        {
            "action": "add_entity",
            "list_id": "report:wl-entity-1",
            "entity": "203.0.113.99",
            "context": {"annotation": "Dry-run test"},
            "double_confirmed": True,
        },
        {
            "action": "replace_tags",
            "list_id": "report:wl-company-1",
            "entity_id": "comp:AcmeVendor",
            "tags": ["tier1", "cyber_vendor"],
            "double_confirmed": True,
        },
        {
            "action": "remove_entity",
            "list_id": "report:wl-entity-1",
            "entity": "ip:198.51.100.42",
            "double_confirmed": True,
        },
    ):
        resp = client.post("/api/admin/watchlists", json=payload, headers=headers)
        assert resp.status_code == 200, f"Watchlist dry-run failed for {payload['action']}: {resp.text}"
        assert resp.json()["dry_run"] is True

    assert rf_mock.requests_for("/list/create") == []
    assert rf_mock.requests_for("/list/report:wl-entity-1/entity/add") == []
    assert rf_mock.requests_for("/list/report:wl-entity-1/entity/remove") == []
    assert rf_mock.requests_for("/list/report:wl-company-1/entity/tags") == []

    for es_payload in (
        {
            "action": "set_mode",
            "name": "Access - Brute Force Attempts - Rule",
            "mode": "Testing",
            "app": "SplunkEnterpriseSecuritySuite",
            "owner": "nobody",
            "double_confirmed": True,
        },
        {
            "action": "clone_version",
            "name": "Access - Brute Force Attempts - Rule",
            "new_version_label": "v2-dry",
            "app": "SplunkEnterpriseSecuritySuite",
            "owner": "nobody",
            "double_confirmed": True,
        },
        {
            "action": "dispatch_backfill",
            "name": "Access - Brute Force Attempts - Rule",
            "earliest_time": "-24h",
            "latest_time": "now",
            "app": "SplunkEnterpriseSecuritySuite",
            "owner": "nobody",
            "double_confirmed": True,
        },
    ):
        resp = client.post("/api/admin/es-detections", json=es_payload, headers=headers)
        assert resp.status_code == 200, f"ES detection dry-run failed for {es_payload['action']}: {resp.text}"
        assert resp.json()["dry_run"] is True

    assert splunk_mock.requests_for("/servicesNS/", method="POST") == []
    assert splunk_mock.requests_for("/servicesNS/", method="PUT") == []
