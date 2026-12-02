"""Tier 1 E2E tests for Area 8: Free-Form Threads, SSE Thinking, Matched Findings & Notes."""

from __future__ import annotations

from typing import Any

import pytest

from soclens.llm_runtime import SOC_PROMPT_TEMPLATES
from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import parse_sse_events

pytestmark = [pytest.mark.e2e, pytest.mark.tier1]


@pytest.mark.feature("F3")
def test_freeform_threads_crud_lifecycle(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Verify full CRUD lifecycle for /api/ai/threads and /api/ai/threads/{thread_id}."""
    create_resp = authed_v28_client.client.post(
        "/api/ai/threads",
        json={
            "title": "IOC 198.51.100.42 Hunt",
            "provider": "openai",
            "model": "qwen2.5-coder:7b",
        },
        headers=authed_v28_client.headers,
    )
    assert create_resp.status_code in (200, 201)
    created_body = create_resp.json()
    assert created_body["ok"] is True
    tid = created_body["thread"]["id"]
    assert tid

    list_resp = authed_v28_client.client.get("/api/ai/threads")
    assert list_resp.status_code == 200
    assert any(t["id"] == tid for t in list_resp.json()["threads"])

    patch_resp = authed_v28_client.client.patch(
        f"/api/ai/threads/{tid}",
        json={"title": "Pinned C2 Hunt", "pinned": True},
        headers=authed_v28_client.headers,
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["thread"]["pinned"] is True
    assert patch_resp.json()["thread"]["title"] == "Pinned C2 Hunt"

    get_resp = authed_v28_client.client.get(f"/api/ai/threads/{tid}")
    assert get_resp.status_code == 200
    get_body = get_resp.json()
    assert get_body["thread"]["title"] == "Pinned C2 Hunt"
    assert isinstance(get_body["thread"]["messages"], list)

    del_resp = authed_v28_client.client.delete(
        f"/api/ai/threads/{tid}",
        headers=authed_v28_client.headers,
    )
    assert del_resp.status_code == 200

    after_list = authed_v28_client.client.get("/api/ai/threads").json()["threads"]
    assert all(t["id"] != tid for t in after_list)
    assert authed_v28_client.client.get(f"/api/ai/threads/{tid}").status_code == 404


@pytest.mark.feature("F3", "F4")
def test_freeform_chat_stream_persists_turns_to_thread(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Verify /api/ai/chat/stream with thread_id persists user and assistant turns."""
    t_resp = authed_v28_client.client.post(
        "/api/ai/threads",
        json={"title": "Persistence Check", "provider": "openai", "model": "qwen2.5-coder:7b"},
        headers=authed_v28_client.headers,
    )
    assert t_resp.status_code in (200, 201)
    tid = t_resp.json()["thread"]["id"]

    authed_v28_client.mocks["llm"].queue_response(
        content="Verified 198.51.100.42 activity.",
        reasoning_content="Checking local sightings first.",
        chunks=["Verified ", "198.51.100.42 activity."],
        reasoning_chunks=["Checking local ", "sightings first."],
    )

    with authed_v28_client.client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={"prompt": "Hunt 198.51.100.42", "thread_id": tid, "enable_tools": False},
        headers=authed_v28_client.headers,
    ) as stream_resp:
        assert stream_resp.status_code == 200
        raw_sse = stream_resp.read().decode("utf-8")

    events = parse_sse_events(raw_sse)
    done_events = [ev for ev in events if ev.get("event") == "done"]
    assert done_events
    done_json = done_events[-1]["json"]
    assert done_json["ok"] is True
    assert done_json["content"] == "Verified 198.51.100.42 activity."

    loaded = authed_v28_client.client.get(f"/api/ai/threads/{tid}")
    assert loaded.status_code == 200
    messages = loaded.json()["thread"]["messages"]
    assert len(messages) >= 2
    assert messages[0]["role"] == "user"
    assert "198.51.100.42" in messages[0]["content"]
    assert messages[-1]["role"] == "assistant"
    assert messages[-1]["content"] == "Verified 198.51.100.42 activity."
    assert messages[-1]["thinking_steps"]


@pytest.mark.feature("F4")
def test_freeform_chat_stream_emits_thinking_and_redacts_secrets(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Verify SSE event: thinking frames are emitted and split-chunk secrets are redacted."""
    authed_v28_client.mocks["llm"].queue_response(
        content="Analysis clean.",
        reasoning_content="Checking auth Bearer MyTopSecretThinkToken999 next step",
        chunks=["Analysis clean."],
        reasoning_chunks=["Checking auth Bearer ", "MyTopSecretThinkToken999 next step"],
    )

    with authed_v28_client.client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={"prompt": "Analyze alert", "enable_tools": False},
        headers=authed_v28_client.headers,
    ) as stream_resp:
        assert stream_resp.status_code == 200
        raw_sse = stream_resp.read().decode("utf-8")

    events = parse_sse_events(raw_sse)
    thinking_events = [ev for ev in events if ev.get("event") == "thinking"]
    assert thinking_events
    joined_thinking = "".join(
        str(ev["json"].get("text") or ev["json"].get("token") or "")
        for ev in thinking_events
        if isinstance(ev.get("json"), dict)
    )
    assert "Checking auth" in joined_thinking
    assert "MyTopSecretThinkToken999" not in raw_sse


@pytest.mark.feature("F4")
def test_freeform_chat_tool_execution_and_matched_findings(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Verify tool execution emits tool events and populates matched_findings in done payload."""
    seeded_item = {
        "event_id": "es-fnd-001",
        "finding_id": "es-fnd-001@@notable@@1001",
        "id": "es-fnd-001@@notable@@1001",
        "rule_title": "Suspicious PowerShell",
        "title": "Suspicious PowerShell",
        "urgency": "high",
        "severity": "high",
        "status_label": "New",
        "status": "New",
        "tenant_id": "TENANT_ALPHA",
    }
    authed_v28_client.runtime.alert_cache.put("es_notables_24h", [seeded_item])
    authed_v28_client.runtime.storage.upsert_alerts_snapshot("es_notables_24h", [seeded_item])

    authed_v28_client.mocks["llm"].queue_response(
        content="",
        reasoning_content="Searching local alert history for PowerShell.",
        tool_calls=[
            {
                "id": "tc1",
                "name": "local_search_alerts_history",
                "arguments": {"query": "PowerShell"},
            }
        ],
    )
    authed_v28_client.mocks["llm"].queue_response(
        content="Matched ES finding es-fnd-001.",
        chunks=["Matched ES finding es-fnd-001."],
    )

    with authed_v28_client.client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={"prompt": "Find PowerShell alerts", "enable_tools": True},
        headers=authed_v28_client.headers,
    ) as stream_resp:
        assert stream_resp.status_code == 200
        raw_sse = stream_resp.read().decode("utf-8")

    events = parse_sse_events(raw_sse)
    tool_events = [ev for ev in events if ev.get("event") in ("tool", "tool_event")]
    assert any(
        isinstance(ev.get("json"), dict)
        and ev["json"].get("tool_name") == "local_search_alerts_history"
        for ev in tool_events
    )
    done_events = [ev for ev in events if ev.get("event") == "done"]
    assert done_events
    matched = done_events[-1]["json"]["matched_findings"]
    assert matched
    assert any(
        f.get("native_id") in {"es-fnd-001", "es-fnd-001@@notable@@1001"} and f.get("event_key")
        for f in matched
    )


@pytest.mark.feature("F5")
def test_concise_ticket_note_template_enforces_3_to_4_lines(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Verify concise_ticket_note template yields 3-4 non-empty plain-text lines <= 420 chars."""
    verbose_md = (
        "# Summary\n"
        "- Line 1 scope on wkstn-01 for TENANT_ALPHA.\n"
        "- Line 2 evidence verified across ES and S1.\n"
        "- Line 3 benign admin script execution confirmed.\n"
        "- Line 4 closed as Benign Positive.\n"
        "- Line 5 extra noise that should be collapsed."
    )
    authed_v28_client.mocks["llm"].queue_response(
        content=verbose_md,
        chunks=[verbose_md],
    )

    with authed_v28_client.client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={"prompt": "Draft note", "template": "concise_ticket_note", "enable_tools": False},
        headers=authed_v28_client.headers,
    ) as stream_resp:
        assert stream_resp.status_code == 200
        raw_sse = stream_resp.read().decode("utf-8")

    events = parse_sse_events(raw_sse)
    done_json = [ev for ev in events if ev.get("event") == "done"][-1]["json"]
    note_text = str(done_json.get("short_note") or done_json.get("content") or "")
    lines = [ln for ln in note_text.splitlines() if ln.strip()]
    assert 3 <= len(lines) <= 4
    assert len(note_text) <= 420
    assert not any(ln.lstrip().startswith(("#", "- ")) for ln in lines)


@pytest.mark.feature("F5")
def test_detailed_incident_report_template_on_demand(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Verify detailed_incident_report injects template instructions without 420-char clipping."""
    captured_messages: list[list[dict[str, Any]]] = []
    long_report = (
        "## 1. Executive Summary\n"
        + ("Confirmed multi-host telemetry correlation. " * 8)
        + "\n\n## 2. Attack Timeline\n"
        + ("Observed encoded PowerShell and outbound C2 beacon. " * 8)
        + "\n\n## 3. Recommendations\n"
        + ("Enforce constrained language mode and block C2 IP. " * 6)
    )
    assert len(long_report) > 420

    def _responder(req: dict[str, Any]) -> dict[str, Any]:
        captured_messages.append(req["messages"])
        return {"content": long_report, "chunks": [long_report], "status_code": 200}

    authed_v28_client.mocks["llm"].set_responder(_responder)

    with authed_v28_client.client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={
            "prompt": "Write report",
            "template": "detailed_incident_report",
            "enable_tools": False,
        },
        headers=authed_v28_client.headers,
    ) as stream_resp:
        assert stream_resp.status_code == 200
        raw_sse = stream_resp.read().decode("utf-8")

    events = parse_sse_events(raw_sse)
    done_json = [ev for ev in events if ev.get("event") == "done"][-1]["json"]
    assert done_json["status"] == "completed"
    assert len(done_json["content"]) > 420
    assert "## 1. Executive Summary" in done_json["content"]

    assert captured_messages
    system_msgs = [str(m.get("content") or "") for m in captured_messages[0] if m.get("role") == "system"]
    expected_phrase = SOC_PROMPT_TEMPLATES["detailed_incident_report"]["system_prompt"][:40]
    assert any(expected_phrase in s for s in system_msgs)


@pytest.mark.feature("F4", "F5")
def test_ai_investigate_and_panels_roundtrip(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Verify POST /api/ai/investigate persists panel retrieved via GET /api/ai/panels."""
    ev_key = "splunk_es::TENANT_ALPHA::es-fnd-001"
    inv_resp = authed_v28_client.client.post(
        "/api/ai/investigate",
        json={
            "event_key": ev_key,
            "event_context": "PowerShell encoded command on wkstn-01",
            "mode": "ask_only",
            "question": "Summarize risk",
        },
        headers=authed_v28_client.headers,
    )
    assert inv_resp.status_code == 200
    inv_body = inv_resp.json()
    assert inv_body["ok"] is True
    assert inv_body["result"]["status"] == "completed"

    panels_resp = authed_v28_client.client.get(
        "/api/ai/panels",
        params={"event_key": ev_key},
    )
    assert panels_resp.status_code == 200
    panels_body = panels_resp.json()
    assert len(panels_body["panels"]) == 1
    assert panels_body["panels"][0]["answer_markdown"]
