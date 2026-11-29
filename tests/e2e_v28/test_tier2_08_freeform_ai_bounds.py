"""Tier 2 boundary and rejection E2E tests for Free-Form AI Threads, SSE Redaction, and Notes."""

from __future__ import annotations

import pytest

from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import MockLLMHTTPServer, parse_sse_events

pytestmark = [pytest.mark.e2e, pytest.mark.tier2]


@pytest.mark.feature("F3")
def test_unknown_thread_id_returns_404_across_get_patch_delete(
    authed_v28_client: V28ClientBundle,
) -> None:
    """GET, PATCH, and DELETE on /api/ai/threads/missing return 404."""
    client = authed_v28_client.client
    headers = authed_v28_client.headers

    get_res = client.get("/api/ai/threads/missing")
    assert get_res.status_code == 404
    assert get_res.json()["ok"] is False

    patch_res = client.patch(
        "/api/ai/threads/missing",
        json={"title": "Renamed Missing Thread"},
        headers=headers,
    )
    assert patch_res.status_code == 404
    assert patch_res.json()["ok"] is False

    del_res = client.delete("/api/ai/threads/missing", headers=headers)
    assert del_res.status_code == 404
    assert del_res.json()["ok"] is False


@pytest.mark.feature("F4")
def test_ai_chat_stream_rejects_empty_prompt_and_bare_learn(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Empty/whitespace prompts without context and bare /learn commands return 400."""
    client = authed_v28_client.client
    headers = authed_v28_client.headers

    for bad_prompt in ("", "   \t\n  ", "/learn", "/learn   "):
        res = client.post(
            "/api/ai/chat/stream",
            json={"prompt": bad_prompt},
            headers=headers,
        )
        assert res.status_code == 400, f"Expected 400 for prompt={bad_prompt!r}, got {res.status_code}"
        assert res.json()["ok"] is False


@pytest.mark.feature("F4")
def test_ai_chat_stream_rejects_malformed_empty_and_non_object_json(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Malformed JSON, empty body, and non-object JSON arrays return 400 on /api/ai/chat/stream."""
    client = authed_v28_client.client
    headers = authed_v28_client.headers

    malformed = client.post(
        "/api/ai/chat/stream",
        data="{bad",
        headers={**headers, "Content-Type": "application/json"},
    )
    assert malformed.status_code == 400
    assert malformed.json()["ok"] is False

    empty_body = client.post(
        "/api/ai/chat/stream",
        data="",
        headers={**headers, "Content-Type": "application/json"},
    )
    assert empty_body.status_code == 400
    assert empty_body.json()["ok"] is False

    non_object = client.post(
        "/api/ai/chat/stream",
        json=["not", "an", "object"],
        headers=headers,
    )
    assert non_object.status_code == 400
    assert non_object.json()["ok"] is False


@pytest.mark.feature("F4")
def test_streaming_secret_redactor_scrubs_split_secrets_in_tokens_and_thinking(
    authed_v28_client: V28ClientBundle,
    mock_llm_http: MockLLMHTTPServer,
) -> None:
    """StreamingSecretRedactor scrubs split secrets in BOTH token/ai_token and thinking SSE events."""
    rf_secret = "rf-split-secret-token-998877"
    openai_secret = "sk-SplitOpenAISecretKey12345678"
    thinking_secret = "MySplitThinkingBearerSecret999"

    mock_llm_http.queue_response(
        content=f"Verified X-RFToken: {rf_secret} and sk-SplitOpenAISecretKey12345678 end.",
        reasoning_content=f"Inspecting Bearer {thinking_secret} carefully.",
        chunks=[
            "Verified ",
            "X-RFToken: ",
            "rf-split-",
            "secret-token-998877 ",
            "and ",
            "sk-",
            "SplitOpenAISecret",
            "Key12345678 ",
            "end.",
        ],
        reasoning_chunks=[
            "Inspecting ",
            "Bea",
            "rer ",
            "MySplit",
            "ThinkingBearerSecret999 ",
            "carefully.",
        ],
    )

    with authed_v28_client.client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={"prompt": "Summarize indicator findings", "enable_tools": False},
        headers=authed_v28_client.headers,
    ) as stream_resp:
        assert stream_resp.status_code == 200
        raw_sse = stream_resp.read().decode("utf-8")

    secret_fragments = (
        rf_secret,
        openai_secret,
        thinking_secret,
        "rf-split-",
        "secret-token-998877",
        "SplitOpenAISecret",
        "Key12345678",
        "MySplit",
        "ThinkingBearerSecret999",
    )
    for leaked in secret_fragments:
        assert leaked not in raw_sse, f"Secret/fragment {leaked!r} leaked in SSE stream: {raw_sse!r}"

    events = parse_sse_events(raw_sse)
    token_events = [e for e in events if e.get("event") in ("token", "ai_token")]
    thinking_events = [e for e in events if e.get("event") == "thinking"]
    done_events = [e for e in events if e.get("event") == "done"]

    assert token_events, f"Expected token/ai_token SSE events, got {[e.get('event') for e in events]}"
    assert thinking_events, f"Expected thinking SSE events, got {[e.get('event') for e in events]}"
    assert done_events

    joined_tokens = "".join(
        str((ev.get("json") or {}).get("token") or (ev.get("json") or {}).get("text") or "")
        for ev in token_events
        if isinstance(ev.get("json"), dict)
    )
    joined_thinking = "".join(
        str((ev.get("json") or {}).get("text") or (ev.get("json") or {}).get("thinking") or "")
        for ev in thinking_events
        if isinstance(ev.get("json"), dict)
    )
    assert "<REDACTED>" in joined_tokens
    assert "<REDACTED>" in joined_thinking
    for leaked in secret_fragments:
        assert leaked not in joined_tokens, (
            f"Secret/fragment {leaked!r} leaked in joined_tokens: {joined_tokens!r}"
        )
        assert leaked not in joined_thinking, (
            f"Secret/fragment {leaked!r} leaked in joined_thinking: {joined_thinking!r}"
        )


@pytest.mark.feature("F5")
def test_concise_ticket_note_enforces_3_to_4_plain_lines_under_420_chars(
    authed_v28_client: V28ClientBundle,
    mock_llm_http: MockLLMHTTPServer,
) -> None:
    """template='concise_ticket_note' normalizes verbose markdown into 3-4 plain lines <= 420 chars."""
    verbose_markdown = (
        "# Incident Summary\n"
        "- Trigger: Suspicious PowerShell execution on wkstn-01 in TENANT_ALPHA.\n"
        "- Telemetry: Correlated Splunk ES notable, SentinelOne threat s1-thr-001, and RF IP 198.51.100.42.\n"
        "- Assessment: True Positive malicious C2 stager launched by compromised user.\n"
        "- Disposition: Resolved and closed with validated containment telemetry.\n"
        "- Extra: Additional noisy bullet beyond 4 lines that should be folded.\n"
        "```spl\n"
        "index=endpoint host=wkstn-01\n"
        "```\n"
    )
    mock_llm_http.queue_response(
        content=verbose_markdown,
        chunks=[verbose_markdown],
    )

    with authed_v28_client.client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={
            "prompt": "Draft ticket note for wkstn-01",
            "template": "concise_ticket_note",
            "enable_tools": False,
        },
        headers=authed_v28_client.headers,
    ) as stream_resp:
        assert stream_resp.status_code == 200
        raw_sse = stream_resp.read().decode("utf-8")

    events = parse_sse_events(raw_sse)
    done_events = [e for e in events if e.get("event") == "done"]
    assert done_events
    done_payload = done_events[-1]["json"]
    assert isinstance(done_payload, dict)
    note = str(done_payload.get("short_note") or done_payload.get("content") or "").strip()

    lines = [ln for ln in note.splitlines() if ln.strip()]
    assert 3 <= len(lines) <= 4, f"Expected 3-4 lines, got {len(lines)}: {note!r}"
    assert len(note) <= 420, f"Note exceeded 420 chars ({len(note)}): {note!r}"
    assert "```" not in note
    assert not any(ln.lstrip().startswith("#") for ln in lines)
    assert not any(ln.lstrip().startswith(("- ", "* ", "• ")) for ln in lines)


@pytest.mark.feature("F3")
@pytest.mark.feature("F4")
def test_chat_stream_method_guard_and_context_only_boundary(
    authed_v28_client: V28ClientBundle,
    mock_llm_http: MockLLMHTTPServer,
) -> None:
    """GET /api/ai/chat/stream returns 405; attached_context with blank prompt is accepted."""
    client = authed_v28_client.client
    headers = authed_v28_client.headers

    wrong_method = client.get("/api/ai/chat/stream")
    assert wrong_method.status_code == 405

    bad_thread_json = client.post(
        "/api/ai/threads",
        data="{bad-json",
        headers={**headers, "Content-Type": "application/json"},
    )
    assert bad_thread_json.status_code == 400
    assert bad_thread_json.json()["ok"] is False

    mock_llm_http.queue_response(
        content="Context summary complete.",
        chunks=["Context summary ", "complete."],
    )
    with client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={
            "prompt": "   ",
            "attached_context": "Splunk ES Finding es-fnd-001 on wkstn-01",
            "attached_title": "Finding es-fnd-001",
            "enable_tools": False,
        },
        headers=headers,
    ) as ctx_stream:
        assert ctx_stream.status_code == 200
        events = parse_sse_events(ctx_stream.read().decode("utf-8"))
    assert any(ev.get("event") == "done" for ev in events)
