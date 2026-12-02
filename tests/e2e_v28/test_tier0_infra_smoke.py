"""Tier 0 infrastructure smoke tests for the v2.8 E2E test harness and mock servers."""

from __future__ import annotations

import asyncio
import gzip
import json
import logging
from typing import Any

import pytest
import requests

from soclens.agent.tools import READONLY_TOOL_NAMES
from soclens.connectors.recorded_future import (
    RecordedFutureAPIError,
    RecordedFutureAuthError,
    RecordedFutureClient,
)
from soclens.connectors.sentinelone import SentinelOneClient
from soclens.connectors.splunk_es import SplunkESClient, SplunkESError
from soclens.llm_runtime import LocalLLMClient
from soclens.platform.logging_bridge import AppLogHandler
from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import (
    READONLY_32_TOOLS,
    RF_OFFICIAL_16_ENTITY_PREFIXES,
    RF_OFFICIAL_21_LIST_TYPES,
    RF_OFFICIAL_57_TAG_SLUGS,
    S1_FORBIDDEN_ACTIONS,
    S1_FORBIDDEN_VIEWS,
    ASGIWebTestClient,
    MockLLMHTTPServer,
    MockRFHTTPServer,
    MockS1HTTPServer,
    MockSplunkHTTPServer,
    parse_sse_events,
)

pytestmark = [pytest.mark.e2e]


def test_authed_v28_client_handshake_and_security_gates(
    authed_v28_client: V28ClientBundle,
    make_v28_client: Any,
) -> None:
    """Verify bootstrap exchange -> soclens_session + X-SOCLens-Token and 401/403 gates."""
    assert "soclens_session" in authed_v28_client.client.cookies
    assert authed_v28_client.headers.get("X-SOCLens-Token")

    sess_resp = authed_v28_client.client.get("/api/auth/session")
    assert sess_resp.status_code == 200
    sess_body = sess_resp.json()
    assert sess_body["ok"] is True
    assert sess_body["admin_enabled"] is False
    assert sess_body["csrf_token"] == authed_v28_client.headers["X-SOCLens-Token"]

    status_resp = authed_v28_client.client.get("/api/status")
    assert status_resp.status_code == 200
    status_body = status_resp.json()
    assert status_body["ok"] is True
    assert status_body["admin_enabled"] is False
    assert status_body["dry_run"] is False
    assert status_body["storage_ok"] is True

    # Missing CSRF header on state-changing POST returns 403
    no_csrf_resp = authed_v28_client.client.post("/api/workspace/layout", json={"layout": {}})
    assert no_csrf_resp.status_code == 403

    # Valid CSRF header succeeds
    ok_post = authed_v28_client.client.post(
        "/api/workspace/layout",
        json={"layout": {"active_view": "free_chat"}},
        headers=authed_v28_client.headers,
    )
    assert ok_post.status_code == 200

    # Unauthenticated client gets 401 on protected API routes
    unauthed_client, _app, _tok = make_v28_client()
    assert unauthed_client.get("/api/status").status_code == 401

    # SSE stream parses cleanly with parse_sse_events
    with authed_v28_client.client.stream("GET", "/api/events/stream?once=1") as stream_resp:
        assert stream_resp.status_code == 200
        raw_sse = stream_resp.read().decode("utf-8")
    events = parse_sse_events(raw_sse)
    assert events
    assert events[0]["event"] == "status"


def test_authed_admin_and_dry_run_clients(
    authed_v28_client: V28ClientBundle,
    authed_admin_client: V28ClientBundle,
    authed_dry_run_client: V28ClientBundle,
) -> None:
    """Verify --admin gating and --dry-run behavior across standard, admin, and dry-run clients."""
    non_admin_dash = authed_v28_client.client.get("/api/admin/dashboard")
    assert non_admin_dash.status_code == 403

    admin_dash = authed_admin_client.client.get("/api/admin/dashboard")
    assert admin_dash.status_code == 200
    dash_body = admin_dash.json()
    assert dash_body["ok"] is True
    assert "diagnostics" in dash_body

    admin_status = authed_admin_client.client.get("/api/status").json()
    assert admin_status["admin_enabled"] is True
    assert admin_status["dry_run"] is False

    dry_status = authed_dry_run_client.client.get("/api/status").json()
    assert dry_status["admin_enabled"] is True
    assert dry_status["dry_run"] is True

    dry_wl = authed_dry_run_client.client.post(
        "/api/admin/watchlists",
        json={
            "action": "create_list",
            "name": "Should Not Be Created",
            "list_type": "entity",
            "double_confirmed": True,
        },
        headers=authed_dry_run_client.headers,
    )
    assert dry_wl.status_code == 200
    assert dry_wl.json()["dry_run"] is True
    assert authed_dry_run_client.mocks["rf"].requests_for("/list/create") == []


def test_http_mocks_wire_contracts_and_real_clients(
    mock_rf_http: MockRFHTTPServer,
    mock_splunk_http: MockSplunkHTTPServer,
    mock_s1_http: MockS1HTTPServer,
    mock_llm_http: MockLLMHTTPServer,
) -> None:
    """Verify all 4 local HTTP mocks work with real SOCLens clients and record wire traffic."""
    # 1. RecordedFutureClient -> MockRFHTTPServer
    rf = RecordedFutureClient(
        api_token="test-rf-token",
        base_url=mock_rf_http.base_url,
        verify_ssl=False,
        retry_backoff=0.0,
    )
    lists = rf.get_watchlists(include_all_types=False)
    assert len(lists) >= 4
    created = rf.create_list("V28 Smoke Company List", "company")
    assert created["type"] == "company"
    rf.add_entity(created["id"], "Company", "comp:AcmeVendor", is_id=True)
    tag_res = rf.replace_entity_tags(
        created["id"],
        {"id": "comp:AcmeVendor"},
        ["tier1", "3rd_party"],
    )
    assert tag_res["operation"]["status"] == "tags_updated"
    assert tag_res["operation"]["tags_after"] == ["tier1", "3rd_party"]
    assert tag_res["operation"]["tags_added"] == ["tier1", "3rd_party"]
    assert tag_res["operation"]["tags_removed"] == []
    assert tag_res["operation"]["updated"]

    tagged = rf.get_entities_with_tags(created["id"])
    assert len(tagged) == 1
    assert tagged[0]["status"] == "ready"
    assert tagged[0]["tags"] == [
        {"id": "enum:EntityListTag:tier1", "name": "tier1"},
        {"id": "enum:EntityListTag:3rd_party", "name": "3rd_party"},
    ]

    matches = rf.entity_match("AsyncRAT", types=["Malware"])
    assert matches and matches[0]["id"] == "Yzaz0L"
    rf_wire = mock_rf_http.requests_for("/list/")
    assert any(r["path"] == "/list/create" and r["method"] == "POST" for r in rf_wire)
    assert all({"method", "path", "query", "headers", "body"} <= set(r) for r in rf_wire)

    # 2. SplunkESClient -> MockSplunkHTTPServer (including POST-only saved/searches enforcement)
    with SplunkESClient(
        host=mock_splunk_http.base_url,
        token="test-splunk-token",
        verify_ssl=False,
        backoff_base=0.0,
    ) as es:
        findings = es.list_findings()
        assert len(findings) >= 1
        corrs = es.list_correlation_searches()
        assert len(corrs) >= 1
        toggle = es.set_correlation_search_enabled(corrs[0]["name"], enabled=False)
        assert toggle["disabled"] is True

    put_resp = requests.put(
        f"{mock_splunk_http.base_url}/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches/Test",
        headers={"Authorization": "Bearer test-splunk-token"},
        data={"disabled": "1"},
        timeout=5.0,
    )
    assert put_resp.status_code == 405
    assert any(
        r["method"] == "PUT" and "/saved/searches/" in r["path"]
        for r in mock_splunk_http.requests_log
    )

    # 3. SentinelOneClient -> MockS1HTTPServer
    with SentinelOneClient(
        console_url=mock_s1_http.base_url,
        api_token="test-s1-token",
        verify_ssl=False,
        backoff_base=0.01,
    ) as s1:
        threats = s1.list_threats(limit=10)
        assert len(threats) == 1
        cloud_alerts = s1.list_cloud_alerts(limit=10)
        assert len(cloud_alerts) == 1
        note_res = s1.add_threat_note("s1-thr-001", "Case-only smoke note")
        assert note_res["data"]["affected"] == 1
    assert mock_s1_http.forbidden_requests() == []

    # 4. LocalLLMClient -> MockLLMHTTPServer (OpenAI streaming + Ollama non-streaming)
    mock_llm_http.queue_response(
        content="Final answer after reasoning.",
        reasoning_content="Step 1: verify indicator.",
        chunks=["Final answer ", "after reasoning."],
        reasoning_chunks=["Step 1: ", "verify indicator."],
    )
    streamed: list[str] = []
    with LocalLLMClient(
        provider="openai",
        base_url=mock_llm_http.openai_base_url,
        model="qwen2.5-coder:7b",
        api_key="test-llm-key",
        verify_ssl=False,
        backoff_base=0.0,
    ) as llm_openai:
        res_openai = llm_openai.chat(
            [{"role": "user", "content": "Analyze 198.51.100.42"}],
            stream_callback=streamed.append,
        )
    assert res_openai["content"] == "Final answer after reasoning."
    assert "".join(streamed) == "Final answer after reasoning."

    with LocalLLMClient(
        provider="ollama",
        base_url=mock_llm_http.ollama_base_url,
        model="llama3.2:latest",
        verify_ssl=False,
        backoff_base=0.0,
    ) as llm_ollama:
        res_ollama = llm_ollama.chat([{"role": "user", "content": "Summarize alert"}])
    assert "SOCLens mock LLM analysis complete." in res_ollama["content"]
    assert any(r["path"] == "/v1/chat/completions" for r in mock_llm_http.requests_log)
    assert any(r["path"] == "/api/chat" for r in mock_llm_http.requests_log)


def test_grounded_api_constants_completeness() -> None:
    """Verify exact counts and values for grounded RF, S1, and 32 read-only tool constants."""
    assert len(RF_OFFICIAL_57_TAG_SLUGS) == 57
    assert len(set(RF_OFFICIAL_57_TAG_SLUGS)) == 57
    assert RF_OFFICIAL_57_TAG_SLUGS[0] == "tier0"
    assert RF_OFFICIAL_57_TAG_SLUGS[-1] == "unpatched"

    assert len(RF_OFFICIAL_21_LIST_TYPES) == 21
    assert len(set(RF_OFFICIAL_21_LIST_TYPES)) == 21
    assert {"entity", "company", "brand", "text"} <= set(RF_OFFICIAL_21_LIST_TYPES)

    assert len(RF_OFFICIAL_16_ENTITY_PREFIXES) == 16
    assert len(set(RF_OFFICIAL_16_ENTITY_PREFIXES)) == 16
    assert "ext:aws:" in RF_OFFICIAL_16_ENTITY_PREFIXES
    assert "vuln:" not in RF_OFFICIAL_16_ENTITY_PREFIXES

    assert len(READONLY_32_TOOLS) == 32
    assert set(READONLY_32_TOOLS) == set(READONLY_TOOL_NAMES)

    assert "disconnect" in S1_FORBIDDEN_ACTIONS
    assert "mitigate_threat" in S1_FORBIDDEN_ACTIONS
    assert set(S1_FORBIDDEN_VIEWS) == {"sites", "exclusions", "blocklist", "users"}


def test_runtime_cleanup_detaches_app_log_handler(make_v28_client: Any) -> None:
    """Verify runtime.cleanup() cleanly detaches AppLogHandler from the soclens logger."""
    soclens_logger = logging.getLogger("soclens")
    before_ids = {id(h) for h in soclens_logger.handlers}

    _client, app, _token = make_v28_client()
    runtime = app.state.runtime
    active_handlers = [
        h for h in soclens_logger.handlers if isinstance(h, AppLogHandler) and id(h) not in before_ids
    ]
    assert len(active_handlers) == 1
    assert active_handlers[0] is runtime._log_handler

    runtime.cleanup()
    after_ids = {id(h) for h in soclens_logger.handlers}
    assert id(runtime._log_handler) not in after_ids


def test_rf_mock_contract_hardening(mock_rf_http: MockRFHTTPServer) -> None:
    """Verify RF tag 403/schema, SOAR v3 triage/enrichment, and Connect v2 risklist contracts."""
    rf = RecordedFutureClient(
        api_token="test-rf-token",
        base_url=mock_rf_http.base_url,
        verify_ssl=False,
        retry_backoff=0.0,
    )

    # Non-company lists must return 403 on entity/tags and empty tags[] on entitiesWithTags
    with pytest.raises(RecordedFutureAuthError) as exc_info:
        rf.replace_entity_tags("report:wl-entity-1", {"id": "ip:198.51.100.42"}, ["tier1"])
    assert exc_info.value.status_code == 403

    entity_list_tagged = rf.get_entities_with_tags("report:wl-entity-1")
    assert entity_list_tagged and entity_list_tagged[0]["tags"] == []
    assert entity_list_tagged[0]["status"] == "ready"

    # Company list: tags_unchanged when re-applying identical tags
    unchanged = rf.replace_entity_tags(
        "report:wl-company-1",
        {"id": "comp:AcmeVendor"},
        ["tier1", "3rd_party"],
    )
    assert unchanged["operation"]["status"] == "tags_unchanged"
    assert unchanged["operation"]["current_tags"] == ["tier1", "3rd_party"]
    assert "message" in unchanged["operation"]

    # SOAR v3 contexts, enrichment (rule.evidence), and triage results + 404/400 guards
    contexts = rf.soar_get_contexts()
    ctx_names = {c["name"] for c in contexts["contexts"]}
    assert {"malware", "phishing", "c2"} <= ctx_names

    enrich = rf.soar_enrich({"ip": ["198.51.100.42", "203.0.113.10"]})
    enrich_items = enrich["data"]["results"]
    assert len(enrich_items) == 2
    assert enrich_items[0]["risk"]["score"] >= 70
    assert enrich_items[0]["risk"]["rule"]["evidence"]

    triage = rf.soar_triage("phishing", {"domain": ["evil.example.test", "benign.example.test"]})
    triage_results = triage["data"]["results"]
    assert len(triage_results) == 2
    assert triage_results[0]["verdict"] is True
    assert triage_results[1]["verdict"] is False
    assert triage_results[0]["score"] >= 60

    with pytest.raises(RecordedFutureAPIError) as unk_ctx_exc:
        rf.soar_triage("unknown_context", {"ip": ["198.51.100.42"]})
    assert unk_ctx_exc.value.status_code == 404

    empty_soar_resp = requests.post(
        f"{mock_rf_http.base_url}/soar/v3/enrichment",
        headers={"X-RFToken": "test-rf-token"},
        json={},
        timeout=5.0,
    )
    assert empty_soar_resp.status_code == 400

    # Connect v2 risklist HEAD (ETag/Last-Modified), CSV, STIX 2.1 JSON, gzip, and 400 guard
    stat_headers = {k.lower(): v for k, v in rf.v2_stat_risklist("ip").items()}
    assert "etag" in stat_headers
    assert "last-modified" in stat_headers

    csv_text = rf.v2_risklist("domain")
    assert isinstance(csv_text, str) and "evil.example.test" in csv_text

    stix_bundle = rf.v2_risklist("hash", fmt="application/stix+json;version=2.1")
    assert isinstance(stix_bundle, dict)
    assert stix_bundle["type"] == "bundle"
    assert stix_bundle["objects"]

    gz_payload = rf.v2_risklist("ip", gzip=True)
    assert isinstance(gz_payload, bytes)
    decompressed = gzip.decompress(gz_payload).decode("utf-8")
    assert "198.51.100.42" in decompressed

    bad_rl_resp = requests.get(
        f"{mock_rf_http.base_url}/v2/company/risklist",
        headers={"X-RFToken": "test-rf-token"},
        timeout=5.0,
    )
    assert bad_rl_resp.status_code == 400


def test_splunk_mock_contract_hardening(mock_splunk_http: MockSplunkHTTPServer) -> None:
    """Verify duplicate saved/searches 409, conf-incident_review stanzas, and notable_update fallback."""
    with SplunkESClient(
        host=mock_splunk_http.base_url,
        token="test-splunk-token",
        verify_ssl=False,
        backoff_base=0.0,
    ) as es:
        dets = es.list_es_detections()
        assert dets
        cloned = es.clone_es_detection_version(dets[0]["name"], "v2")
        assert cloned["operational_mode"] == "Testing"

        with pytest.raises(SplunkESError) as dup_exc:
            es.clone_es_detection_version(dets[0]["name"], "v2")
        assert dup_exc.value.status_code == 409

        # Mutate live conf-incident_review state and ensure closing schema + custom fields reflect it
        mock_splunk_http.state["incident_review_statuses"].append(
            {"status": "6", "label": "Escalated Tier 2", "end": "0", "require_comment": True}
        )
        mock_splunk_http.state["incident_review_settings"]["require_comment"] = True
        mock_splunk_http.state["incident_review_settings"]["comment_minimum_length"] = 12

        schema = es.get_closing_schema(force_refresh=True)
        assert schema["source"] == "live"
        assert schema["require_comment"] is True
        assert schema["comment_minimum_length"] == 12
        assert any(s["code"] == 6 and s["label"] == "Escalated Tier 2" for s in schema["statuses"])

        custom_fields = es.discover_custom_fields(force_refresh=True)
        assert any(f["field"] == "tenant_id" for f in custom_fields)

        # Fallback to /services/notable_update when mc_v2_enabled=False
        mock_splunk_http.set_mc_v2_enabled(False)
        triage_res = es.triage_findings_hybrid(
            ["es-fnd-001@@notable@@1001"],
            status="4",
            urgency="critical",
            owner="soc_analyst",
            disposition="disposition:1",
            note="Closed via 7.x fallback",
        )
        assert triage_res["backend"] == "notable_update"
        finding = mock_splunk_http.state["findings"][0]
        assert finding["status"] == "4"
        assert finding["status_label"] == "Resolved"
        assert finding["disposition"] == "true_positive"
        assert finding["update_time"]
        assert mock_splunk_http.state["notes"]["es-fnd-001@@notable@@1001"]


def test_s1_mock_pagination_and_dv_flow(mock_s1_http: MockS1HTTPServer) -> None:
    """Verify MockS1HTTPServer nextCursor pagination and Deep Visibility /dv/ endpoints."""
    base_threat = dict(mock_s1_http.state["threats"][0])
    for idx in (2, 3, 4):
        extra = json.loads(json.dumps(base_threat))
        extra["id"] = f"s1-thr-00{idx}"
        mock_s1_http.state["threats"].append(extra)
    mock_s1_http.state["page_size_cap"] = 2

    with SentinelOneClient(
        console_url=mock_s1_http.base_url,
        api_token="test-s1-token",
        verify_ssl=False,
        backoff_base=0.01,
    ) as s1:
        all_threats = s1.list_threats()
        assert [t["id"] for t in all_threats] == [
            "s1-thr-001",
            "s1-thr-002",
            "s1-thr-003",
            "s1-thr-004",
        ]
        threat_reqs = mock_s1_http.requests_for("/web/api/v2.1/threats", method="GET")
        assert len(threat_reqs) == 2
        assert "cursor" in threat_reqs[1]["query"]

        init_resp = s1.create_dv_query(
            "EventType = 'Process Creation'",
            "2026-11-28T00:00:00Z",
            "2026-11-28T05:00:00Z",
        )
        qid = init_resp["data"]["queryId"]
        status_resp = s1.get_dv_query_status(qid)
        assert status_resp["data"]["responseState"] == "FINISHED"
        dv_events = s1.get_dv_events(qid)
        assert len(dv_events) == 2


def test_llm_responder_and_asgi_sse_hardening(
    mock_llm_http: MockLLMHTTPServer,
    authed_v28_client: V28ClientBundle,
) -> None:
    """Verify LLM responder reentrancy, ASGI PATCH/CSRF, non-ASCII query, stream timeout, and SSE spacing."""
    observed_req_counts: list[int] = []

    def _responder(req: dict[str, Any]) -> dict[str, Any]:
        # Must not deadlock when invoking lock-acquiring helpers on MockLLMHTTPServer
        observed_req_counts.append(len(mock_llm_http.requests_for("/v1/chat/completions")))
        return {
            "content": f"Responder saw {len(req['messages'])} msg(s)",
            "status_code": 200,
        }

    mock_llm_http.set_responder(_responder)
    with LocalLLMClient(
        provider="openai",
        base_url=mock_llm_http.openai_base_url,
        model="qwen2.5-coder:7b",
        api_key="test-llm-key",
        verify_ssl=False,
        backoff_base=0.0,
    ) as llm:
        res = llm.chat([{"role": "user", "content": "Ping"}])
    assert res["content"] == "Responder saw 1 msg(s)"
    assert observed_req_counts == [1]

    # ASGIWebTestClient.patch with and without CSRF
    no_csrf_patch = authed_v28_client.client.patch(
        "/api/ai/policy",
        json={"learning_mode": "manual"},
    )
    assert no_csrf_patch.status_code == 403
    ok_patch = authed_v28_client.client.patch(
        "/api/ai/policy",
        json={"learning_mode": "manual"},
        headers=authed_v28_client.headers,
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["policy"]["learning_mode"] == "manual"

    # W3C SSE single-space strip
    sse_events = parse_sse_events("event: token\ndata:   two_spaces\n\n")
    assert sse_events == [{"event": "token", "data": "  two_spaces", "json": "  two_spaces"}]

    # Non-ASCII inline URL query/path preservation + stream timeout propagation
    captured_scopes: list[dict[str, Any]] = []

    async def _probe_asgi(scope: dict[str, Any], receive: Any, send: Any) -> None:
        captured_scopes.append(dict(scope))
        if scope["path"] == "/slow-stream":
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"text/plain")],
                }
            )
            await asyncio.sleep(0.25)
            await send({"type": "http.response.body", "body": b"late-chunk", "more_body": False})
            return
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b'{"ok":true}', "more_body": False})

    probe_client = ASGIWebTestClient(_probe_asgi)
    echo_resp = probe_client.get("/café?q=café")
    assert echo_resp.status_code == 200
    assert captured_scopes[0]["raw_path"] == b"/caf%C3%A9"
    assert captured_scopes[0]["query_string"] == b"q=caf%C3%A9"

    with pytest.raises(TimeoutError):
        with probe_client.stream("GET", "/slow-stream", timeout=0.05) as sresp:
            sresp.read()

    with probe_client.stream("GET", "/slow-stream", timeout=1.0) as sresp_ok:
        assert sresp_ok.read() == b"late-chunk"
