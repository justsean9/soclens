"""Tier 5 adversarial hardening E2E tests for SOCLens Web UI v2.8 (M6 Phase 2)."""

from __future__ import annotations

import inspect
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from soclens.agent.tools import FORBIDDEN_MUTATING_METHOD_NAMES
from soclens.connectors.recorded_future import RecordedFutureClient
from soclens.connectors.sentinelone import SentinelOneClient
from soclens.connectors.splunk import SplunkClient
from soclens.connectors.splunk_es import SplunkESClient
from soclens.events import CACHE_SOURCE_S1
from soclens.web.security import StreamingSecretRedactor, redact_web_payload
from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import (
    RF_OFFICIAL_57_TAG_SLUGS,
    ASGIWebTestClient,
    exchange_web_auth,
)

pytestmark = [pytest.mark.e2e, pytest.mark.tier5]


# ---------------------------------------------------------------------------
# 1. RF Watchlists: company <=9/official tags & brand SHA-256 Hash-only
# ---------------------------------------------------------------------------


@pytest.mark.feature("F17")
def test_rf_watchlist_add_and_bulk_enforce_company_tag_and_brand_hash_policies(
    authed_admin_client: V28ClientBundle,
) -> None:
    """add_entity & bulk_annotate enforce company <=9/official tags and brand SHA-256 Hash-only locally."""
    client = authed_admin_client.client
    headers = authed_admin_client.headers
    rf_mock = authed_admin_client.mocks["rf"]

    ten_unique = list(RF_OFFICIAL_57_TAG_SLUGS[:10])
    ten_with_dupes = list(RF_OFFICIAL_57_TAG_SLUGS[:9]) + [RF_OFFICIAL_57_TAG_SLUGS[0]]
    assert len(ten_unique) == 10
    assert len(ten_with_dupes) == 10

    # Company list: add_entity & bulk_annotate with >9 tags, dupes->10, invalid tag, validate_tags=False
    bad_company_payloads: list[dict[str, Any]] = [
        {
            "action": "add_entity",
            "list_id": "report:wl-company-1",
            "list_type": "company",
            "entity": "comp:AcmeVendor",
            "tags": ten_unique,
            "double_confirmed": True,
        },
        {
            "action": "add_entity",
            "list_id": "report:wl-company-1",
            "list_type": "company",
            "entity": "comp:AcmeVendor",
            "tags": ten_with_dupes,
            "double_confirmed": True,
        },
        {
            "action": "add_entity",
            "list_id": "report:wl-company-1",
            "list_type": "company",
            "entity": "comp:AcmeVendor",
            "tags": ["not_a_real_rf_tag"],
            "validate_tags": False,
            "double_confirmed": True,
        },
        {
            "action": "add_entity",
            "list_id": "report:wl-company-1",
            "list_type": "company",
            "entity": "comp:AcmeVendor",
            "context": {"annotation": "x", "tags": ["not_a_real_rf_tag"]},
            "double_confirmed": True,
        },
        {
            "action": "bulk_annotate",
            "list_id": "report:wl-company-1",
            "list_type": "company",
            "items": [
                {
                    "entity": "comp:AcmeVendor",
                    "entity_type": "company",
                    "tags": ten_unique,
                }
            ],
            "double_confirmed": True,
        },
        {
            "action": "bulk_annotate",
            "list_id": "report:wl-company-1",
            "list_type": "company",
            "items": [
                {
                    "entity": "comp:AcmeVendor",
                    "entity_type": "company",
                    "tags": ten_with_dupes,
                }
            ],
            "double_confirmed": True,
        },
        {
            "action": "bulk_annotate",
            "list_id": "report:wl-company-1",
            "list_type": "company",
            "items": [
                {
                    "entity": "comp:AcmeVendor",
                    "entity_type": "company",
                    "tags": ["not_a_real_rf_tag"],
                }
            ],
            "validate_tags": False,
            "double_confirmed": True,
        },
    ]

    # Brand list: add_entity & bulk_annotate with non-Hash or non-SHA-256 values
    bad_brand_payloads: list[dict[str, Any]] = [
        {
            "action": "add_entity",
            "list_id": "report:wl-brand-1",
            "list_type": "brand",
            "entity": "evil.com",
            "entity_type": "domain",
            "double_confirmed": True,
        },
        {
            "action": "add_entity",
            "list_id": "report:wl-brand-1",
            "list_type": "brand",
            "entity": "not-a-sha256",
            "entity_type": "Hash",
            "double_confirmed": True,
        },
        {
            "action": "add_entity",
            "list_id": "report:wl-brand-1",
            "list_type": "brand",
            "entity": "hash:not-a-sha256",
            "entity_type": "Hash",
            "double_confirmed": True,
        },
        {
            "action": "add_entity",
            "list_id": "report:wl-brand-1",
            "list_type": "brand",
            "entity": "a" * 32,  # MD5, not SHA-256
            "entity_type": "Hash",
            "double_confirmed": True,
        },
        {
            "action": "bulk_annotate",
            "list_id": "report:wl-brand-1",
            "list_type": "brand",
            "items": [{"entity": "evil.com", "entity_type": "domain", "annotation": "x"}],
            "double_confirmed": True,
        },
        {
            "action": "bulk_annotate",
            "list_id": "report:wl-brand-1",
            "list_type": "brand",
            "items": [{"entity": "not-a-sha256", "entity_type": "Hash", "annotation": "x"}],
            "double_confirmed": True,
        },
    ]

    for payload in bad_company_payloads + bad_brand_payloads:
        resp = client.post("/api/admin/watchlists", json=payload, headers=headers)
        assert resp.status_code == 400, (
            f"Expected 400 for {payload['action']} on {payload['list_type']}: {resp.text}"
        )
        assert resp.json()["ok"] is False

    # Zero upstream mutating wire calls should have occurred
    mutating_rf_calls = [
        r
        for r in rf_mock.requests_log
        if "/entity/add" in r["path"] or "/entity/tags" in r["path"] or "/entity/remove" in r["path"]
    ]
    assert mutating_rf_calls == []

    # Positive controls: valid <=9 tags on company & valid 64-hex SHA-256 on brand succeed
    ok_comp = client.post(
        "/api/admin/watchlists",
        json={
            "action": "add_entity",
            "list_id": "report:wl-company-1",
            "list_type": "company",
            "entity_id": "comp:AcmeVendor",
            "tags": ["tier0", "critical"],
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert ok_comp.status_code == 200
    assert ok_comp.json()["ok"] is True

    ok_brand = client.post(
        "/api/admin/watchlists",
        json={
            "action": "add_entity",
            "list_id": "report:wl-brand-1",
            "list_type": "brand",
            "entity": "hash:" + ("c" * 64),
            "entity_type": "Hash",
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert ok_brand.status_code == 200
    assert ok_brand.json()["ok"] is True


# ---------------------------------------------------------------------------
# 2. Splunk ES Detections: create & action.correlationsearch.enabled double_confirmed
# ---------------------------------------------------------------------------


@pytest.mark.feature("F21")
def test_es_detection_create_and_correlation_enabled_require_double_confirm(
    authed_admin_client: V28ClientBundle,
) -> None:
    """ES Detections create (enabled/scheduled/notable/risk/correlationsearch) and update correlationsearch.enabled require double_confirmed."""
    client = authed_admin_client.client
    headers = authed_admin_client.headers
    sp_mock = authed_admin_client.mocks["splunk"]

    create_payload = {
        "action": "create",
        "name": "Adversarial Active Detection",
        "app": "SplunkEnterpriseSecuritySuite",
        "owner": "nobody",
        "fields": {
            "search": "index=main | stats count",
            "disabled": "0",
            "is_scheduled": "1",
            "action.notable": "1",
            "action.correlationsearch.enabled": "1",
        },
    }
    r_create_no_dc = client.post("/api/admin/es-detections", json=create_payload, headers=headers)
    assert r_create_no_dc.status_code == 400
    assert r_create_no_dc.json()["ok"] is False

    # Bare create without disabled="1" or Testing flags also defaults correlationsearch.enabled=1
    r_create_bare = client.post(
        "/api/admin/es-detections",
        json={
            "action": "create",
            "name": "Adversarial Bare Detection",
            "app": "SplunkEnterpriseSecuritySuite",
            "owner": "nobody",
            "fields": {"search": "index=main | stats count"},
        },
        headers=headers,
    )
    assert r_create_bare.status_code == 400
    assert r_create_bare.json()["ok"] is False

    update_payload = {
        "action": "update",
        "name": "Access - Brute Force Attempts - Rule",
        "app": "SplunkEnterpriseSecuritySuite",
        "owner": "nobody",
        "fields": {"action.correlationsearch.enabled": "1"},
    }
    r_upd_no_dc = client.post("/api/admin/es-detections", json=update_payload, headers=headers)
    assert r_upd_no_dc.status_code == 400
    assert r_upd_no_dc.json()["ok"] is False

    # Zero upstream Splunk POST/PUT calls on rejected mutations
    assert sp_mock.requests_for("/servicesNS/", method="POST") == []
    assert sp_mock.requests_for("/servicesNS/", method="PUT") == []

    # Both succeed once double_confirmed=True
    r_create_ok = client.post(
        "/api/admin/es-detections",
        json={**create_payload, "double_confirmed": True},
        headers=headers,
    )
    assert r_create_ok.status_code == 200
    assert r_create_ok.json()["ok"] is True

    r_upd_ok = client.post(
        "/api/admin/es-detections",
        json={**update_payload, "double_confirmed": True},
        headers=headers,
    )
    assert r_upd_ok.status_code == 200
    assert r_upd_ok.json()["ok"] is True
    assert sp_mock.requests_for("/servicesNS/", method="PUT") == []


# ---------------------------------------------------------------------------
# 3. SentinelOne Case-Only: cloud_alert note-only rejection & alert_cache sync
# ---------------------------------------------------------------------------


@pytest.mark.feature("F10")
@pytest.mark.feature("F6")
def test_s1_close_case_cloud_alert_note_only_and_cache_sync(
    authed_v28_client: V28ClientBundle,
) -> None:
    """cloud_alert close_case with note only rejects 400 (no silent no-op); S1 close_case syncs alert_cache & queue immediately."""
    client = authed_v28_client.client
    headers = authed_v28_client.headers
    s1_mock = authed_v28_client.mocks["s1"]

    # Warm S1 cache via queue refresh=1
    warm = client.get("/api/queue?sources=sentinelone&refresh=1")
    assert warm.status_code == 200
    warm_items = {it["native_id"]: it for it in warm.json()["items"]}
    assert warm_items["s1-thr-001"]["status"].lower() == "unresolved"
    assert warm_items["s1-cld-001"]["status"].lower() == "unresolved"

    s1_calls_before = len(s1_mock.requests_log)

    # Note-only close_case on cloud_alert must fail cleanly 400 with 0 upstream calls
    bad_cloud = client.post(
        "/api/sentinelone/action",
        json={
            "action": "close_case",
            "target_type": "cloud_alert",
            "ids": ["s1-cld-001"],
            "note": "only a note",
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert bad_cloud.status_code == 400
    assert bad_cloud.json()["ok"] is False
    assert len(s1_mock.requests_log) == s1_calls_before

    # Close threat s1-thr-001 -> must update S1 mock AND alert_cache immediately
    close_thr = client.post(
        "/api/sentinelone/action",
        json={
            "action": "close_case",
            "target_type": "threat",
            "ids": ["s1-thr-001"],
            "verdict": "true_positive",
            "status": "resolved",
            "note": "Confirmed TP\nIsolated via ticket\nClosing",
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert close_thr.status_code == 200
    close_thr_body = close_thr.json()
    assert close_thr_body["ok"] is True
    assert close_thr_body["cache_updated"] is True

    # Query queue WITHOUT refresh=1 -> must immediately reflect resolved + true_positive
    q_after = client.get("/api/queue?sources=sentinelone")
    assert q_after.status_code == 200
    after_items = {it["native_id"]: it for it in q_after.json()["items"]}
    thr_row = after_items["s1-thr-001"]
    assert thr_row["status"].lower() == "resolved"
    assert thr_row["metadata"]["analyst_verdict"] == "true_positive"
    assert thr_row["raw"]["analystVerdict"] == "true_positive"
    assert thr_row["raw"]["incidentStatus"] == "resolved"

    # Also verify /api/alerts reflects the updated cached item
    alerts_after = client.get(f"/api/alerts?source={CACHE_SOURCE_S1}")
    assert alerts_after.status_code == 200
    cached_thr = next(i for i in alerts_after.json()["items"] if i["id"] == "s1-thr-001")
    assert cached_thr["incidentStatus"] == "resolved"
    assert cached_thr["analystVerdict"] == "true_positive"

    # Close cloud_alert s1-cld-001 with explicit verdict & status -> also syncs cache immediately
    close_cld = client.post(
        "/api/sentinelone/action",
        json={
            "action": "close_case",
            "target_type": "cloud_alert",
            "ids": ["s1-cld-001"],
            "verdict": "false_positive",
            "status": "resolved",
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert close_cld.status_code == 200
    assert close_cld.json()["cache_updated"] is True
    q_after_cld = client.get("/api/queue?sources=sentinelone")
    cld_row = next(it for it in q_after_cld.json()["items"] if it["native_id"] == "s1-cld-001")
    assert cld_row["status"].lower() == "resolved"
    assert cld_row["metadata"]["analyst_verdict"].lower() == "false_positive"


# ---------------------------------------------------------------------------
# 4. Admin Sigma & Splunk Bundle: reject '.', '..', blank, absolute output_path
# ---------------------------------------------------------------------------


@pytest.mark.feature("F18")
@pytest.mark.feature("F20")
def test_admin_sigma_and_bundle_reject_dot_and_dotdot_output_paths(
    authed_admin_client: V28ClientBundle,
    v28_workspace: Path,
) -> None:
    """POST /api/admin/splunk-bundle and /api/admin/sigma reject '..', '.', blank, and absolute output_path."""
    client = authed_admin_client.client
    headers = authed_admin_client.headers
    sample_rules = [
        {
            "title": "Adversarial Export Rule",
            "id": "22222222-3333-4444-5555-666666666666",
            "status": "experimental",
            "logsource": {"category": "process_creation", "product": "windows"},
            "detection": {"selection": {"Image|endswith": "\\cmd.exe"}, "condition": "selection"},
            "level": "medium",
        }
    ]

    for bad_out in ("..", ".", "   ", "/etc/passwd", "../escape.zip"):
        b_resp = client.post(
            "/api/admin/splunk-bundle",
            json={"action": "build", "output_path": bad_out, "double_confirmed": True},
            headers=headers,
        )
        assert b_resp.status_code == 400, f"Bundle build accepted output_path={bad_out!r}"
        assert b_resp.json()["ok"] is False

        s_resp = client.post(
            "/api/admin/sigma",
            json={
                "action": "export",
                "rules": sample_rules,
                "output_path": bad_out,
                "double_confirmed": True,
            },
            headers=headers,
        )
        assert s_resp.status_code == 400, f"Sigma export accepted output_path={bad_out!r}"
        assert s_resp.json()["ok"] is False

    # Nothing should have been written directly in workspace_dir outside bundles/ / reports/
    assert not (v28_workspace / "soclens-bundle.zip").exists()
    assert not list(v28_workspace.glob("reports_*"))

    # Positive control: valid filename exports inside workspace_dir/reports/
    ok_sigma = client.post(
        "/api/admin/sigma",
        json={
            "action": "export",
            "rules": sample_rules,
            "output_path": "safe_adversarial.conf",
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert ok_sigma.status_code == 200
    out_p = Path(ok_sigma.json()["output_path"]).resolve()
    assert out_p.parent == (v28_workspace / "reports").resolve()


# ---------------------------------------------------------------------------
# 5. SecurityMiddleware: IPv6, port, Origin, Sec-Fetch-Site, Traversal, Cookie flags
# ---------------------------------------------------------------------------


@pytest.mark.feature("F1")
def test_security_middleware_ipv6_port_origin_sec_fetch_site_and_cookie_flags(
    make_v28_client: Any,
) -> None:
    """Verify IPv6 [::1]:port acceptance, hostile Host/Origin/Sec-Fetch-Site/traversal 403, //api 404, Cookie flags."""
    client, _app, token = make_v28_client(bound_port=8765, wire_http_mocks=True)

    # IPv6 loopback with matching bound port succeeds and sets HttpOnly + SameSite=Strict cookie
    ex_ipv6 = client.post(
        "/api/auth/exchange",
        json={"token": token},
        headers={"Host": "[::1]:8765"},
    )
    assert ex_ipv6.status_code == 200
    set_cookie = ex_ipv6.headers.get("set-cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Strict" in set_cookie
    csrf = ex_ipv6.json()["csrf_token"]

    # Case-insensitive LOCALHOST:8765 and [::1]:8765 work for GET & state-changing POST
    assert client.get("/api/settings", headers={"Host": "[::1]:8765"}).status_code == 200
    assert client.get("/api/settings", headers={"Host": "LOCALHOST:8765"}).status_code == 200
    t_resp = client.post(
        "/api/ai/threads",
        json={"title": "IPv6 Thread"},
        headers={"Host": "[::1]:8765", "X-SOCLens-Token": csrf},
    )
    assert t_resp.status_code == 200

    # Hostile / non-canonical Host headers rejected 403
    for bad_host in ("[0:0:0:0:0:0:0:1]:8765", "localhost.evil.com:8765", "127.0.0.2:8765"):
        res = client.get("/api/settings", headers={"Host": bad_host})
        assert res.status_code == 403, f"Expected 403 for Host={bad_host!r}, got {res.status_code}"

    # Hostile Origin headers rejected 403
    for bad_origin in ("http://127.0.0.1:9999", "https://127.0.0.1:8765", "null"):
        res = client.get("/api/settings", headers={"Origin": bad_origin})
        assert res.status_code == 403, f"Expected 403 for Origin={bad_origin!r}, got {res.status_code}"

    # Hostile Sec-Fetch-Site rejected 403
    for bad_sfs in ("same-site", "cross-site"):
        res = client.get("/api/settings", headers={"Sec-Fetch-Site": bad_sfs})
        assert res.status_code == 403, f"Expected 403 for Sec-Fetch-Site={bad_sfs!r}"

    # Static traversal rejected 403 (and never leaks Python source)
    trav = client.get("/static/..%2f..%2fsoclens/config.py")
    assert trav.status_code in (403, 404)
    assert "get_rf_token" not in trav.text

    # Double-slash path does not bypass /api/* auth or match route (401 or 404, never 200)
    dbl = client.get("//api/settings")
    assert dbl.status_code == 404


# ---------------------------------------------------------------------------
# 6. StreamingSecretRedactor & redact_web_payload: 1-char splits & Cookie/Set-Cookie
# ---------------------------------------------------------------------------


@pytest.mark.feature("F1")
@pytest.mark.feature("F4")
@pytest.mark.feature("F22")
def test_streaming_secret_redactor_1char_boundaries_and_cookie_headers() -> None:
    """StreamingSecretRedactor and redact_web_payload redact split secrets, long prefixes, Unicode, cycles, and Cookies."""
    stream_cases = [
        ("X-RFToken: supersecret-rf-tok-999\n", "supersecret-rf-tok-999"),
        ("Authorization: Bearer secret-jwt-token-888\n", "secret-jwt-token-888"),
        ("https://svcuser:UltraSecretPass42@splunk.internal:8089/services\n", "UltraSecretPass42"),
        ("sk-proj-OpenAISecretKey9876543210\n", "OpenAISecretKey9876543210"),
        ("vault://kv/soclens/prod/rf_api_token\n", "vault://kv/soclens/prod/rf_api_token"),
        (("a " * 2500) + "token=After4096Secret999\n", "After4096Secret999"),
        ("Analyst café 東京 B\u0307earer UniSecretTok777\n", "UniSecretTok777"),
        ("Cookie: soclens_session=CookieSecretVal111; theme=dark\n", "CookieSecretVal111"),
        ("Set-Cookie: soclens_session=SetCookieSecretVal222; HttpOnly; SameSite=Strict\n", "SetCookieSecretVal222"),
        ("Cookie=sec1_part sec2_part\n", "sec2_part"),
    ]
    for raw_text, secret_frag in stream_cases:
        red = StreamingSecretRedactor()
        emitted = "".join(red.feed(ch) for ch in raw_text) + red.flush()
        assert secret_frag not in emitted, f"Secret {secret_frag!r} leaked in streamed output: {emitted!r}"

    # Cookie=sec1_part sec2_part\n must redact both space-separated parts when streamed 1-char at a time
    red_eq = StreamingSecretRedactor()
    emitted_eq = "".join(red_eq.feed(ch) for ch in "Cookie=sec1_part sec2_part\n") + red_eq.flush()
    assert "sec1_part" not in emitted_eq
    assert "sec2_part" not in emitted_eq

    # Trailing newline after Cookie: must NOT over-redact the subsequent header line
    assert redact_web_payload("Cookie:\nHost: localhost") == "Cookie:\nHost: localhost"

    # Cyclic dict safety + Cookie / Set-Cookie dict & JSON-string redaction
    cyclic: dict[str, Any] = {"Cookie": "CyclicCookieSecret333"}
    cyclic["self"] = cyclic
    red_cyclic = redact_web_payload(cyclic)
    assert "CyclicCookieSecret333" not in json.dumps(red_cyclic)

    header_payload = {
        "headers": {
            "Cookie": "soclens_session=HeaderCookieSecret444; csrftoken=xyz",
            "Set-Cookie": ["soclens_session=SetCookieListSecret555; HttpOnly; SameSite=Strict"],
            "X-Custom": "safe-value",
        },
        "wire_text": '{"Set-Cookie": "JsonCookieSecret666; Path=/", "ok": true}',
    }
    red_hdrs = redact_web_payload(header_payload)
    dumped = json.dumps(red_hdrs)
    for leak in ("HeaderCookieSecret444", "SetCookieListSecret555", "JsonCookieSecret666"):
        assert leak not in dumped
    assert red_hdrs["headers"]["X-Custom"] == "safe-value"
    assert '"ok": true' in red_hdrs["wire_text"]


# ---------------------------------------------------------------------------
# 7. Knowledge simulate-retrieval: FTS5 syntax injection & limit clamping
# ---------------------------------------------------------------------------


@pytest.mark.feature("F23")
def test_knowledge_simulate_retrieval_fts5_injection_and_limit_clamping(
    authed_v28_client: V28ClientBundle,
) -> None:
    """POST /api/knowledge/simulate-retrieval handles FTS5 operators/syntax cleanly and clamps limit to [1, 50]."""
    client = authed_v28_client.client
    headers = authed_v28_client.headers

    # Populate knowledge DB
    for title, content in (
        ("Rubrik Backup Schedule", "SVC-BACKUP-01 runs nightly at 02:00Z on SRV-BACKUP-01"),
        ("Authorized Scanner", "Nessus scanner runs from 10.10.5.20 weekly"),
    ):
        r = client.post(
            "/api/knowledge/learn",
            json={"title": title, "content": content, "category": "environment_fact"},
            headers=headers,
        )
        assert r.status_code == 200

    for fts_query in ("*", 'foo"bar', "NEAR(", "AND OR", '") OR 1=1--', "Rubrik OR (unclosed"):
        resp = client.post(
            "/api/knowledge/simulate-retrieval",
            json={"query": fts_query},
            headers=headers,
        )
        assert resp.status_code == 200, f"FTS5 query {fts_query!r} failed: {resp.text}"
        body = resp.json()
        assert body["ok"] is True
        assert isinstance(body["entries"], list)

    for raw_limit, expected_limit in ((-5, 1), (999999, 50), ("abc", 8)):
        resp = client.post(
            "/api/knowledge/simulate-retrieval",
            json={"query": "Rubrik", "limit": raw_limit},
            headers=headers,
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is True
        assert body["limit"] == expected_limit
        assert 1 <= body["limit"] <= 50


# ---------------------------------------------------------------------------
# 8. Concurrency stress: wire buffer, alert_cache, brand watch, threads
# ---------------------------------------------------------------------------


@pytest.mark.feature("F22")
@pytest.mark.feature("F19")
@pytest.mark.feature("F3")
def test_concurrency_wire_buffer_alert_cache_brand_watch_and_threads(
    authed_admin_client: V28ClientBundle,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """16 concurrent threads exercising wire buffer, forensic logs, alert_cache, ensure_source_loaded, brand watch, and threads."""
    import soclens.logos.brand_sync as brand_sync_mod
    import soclens.logos.extractor as extractor_mod

    monkeypatch.setattr(brand_sync_mod, "get_domain_image_hash", lambda *a, **kw: ("e" * 64, []))
    monkeypatch.setattr(extractor_mod, "get_domain_image_hash", lambda *a, **kw: ("e" * 64, []))

    app = authed_admin_client.app
    runtime = authed_admin_client.runtime
    token = authed_admin_client.token

    # Seed S1 cache so update_cached_item & get have data to contend on
    runtime.alert_cache.put(
        CACHE_SOURCE_S1,
        [{"id": "s1-thr-001", "incidentStatus": "unresolved", "analystVerdict": "undefined"}],
        timeframe="last_24h",
    )

    def _new_thread_client() -> tuple[ASGIWebTestClient, dict[str, str]]:
        tc = ASGIWebTestClient(app, host="127.0.0.1:8765")
        hdrs = exchange_web_auth(tc, token)
        return tc, hdrs

    def _worker(worker_id: int) -> None:
        tc, hdrs = _new_thread_client()
        for step in range(3):
            runtime.record_http_wire(
                service="recorded_future",
                method="POST",
                path="/v2/ip/198.51.100.42",
                status_code=200,
                duration_ms=12.5,
                request_preview={
                    "headers": {
                        "X-RFToken": f"secret-rf-{worker_id}-{step}",
                        "Cookie": f"soclens_session=wire-cookie-{worker_id}-{step}",
                    },
                    "ip": "198.51.100.42",
                },
                response_preview={
                    "headers": {"Set-Cookie": f"upstream_sid=wire-setcookie-{worker_id}-{step}"},
                    "ok": True,
                },
            )
            f_resp = tc.get("/api/logs/forensic?streams=HTTP_WIRE&limit=50")
            assert f_resp.status_code == 200
            assert f"secret-rf-{worker_id}-{step}" not in f_resp.text
            assert f"wire-cookie-{worker_id}-{step}" not in f_resp.text
            assert f"wire-setcookie-{worker_id}-{step}" not in f_resp.text

            runtime.alert_cache.update_cached_item(
                CACHE_SOURCE_S1,
                "s1-thr-001",
                item_updates={"note": f"concurrent-{worker_id}-{step}"},
            )
            cached = runtime.alert_cache.get(CACHE_SOURCE_S1)
            assert cached is not None

            if step == 0:
                runtime.ensure_source_loaded(CACHE_SOURCE_S1, force_refresh=False, limit=10)

            if worker_id % 2 == 0:
                ws = tc.post(
                    "/api/admin/brand-logos",
                    json={
                        "action": "watch_start",
                        "list_id": "report:wl-brand-1",
                        "domains": ["acme.example.test"],
                        "interval_seconds": 60,
                        "dry_run": True,
                        "double_confirmed": True,
                    },
                    headers=hdrs,
                )
                assert ws.status_code == 200
            else:
                wp = tc.post(
                    "/api/admin/brand-logos",
                    json={"action": "watch_stop"},
                    headers=hdrs,
                )
                assert wp.status_code == 200

            ct = tc.post(
                "/api/ai/threads",
                json={"title": f"Thread {worker_id}-{step}"},
                headers=hdrs,
            )
            assert ct.status_code == 200
            tid = ct.json()["thread"]["id"]
            gt = tc.get("/api/ai/threads")
            assert gt.status_code == 200
            dt = tc.delete(f"/api/ai/threads/{tid}", headers=hdrs)
            assert dt.status_code == 200

    try:
        with ThreadPoolExecutor(max_workers=16) as pool:
            futures = [pool.submit(_worker, idx) for idx in range(16)]
            for fut in futures:
                fut.result(timeout=30)
    finally:
        runtime.stop_brand_watch()


# ---------------------------------------------------------------------------
# 9. Agent Governance: FORBIDDEN_MUTATING_METHOD_NAMES completeness
# ---------------------------------------------------------------------------


def test_forbidden_mutating_method_names_covers_all_client_mutations() -> None:
    """Every public method on RF, S1, Splunk, and SplunkES clients not in FORBIDDEN_MUTATING_METHOD_NAMES is an explicitly reviewed read-only/local method."""
    expected_readonly_allowlists: dict[type[Any], frozenset[str]] = {
        RecordedFutureClient: frozenset(
            {
                "asi_find_assets",
                "asi_get_exposure_assets",
                "asi_get_signature",
                "asi_list_asset_exposures",
                "asi_list_exposures",
                "asi_list_projects",
                "asi_list_signatures",
                "asi_read_asset",
                "asi_search_assets",
                "ato_get_profile_indicators",
                "ato_get_profile_rules",
                "ato_list_sources",
                "ato_query_profiles",
                "check_connection",
                "entity_lookup",
                "entity_match",
                "export_analyst_note",
                "fusion_get_file",
                "fusion_list_directory",
                "fusion_stat_file",
                "get_active_company_risk_rule",
                "get_alert_v3",
                "get_alert_v3_hits",
                "get_alert_v3_image",
                "discover_rf_users",
                "get_analyst_note_attachment",
                "get_case_eligible_assignees",
                "get_detection_rule_entities",
                "get_detection_rule_entity_types",
                "get_entities_with_tags",
                "get_list_info",
                "get_list_status",
                "get_malware_categories",
                "get_malware_threat_map",
                "get_playbook_alert",
                "get_playbook_alert_assignees",
                "get_playbook_alert_image",
                "get_playbook_alert_metadata",
                "get_playbook_alert_preview",
                "get_text_entries",
                "get_threat_actor_categories",
                "get_threat_actor_map",
                "get_threat_maps",
                "get_watchlist_entities",
                "get_watchlists",
                "identity_detections",
                "identity_dump_metadata",
                "identity_hostname_lookup",
                "identity_incident_report",
                "identity_ip_lookup",
                "identity_lookup",
                "identity_password_lookup",
                "identity_search",
                "is_rf_closed_status",
                "links_metadata_entities",
                "links_metadata_events",
                "links_metadata_sections",
                "links_search",
                "list_collective_insights_exclusions",
                "lookup_analyst_note",
                "lookup_cases",
                "malware_intel_query",
                "malware_intel_query_iocs",
                "malware_intel_query_nl",
                "malware_intel_sandbox_reports",
                "pfi_get_task_status",
                "pfi_list_tasks",
                "pfi_pickup_data",
                "reload_from_config",
                "rf_in_progress_status",
                "riskrecon_get_breach_events",
                "riskrecon_get_findings",
                "riskrecon_get_hosts",
                "riskrecon_get_ratings",
                "riskrecon_list_toes",
                "riskrecon_lookup_by_cve",
                "riskrecon_lookup_by_domain",
                "sandbox_get_dynamic_report",
                "sandbox_get_overview",
                "sandbox_get_sample",
                "sandbox_get_static_report",
                "sandbox_get_summary",
                "sandbox_get_url_scan_report",
                "sandbox_get_url_scan_screenshot",
                "sandbox_get_yara_rule",
                "sandbox_list_samples",
                "sandbox_list_yara_rules",
                "sandbox_search",
                "search_alert_rules",
                "search_alerts_v3",
                "search_analyst_notes",
                "search_cases",
                "search_collective_insights",
                "search_detection_rules",
                "search_playbook_alerts",
                "search_risk_history",
                "search_threat_actors",
                "set_verify_ssl",
                "soar_enrich",
                "soar_get_contexts",
                "soar_triage",
                "taxii2_discover",
                "taxii2_get_collections",
                "taxii2_get_objects",
                "v2_company_by_domain",
                "v2_fields",
                "v2_lookup",
                "v2_lookup_extension",
                "v2_risklist",
                "v2_riskrules",
                "v2_search",
                "v2_stat_risklist",
            }
        ),
        SentinelOneClient: frozenset(
            {
                "check_connection",
                "classify_site",
                "clone_user_permissions",
                "close",
                "count_agents",
                "create_dv_query",
                "enrich_sites_with_tiers",
                "get_agent",
                "get_dv_events",
                "get_dv_query_status",
                "get_service_user",
                "get_site",
                "get_site_policy",
                "get_threat_timeline",
                "get_user",
                "group_alerts",
                "list_accounts",
                "list_activities",
                "list_agents",
                "list_blocklist",
                "list_cloud_alerts",
                "list_exclusions",
                "list_groups",
                "list_installed_applications",
                "list_rbac_roles",
                "list_service_users",
                "list_sites",
                "list_threat_notes",
                "list_threats",
                "list_unified_alerts",
                "list_users",
                "normalize_alert",
                "plan_clone_exclusions",
                "validate_exclusion",
            }
        ),
        SplunkClient: frozenset(
            {
                "check_connection",
                "close",
                "discover_accessible_indexes",
                "discover_index_sourcetype_map",
                "get_current_user",
                "get_job_results",
                "list_index_sourcetypes",
                "list_indexes",
                "list_saved_searches",
                "list_users",
                "run_search",
                "sample_index_sourcetype_fields",
            }
        ),
        SplunkESClient: frozenset(
            {
                "close",
                "discover_custom_fields",
                "get_asset",
                "get_closing_schema",
                "get_current_user",
                "get_finding",
                "get_history",
                "get_identity",
                "get_risk_scores",
                "is_closed_status",
                "is_in_progress_status",
                "list_adaptive_response_actions",
                "list_correlation_searches",
                "list_es_detections",
                "list_findings",
                "list_investigations",
                "list_modaction_invocations",
                "list_notables",
                "list_notes",
                "list_notes_bulk",
                "list_notes_hybrid",
                "list_queues",
                "list_risk_events",
                "list_threat_collections",
                "list_users",
                "lookup_asset",
                "lookup_identity",
                "query_findings_hybrid",
                "query_threat_intel",
                "reset_capability_cache",
            }
        ),
    }

    for client_cls, allowlist in expected_readonly_allowlists.items():
        all_public = {
            name
            for name, _obj in inspect.getmembers(client_cls, predicate=callable)
            if not name.startswith("_")
        }
        non_forbidden = all_public - FORBIDDEN_MUTATING_METHOD_NAMES
        assert non_forbidden == allowlist, (
            f"Unreviewed or drifted public methods on {client_cls.__name__}: "
            f"extra={sorted(non_forbidden - allowlist)}, missing={sorted(allowlist - non_forbidden)}"
        )


# ---------------------------------------------------------------------------
# 10. Cycle 2 Adversarial Regressions: Watchlist Fail-Closed & Session Overrides
# ---------------------------------------------------------------------------


@pytest.mark.feature("F17")
def test_rf_watchlist_mutations_fail_closed_when_list_type_unresolvable(
    make_v28_client: Any,
) -> None:
    """When get_list_info fails/omits type, fall back to get_watchlists(); if still unresolvable, fail closed 4xx with 0 RF mutations."""

    class _FallbackRF:
        def __init__(self, *, watchlists_mode: str) -> None:
            self.watchlists_mode = watchlists_mode
            self.mutating_calls: list[tuple[str, Any]] = []

        def get_list_info(self, list_id: str) -> dict[str, Any]:
            raise RuntimeError(f"RF upstream 500 on get_list_info({list_id})")

        def get_watchlists(self, *, include_all_types: bool = True) -> list[dict[str, Any]]:
            if self.watchlists_mode == "raise":
                raise RuntimeError("RF upstream 500 on get_watchlists")
            if self.watchlists_mode == "missing":
                return [{"id": "report:other", "name": "Other", "type": "entity"}]
            if self.watchlists_mode == "omits_type":
                return [{"id": "report:wl-brand", "name": "Brand"}]
            return [
                {"id": "report:wl-brand", "name": "Brand Hashes", "type": "brand"},
                {"id": "report:wl-text", "name": "Text List", "type": "text"},
            ]

        def add_entity(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            self.mutating_calls.append(("add_entity", args, kwargs))
            return {"ok": True}

        def remove_entity(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            self.mutating_calls.append(("remove_entity", args, kwargs))
            return {"ok": True}

        def replace_entity_tags(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            self.mutating_calls.append(("replace_entity_tags", args, kwargs))
            return {"ok": True}

    # 1. get_list_info fails, get_watchlists() succeeds -> brand Hash-only and text read-only still enforced
    rf_fallback = _FallbackRF(watchlists_mode="ok")
    client_fb, _app_fb, tok_fb = make_v28_client(
        admin_enabled=True,
        session_state={"rf_client": rf_fallback},
    )
    hdrs_fb = exchange_web_auth(client_fb, tok_fb)

    bad_brand = client_fb.post(
        "/api/admin/watchlists",
        json={
            "action": "add_entity",
            "list_id": "report:wl-brand",
            "entity": "evil.com",
            "entity_type": "domain",
            "double_confirmed": True,
        },
        headers=hdrs_fb,
    )
    assert bad_brand.status_code == 400
    assert bad_brand.json()["ok"] is False

    bad_text = client_fb.post(
        "/api/admin/watchlists",
        json={
            "action": "add_entity",
            "list_id": "report:wl-text",
            "entity": "evil.com",
            "double_confirmed": True,
        },
        headers=hdrs_fb,
    )
    assert bad_text.status_code == 400
    assert bad_text.json()["ok"] is False

    bad_text_bulk = client_fb.post(
        "/api/admin/watchlists",
        json={
            "action": "bulk_annotate",
            "list_id": "report:wl-text",
            "items": [{"entity": "evil.com", "annotation": "x"}],
            "double_confirmed": True,
        },
        headers=hdrs_fb,
    )
    assert bad_text_bulk.status_code == 400
    assert rf_fallback.mutating_calls == []

    # Valid SHA-256 on brand still works via get_watchlists fallback
    ok_brand = client_fb.post(
        "/api/admin/watchlists",
        json={
            "action": "add_entity",
            "list_id": "report:wl-brand",
            "entity": "hash:" + ("d" * 64),
            "entity_type": "Hash",
            "double_confirmed": True,
        },
        headers=hdrs_fb,
    )
    assert ok_brand.status_code == 200
    assert len(rf_fallback.mutating_calls) == 1

    # 2. get_list_info fails AND get_watchlists is failing / missing ID / omits type -> fail closed 4xx, 0 RF mutations
    for mode in ("raise", "missing", "omits_type"):
        rf_unres = _FallbackRF(watchlists_mode=mode)
        c_unres, _a_unres, tok_unres = make_v28_client(
            admin_enabled=True,
            session_state={"rf_client": rf_unres},
        )
        h_unres = exchange_web_auth(c_unres, tok_unres)

        unres_payloads: list[dict[str, Any]] = [
            {
                "action": "add_entity",
                "list_id": "report:wl-brand",
                "entity": "evil.com",
                "entity_type": "domain",
                "double_confirmed": True,
            },
            {
                "action": "add_entity",
                "list_id": "report:wl-brand",
                "list_type": "entity",  # attacker spoofed list_type
                "entity": "evil.com",
                "entity_type": "domain",
                "double_confirmed": True,
            },
            {
                "action": "bulk_annotate",
                "list_id": "report:wl-brand",
                "items": [{"entity": "evil.com", "entity_type": "domain", "annotation": "x"}],
                "double_confirmed": True,
            },
            {
                "action": "remove_entity",
                "list_id": "report:wl-brand",
                "entity": "evil.com",
                "double_confirmed": True,
            },
            {
                "action": "bulk_remove",
                "list_id": "report:wl-brand",
                "entities": ["evil.com"],
                "double_confirmed": True,
            },
            {
                "action": "replace_tags",
                "list_id": "report:wl-brand",
                "entity_id": "comp:AcmeVendor",
                "tags": ["tier0"],
                "double_confirmed": True,
            },
        ]
        for payload in unres_payloads:
            resp = c_unres.post("/api/admin/watchlists", json=payload, headers=h_unres)
            assert 400 <= resp.status_code < 500, (
                f"Expected 4xx fail-closed for mode={mode} action={payload['action']}, got {resp.status_code}: {resp.text}"
            )
            assert resp.json()["ok"] is False

        assert rf_unres.mutating_calls == []


@pytest.mark.feature("F13")
def test_settings_session_overrides_rejects_unknown_and_invalid_values(
    authed_v28_client: V28ClientBundle,
) -> None:
    """POST /api/settings session_overrides & target='session' reject unknown keys and invalid values with 400 without mutating runtime settings."""
    from soclens.core_config.settings import get_effective_setting

    client = authed_v28_client.client
    headers = authed_v28_client.headers

    before_backend = get_effective_setting("db_backend")
    before_provider = get_effective_setting("rf_llm_provider")
    before_splunk_host = get_effective_setting("splunk_host")
    before_model = get_effective_setting("rf_llm_model")

    invalid_bodies: list[dict[str, Any]] = [
        {"session_overrides": {"totally_unknown_setting_xyz": "val"}},
        {"session_overrides": {"db_backend": "oracle_evil"}},
        {"session_overrides": {"rf_llm_provider": "evil_provider"}},
        {"session_overrides": {"splunk_host": "https://splunk.local\nX-Injected: 1"}},
        {
            "session_overrides": {
                "rf_llm_model": "gemini-2.5-pro",
                "db_backend": "oracle_evil",  # atomic rejection: valid sibling must not apply
            }
        },
        {"target": "session", "settings": {"db_backend": "oracle_evil"}},
        {"target": "session", "settings": {"unknown_session_key": "1"}},
    ]

    for body in invalid_bodies:
        resp = client.post("/api/settings", json=body, headers=headers)
        assert resp.status_code == 400, f"Expected 400 for {body!r}, got {resp.status_code}: {resp.text}"
        assert resp.json()["ok"] is False

        assert get_effective_setting("db_backend") == before_backend
        assert get_effective_setting("rf_llm_provider") == before_provider
        assert get_effective_setting("splunk_host") == before_splunk_host
        assert get_effective_setting("rf_llm_model") == before_model

    # Positive control: valid session_overrides sets value, and None clears it cleanly
    ok_set = client.post(
        "/api/settings",
        json={"session_overrides": {"rf_llm_model": "gemini-2.5-pro"}},
        headers=headers,
    )
    assert ok_set.status_code == 200
    assert get_effective_setting("rf_llm_model") == "gemini-2.5-pro"

    ok_clear = client.post(
        "/api/settings",
        json={"session_overrides": {"rf_llm_model": None}},
        headers=headers,
    )
    assert ok_clear.status_code == 200
    assert get_effective_setting("rf_llm_model") == before_model


# ---------------------------------------------------------------------------
# 11. Cycle 3 Adversarial Regressions (C3-1 through C3-5)
# ---------------------------------------------------------------------------


@pytest.mark.feature("F19")
def test_c3_brand_logos_save_overrides_validates_types_and_recovers_corrupt_disk(
    authed_admin_client: V28ClientBundle,
    v28_workspace: Path,
) -> None:
    """C3-1: save_overrides validates override types before persistence and GET handles corrupt overrides on disk."""
    client = authed_admin_client.client
    headers = authed_admin_client.headers
    overrides_file = v28_workspace / "logo_overrides.json"

    valid_overrides = {
        "ignored_domains": ["noise.example"],
        "force_urls": {"acme.example": ["/logo.svg"]},
    }
    ok_save = client.post(
        "/api/admin/brand-logos",
        json={
            "action": "save_overrides",
            "overrides": valid_overrides,
            "dry_run": False,
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert ok_save.status_code == 200
    assert json.loads(overrides_file.read_text(encoding="utf-8")) == valid_overrides

    bad_override_cases = [
        {"ignored_domains": 123},
        {"ignored_domains": "evil.example"},
        {"ignored_domains": [123]},
        {"allow_urls": 456},
        {"allow_domains": [True]},
        {"force_urls": 789},
        {"force_urls": {"acme.example": 123}},
        {"force_urls": {"acme.example": [123]}},
    ]
    for bad_ovr in bad_override_cases:
        for dry_run in (False, True):
            resp = client.post(
                "/api/admin/brand-logos",
                json={
                    "action": "save_overrides",
                    "overrides": bad_ovr,
                    "dry_run": dry_run,
                    "double_confirmed": True,
                },
                headers=headers,
            )
            assert resp.status_code == 400, (
                f"Expected 400 for overrides={bad_ovr!r} dry_run={dry_run}: {resp.text}"
            )
            assert resp.json()["ok"] is False

    # Valid overrides on disk must remain intact
    assert json.loads(overrides_file.read_text(encoding="utf-8")) == valid_overrides
    get_ok = client.get("/api/admin/brand-logos")
    assert get_ok.status_code == 200
    assert get_ok.json()["ok"] is True

    # Even if corrupted overrides exist on disk, GET /api/admin/brand-logos must not 500
    overrides_file.write_text(json.dumps({"ignored_domains": 123}), encoding="utf-8")
    get_corrupt = client.get("/api/admin/brand-logos")
    assert get_corrupt.status_code == 200
    assert get_corrupt.json()["ok"] is True


@pytest.mark.feature("F23")
def test_c3_ai_chat_stream_learn_validates_tags_and_avoids_char_splitting(
    authed_v28_client: V28ClientBundle,
) -> None:
    """C3-2: /learn rejects non-string/non-array tags cleanly and does not split string tags into characters."""
    client = authed_v28_client.client
    headers = authed_v28_client.headers

    for bad_tags in (123, True, {"k": "v"}, [123], ["ok", 99]):
        resp = client.post(
            "/api/ai/chat/stream",
            json={
                "prompt": "/learn Always check hash before closing",
                "confirm_learn": True,
                "tags": bad_tags,
            },
            headers=headers,
        )
        assert resp.status_code in (200, 400), f"Unexpected status {resp.status_code} for tags={bad_tags!r}"
        if resp.status_code == 400:
            assert resp.json()["ok"] is False
        else:
            assert "event: error" in resp.text
            assert "TypeError" not in resp.text

    # Single string tag stores ["mytag"] (or rejects 400), NEVER ["m", "y", "t", "a", "g"]
    str_resp = client.post(
        "/api/ai/chat/stream",
        json={
            "prompt": "/learn Always verify single-tag normalization",
            "confirm_learn": True,
            "tags": "mytag",
        },
        headers=headers,
    )
    assert str_resp.status_code in (200, 400)
    if str_resp.status_code == 200:
        assert "event: learn_saved" in str_resp.text
        k_list = client.get("/api/knowledge")
        assert k_list.status_code == 200
        matched = [
            e
            for e in k_list.json()["entries"]
            if "Always verify single-tag normalization" in str(e.get("title", ""))
        ]
        assert matched
        assert matched[0]["tags"] == ["mytag"]

    comma_resp = client.post(
        "/api/ai/chat/stream",
        json={
            "prompt": "/learn Always verify comma-tag normalization",
            "confirm_learn": True,
            "tags": "alpha, beta",
        },
        headers=headers,
    )
    assert comma_resp.status_code == 200
    assert "event: learn_saved" in comma_resp.text
    k_list2 = client.get("/api/knowledge")
    matched2 = [
        e
        for e in k_list2.json()["entries"]
        if "Always verify comma-tag normalization" in str(e.get("title", ""))
    ]
    assert matched2
    assert matched2[0]["tags"] == ["alpha", "beta"]


@pytest.mark.feature("F3")
def test_c3_ai_threads_duplicate_thread_id_returns_clean_4xx(
    authed_v28_client: V28ClientBundle,
) -> None:
    """C3-3: POST /api/ai/threads with a duplicate explicit thread_id returns 409/400 instead of 500 IntegrityError."""
    client = authed_v28_client.client
    headers = authed_v28_client.headers

    first = client.post(
        "/api/ai/threads",
        json={"thread_id": "dup-thread-c3", "title": "Original Hunt"},
        headers=headers,
    )
    assert first.status_code == 200
    assert first.json()["ok"] is True
    assert first.json()["thread"]["id"] == "dup-thread-c3"

    dup = client.post(
        "/api/ai/threads",
        json={"thread_id": "dup-thread-c3", "title": "Duplicate Hunt"},
        headers=headers,
    )
    assert dup.status_code in (400, 409)
    assert dup.json()["ok"] is False

    fetched = client.get("/api/ai/threads/dup-thread-c3")
    assert fetched.status_code == 200
    assert fetched.json()["thread"]["title"] == "Original Hunt"


@pytest.mark.feature("F20")
@pytest.mark.feature("F18")
def test_c3_splunk_bundle_validate_and_sigma_export_reject_glob_and_symlink_escapes(
    authed_admin_client: V28ClientBundle,
    v28_workspace: Path,
) -> None:
    """C3-4: POST /api/admin/splunk-bundle validate rejects glob wildcards and symlink escapes outside workspace_dir."""
    client = authed_admin_client.client
    headers = authed_admin_client.headers

    outside_dir = v28_workspace.parent / "outside_c3_dir"
    outside_dir.mkdir(parents=True, exist_ok=True)
    outside_conf = outside_dir / "secret.conf"
    outside_conf.write_text(
        "[Secret Outside Stanza]\nsearch = index=_internal | head 1\n",
        encoding="utf-8",
    )
    symlink_conf = v28_workspace / "leak.conf"
    symlink_conf.symlink_to(outside_conf)

    for bad_conf in ("*.conf", "?.conf", "[l]eak.conf", "leak.conf", ".", "   "):
        resp = client.post(
            "/api/admin/splunk-bundle",
            json={"action": "validate", "conf_path": bad_conf, "dry_run": True},
            headers=headers,
        )
        assert resp.status_code == 400, (
            f"Expected 400 for conf_path={bad_conf!r}, got {resp.status_code}: {resp.text}"
        )
        assert resp.json()["ok"] is False
        assert "Secret Outside Stanza" not in resp.text

    # Sigma export must also refuse pre-existing symlinked report targets
    reports_dir = v28_workspace / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    outside_report = outside_dir / "pwn.conf"
    outside_report.write_text("UNTOUCHED\n", encoding="utf-8")
    (reports_dir / "sym_out.conf").symlink_to(outside_report)
    sigma_res = client.post(
        "/api/admin/sigma",
        json={
            "action": "export",
            "rules": [
                {
                    "title": "Symlink Probe",
                    "file_name": "probe.yml",
                    "content": (
                        "title: Symlink Probe\nstatus: experimental\n"
                        "logsource:\n  category: process_creation\n  product: windows\n"
                        "detection:\n  selection:\n    Image|endswith: '\\cmd.exe'\n"
                        "  condition: selection\nlevel: medium\n"
                    ),
                }
            ],
            "output_path": "sym_out.conf",
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert sigma_res.status_code == 400
    assert sigma_res.json()["ok"] is False
    assert outside_report.read_text(encoding="utf-8") == "UNTOUCHED\n"

    # Positive control: valid workspace file validates cleanly
    safe_conf = v28_workspace / "safe_savedsearches.conf"
    safe_conf.write_text(
        "[Safe Stanza]\nsearch = index=main | stats count\n",
        encoding="utf-8",
    )
    ok_res = client.post(
        "/api/admin/splunk-bundle",
        json={"action": "validate", "conf_path": "safe_savedsearches.conf", "dry_run": True},
        headers=headers,
    )
    assert ok_res.status_code == 200
    assert ok_res.json()["ok"] is True
    assert any(s["stanza"] == "Safe Stanza" for s in ok_res.json()["searches"])


@pytest.mark.feature("F9")
@pytest.mark.feature("F6")
def test_c3_splunk_es_notables_bad_limit_no_queue_poison_and_correlation_toggle_strict_bool(
    authed_admin_client: V28ClientBundle,
) -> None:
    """C3-5: Invalid notables limit returns 400 without poisoning /api/queue source_errors; correlation-toggle parses enabled strictly."""
    client = authed_admin_client.client
    headers = authed_admin_client.headers
    sp_mock = authed_admin_client.mocks["splunk"]

    # Confirm queue starts clean for splunk_es
    q_before = client.get("/api/queue?sources=splunk_es")
    assert q_before.status_code == 200
    assert "es_notables_24h" not in (q_before.json().get("source_errors") or {})

    for bad_limit in ("notanint", True, 12.5, {"bad": 1}):
        bad_notables = client.post(
            "/api/splunk-es/notables",
            json={"limit": bad_limit, "live": True},
            headers=headers,
        )
        assert bad_notables.status_code == 400, (
            f"Expected 400 for limit={bad_limit!r}, got {bad_notables.status_code}"
        )
        assert bad_notables.json()["ok"] is False

    # /api/queue source_errors must remain unpoisoned
    q_after = client.get("/api/queue?sources=splunk_es")
    assert q_after.status_code == 200
    assert "es_notables_24h" not in (q_after.json().get("source_errors") or {})

    # correlation-toggle dry_run with string "false" must plan disabled="1", never "0"
    dry_false = client.post(
        "/api/splunk-es/correlation-toggle",
        json={
            "name": "Test Corr",
            "enabled": "false",
            "dry_run": True,
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert dry_false.status_code == 200
    assert dry_false.json()["payload"]["disabled"] == "1"

    # correlation-toggle live with string "false" disables instead of enabling
    live_false = client.post(
        "/api/splunk-es/correlation-toggle",
        json={
            "name": "Access - Brute Force Attempts - Rule",
            "enabled": "false",
            "dry_run": False,
            "double_confirmed": True,
        },
        headers=headers,
    )
    assert live_false.status_code == 200
    assert live_false.json()["result"]["disabled"] is True

    # Invalid non-boolean values are rejected with 400 and make zero upstream calls
    req_count_before = len(sp_mock.requests_log)
    for bad_enabled in ("maybe", 2, ["false"]):
        bad_toggle = client.post(
            "/api/splunk-es/correlation-toggle",
            json={
                "name": "Test Corr",
                "enabled": bad_enabled,
                "dry_run": True,
                "double_confirmed": True,
            },
            headers=headers,
        )
        assert bad_toggle.status_code == 400, (
            f"Expected 400 for enabled={bad_enabled!r}, got {bad_toggle.status_code}"
        )
        assert bad_toggle.json()["ok"] is False
    assert len(sp_mock.requests_log) == req_count_before


# ---------------------------------------------------------------------------
# 12. Cycle 4 Adversarial Regressions (C4-1 and C4-2)
# ---------------------------------------------------------------------------


@pytest.mark.feature("F19")
def test_c4_brand_logos_watch_start_rejects_nonfinite_interval_without_dos(
    authed_admin_client: V28ClientBundle,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C4-1: brand-logos watch_start rejects inf/-inf/nan/bool/<=0 interval_seconds cleanly without DoS."""
    import soclens.logos.brand_sync as brand_sync_mod
    import soclens.logos.extractor as extractor_mod

    monkeypatch.setattr(brand_sync_mod, "get_domain_image_hash", lambda *a, **kw: ("e" * 64, []))
    monkeypatch.setattr(extractor_mod, "get_domain_image_hash", lambda *a, **kw: ("e" * 64, []))

    client = authed_admin_client.client
    headers = authed_admin_client.headers
    runtime = authed_admin_client.runtime

    try:
        for bad_interval in ("inf", "-inf", "nan", "NaN", True, False, 0, -5, "abc"):
            resp = client.post(
                "/api/admin/brand-logos",
                json={
                    "action": "watch_start",
                    "list_id": "report:wl-brand-1",
                    "domains": ["acme.example.test"],
                    "interval_seconds": bad_interval,
                    "double_confirmed": True,
                },
                headers=headers,
            )
            assert resp.status_code == 400, (
                f"Expected 400 for interval_seconds={bad_interval!r}, got {resp.status_code}: {resp.text}"
            )
            assert resp.json()["ok"] is False

            # Status must remain uncorrupted and JSON-serializable across GET and watch_stop
            get_after = client.get("/api/admin/brand-logos")
            assert get_after.status_code == 200
            assert get_after.json()["ok"] is True
            assert get_after.json()["continuous_watch_running"] is False

            stop_after = client.post(
                "/api/admin/brand-logos",
                json={"action": "watch_stop"},
                headers=headers,
            )
            assert stop_after.status_code == 200
            assert stop_after.json()["ok"] is True

        # Direct WebRuntimeState.start_brand_watch also raises ValueError on non-finite/bool/<=0
        for bad_direct in (float("inf"), float("-inf"), float("nan"), True, 0, -10.0):
            with pytest.raises(ValueError):
                runtime.start_brand_watch(
                    "report:wl-brand-1",
                    domains=["acme.example.test"],
                    interval_seconds=bad_direct,  # type: ignore[arg-type]
                    dry_run=True,
                )

        # Positive finite control: starts cleanly and clamps to >= 10s
        ok_start = client.post(
            "/api/admin/brand-logos",
            json={
                "action": "watch_start",
                "list_id": "report:wl-brand-1",
                "domains": ["acme.example.test"],
                "interval_seconds": 15,
                "dry_run": True,
                "double_confirmed": True,
            },
            headers=headers,
        )
        assert ok_start.status_code == 200
        assert ok_start.json()["ok"] is True
        assert ok_start.json()["status"]["interval_seconds"] == 15.0
    finally:
        client.post("/api/admin/brand-logos", json={"action": "watch_stop"}, headers=headers)


@pytest.mark.feature("F16")
@pytest.mark.feature("F15")
@pytest.mark.feature("F21")
@pytest.mark.feature("F3")
@pytest.mark.feature("F9")
@pytest.mark.feature("F11")
def test_c4_control_endpoints_strict_bool_prevents_string_false_inversion(
    authed_admin_client: V28ClientBundle,
) -> None:
    """C4-2: Control & safety endpoints parse boolean flags strictly ('false' -> False, invalid -> 400)."""
    client = authed_admin_client.client
    headers = authed_admin_client.headers
    runtime = authed_admin_client.runtime

    # 1. POST /api/admin/dashboard toggle_ssl: "false" must NOT satisfy double_confirmed or disable TLS
    ssl_before = runtime.get_effective_verify_ssl()
    ssl_str_false = client.post(
        "/api/admin/dashboard",
        json={"action": "toggle_ssl", "double_confirmed": "false", "insecure": "false"},
        headers=headers,
    )
    assert ssl_str_false.status_code == 400
    assert ssl_str_false.json()["ok"] is False
    assert runtime.get_effective_verify_ssl() == ssl_before

    ssl_confirm_false_ins = client.post(
        "/api/admin/dashboard",
        json={"action": "toggle_ssl", "double_confirmed": True, "insecure": "false"},
        headers=headers,
    )
    assert ssl_confirm_false_ins.status_code == 200
    assert ssl_confirm_false_ins.json()["verify_ssl"] is True
    assert runtime.get_effective_verify_ssl() is True

    # 2. POST /api/admin/dashboard set_dry_run: "false" sets dry_run=False, "maybe" rejects 400
    assert client.post(
        "/api/admin/dashboard",
        json={"action": "set_dry_run", "enabled": True},
        headers=headers,
    ).json()["dry_run"] is True
    dry_str_false = client.post(
        "/api/admin/dashboard",
        json={"action": "set_dry_run", "enabled": "false"},
        headers=headers,
    )
    assert dry_str_false.status_code == 200
    assert dry_str_false.json()["dry_run"] is False
    dry_maybe = client.post(
        "/api/admin/dashboard",
        json={"action": "set_dry_run", "enabled": "maybe"},
        headers=headers,
    )
    assert dry_maybe.status_code == 400
    assert dry_maybe.json()["ok"] is False

    # 3. POST /api/ai/kill-switch: "false" disengages (never engages), "maybe" rejects 400
    assert client.post(
        "/api/ai/kill-switch", json={"active": True}, headers=headers
    ).json()["ai_kill_switch_active"] is True
    ks_str_false = client.post(
        "/api/ai/kill-switch", json={"active": "false"}, headers=headers
    )
    assert ks_str_false.status_code == 200
    assert ks_str_false.json()["ai_kill_switch_active"] is False
    ks_maybe = client.post(
        "/api/ai/kill-switch", json={"active": "maybe"}, headers=headers
    )
    assert ks_maybe.status_code == 400
    assert ks_maybe.json()["ok"] is False

    # 4. POST /api/admin/es-detections dispatch_backfill: trigger_actions="false" -> "0", "maybe" -> 400
    bf_str_false = client.post(
        "/api/admin/es-detections",
        json={
            "action": "dispatch_backfill",
            "name": "Det1",
            "earliest_time": "-1d",
            "latest_time": "now",
            "trigger_actions": "false",
            "dry_run": True,
        },
        headers=headers,
    )
    assert bf_str_false.status_code == 200
    assert bf_str_false.json()["payload"]["trigger_actions"] == "0"
    bf_maybe = client.post(
        "/api/admin/es-detections",
        json={
            "action": "dispatch_backfill",
            "name": "Det1",
            "earliest_time": "-1d",
            "latest_time": "now",
            "trigger_actions": "maybe",
            "dry_run": True,
        },
        headers=headers,
    )
    assert bf_maybe.status_code == 400
    assert bf_maybe.json()["ok"] is False

    # 5. PATCH /api/ai/threads/{id}: pinned="false" unpins, "maybe" rejects 400
    th = client.post(
        "/api/ai/threads",
        json={"title": "C4 Pin Check", "pinned": True},
        headers=headers,
    )
    assert th.status_code == 200
    tid = th.json()["thread"]["id"]
    assert th.json()["thread"]["pinned"] is True
    unpin = client.patch(
        f"/api/ai/threads/{tid}", json={"pinned": "false"}, headers=headers
    )
    assert unpin.status_code == 200
    assert unpin.json()["thread"]["pinned"] is False
    pin_maybe = client.patch(
        f"/api/ai/threads/{tid}", json={"pinned": "maybe"}, headers=headers
    )
    assert pin_maybe.status_code == 400
    assert pin_maybe.json()["ok"] is False

    # 6. POST /api/splunk-es/action: create_investigation_note="false" omits note_endpoints; "maybe" -> 400
    es_no_note = client.post(
        "/api/splunk-es/action",
        json={
            "record_ids": ["es-fnd-001"],
            "status": "5",
            "comment": "Closing finding",
            "create_investigation_note": "false",
            "dry_run": True,
        },
        headers=headers,
    )
    assert es_no_note.status_code == 200
    assert es_no_note.json()["note_endpoints"] == []
    es_maybe = client.post(
        "/api/splunk-es/action",
        json={
            "record_ids": ["es-fnd-001"],
            "status": "5",
            "create_investigation_note": "maybe",
            "dry_run": True,
        },
        headers=headers,
    )
    assert es_maybe.status_code == 400
    assert es_maybe.json()["ok"] is False

    # 7. POST /api/rf/alerts/close: dry_run="false" executes live (dry_run=False), "maybe" -> 400, reopen enum preserved
    rf_mock = authed_admin_client.mocks["rf"]
    rf_live = client.post(
        "/api/rf/alerts/close",
        json={
            "alert_kind": "playbook",
            "id": "task:pb-dom-001",
            "status": "Dismissed",
            "reopen": "SignificantUpdates",
            "dry_run": "false",
        },
        headers=headers,
    )
    assert rf_live.status_code == 200
    assert rf_live.json()["dry_run"] is False
    assert len(rf_mock.requests_for("/playbook-alert/common/task%3Apb-dom-001", method="PUT")) >= 1
    rf_maybe = client.post(
        "/api/rf/alerts/close",
        json={
            "alert_kind": "playbook",
            "id": "task:pb-dom-001",
            "status": "Dismissed",
            "dry_run": "maybe",
        },
        headers=headers,
    )
    assert rf_maybe.status_code == 400
    assert rf_maybe.json()["ok"] is False
