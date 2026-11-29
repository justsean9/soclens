"""Tier 2 boundary & rejection E2E tests for Unified Queue, Alerts, Images & Lookup (Area 5)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import (
    MockRFHTTPServer,
    MockS1HTTPServer,
    MockSplunkHTTPServer,
    exchange_web_auth,
)

pytestmark = [pytest.mark.e2e, pytest.mark.tier2]


@pytest.mark.feature("F6")
def test_queue_partial_outage_403_degrades_gracefully_and_records_api_access(
    make_v28_client: Any,
    mock_s1_http: MockS1HTTPServer,
) -> None:
    """When S1 returns 403, GET /api/queue?refresh=1 returns 200 with healthy items and logs 403 denial."""
    client, app, token = make_v28_client(wire_http_mocks=True, inject_real_clients=True)
    exchange_web_auth(client, token)

    mock_s1_http.set_fault(
        "/web/api/v2.1/",
        403,
        body={"errors": [{"code": 4030010, "title": "Forbidden", "detail": "Access denied"}]},
    )

    resp = client.get("/api/queue", params={"refresh": "1"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert isinstance(body["items"], list)
    assert len(body["items"]) >= 1

    # Healthy sources (Splunk ES / RF) remain present even though S1 failed
    sources_present = {
        str(it.get("source_kind") or it.get("source") or "").lower()
        for it in body["items"]
    }
    assert any("splunk" in s or "rf" in s or "recorded" in s for s in sources_present)

    # 403 capability denial recorded in runtime.api_access
    snap = app.state.runtime.api_access.snapshot()
    assert any(
        rec.get("status") == "denied" and rec.get("status_code") == 403
        for rec in snap.values()
    )


@pytest.mark.feature("F6")
def test_queue_partial_outage_500_degrades_gracefully(
    make_v28_client: Any,
    mock_splunk_http: MockSplunkHTTPServer,
) -> None:
    """When Splunk ES returns 500, GET /api/queue?refresh=1 still returns 200 with S1/RF items."""
    client, _app, token = make_v28_client(wire_http_mocks=True, inject_real_clients=True)
    exchange_web_auth(client, token)

    mock_splunk_http.set_fault(
        "/servicesNS/nobody/missioncontrol/public/v2/findings",
        500,
        body={"code": "MC_0500", "message": "Internal Splunk ES failure"},
    )
    mock_splunk_http.set_fault(
        "/services/search/jobs",
        500,
        body={"messages": [{"type": "ERROR", "text": "Search head failure"}]},
    )
    mock_splunk_http.set_fault(
        "/servicesNS/nobody/SplunkEnterpriseSecuritySuite/search/jobs",
        500,
        body={"messages": [{"type": "ERROR", "text": "Search head failure"}]},
    )

    resp = client.get("/api/queue", params={"refresh": "1"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert isinstance(body["items"], list)
    assert len(body["items"]) >= 1


@pytest.mark.feature("F6")
@pytest.mark.parametrize(
    ("limit_val", "q_val"),
    [
        ("0", ""),
        ("-5", "   "),
        ("999999", ""),
        ("abc", "   "),
    ],
)
def test_queue_limit_clamping_and_empty_whitespace_search(
    authed_v28_client: V28ClientBundle,
    limit_val: str,
    q_val: str,
) -> None:
    """GET /api/queue clamps invalid/extreme limit values and ignores empty/whitespace q safely."""
    resp = authed_v28_client.client.get(
        "/api/queue",
        params={"refresh": "1", "limit": limit_val, "q": q_val},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert isinstance(body["items"], list)
    assert len(body["items"]) >= 1
    assert len(body["items"]) <= 500


@pytest.mark.feature("F7")
@pytest.mark.parametrize(
    "bad_image_key",
    [
        "..",
        "../etc/passwd",
        "a/b",
        "%2e%2e",
        "bad;key",
        "nonexistent.png",
    ],
)
def test_alert_image_rejects_traversal_and_invalid_keys(
    authed_v28_client: V28ClientBundle,
    bad_image_key: str,
) -> None:
    """GET /api/alerts/image/{image_key} rejects traversal, invalid chars, and missing keys with 404."""
    resp = authed_v28_client.client.get(f"/api/alerts/image/{bad_image_key}")
    assert resp.status_code == 404


@pytest.mark.feature("F6")
def test_queue_preserves_untrusted_html_script_payloads_as_json_strings(
    authed_v28_client: V28ClientBundle,
    mock_splunk_http: MockSplunkHTTPServer,
    mock_s1_http: MockS1HTTPServer,
    mock_rf_http: MockRFHTTPServer,
) -> None:
    """Untrusted HTML/XSS strings in telemetry stay JSON-encoded strings with application/json Content-Type."""
    xss_script = "<script>alert(1)</script>"
    xss_img = "<img src=x onerror=alert(1)>"

    mock_splunk_http.state["findings"][0]["rule_title"] = f"ES Rule {xss_script}"
    mock_s1_http.state["threats"][0]["threatInfo"]["threatName"] = f"S1 Threat {xss_img}"
    mock_rf_http.state["alerts_v3"][0]["title"] = f"RF Alert {xss_script}"

    resp = authed_v28_client.client.get("/api/queue", params={"refresh": "1"})
    assert resp.status_code == 200
    ct = resp.headers.get("content-type", "").lower()
    assert "application/json" in ct
    assert "text/html" not in ct

    body = resp.json()
    assert body["ok"] is True
    serialized_items = json.dumps(body["items"])
    assert xss_script in serialized_items
    assert xss_img in serialized_items


@pytest.mark.feature("F12")
def test_rf_lookup_rejects_empty_value_and_invalid_entity_type(
    authed_v28_client: V28ClientBundle,
) -> None:
    """POST /api/rf/lookup rejects blank value and invalid entity_type with 400 and zero wire calls."""
    for payload in (
        {"entity_type": "ip", "value": ""},
        {"entity_type": "ip", "value": "   \t "},
        {"entity_type": "invalid_entity_type_xyz", "value": "198.51.100.42"},
    ):
        resp = authed_v28_client.client.post(
            "/api/rf/lookup",
            json=payload,
            headers=authed_v28_client.headers,
        )
        assert resp.status_code == 400
        assert resp.json()["ok"] is False

    assert authed_v28_client.mocks["rf"].requests_log == []


@pytest.mark.feature("F12")
def test_local_iocs_clamps_extreme_limits_and_handles_empty_query(
    authed_v28_client: V28ClientBundle,
) -> None:
    """GET /api/local/iocs handles empty queries and extreme/invalid limits cleanly with HTTP 200."""
    for params in (
        {"ioc": "", "limit": "0"},
        {"ioc": "   ", "limit": "-1"},
        {"ioc": "", "limit": "9999"},
        {"q": "", "limit": "not-an-int"},
    ):
        resp = authed_v28_client.client.get("/api/local/iocs", params=params)
        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is True
        assert body["sightings"] == []
        assert body["alerts_history"] == []

    bounded = authed_v28_client.client.get(
        "/api/local/iocs",
        params={"ioc": "198.51.100.42", "limit": "9999"},
    )
    assert bounded.status_code == 200
    bounded_body = bounded.json()
    assert bounded_body["ok"] is True
    assert isinstance(bounded_body["sightings"], list)
    assert isinstance(bounded_body["alerts_history"], list)
