"""Tier 1 E2E tests — Area 2 (F10): SentinelOne Case-Only Policy & 403 Lockdown."""

from __future__ import annotations

import pytest

from tests.e2e_v28.conftest import V28ClientBundle

pytestmark = [pytest.mark.e2e, pytest.mark.tier1, pytest.mark.feature("F10")]


def test_s1_case_only_read_views_allowed(authed_v28_client: V28ClientBundle) -> None:
    """Case-Only read views (threats, cloud_alerts, unified, timeline) return 200 cleanly."""
    r_threats = authed_v28_client.client.get("/api/sentinelone/threats?live=1")
    assert r_threats.status_code == 200
    threats_body = r_threats.json()
    assert threats_body["ok"] is True
    assert any(item.get("id") == "s1-thr-001" for item in threats_body["items"])

    r_cloud = authed_v28_client.client.get("/api/sentinelone/cloud_alerts")
    assert r_cloud.status_code == 200
    cloud_body = r_cloud.json()
    assert cloud_body["ok"] is True
    assert any(item.get("id") == "s1-cld-001" for item in cloud_body["items"])

    r_unified = authed_v28_client.client.get("/api/sentinelone/unified")
    assert r_unified.status_code == 200
    unified_body = r_unified.json()
    assert unified_body["ok"] is True
    unified_ids = {item.get("id") for item in unified_body["items"]}
    assert {"s1-thr-001", "s1-cld-001"} <= unified_ids

    r_timeline = authed_v28_client.client.get("/api/sentinelone/timeline?threat_id=s1-thr-001")
    assert r_timeline.status_code == 200
    tl_body = r_timeline.json()
    assert tl_body["ok"] is True
    assert any(entry.get("id") == "tl-1" for entry in tl_body["items"])

    assert authed_v28_client.mocks["s1"].forbidden_requests() == []


def test_s1_close_case_threat_updates_verdict_status_and_3_4_line_note(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Atomic close_case on a threat sets verdict, status, and verbatim 3-4 line note."""
    note = (
        "Line 1: Encoded PowerShell observed on wkstn-01 (MDR-ALPHA).\n"
        "Line 2: Correlated with Splunk ES finding es-fnd-001 and RF high-risk IP.\n"
        "Line 3: Confirmed true positive execution; endpoint isolated via SOC ticket.\n"
        "Line 4: Case resolved with analyst verification."
    )
    resp = authed_v28_client.client.post(
        "/api/sentinelone/action",
        json={
            "action": "close_case",
            "target_type": "threat",
            "ids": ["s1-thr-001"],
            "verdict": "true_positive",
            "status": "resolved",
            "note": note,
            "double_confirmed": True,
        },
        headers=authed_v28_client.headers,
    )
    assert resp.status_code == 200
    assert resp.json()["ok"] is True

    s1 = authed_v28_client.mocks["s1"]
    verdict_reqs = s1.requests_for("/web/api/v2.1/threats/analyst-verdict", method="POST")
    assert len(verdict_reqs) == 1
    assert verdict_reqs[0]["json"] == {
        "filter": {"ids": ["s1-thr-001"]},
        "data": {"analystVerdict": "true_positive"},
    }

    status_reqs = s1.requests_for("/web/api/v2.1/threats/incident", method="POST")
    assert len(status_reqs) >= 1
    assert status_reqs[-1]["json"] == {
        "filter": {"ids": ["s1-thr-001"]},
        "data": {"incidentStatus": "resolved"},
    }

    note_reqs = s1.requests_for("/web/api/v2.1/threats/notes", method="POST")
    assert len(note_reqs) == 1
    assert note_reqs[0]["json"] == {
        "filter": {"ids": ["s1-thr-001"]},
        "data": {"text": note},
    }

    thr_info = s1.state["threats"][0]["threatInfo"]
    assert thr_info["analystVerdict"] == "true_positive"
    assert thr_info["incidentStatus"] == "resolved"
    assert s1.state["notes"]["s1-thr-001"][-1] == note
    assert 3 <= len([ln for ln in s1.state["notes"]["s1-thr-001"][-1].splitlines() if ln.strip()]) <= 4
    assert s1.forbidden_requests() == []


def test_s1_close_case_cloud_alert_updates_verdict_and_status(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Atomic close_case on a cloud_alert updates cloud alert verdict and incident status."""
    resp = authed_v28_client.client.post(
        "/api/sentinelone/action",
        json={
            "action": "close_case",
            "target_type": "cloud_alert",
            "ids": ["s1-cld-001"],
            "verdict": "false_positive",
            "status": "resolved",
            "double_confirmed": True,
        },
        headers=authed_v28_client.headers,
    )
    assert resp.status_code == 200
    assert resp.json()["ok"] is True

    s1 = authed_v28_client.mocks["s1"]
    verdict_reqs = s1.requests_for("/web/api/v2.1/cloud-detection/alerts/analyst-verdict", method="POST")
    assert len(verdict_reqs) == 1
    assert verdict_reqs[0]["json"]["data"]["analystVerdict"] == "FALSE_POSITIVE"

    status_reqs = s1.requests_for("/web/api/v2.1/cloud-detection/alerts/incident", method="POST")
    assert len(status_reqs) >= 1
    assert status_reqs[-1]["json"]["data"]["incidentStatus"] == "RESOLVED"

    alert_info = s1.state["cloud_alerts"][0]["alertInfo"]
    assert alert_info["analystVerdict"] == "FALSE_POSITIVE"
    assert alert_info["incidentStatus"] == "RESOLVED"
    assert s1.forbidden_requests() == []


def test_s1_granular_case_only_actions_succeed(authed_v28_client: V28ClientBundle) -> None:
    """All 5 granular Case-Only actions succeed and mutate mock S1 state cleanly."""
    note_text = "Granular SOC note\nLine 2: verified\nLine 3: monitoring"
    actions = [
        {
            "action": "update_threat_verdict",
            "ids": ["s1-thr-001"],
            "verdict": "suspicious",
        },
        {
            "action": "update_threat_status",
            "ids": ["s1-thr-001"],
            "status": "in_progress",
        },
        {
            "action": "add_threat_note",
            "ids": ["s1-thr-001"],
            "note": note_text,
        },
        {
            "action": "update_cloud_alert_verdict",
            "ids": ["s1-cld-001"],
            "verdict": "true_positive",
        },
        {
            "action": "update_cloud_alert_status",
            "ids": ["s1-cld-001"],
            "status": "in_progress",
        },
    ]

    for payload in actions:
        resp = authed_v28_client.client.post(
            "/api/sentinelone/action",
            json=payload,
            headers=authed_v28_client.headers,
        )
        assert resp.status_code == 200
        assert resp.json()["ok"] is True

    s1 = authed_v28_client.mocks["s1"]
    assert s1.state["threats"][0]["threatInfo"]["analystVerdict"] == "suspicious"
    assert s1.state["threats"][0]["threatInfo"]["incidentStatus"] == "in_progress"
    assert s1.state["notes"]["s1-thr-001"][-1] == note_text
    assert s1.state["cloud_alerts"][0]["alertInfo"]["analystVerdict"] == "TRUE_POSITIVE"
    assert s1.state["cloud_alerts"][0]["alertInfo"]["incidentStatus"] == "IN_PROGRESS"
    assert s1.forbidden_requests() == []


def test_s1_dry_run_returns_planned_calls_without_wire_mutations(
    authed_dry_run_client: V28ClientBundle,
    authed_v28_client: V28ClientBundle,
) -> None:
    """Both global --dry-run and per-request dry_run=True preview planned calls without S1 writes."""
    payload = {
        "action": "close_case",
        "target_type": "threat",
        "ids": ["s1-thr-001"],
        "verdict": "true_positive",
        "status": "resolved",
        "note": "Dry run note\nLine 2\nLine 3",
        "dry_run": True,
    }

    r_global = authed_dry_run_client.client.post(
        "/api/sentinelone/action",
        json=payload,
        headers=authed_dry_run_client.headers,
    )
    assert r_global.status_code == 200
    body_global = r_global.json()
    assert body_global["ok"] is True
    assert body_global["dry_run"] is True
    assert isinstance(body_global["planned_calls"], list) and len(body_global["planned_calls"]) >= 2
    assert authed_dry_run_client.mocks["s1"].requests_for("/web/api/v2.1/threats/", method="POST") == []

    r_req = authed_v28_client.client.post(
        "/api/sentinelone/action",
        json=payload,
        headers=authed_v28_client.headers,
    )
    assert r_req.status_code == 200
    body_req = r_req.json()
    assert body_req["ok"] is True
    assert body_req["dry_run"] is True
    assert isinstance(body_req["planned_calls"], list) and len(body_req["planned_calls"]) >= 2
    assert authed_v28_client.mocks["s1"].requests_for("/web/api/v2.1/threats/", method="POST") == []


def test_s1_forbidden_agent_and_mitigation_actions_return_403_even_as_admin(
    authed_admin_client: V28ClientBundle,
) -> None:
    """Endpoint/mitigation actions and forbidden views return 403 blocked_by_policy even as admin."""
    for forbidden_action in ("disconnect", "initiate_scan", "kill", "quarantine", "mitigate_threat"):
        resp = authed_admin_client.client.post(
            "/api/sentinelone/action",
            json={
                "action": forbidden_action,
                "ids": ["s1-thr-001"],
                "double_confirmed": True,
            },
            headers=authed_admin_client.headers,
        )
        assert resp.status_code == 403
        body = resp.json()
        assert body["ok"] is False
        assert body["blocked_by_policy"] is True

    for forbidden_view in ("sites", "exclusions"):
        view_resp = authed_admin_client.client.get(f"/api/sentinelone/{forbidden_view}")
        assert view_resp.status_code == 403
        view_body = view_resp.json()
        assert view_body["ok"] is False
        assert view_body["blocked_by_policy"] is True

    assert authed_admin_client.mocks["s1"].forbidden_requests() == []
