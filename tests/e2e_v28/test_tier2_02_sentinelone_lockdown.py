"""Tier 2 boundary & rejection E2E tests for SentinelOne Case-Only 403 lockdown (Area 2)."""

from __future__ import annotations

import pytest

from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import S1_FORBIDDEN_ACTIONS, S1_FORBIDDEN_VIEWS

pytestmark = [pytest.mark.e2e, pytest.mark.tier2]


@pytest.mark.feature("F10")
@pytest.mark.parametrize("action", S1_FORBIDDEN_ACTIONS)
def test_s1_forbidden_action_blocked_even_with_admin_double_confirm_and_dry_run_flag(
    authed_admin_client: V28ClientBundle,
    action: str,
) -> None:
    """Every forbidden S1 endpoint/mitigation action must return 403 blocked_by_policy with 0 wire calls."""
    resp = authed_admin_client.client.post(
        "/api/sentinelone/action",
        json={
            "action": action,
            "ids": ["s1-thr-001", "s1-agt-001"],
            "double_confirmed": True,
            "dry_run": True,
        },
        headers=authed_admin_client.headers,
    )
    assert resp.status_code == 403
    body = resp.json()
    assert body["ok"] is False
    assert body["blocked_by_policy"] is True
    assert authed_admin_client.mocks["s1"].requests_log == []
    assert authed_admin_client.mocks["s1"].forbidden_requests() == []


@pytest.mark.feature("F10")
def test_s1_forbidden_actions_blocked_under_authed_dry_run_client(
    authed_dry_run_client: V28ClientBundle,
) -> None:
    """Even with runtime admin_enabled=True and dry_run=True plus double_confirmed=True, S1 policy returns 403."""
    for action in S1_FORBIDDEN_ACTIONS:
        resp = authed_dry_run_client.client.post(
            "/api/sentinelone/action",
            json={
                "action": action,
                "ids": ["s1-thr-001", "s1-agt-001"],
                "double_confirmed": True,
                "dry_run": True,
            },
            headers=authed_dry_run_client.headers,
        )
        assert resp.status_code == 403, f"Expected 403 for {action!r}, got {resp.status_code}"
        body = resp.json()
        assert body["ok"] is False
        assert body["blocked_by_policy"] is True

    assert authed_dry_run_client.mocks["s1"].requests_log == []
    assert authed_dry_run_client.mocks["s1"].forbidden_requests() == []


@pytest.mark.feature("F10")
def test_s1_forbidden_actions_blocked_for_standard_analyst_with_policy_flag(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Standard non-admin analyst also receives 403 blocked_by_policy=True and zero wire calls."""
    for action in ("disconnect", "kill", "quarantine", "initiate_scan", "uninstall_agent", "mitigate_threat"):
        resp = authed_v28_client.client.post(
            "/api/sentinelone/action",
            json={"action": action, "ids": ["s1-thr-001"], "double_confirmed": True},
            headers=authed_v28_client.headers,
        )
        assert resp.status_code == 403
        body = resp.json()
        assert body["ok"] is False
        assert body["blocked_by_policy"] is True

    assert authed_v28_client.mocks["s1"].requests_log == []
    assert authed_v28_client.mocks["s1"].forbidden_requests() == []


@pytest.mark.feature("F10")
@pytest.mark.parametrize("view", S1_FORBIDDEN_VIEWS)
def test_s1_forbidden_views_return_403_even_with_admin(
    authed_admin_client: V28ClientBundle,
    view: str,
) -> None:
    """GET /api/sentinelone/{view} for sites/exclusions/blocklist/users returns 403 blocked_by_policy."""
    resp = authed_admin_client.client.get(f"/api/sentinelone/{view}")
    assert resp.status_code == 403
    body = resp.json()
    assert body["ok"] is False
    assert body["blocked_by_policy"] is True
    assert authed_admin_client.mocks["s1"].requests_log == []


@pytest.mark.feature("F10")
def test_s1_case_only_missing_action_and_empty_ids_return_400(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Missing/blank action or empty ids on Case-Only S1 mutations return 400 with zero wire calls."""
    for bad_payload in ({}, {"action": ""}, {"action": "   "}):
        resp = authed_v28_client.client.post(
            "/api/sentinelone/action",
            json=bad_payload,
            headers=authed_v28_client.headers,
        )
        assert resp.status_code == 400
        assert resp.json()["ok"] is False

    case_only_payloads = (
        {"action": "close_case", "target_type": "threat", "ids": [], "verdict": "false_positive", "status": "resolved", "note": "n"},
        {"action": "update_threat_verdict", "ids": [], "verdict": "true_positive"},
        {"action": "update_threat_status", "ids": [], "status": "resolved"},
        {"action": "add_threat_note", "ids": [], "note": "Valid note"},
        {"action": "update_cloud_alert_verdict", "ids": [], "verdict": "false_positive"},
        {"action": "update_cloud_alert_status", "ids": [], "status": "resolved"},
    )
    for payload in case_only_payloads:
        resp = authed_v28_client.client.post(
            "/api/sentinelone/action",
            json=payload,
            headers=authed_v28_client.headers,
        )
        assert resp.status_code == 400, f"Expected 400 for empty ids on {payload['action']}"
        body = resp.json()
        assert body["ok"] is False
        err_low = str(body.get("error") or "").lower()
        assert "unsupported" not in err_low, (
            f"Pre-M2 fallback error leaked for {payload['action']}: {err_low}"
        )
        assert "unknown" not in err_low, (
            f"Unknown-action fallback leaked for {payload['action']}: {err_low}"
        )
        assert "id" in err_low, (
            f"Expected ids validation error for {payload['action']}, got: {err_low}"
        )

    assert authed_v28_client.mocks["s1"].requests_log == []


@pytest.mark.feature("F10")
def test_s1_case_only_invalid_target_type_verdict_status_and_empty_note_return_400(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Validate target_type, verdict, status enums and non-empty note on Case-Only S1 actions."""
    # Invalid target_type on close_case
    for bad_target in ("agent", "endpoint", "site", "host"):
        resp = authed_v28_client.client.post(
            "/api/sentinelone/action",
            json={
                "action": "close_case",
                "target_type": bad_target,
                "ids": ["s1-thr-001"],
                "verdict": "false_positive",
                "status": "resolved",
                "note": "Line 1\nLine 2\nLine 3",
            },
            headers=authed_v28_client.headers,
        )
        assert resp.status_code == 400, f"Expected 400 for target_type={bad_target!r}"
        body = resp.json()
        assert body["ok"] is False
        err_low = str(body.get("error") or "").lower()
        assert "unsupported" not in err_low, (
            f"Pre-M2 fallback error leaked for close_case target_type: {err_low}"
        )
        assert "unknown" not in err_low, (
            f"Unknown-action fallback leaked for close_case target_type: {err_low}"
        )
        assert any(k in err_low for k in ("target", "type", "threat", "cloud")), (
            f"Expected target_type validation error, got: {err_low}"
        )

    # Invalid verdict on close_case, update_threat_verdict, update_cloud_alert_verdict
    for payload in (
        {"action": "close_case", "target_type": "threat", "ids": ["s1-thr-001"], "verdict": "benign_invalid", "status": "resolved"},
        {"action": "update_threat_verdict", "ids": ["s1-thr-001"], "verdict": "benign_invalid"},
        {"action": "update_cloud_alert_verdict", "ids": ["s1-cld-001"], "verdict": "benign_invalid"},
    ):
        resp = authed_v28_client.client.post(
            "/api/sentinelone/action",
            json=payload,
            headers=authed_v28_client.headers,
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["ok"] is False
        err_low = str(body.get("error") or "").lower()
        assert "unsupported" not in err_low, (
            f"Pre-M2 fallback error leaked for {payload['action']}: {err_low}"
        )
        assert "unknown" not in err_low, (
            f"Unknown-action fallback leaked for {payload['action']}: {err_low}"
        )
        assert "verdict" in err_low, (
            f"Expected verdict validation error for {payload['action']}, got: {err_low}"
        )

    # Invalid status on close_case, update_threat_status, update_cloud_alert_status
    for payload in (
        {"action": "close_case", "target_type": "threat", "ids": ["s1-thr-001"], "verdict": "true_positive", "status": "deleted"},
        {"action": "update_threat_status", "ids": ["s1-thr-001"], "status": "deleted"},
        {"action": "update_cloud_alert_status", "ids": ["s1-cld-001"], "status": "deleted"},
    ):
        resp = authed_v28_client.client.post(
            "/api/sentinelone/action",
            json=payload,
            headers=authed_v28_client.headers,
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["ok"] is False
        err_low = str(body.get("error") or "").lower()
        assert "unsupported" not in err_low, (
            f"Pre-M2 fallback error leaked for {payload['action']}: {err_low}"
        )
        assert "unknown" not in err_low, (
            f"Unknown-action fallback leaked for {payload['action']}: {err_low}"
        )
        assert "status" in err_low, (
            f"Expected status validation error for {payload['action']}, got: {err_low}"
        )

    # Empty / whitespace note on add_threat_note
    for bad_note in ("", "   \n\t "):
        resp = authed_v28_client.client.post(
            "/api/sentinelone/action",
            json={"action": "add_threat_note", "ids": ["s1-thr-001"], "note": bad_note},
            headers=authed_v28_client.headers,
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["ok"] is False
        err_low = str(body.get("error") or "").lower()
        assert "unsupported" not in err_low, (
            f"Pre-M2 fallback error leaked for add_threat_note: {err_low}"
        )
        assert "unknown" not in err_low, (
            f"Unknown-action fallback leaked for add_threat_note: {err_low}"
        )
        assert "note" in err_low, f"Expected note validation error, got: {err_low}"

    assert authed_v28_client.mocks["s1"].requests_log == []


@pytest.mark.feature("F10")
def test_s1_legacy_endpoint_aliases_and_unknown_view_rejected(
    authed_admin_client: V28ClientBundle,
) -> None:
    """Legacy S1 admin aliases (reboot, uninstall, exclusions, site delete) are also locked down."""
    for legacy_action in (
        "reboot",
        "uninstall",
        "decommission",
        "create_exclusion",
        "delete_exclusions",
        "add_to_blocklist",
        "delete_site",
    ):
        resp = authed_admin_client.client.post(
            "/api/sentinelone/action",
            json={"action": legacy_action, "ids": ["s1-agt-001"], "double_confirmed": True},
            headers=authed_admin_client.headers,
        )
        assert resp.status_code == 403
        body = resp.json()
        assert body["ok"] is False
        assert body["blocked_by_policy"] is True

    unknown_view = authed_admin_client.client.get("/api/sentinelone/unknown_view_name")
    assert unknown_view.status_code in (403, 404)
    assert unknown_view.json()["ok"] is False
    assert authed_admin_client.mocks["s1"].requests_log == []
