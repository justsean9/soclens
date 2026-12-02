"""Tier 2 boundary and rejection E2E tests for Settings, Health Strip, and AI Policy."""

from __future__ import annotations

from typing import Any

import pytest

from soclens.core_config.settings import encrypt_settings_store
from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import (
    READONLY_32_TOOLS,
    MockLLMHTTPServer,
    MockS1HTTPServer,
    parse_sse_events,
)

pytestmark = [pytest.mark.e2e, pytest.mark.tier2]


def _normalize_health_services(body: dict[str, Any]) -> dict[str, dict[str, Any]]:
    raw = body.get("services")
    if raw is None:
        raw = body.get("results")
    if isinstance(raw, dict):
        return {
            str(k).lower(): v if isinstance(v, dict) else {"value": v}
            for k, v in raw.items()
        }
    if isinstance(raw, list):
        mapped: dict[str, dict[str, Any]] = {}
        for item in raw:
            if isinstance(item, dict):
                name = str(
                    item.get("service")
                    or item.get("id")
                    or item.get("name")
                    or item.get("key")
                    or ""
                ).strip().lower()
                if name:
                    mapped[name] = item
        return mapped
    return {}


def _service_is_failed(entry: dict[str, Any]) -> bool:
    if entry.get("ok") is False:
        return True
    if entry.get("access_denied") is True:
        return True
    status = str(entry.get("status") or "").strip().lower()
    if status in {"error", "failed", "fail", "unhealthy", "denied", "access_denied", "down"}:
        return True
    return bool(entry.get("error"))


def _service_is_healthy(entry: dict[str, Any]) -> bool:
    if entry.get("ok") is True and not entry.get("error"):
        return True
    status = str(entry.get("status") or "").strip().lower()
    return status in {"ok", "healthy", "connected", "up"}


@pytest.mark.feature("F13")
def test_settings_rejects_invalid_values_types_and_wrong_unlock_passphrase(
    authed_admin_client: V28ClientBundle,
) -> None:
    """POST /api/settings rejects unknown keys, invalid types/choices/URLs, newlines, and bad unlock."""
    client = authed_admin_client.client
    headers = authed_admin_client.headers

    invalid_settings_cases = [
        {"totally_unknown_setting_xyz": "abc"},
        {"rf_base_url": "not-a-valid-url"},
        {"db_port": "0"},
        {"db_port": "65536"},
        {"db_port": "not-an-int"},
        {"rf_llm_provider": "nonexistent_provider_choice"},
        {"splunk_app": "SplunkEnterpriseSecuritySuite\nevil=1"},
    ]
    for candidate in invalid_settings_cases:
        res = client.post(
            "/api/settings",
            json={"settings": candidate},
            headers=headers,
        )
        assert res.status_code == 400, f"Expected 400 for {candidate!r}, got {res.status_code}"
        assert res.json()["ok"] is False

    encrypt_settings_store(mode="passphrase", passphrase="CorrectPassphrase123!")
    lock_res = client.post("/api/settings/lock", json={}, headers=headers)
    assert lock_res.status_code == 200
    assert lock_res.json()["locked"] is True

    bad_unlock = client.post(
        "/api/settings/unlock",
        json={"passphrase": "definitely-wrong-passphrase-999"},
        headers=headers,
    )
    assert bad_unlock.status_code in (400, 403)
    assert bad_unlock.json()["ok"] is False

    good_unlock = client.post(
        "/api/settings/unlock",
        json={"passphrase": "CorrectPassphrase123!"},
        headers=headers,
    )
    assert good_unlock.status_code == 200
    assert good_unlock.json()["locked"] is False


@pytest.mark.feature("F13")
def test_settings_rejects_malformed_and_non_dict_json(
    authed_v28_client: V28ClientBundle,
) -> None:
    """POST /api/settings rejects malformed JSON, JSON arrays, and missing payload keys with 400."""
    client = authed_v28_client.client
    headers = authed_v28_client.headers

    malformed = client.post(
        "/api/settings",
        data="{bad-json",
        headers={**headers, "Content-Type": "application/json"},
    )
    assert malformed.status_code == 400
    assert malformed.json()["ok"] is False

    non_dict = client.post("/api/settings", json=["not", "a", "dict"], headers=headers)
    assert non_dict.status_code == 400
    assert non_dict.json()["ok"] is False

    empty_obj = client.post("/api/settings", json={}, headers=headers)
    assert empty_obj.status_code == 400
    assert empty_obj.json()["ok"] is False


@pytest.mark.feature("F13")
def test_test_db_unreachable_dsn_returns_200_ok_false_without_password_leak(
    authed_v28_client: V28ClientBundle,
) -> None:
    """POST /api/settings/test-db returns HTTP 200 ok=False and scrubs embedded DSN passwords."""
    client = authed_v28_client.client
    headers = authed_v28_client.headers
    secret_pw = "SuperSecretPass99"

    dsn_res = client.post(
        "/api/settings/test-db",
        json={
            "backend": "postgresql",
            "dsn": f"postgresql://user:{secret_pw}@127.0.0.1:1/bad_db",
        },
        headers=headers,
    )
    assert dsn_res.status_code == 200
    dsn_body = dsn_res.json()
    assert dsn_body["ok"] is False
    assert dsn_body.get("error")
    assert secret_pw not in dsn_res.text

    pw_res = client.post(
        "/api/settings/test-db",
        json={
            "backend": "postgresql",
            "host": "127.0.0.1",
            "port": 1,
            "name": "bad_db",
            "user": "socuser",
            "password": secret_pw,
        },
        headers=headers,
    )
    assert pw_res.status_code == 200
    assert pw_res.json()["ok"] is False
    assert secret_pw not in pw_res.text


@pytest.mark.feature("F14")
def test_settings_health_non_blocking_partial_service_failure(
    authed_v28_client: V28ClientBundle,
    mock_s1_http: MockS1HTTPServer,
) -> None:
    """GET /api/settings/health returns non-blocking 200 with S1 failure while healthy services pass."""
    mock_s1_http.set_fault(
        "/web/api/v2.1/",
        403,
        body={"errors": [{"code": 403001, "title": "Forbidden"}]},
    )

    res = authed_v28_client.client.get("/api/settings/health", params={"probe": "1"})
    assert res.status_code == 200
    body = res.json()
    assert body["ok"] is True

    services = _normalize_health_services(body)
    assert services, f"Expected per-service health map in /api/settings/health, got {body!r}"

    s1_keys = [k for k in services if "sentinel" in k or k == "s1"]
    assert s1_keys, f"Expected SentinelOne service entry in {list(services)}"
    assert any(_service_is_failed(services[k]) for k in s1_keys)

    other_entries = [v for k, v in services.items() if k not in s1_keys]
    assert other_entries and any(_service_is_healthy(v) for v in other_entries)


@pytest.mark.feature("F15")
def test_ai_policy_rejects_unknown_tool_name_and_invalid_learning_mode(
    authed_admin_client: V28ClientBundle,
) -> None:
    """POST/PATCH /api/ai/policy never enables unknown tools or persists invalid learning_mode."""
    client = authed_admin_client.client
    headers = authed_admin_client.headers

    for method in ("POST", "PATCH"):
        bad_tool = client.request(
            method,
            "/api/ai/policy",
            json={"disabled_tools": ["s1_kill_agent"]},
            headers=headers,
        )
        if bad_tool.status_code == 400:
            assert bad_tool.json()["ok"] is False
        else:
            assert bad_tool.status_code == 200, (
                f"{method} unknown tool returned unexpected {bad_tool.status_code}"
            )
            bad_tool_body = bad_tool.json()
            assert bad_tool_body["ok"] is True
            policy = bad_tool_body["policy"]
            assert "s1_kill_agent" not in (policy.get("enabled_tools") or [])
            assert "s1_kill_agent" not in bad_tool_body.get("available_tools", [])
            assert "s1_kill_agent" not in bad_tool_body.get("readonly_tools", [])
            assert set(bad_tool_body.get("readonly_tools", [])) == set(READONLY_32_TOOLS)
            assert set(policy.get("disabled_tools") or []).isdisjoint(READONLY_32_TOOLS)

            get_body = client.get("/api/ai/policy").json()
            assert get_body["ok"] is True
            get_policy = get_body["policy"]
            assert "s1_kill_agent" not in (get_policy.get("enabled_tools") or [])
            assert "s1_kill_agent" not in get_body.get("available_tools", [])
            assert "s1_kill_agent" not in get_body.get("readonly_tools", [])
            assert set(get_body.get("readonly_tools", [])) == set(READONLY_32_TOOLS)
            assert set(get_policy.get("disabled_tools") or []).isdisjoint(READONLY_32_TOOLS)

        bad_mode = client.request(
            method,
            "/api/ai/policy",
            json={"learning_mode": "yolo"},
            headers=headers,
        )
        if bad_mode.status_code == 400:
            assert bad_mode.json()["ok"] is False
        else:
            assert bad_mode.status_code == 200, (
                f"{method} invalid learning_mode returned unexpected {bad_mode.status_code}"
            )
            bad_mode_body = bad_mode.json()
            assert bad_mode_body["ok"] is True
            assert bad_mode_body["policy"]["learning_mode"] == "manual"
            assert bad_mode_body["policy"]["learning_mode"] != "yolo"
            persisted = client.get("/api/ai/policy").json()
            assert persisted["policy"]["learning_mode"] == "manual"

        no_fields = client.request(
            method,
            "/api/ai/policy",
            json={},
            headers=headers,
        )
        assert no_fields.status_code == 400
        assert no_fields.json()["ok"] is False

        unknown_fields = client.request(
            method,
            "/api/ai/policy",
            json={"nonexistent_policy_field": True},
            headers=headers,
        )
        assert unknown_fields.status_code == 400
        assert unknown_fields.json()["ok"] is False


@pytest.mark.feature("F15")
def test_ai_chat_stream_rejected_when_kill_switch_engaged(
    authed_admin_client: V28ClientBundle,
    mock_llm_http: MockLLMHTTPServer,
) -> None:
    """POST /api/ai/chat/stream halts (403/423 or cancelled SSE, 0 LLM calls) when Kill Switch is active."""
    client = authed_admin_client.client
    headers = authed_admin_client.headers

    engage = client.post("/api/ai/kill-switch", json={"active": True}, headers=headers)
    assert engage.status_code == 200
    assert engage.json()["ai_kill_switch_active"] is True

    halted = client.post(
        "/api/ai/chat/stream",
        json={"prompt": "Analyze 198.51.100.42", "enable_tools": False},
        headers=headers,
    )
    assert mock_llm_http.requests_for("/v1/chat/completions") == []
    if halted.status_code in (403, 423):
        assert halted.json().get("ok") is False
    else:
        assert halted.status_code == 200
        halted_events = parse_sse_events(halted.text)
        assert any(
            isinstance(ev.get("json"), dict)
            and ev["json"].get("status") == "cancelled"
            and "kill switch" in str(ev["json"].get("content") or "").lower()
            for ev in halted_events
        ), f"Expected cancelled kill-switch SSE event, got {halted_events!r}"

    resume = client.post("/api/ai/kill-switch", json={"active": False}, headers=headers)
    assert resume.status_code == 200
    assert resume.json()["ai_kill_switch_active"] is False

    with client.stream(
        "POST",
        "/api/ai/chat/stream",
        json={"prompt": "Analyze 198.51.100.42", "enable_tools": False},
        headers=headers,
    ) as resumed_stream:
        assert resumed_stream.status_code == 200
        events = parse_sse_events(resumed_stream.read().decode("utf-8"))
    assert any(ev.get("event") == "done" for ev in events)
