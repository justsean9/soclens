"""Tier 1 E2E tests for Area 7: Settings, Profiles, 6-Service Health & AI Policy 32 Tools."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from soclens.platform.api_access import credential_fingerprint
from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import READONLY_32_TOOLS

pytestmark = [pytest.mark.e2e, pytest.mark.tier1]


@pytest.mark.feature("F13")
def test_settings_get_119_specs_9_categories_and_secret_masking(
    authed_admin_client: V28ClientBundle,
) -> None:
    """Verify GET /api/settings returns 119 specs across 9 categories and masks secrets."""
    resp = authed_admin_client.client.get("/api/settings")
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert len(body["categories"]) == 9
    assert len(body["settings"]) >= 119

    by_key = {item["key"]: item for item in body["settings"]}
    for item in body["settings"]:
        assert {"key", "category", "value_type", "choices", "configured"} <= set(item)

    for secret_key in ("rf_api_token", "splunk_token", "s1_api_token", "rf_llm_api_key"):
        assert by_key[secret_key]["value"] == "********"
        assert by_key[secret_key]["configured"] is True

    assert "test-rf-token" not in resp.text
    assert "test-splunk-token" not in resp.text
    assert "test-s1-token" not in resp.text
    assert "test-llm-key" not in resp.text


@pytest.mark.feature("F13")
def test_settings_save_profile_and_session_overrides_preserve_secrets(
    authed_admin_client: V28ClientBundle,
) -> None:
    """Verify profile saves mask secrets, ignore '********' sentinels, and support session overrides."""
    save_resp = authed_admin_client.client.post(
        "/api/settings",
        json={
            "settings": {
                "rf_api_token": "custom-secret-abc",
                "splunk_es_tenant_field": "custom_tenant_col",
            }
        },
        headers=authed_admin_client.headers,
    )
    assert save_resp.status_code == 200
    assert "custom-secret-abc" not in save_resp.text
    saved_map = {item["key"]: item for item in save_resp.json()["settings"]}
    assert saved_map["rf_api_token"]["value"] == "********"
    assert saved_map["rf_api_token"]["configured"] is True
    assert saved_map["splunk_es_tenant_field"]["value"] == "custom_tenant_col"

    sentinel_resp = authed_admin_client.client.post(
        "/api/settings",
        json={
            "settings": {
                "rf_api_token": "********",
                "rf_base_url": authed_admin_client.mocks["rf"].base_url,
            }
        },
        headers=authed_admin_client.headers,
    )
    assert sentinel_resp.status_code == 200
    sentinel_map = {item["key"]: item for item in sentinel_resp.json()["settings"]}
    assert sentinel_map["rf_api_token"]["value"] == "********"
    assert sentinel_map["rf_api_token"]["configured"] is True

    sess_resp = authed_admin_client.client.post(
        "/api/settings",
        json={"session_overrides": {"s1_timeout": "45"}},
        headers=authed_admin_client.headers,
    )
    assert sess_resp.status_code == 200
    get_resp = authed_admin_client.client.get("/api/settings")
    assert get_resp.status_code == 200
    item_timeout = {item["key"]: item for item in get_resp.json()["settings"]}["s1_timeout"]
    assert item_timeout["value"] == "45"
    assert "session" in str(item_timeout.get("source") or item_timeout.get("origin") or "").lower()


@pytest.mark.feature("F13")
def test_settings_profiles_lifecycle_and_lock_unlock_and_test_db(
    authed_admin_client: V28ClientBundle,
    v28_workspace: Path,
) -> None:
    """Verify profile activate/list/clear/delete, lock/unlock endpoints, and SQLite test-db."""
    act_resp = authed_admin_client.client.post(
        "/api/settings/profiles/activate",
        json={"profile": "soc_prod", "create": True},
        headers=authed_admin_client.headers,
    )
    assert act_resp.status_code == 200
    assert act_resp.json()["active_profile"] == "soc_prod"

    list_resp = authed_admin_client.client.get("/api/settings/profiles")
    assert list_resp.status_code == 200
    assert "soc_prod" in list_resp.json()["profiles"]

    clear_resp = authed_admin_client.client.post(
        "/api/settings/profiles/clear",
        json={"profile": "soc_prod"},
        headers=authed_admin_client.headers,
    )
    assert clear_resp.status_code == 200

    back_resp = authed_admin_client.client.post(
        "/api/settings/profiles/activate",
        json={"profile": "default"},
        headers=authed_admin_client.headers,
    )
    assert back_resp.status_code == 200
    assert back_resp.json()["active_profile"] == "default"

    del_resp = authed_admin_client.client.post(
        "/api/settings/profiles/delete",
        json={"profile": "soc_prod"},
        headers=authed_admin_client.headers,
    )
    assert del_resp.status_code == 200
    assert "soc_prod" not in del_resp.json()["profiles"]

    lock_resp = authed_admin_client.client.post(
        "/api/settings/lock",
        json={},
        headers=authed_admin_client.headers,
    )
    assert lock_resp.status_code == 200
    assert lock_resp.json()["ok"] is True

    unlock_resp = authed_admin_client.client.post(
        "/api/settings/unlock",
        json={},
        headers=authed_admin_client.headers,
    )
    assert unlock_resp.status_code == 200
    assert unlock_resp.json()["locked"] is False

    db_resp = authed_admin_client.client.post(
        "/api/settings/test-db",
        json={"backend": "sqlite", "sqlite_path": str(v28_workspace / "probe.db")},
        headers=authed_admin_client.headers,
    )
    assert db_resp.status_code == 200
    db_body = db_resp.json()
    assert db_body["ok"] is True
    assert db_body["dialect"] == "sqlite"


@pytest.mark.feature("F14", "F13")
def test_settings_hydrate_secrets_and_6_service_health_strip(
    authed_v28_client: V28ClientBundle,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify /api/settings/hydrate-secrets masking and 6-service GET /api/settings/health."""
    monkeypatch.setattr(
        "soclens.web.api_settings.hydrate_secrets_from_store",
        lambda **_kw: {"rf_api_token": "hydrated-val"},
    )
    hyd_resp = authed_v28_client.client.post(
        "/api/settings/hydrate-secrets",
        json={"force": True},
        headers=authed_v28_client.headers,
    )
    assert hyd_resp.status_code == 200
    hyd_body = hyd_resp.json()
    assert hyd_body["ok"] is True
    assert "rf_api_token" in hyd_body["hydrated_keys"]
    assert "hydrated-val" not in hyd_resp.text

    health_resp = authed_v28_client.client.get("/api/settings/health")
    assert health_resp.status_code == 200
    health_body = health_resp.json()
    assert health_body["ok"] is True
    services: Any = health_body["services"]
    services_by_id = (
        {s["id"]: s for s in services} if isinstance(services, list) else dict(services)
    )
    expected_ids = {
        "recorded_future",
        "splunk",
        "splunk_es",
        "sentinelone",
        "database",
        "ai",
    }
    assert expected_ids <= set(services_by_id)
    for sid in expected_ids:
        entry = services_by_id[sid]
        assert entry["status"]
        assert entry["latency_ms"] >= 0
        assert isinstance(entry["detail"], str) and len(entry["detail"]) > 0
        assert isinstance(entry["access_denied"], bool)

    authed_v28_client.runtime.api_access.record_denial(
        "alerts_v3",
        credential_fp=credential_fingerprint("test-rf-token"),
        status_code=403,
        reason="Simulated RF entitlement denial",
    )
    authed_v28_client.mocks["rf"].queue_fault("/alert/", 403, body={"error": "Forbidden"})

    refreshed = authed_v28_client.client.get("/api/settings/health?refresh=1")
    assert refreshed.status_code == 200
    ref_services = refreshed.json()["services"]
    ref_by_id = (
        {s["id"]: s for s in ref_services}
        if isinstance(ref_services, list)
        else dict(ref_services)
    )
    assert ref_by_id["recorded_future"]["access_denied"] is True


@pytest.mark.feature("F15")
def test_ai_policy_32_tool_gate_and_learning_mode_sse(
    authed_admin_client: V28ClientBundle,
) -> None:
    """Verify GET/PATCH/POST /api/ai/policy exposes 32 read-only tools and persists updates."""
    get_resp = authed_admin_client.client.get("/api/ai/policy")
    assert get_resp.status_code == 200
    get_body = get_resp.json()
    assert get_body["ok"] is True
    assert len(get_body["readonly_tools"]) == 32
    assert set(get_body["readonly_tools"]) == set(READONLY_32_TOOLS)

    patch_resp = authed_admin_client.client.patch(
        "/api/ai/policy",
        json={"disabled_tools": ["s1_dv_query", "splunk_search"], "learning_mode": "auto"},
        headers=authed_admin_client.headers,
    )
    assert patch_resp.status_code == 200
    patch_body = patch_resp.json()
    assert patch_body["policy"]["disabled_tools"] == ["s1_dv_query", "splunk_search"]
    assert patch_body["policy"]["learning_mode"] == "auto"

    post_resp = authed_admin_client.client.post(
        "/api/ai/policy",
        json={"disabled_tools": [], "learning_mode": "manual"},
        headers=authed_admin_client.headers,
    )
    assert post_resp.status_code == 200

    confirm_resp = authed_admin_client.client.get("/api/ai/policy")
    assert confirm_resp.status_code == 200
    assert confirm_resp.json()["policy"]["disabled_tools"] == []
    assert confirm_resp.json()["policy"]["learning_mode"] == "manual"


@pytest.mark.feature("F15")
def test_ai_kill_switch_toggle_and_models_discovery(
    authed_admin_client: V28ClientBundle,
) -> None:
    """Verify AI Kill Switch engage/resume and GET /api/ai/models?probe=1 discovery."""
    engage = authed_admin_client.client.post(
        "/api/ai/kill-switch",
        json={"active": True},
        headers=authed_admin_client.headers,
    )
    assert engage.status_code == 200
    assert engage.json()["ai_kill_switch_active"] is True
    assert authed_admin_client.client.get("/api/status").json()["ai_kill_switch_active"] is True

    resume = authed_admin_client.client.post(
        "/api/ai/kill-switch",
        json={"active": False},
        headers=authed_admin_client.headers,
    )
    assert resume.status_code == 200
    assert resume.json()["ai_kill_switch_active"] is False

    models_resp = authed_admin_client.client.get("/api/ai/models?probe=1&provider=openai")
    assert models_resp.status_code == 200
    models_body = models_resp.json()
    assert models_body["ok"] is True
    discovered_names = {
        str(name)
        for entry in models_body["discovered"]
        for name in (entry.get("models") or [])
    }
    assert "qwen2.5-coder:7b" in discovered_names
    tmpl_ids = {t["id"] for t in models_body["templates"]}
    assert {"concise_ticket_note", "detailed_incident_report", "ioc_7d_hunt"} <= tmpl_ids
