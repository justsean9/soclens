"""Tier 1 E2E tests — Area 1 (F1): Auth Bootstrap, SecurityMiddleware & Secret Redaction."""

from __future__ import annotations

import json
from typing import Any

import pytest

from soclens.core_config.settings import get_setting_with_source, save_profile_settings
from soclens.web.security import redact_web_payload
from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import exchange_web_auth

pytestmark = [pytest.mark.e2e, pytest.mark.tier1, pytest.mark.feature("F1")]


def test_bootstrap_token_exchange_and_session_endpoint(make_v28_client: Any) -> None:
    """Bootstrap token exchange issues HttpOnly SameSite=Strict cookie, CSRF token, and session."""
    client, _app, token = make_v28_client(admin_enabled=False, bound_port=8765)

    resp = client.post("/api/auth/exchange", json={"token": token})
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["admin_enabled"] is False
    assert isinstance(body["csrf_token"], str) and len(body["csrf_token"]) >= 20
    assert "version" in body and body["version"]

    set_cookie = resp.headers.get("set-cookie", "")
    assert "soclens_session=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=Strict" in set_cookie
    assert "Path=/" in set_cookie
    assert "soclens_session" in client.cookies
    assert resp.headers.get("cache-control") == "no-store"

    sess = client.get("/api/auth/session")
    assert sess.status_code == 200
    sess_body = sess.json()
    assert sess_body["ok"] is True
    assert sess_body["admin_enabled"] is False
    assert sess_body["csrf_token"] == body["csrf_token"]
    assert sess.headers.get("cache-control") == "no-store"


def test_csrf_header_required_for_state_changing_methods(
    authed_admin_client: V28ClientBundle,
) -> None:
    """State-changing POST/PATCH routes reject missing CSRF and succeed with X-SOCLens-Token."""
    missing_csrf = authed_admin_client.client.post(
        "/api/workspace/layout",
        json={"mode": "tabbed", "state": {"view": "free_chat"}},
    )
    assert missing_csrf.status_code == 403
    assert missing_csrf.json()["ok"] is False

    valid_post = authed_admin_client.client.post(
        "/api/workspace/layout",
        json={"mode": "tabbed", "state": {"view": "free_chat"}},
        headers=authed_admin_client.headers,
    )
    assert valid_post.status_code == 200
    assert valid_post.json()["ok"] is True

    valid_patch = authed_admin_client.client.patch(
        "/api/ai/policy",
        json={"learning_mode": "manual"},
        headers=authed_admin_client.headers,
    )
    assert valid_patch.status_code == 200
    patch_body = valid_patch.json()
    assert patch_body["ok"] is True
    assert patch_body["policy"]["learning_mode"] == "manual"


def test_loopback_host_origin_and_sec_fetch_site_allowed_variants(
    make_v28_client: Any,
) -> None:
    """SecurityMiddleware permits 127.0.0.1, localhost, and [::1] loopback variants on bound port."""
    client, _app, token = make_v28_client(bound_port=8765)
    hdrs = exchange_web_auth(client, token)

    r_localhost = client.get(
        "/api/status",
        headers={
            "Host": "localhost:8765",
            "Origin": "http://localhost:8765",
            "Sec-Fetch-Site": "same-origin",
        },
    )
    assert r_localhost.status_code == 200
    assert r_localhost.json()["ok"] is True

    r_ipv6 = client.get(
        "/api/status",
        headers={
            "Host": "[::1]:8765",
            "Origin": "http://[::1]:8765",
            "Sec-Fetch-Site": "none",
        },
    )
    assert r_ipv6.status_code == 200
    assert r_ipv6.json()["ok"] is True

    r_ipv4_post = client.post(
        "/api/workspace/layout",
        json={"layout": {"active_view": "queue_closeout"}},
        headers={
            **hdrs,
            "Host": "127.0.0.1:8765",
            "Origin": "http://127.0.0.1:8765",
            "Sec-Fetch-Site": "same-origin",
        },
    )
    assert r_ipv4_post.status_code == 200
    assert r_ipv4_post.json()["ok"] is True


def test_settings_masks_secrets_and_exposes_value_type_and_choices(
    authed_admin_client: V28ClientBundle,
) -> None:
    """GET /api/settings masks secrets to '********' and exposes value_type and choices."""
    save_profile_settings(
        {
            "rf_api_token": "rf-secret-xyz-998877",
            "db_password": "DbSecret!Password99",
            "db_backend": "sqlite",
            "rf_llm_provider": "openai",
        }
    )

    res = authed_admin_client.client.get("/api/settings")
    assert res.status_code == 200
    assert "rf-secret-xyz-998877" not in res.text
    assert "DbSecret!Password99" not in res.text
    assert "998877" not in res.text

    body = res.json()
    assert body["ok"] is True
    by_key = {item["key"]: item for item in body["settings"]}

    assert by_key["rf_api_token"]["value"] == "********"
    assert by_key["rf_api_token"]["configured"] is True
    assert by_key["rf_api_token"]["secret"] is True

    assert by_key["db_password"]["value"] == "********"
    assert by_key["db_password"]["configured"] is True
    assert by_key["db_password"]["secret"] is True

    for item in body["settings"]:
        assert "value_type" in item and isinstance(item["value_type"], str)
        assert "choices" in item and isinstance(item["choices"], list)

    assert {"sqlite", "postgres", "mysql"} <= set(by_key["db_backend"]["choices"])
    assert {"openai", "ollama"} <= set(by_key["rf_llm_provider"]["choices"])
    assert by_key["db_port"]["value_type"] == "int"


def test_settings_masked_placeholder_preserves_existing_secret_on_post(
    make_v28_client: Any,
) -> None:
    """Submitting '********' for a secret preserves the underlying saved secret value."""
    client, _app, token = make_v28_client(admin_enabled=True, wire_http_mocks=False)
    headers = exchange_web_auth(client, token)

    init_resp = client.post(
        "/api/settings",
        json={"settings": {"rf_api_token": "rf-preserve-secret-5544"}},
        headers=headers,
    )
    assert init_resp.status_code == 200
    assert "5544" not in init_resp.text

    upd_resp = client.post(
        "/api/settings",
        json={
            "settings": {
                "rf_api_token": "********",
                "rf_verify_ssl": "false",
            }
        },
        headers=headers,
    )
    assert upd_resp.status_code == 200
    assert "rf-preserve-secret-5544" not in upd_resp.text
    assert "5544" not in upd_resp.text

    val, _src = get_setting_with_source("rf_api_token")
    assert val == "rf-preserve-secret-5544"

    by_key = {item["key"]: item for item in upd_resp.json()["settings"]}
    assert by_key["rf_api_token"]["value"] == "********"
    assert by_key["rf_verify_ssl"]["value"] == "false"


def test_redact_web_payload_scrubs_nested_tokens_vault_refs_and_dsn_passwords() -> None:
    """redact_web_payload scrubs Bearer tokens, Vault refs, DSN credentials, and nested keys."""
    payload = {
        "Authorization": "Bearer super-secret-jwt-12345",
        "vault_ref": "vault://kv/prod/soclens/s1_token",
        "dsn": "postgresql+pg8000://socuser:MegaPass!42@db.corp.local:5432/soclens",
        "nested": [
            {
                "x_rftoken": "rf_tok_abc123456789",
                "ok_field": "safe-value",
            }
        ],
    }

    redacted = redact_web_payload(payload)
    serialized = json.dumps(redacted)

    assert "super-secret-jwt-12345" not in serialized
    assert "vault://kv/prod/soclens/s1_token" not in serialized
    assert "MegaPass!42" not in serialized
    assert "rf_tok_abc123456789" not in serialized
    assert redacted["nested"][0]["ok_field"] == "safe-value"
