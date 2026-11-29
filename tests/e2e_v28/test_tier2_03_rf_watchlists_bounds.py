"""Tier 2 boundary & rejection E2E tests for Recorded Future Watchlists & Alert Closeout (Area 3)."""

from __future__ import annotations

import pytest

from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import RF_OFFICIAL_57_TAG_SLUGS

pytestmark = [pytest.mark.e2e, pytest.mark.tier2]


@pytest.mark.feature("F17")
def test_rf_watchlists_require_admin_and_double_confirmed(
    authed_v28_client: V28ClientBundle,
    authed_admin_client: V28ClientBundle,
) -> None:
    """Verify /api/admin/watchlists rejects non-admin (403) and unconfirmed mutations (400)."""
    non_admin_get = authed_v28_client.client.get("/api/admin/watchlists")
    assert non_admin_get.status_code == 403
    assert non_admin_get.json()["ok"] is False

    non_admin_post = authed_v28_client.client.post(
        "/api/admin/watchlists",
        json={"action": "create_list", "name": "Nope", "list_type": "entity", "double_confirmed": True},
        headers=authed_v28_client.headers,
    )
    assert non_admin_post.status_code == 403
    assert authed_v28_client.mocks["rf"].requests_log == []

    unconfirmed_mutations = (
        {"action": "create_list", "name": "Unconfirmed List", "list_type": "entity"},
        {"action": "add_entity", "list_id": "report:wl-entity-1", "entity": "203.0.113.5"},
        {"action": "remove_entity", "list_id": "report:wl-entity-1", "entity": "ip:198.51.100.42"},
        {
            "action": "bulk_annotate",
            "list_id": "report:wl-entity-1",
            "items": [{"entity_id": "ip:198.51.100.42", "annotation": "test"}],
        },
        {
            "action": "bulk_remove",
            "list_id": "report:wl-entity-1",
            "entities": ["ip:198.51.100.42"],
        },
        {
            "action": "replace_tags",
            "list_id": "report:wl-company-1",
            "entity_id": "comp:AcmeVendor",
            "tags": ["tier1"],
        },
    )
    for payload in unconfirmed_mutations:
        resp = authed_admin_client.client.post(
            "/api/admin/watchlists",
            json=payload,
            headers=authed_admin_client.headers,
        )
        assert resp.status_code == 400, f"Expected 400 without double_confirmed for {payload['action']}"
        assert resp.json()["ok"] is False

    assert [r for r in authed_admin_client.mocks["rf"].requests_log if r["method"] != "GET"] == []


@pytest.mark.feature("F17")
def test_rf_watchlists_create_list_rejects_invalid_type_and_empty_name(
    authed_admin_client: V28ClientBundle,
) -> None:
    """Reject unknown ListType values and empty/blank names on create_list."""
    bad_payloads = (
        {"action": "create_list", "name": "Bad Type List", "list_type": "malicious_type", "double_confirmed": True},
        {"action": "create_list", "name": "Bad Prefix Type", "list_type": "vuln", "double_confirmed": True},
        {"action": "create_list", "name": "", "list_type": "entity", "double_confirmed": True},
        {"action": "create_list", "name": "   \t ", "list_type": "entity", "double_confirmed": True},
    )
    for payload in bad_payloads:
        resp = authed_admin_client.client.post(
            "/api/admin/watchlists",
            json=payload,
            headers=authed_admin_client.headers,
        )
        assert resp.status_code == 400
        assert resp.json()["ok"] is False

    assert authed_admin_client.mocks["rf"].requests_for("/list/create", method="POST") == []


@pytest.mark.feature("F17")
def test_rf_watchlists_replace_tags_rejects_more_than_9_tags(
    authed_admin_client: V28ClientBundle,
) -> None:
    """replace_tags with 10 official tags (> 9 limit) returns 400 and makes zero entity/tags wire calls."""
    ten_tags = list(RF_OFFICIAL_57_TAG_SLUGS[:10])
    assert len(ten_tags) == 10

    resp = authed_admin_client.client.post(
        "/api/admin/watchlists",
        json={
            "action": "replace_tags",
            "list_id": "report:wl-company-1",
            "entity": "comp:AcmeVendor",
            "entity_id": "comp:AcmeVendor",
            "tags": ten_tags,
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert resp.status_code == 400
    body = resp.json()
    assert body["ok"] is False
    err_low = str(body.get("error") or "").lower()
    assert "unknown watchlist action" not in err_low, f"Pre-M2 fallback error leaked: {err_low}"
    assert "list_id and entity are required" not in err_low, (
        f"Pre-M2 parameter check masked replace_tags: {err_low}"
    )
    assert any(tok in err_low for tok in ("9", "max", "limit", "too many", "tag")), (
        f"Expected max-9-tags validation error, got: {err_low}"
    )

    tag_wire_calls = [
        r
        for r in authed_admin_client.mocks["rf"].requests_for("/list/")
        if "/entity/tags" in r["path"]
    ]
    assert tag_wire_calls == []


@pytest.mark.feature("F17")
def test_rf_watchlists_replace_tags_rejects_invalid_slug_and_non_company_lists(
    authed_admin_client: V28ClientBundle,
) -> None:
    """Reject non-official tag slugs (400) and reject replace_tags on non-company lists (400/403)."""
    bad_slug_resp = authed_admin_client.client.post(
        "/api/admin/watchlists",
        json={
            "action": "replace_tags",
            "list_id": "report:wl-company-1",
            "entity": "comp:AcmeVendor",
            "entity_id": "comp:AcmeVendor",
            "tags": ["tier1", "not_an_official_slug"],
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert bad_slug_resp.status_code == 400
    bad_slug_body = bad_slug_resp.json()
    assert bad_slug_body["ok"] is False
    bad_slug_err = str(bad_slug_body.get("error") or "").lower()
    assert "unknown watchlist action" not in bad_slug_err, (
        f"Pre-M2 fallback error leaked: {bad_slug_err}"
    )
    assert "list_id and entity are required" not in bad_slug_err, (
        f"Pre-M2 parameter check masked replace_tags: {bad_slug_err}"
    )
    assert any(
        tok in bad_slug_err for tok in ("slug", "tag", "invalid", "official", "allowed", "unknown")
    ), f"Expected invalid-slug validation error, got: {bad_slug_err}"

    tag_wire_calls = [
        r
        for r in authed_admin_client.mocks["rf"].requests_for("/list/")
        if "/entity/tags" in r["path"]
    ]
    assert tag_wire_calls == []

    # Non-company lists (entity & brand) must reject tag updates
    for non_company_list, entity_id in (
        ("report:wl-entity-1", "ip:198.51.100.42"),
        ("report:wl-brand-1", "hash:" + ("a" * 64)),
    ):
        resp = authed_admin_client.client.post(
            "/api/admin/watchlists",
            json={
                "action": "replace_tags",
                "list_id": non_company_list,
                "entity": entity_id,
                "entity_id": entity_id,
                "tags": ["tier1"],
                "double_confirmed": True,
            },
            headers=authed_admin_client.headers,
        )
        assert resp.status_code in (400, 403)
        body = resp.json()
        assert body["ok"] is False
        err_low = str(body.get("error") or "").lower()
        assert "unknown watchlist action" not in err_low, (
            f"Pre-M2 fallback error leaked: {err_low}"
        )
        assert "list_id and entity are required" not in err_low, (
            f"Pre-M2 parameter check masked replace_tags: {err_low}"
        )
        assert any(
            tok in err_low
            for tok in ("company", "list type", "list_type", "not enabled", "only", "tag")
        ), f"Expected company-only validation error for {non_company_list}, got: {err_low}"


@pytest.mark.feature("F17")
@pytest.mark.parametrize(
    "non_hash_indicator",
    [
        "198.51.100.10",
        "evil.example",
        "https://evil.example/logo.png",
        "ip:198.51.100.10",
        "idn:evil.example",
    ],
)
def test_rf_watchlists_brand_list_rejects_non_hash_indicators(
    authed_admin_client: V28ClientBundle,
    non_hash_indicator: str,
) -> None:
    """Brand lists accept Hash entities only; IP/domain/URL indicators must be rejected locally with 400."""
    rf_mock = authed_admin_client.mocks["rf"]
    initial_entities = dict(rf_mock.state["lists"]["report:wl-brand-1"]["entities"])

    resp = authed_admin_client.client.post(
        "/api/admin/watchlists",
        json={
            "action": "add_entity",
            "list_id": "report:wl-brand-1",
            "entity": non_hash_indicator,
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert resp.status_code == 400
    body = resp.json()
    assert body["ok"] is False
    err_low = str(body.get("error") or "").lower()
    assert any(tok in err_low for tok in ("hash", "brand")), (
        f"Expected brand Hash-only error for {non_hash_indicator!r}, got: {err_low}"
    )
    assert rf_mock.requests_for("/list/report:wl-brand-1/entity/add") == []
    assert rf_mock.state["lists"]["report:wl-brand-1"]["entities"] == initial_entities


@pytest.mark.feature("F17")
def test_rf_watchlists_text_list_rejects_all_write_actions(
    authed_admin_client: V28ClientBundle,
) -> None:
    """Text lists are strictly read-only; all write actions return 400 locally with zero entity wire calls."""
    rf_mock = authed_admin_client.mocks["rf"]
    initial_text_entries = list(rf_mock.state["lists"]["report:wl-text-1"]["text_entries"])

    write_payloads = (
        {"action": "add_entity", "list_id": "report:wl-text-1", "entity": "evil.example", "double_confirmed": True},
        {"action": "remove_entity", "list_id": "report:wl-text-1", "entity": "soclens-portal", "double_confirmed": True},
        {
            "action": "bulk_annotate",
            "list_id": "report:wl-text-1",
            "items": [{"entity_id": "soclens-portal", "annotation": "test"}],
            "double_confirmed": True,
        },
        {
            "action": "bulk_remove",
            "list_id": "report:wl-text-1",
            "entities": ["soclens-portal"],
            "double_confirmed": True,
        },
        {
            "action": "replace_tags",
            "list_id": "report:wl-text-1",
            "entity": "soclens-portal",
            "entity_id": "soclens-portal",
            "tags": ["tier1"],
            "double_confirmed": True,
        },
    )
    for payload in write_payloads:
        resp = authed_admin_client.client.post(
            "/api/admin/watchlists",
            json=payload,
            headers=authed_admin_client.headers,
        )
        assert resp.status_code == 400, f"Expected 400 on text list for {payload['action']}"
        body = resp.json()
        assert body["ok"] is False
        err_low = str(body.get("error") or "").lower()
        assert "unknown watchlist action" not in err_low, (
            f"Pre-M2 fallback error leaked for {payload['action']}: {err_low}"
        )
        assert "list_id and entity are required" not in err_low, (
            f"Pre-M2 parameter check masked {payload['action']}: {err_low}"
        )
        assert any(tok in err_low for tok in ("text", "read-only", "readonly", "read only")), (
            f"Expected text read-only error for {payload['action']}, got: {err_low}"
        )

    assert rf_mock.requests_for("/list/report:wl-text-1/entity/") == []
    assert rf_mock.state["lists"]["report:wl-text-1"]["text_entries"] == initial_text_entries


@pytest.mark.feature("F11")
def test_rf_alerts_close_rejects_invalid_kind_or_missing_id(
    authed_v28_client: V28ClientBundle,
) -> None:
    """POST /api/rf/alerts/close rejects unknown alert_kind or blank/missing id with 400."""
    bad_payloads = (
        {"alert_kind": "unknown_kind", "id": "task:pb-dom-001", "status": "Dismissed"},
        {"alert_kind": "", "id": "task:pb-dom-001", "status": "Dismissed"},
        {"alert_kind": "playbook", "id": "", "status": "Dismissed"},
        {"alert_kind": "playbook", "id": "   ", "status": "Dismissed"},
        {"alert_kind": "classic", "status": "Resolved"},
        {"alert_kind": "case", "id": None, "status": "Closed"},
    )
    for payload in bad_payloads:
        resp = authed_v28_client.client.post(
            "/api/rf/alerts/close",
            json=payload,
            headers=authed_v28_client.headers,
        )
        assert resp.status_code == 400
        assert resp.json()["ok"] is False

    assert authed_v28_client.mocks["rf"].requests_log == []


@pytest.mark.feature("F11")
def test_rf_alerts_close_playbook_never_sends_category_on_wire(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Playbook alert closeout must never transmit 'category' to PUT /playbook-alert/common/{id}."""
    resp = authed_v28_client.client.post(
        "/api/rf/alerts/close",
        json={
            "alert_kind": "playbook",
            "id": "task:pb-dom-001",
            "category": "domain_abuse",
            "status": "Dismissed",
            "priority": "Moderate",
            "note": "Lookalike domain verified benign.\nCustomer registered domain.\nClosing playbook alert.",
        },
        headers=authed_v28_client.headers,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True

    put_reqs = authed_v28_client.mocks["rf"].requests_for(
        "/playbook-alert/common/task%3Apb-dom-001",
        method="PUT",
    )
    assert len(put_reqs) == 1
    assert isinstance(put_reqs[0]["json"], dict)
    assert "category" not in put_reqs[0]["json"]
