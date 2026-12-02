"""Tier 1 E2E tests — Area 3 (F11, F17): RF 21-ListType Watchlists & Alert/Case Closeout."""

from __future__ import annotations

import socket

import pytest

from soclens.events import CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK
from tests.e2e_v28.conftest import V28ClientBundle
from tests.e2e_v28.mocks import RF_OFFICIAL_21_LIST_TYPES, RF_OFFICIAL_57_TAG_SLUGS

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.tier1,
    pytest.mark.feature("F11"),
    pytest.mark.feature("F17"),
]


@pytest.mark.feature("F17")
def test_watchlists_get_lists_all_21_types_and_type_aware_details(
    authed_admin_client: V28ClientBundle,
) -> None:
    """GET /api/admin/watchlists queries all 21 ListTypes and returns type-aware list details."""
    r_all = authed_admin_client.client.get("/api/admin/watchlists")
    assert r_all.status_code == 200
    all_body = r_all.json()
    assert all_body["ok"] is True
    list_ids = {item.get("id") for item in all_body["lists"]}
    assert {
        "report:wl-entity-1",
        "report:wl-company-1",
        "report:wl-brand-1",
        "report:wl-text-1",
    } <= list_ids

    rf_mock = authed_admin_client.mocks["rf"]
    search_reqs = rf_mock.requests_for("/list/search", method="POST")
    queried_types = {
        req["json"].get("type")
        for req in search_reqs
        if isinstance(req.get("json"), dict) and req["json"].get("type")
    }
    assert set(RF_OFFICIAL_21_LIST_TYPES) <= queried_types

    r_company = authed_admin_client.client.get("/api/admin/watchlists?list_id=report:wl-company-1")
    assert r_company.status_code == 200
    comp_body = r_company.json()
    assert comp_body["list_type"] == "company"
    assert len(comp_body["available_company_tags"]) == 57
    assert set(comp_body["available_company_tags"]) == set(RF_OFFICIAL_57_TAG_SLUGS)
    comp_entries = comp_body["entities"]
    assert any(
        (e.get("entity") or {}).get("id") == "comp:AcmeVendor"
        and {"tier1", "3rd_party"} <= {t.get("name") if isinstance(t, dict) else t for t in e.get("tags", [])}
        for e in comp_entries
    )

    r_text = authed_admin_client.client.get("/api/admin/watchlists?list_id=report:wl-text-1")
    assert r_text.status_code == 200
    text_body = r_text.json()
    assert text_body["list_type"] == "text"
    assert text_body["read_only"] is True
    assert text_body["text_entries"] == ["soclens-portal", "acme-corp-login"]

    r_entity = authed_admin_client.client.get("/api/admin/watchlists?list_id=report:wl-entity-1")
    assert r_entity.status_code == 200
    ent_body = r_entity.json()
    assert ent_body["list_type"] == "entity"
    assert ent_body["read_only"] is False
    assert any((e.get("entity") or {}).get("id") == "ip:198.51.100.42" for e in ent_body["entities"])


@pytest.mark.feature("F17")
def test_watchlists_create_list_and_match_entity_disambiguation(
    authed_admin_client: V28ClientBundle,
) -> None:
    """create_list supports non-entity ListTypes (supplier) and match_entity disambiguates names."""
    r_create = authed_admin_client.client.post(
        "/api/admin/watchlists",
        json={
            "action": "create_list",
            "name": "V28 Tier1 Suppliers",
            "list_type": "supplier",
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert r_create.status_code == 200
    create_body = r_create.json()
    assert create_body["ok"] is True
    assert create_body["result"]["type"] == "supplier"

    rf_mock = authed_admin_client.mocks["rf"]
    create_reqs = rf_mock.requests_for("/list/create", method="POST")
    assert any(
        req["json"] == {"name": "V28 Tier1 Suppliers", "type": "supplier"}
        for req in create_reqs
    )

    r_match = authed_admin_client.client.post(
        "/api/admin/watchlists",
        json={
            "action": "match_entity",
            "name": "AsyncRAT",
            "entity_types": ["Malware"],
        },
        headers=authed_admin_client.headers,
    )
    assert r_match.status_code == 200
    match_body = r_match.json()
    assert match_body["ok"] is True
    matches = match_body["matches"]
    assert any(
        c.get("id") == "Yzaz0L" and c.get("name") == "AsyncRAT" and c.get("type") == "Malware"
        for c in matches
    )
    assert rf_mock.requests_for("/entity-match/match", method="POST")


@pytest.mark.feature("F17")
def test_watchlists_add_entity_preserves_shapes_and_bulk_annotate_context(
    authed_admin_client: V28ClientBundle,
) -> None:
    """add_entity preserves v1/v2 payload shapes with context.annotation and bulk_annotate updates it."""
    r_dom = authed_admin_client.client.post(
        "/api/admin/watchlists",
        json={
            "action": "add_entity",
            "list_id": "report:wl-entity-1",
            "entity": "evil.example",
            "context": {"annotation": "Phishing C2"},
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert r_dom.status_code == 200

    r_ip = authed_admin_client.client.post(
        "/api/admin/watchlists",
        json={
            "action": "add_entity",
            "list_id": "report:wl-entity-1",
            "entity": "198.51.100.10",
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert r_ip.status_code == 200

    r_idn = authed_admin_client.client.post(
        "/api/admin/watchlists",
        json={
            "action": "add_entity",
            "list_id": "report:wl-entity-1",
            "entity": "idn:sub.evil.example",
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert r_idn.status_code == 200

    r_bulk = authed_admin_client.client.post(
        "/api/admin/watchlists",
        json={
            "action": "bulk_annotate",
            "list_id": "report:wl-entity-1",
            "items": [{"entity_id": "ip:198.51.100.42", "annotation": "Updated C2 annotation"}],
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert r_bulk.status_code == 200
    assert r_bulk.json()["ok"] is True

    rf_mock = authed_admin_client.mocks["rf"]
    add_reqs = rf_mock.requests_for("/list/report:wl-entity-1/entity/add", method="POST")
    sent_payloads = [req["json"] for req in add_reqs]
    assert {
        "entity": {"type": "InternetDomainName", "name": "evil.example"},
        "context": {"annotation": "Phishing C2"},
    } in sent_payloads
    assert {"entity": {"type": "IpAddress", "name": "198.51.100.10"}} in sent_payloads
    assert {"entity": {"id": "idn:sub.evil.example"}} in sent_payloads

    ent_record = rf_mock.state["lists"]["report:wl-entity-1"]["entities"]["ip:198.51.100.42"]
    assert ent_record["context"]["annotation"] == "Updated C2 annotation"


@pytest.mark.feature("F17")
def test_watchlists_company_replace_tags_uses_post_and_official_slugs(
    authed_admin_client: V28ClientBundle,
) -> None:
    """replace_tags on a company list uses POST (never PUT) with <=9 official tag slugs."""
    tags = [
        "tier0",
        "critical",
        "3rd_party",
        "cyber_vendor",
        "gdpr",
        "iso_27001",
        "pii",
        "cloud",
        "production",
    ]
    assert len(tags) == 9
    assert set(tags) <= set(RF_OFFICIAL_57_TAG_SLUGS)

    resp = authed_admin_client.client.post(
        "/api/admin/watchlists",
        json={
            "action": "replace_tags",
            "list_id": "report:wl-company-1",
            "entity_id": "comp:AcmeVendor",
            "tags": tags,
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert resp.status_code == 200
    assert resp.json()["ok"] is True

    rf_mock = authed_admin_client.mocks["rf"]
    tag_reqs = rf_mock.requests_for("/list/report:wl-company-1/entity/tags")
    assert len(tag_reqs) == 1
    assert tag_reqs[0]["method"] == "POST"
    assert tag_reqs[0]["json"] == {
        "entity": {"id": "comp:AcmeVendor"},
        "tags": tags,
    }
    assert rf_mock.state["lists"]["report:wl-company-1"]["tags_by_entity"]["comp:AcmeVendor"] == tags


@pytest.mark.feature("F17")
def test_watchlists_dns_check_flags_non_resolving_domains_for_noninternet(
    authed_admin_client: V28ClientBundle,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """dns_check detects non-resolving domains and surfaces [noninternet] annotation candidates."""
    for dom in ("live.example.test", "dead.example.test"):
        add_r = authed_admin_client.client.post(
            "/api/admin/watchlists",
            json={
                "action": "add_entity",
                "list_id": "report:wl-entity-1",
                "entity": dom,
                "double_confirmed": True,
            },
            headers=authed_admin_client.headers,
        )
        assert add_r.status_code == 200

    def _fake_gethostbyname(host: str) -> str:
        if host == "live.example.test":
            return "93.184.216.34"
        raise socket.gaierror(f"NXDOMAIN for {host}")

    monkeypatch.setattr(socket, "gethostbyname", _fake_gethostbyname)

    resp = authed_admin_client.client.post(
        "/api/admin/watchlists",
        json={"action": "dns_check", "list_id": "report:wl-entity-1"},
        headers=authed_admin_client.headers,
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    live_names = [d["name"] for d in body["live"]]
    non_resolving_names = [d["name"] for d in body["non_resolving"]]
    assert "live.example.test" in live_names
    assert any(
        d["name"] == "live.example.test" and d["ip"] == "93.184.216.34"
        for d in body["live"]
    )
    assert "dead.example.test" in non_resolving_names
    assert "dead.example.test" in body["candidates_for_noninternet_annotation"]


@pytest.mark.feature("F11")
def test_rf_alerts_close_playbook_classic_and_case_updates_cache(
    authed_v28_client: V28ClientBundle,
) -> None:
    """POST /api/rf/alerts/close updates playbook (no category=), classic v2, case, and alert_cache."""
    rt = authed_v28_client.runtime
    rt.alert_cache.put(
        CACHE_SOURCE_RF,
        [{"id": "rf-alert-v3-1", "title": "High Risk C2 IP Detected", "status": "New"}],
    )
    rt.alert_cache.put(
        CACHE_SOURCE_RF_PLAYBOOK,
        [{"id": "task:pb-dom-001", "category": "domain_abuse", "status": "New"}],
    )

    r_pb = authed_v28_client.client.post(
        "/api/rf/alerts/close",
        json={
            "alert_kind": "playbook",
            "id": "task:pb-dom-001",
            "category": "domain_abuse",
            "status": "Resolved",
            "priority": "Moderate",
            "reopen": "SignificantUpdates",
            "note": "Closed playbook alert\nVerified sinkholed\nNo customer impact",
        },
        headers=authed_v28_client.headers,
    )
    assert r_pb.status_code == 200
    assert r_pb.json()["ok"] is True

    r_classic = authed_v28_client.client.post(
        "/api/rf/alerts/close",
        json={
            "alert_kind": "classic",
            "id": "rf-alert-v3-1",
            "status": "Resolved",
            "note": "Closed classic alert\nIOC blocked\nConfirmed TP",
        },
        headers=authed_v28_client.headers,
    )
    assert r_classic.status_code == 200
    assert r_classic.json()["ok"] is True

    r_case = authed_v28_client.client.post(
        "/api/rf/alerts/close",
        json={
            "alert_kind": "case",
            "id": "case-rf-1",
            "status": "Closed",
            "priority": "Low",
            "note": "Closed RF case\nInfrastructure taken down",
        },
        headers=authed_v28_client.headers,
    )
    assert r_case.status_code == 200
    assert r_case.json()["ok"] is True

    rf_mock = authed_v28_client.mocks["rf"]
    pb_reqs = rf_mock.requests_for("/playbook-alert/common/task%3Apb-dom-001", method="PUT")
    assert len(pb_reqs) >= 1
    assert all("category" not in r["json"] for r in pb_reqs)
    assert rf_mock.state["playbook_alerts"]["task:pb-dom-001"]["status"] == "Resolved"

    classic_reqs = rf_mock.requests_for("/alert/v2/update", method="POST")
    assert len(classic_reqs) >= 1
    assert classic_reqs[-1]["json"][0]["id"] == "rf-alert-v3-1"
    assert classic_reqs[-1]["json"][0]["statusInPortal"] == "Resolved"

    case_reqs = rf_mock.requests_for("/case/update")
    assert len(case_reqs) >= 1
    assert case_reqs[-1]["json"]["id"] == "case-rf-1"
    assert case_reqs[-1]["json"]["status"] == "Closed"

    rf_cached = rt.alert_cache.get(CACHE_SOURCE_RF)
    pb_cached = rt.alert_cache.get(CACHE_SOURCE_RF_PLAYBOOK)
    assert rf_cached is not None and rf_cached.items[0]["status"] == "Resolved"
    assert pb_cached is not None and pb_cached.items[0]["status"] == "Resolved"


@pytest.mark.feature("F11")
def test_rf_alerts_close_dry_run_and_rf_alerts_lookup_routes(
    authed_dry_run_client: V28ClientBundle,
    authed_v28_client: V28ClientBundle,
) -> None:
    """dry_run on /api/rf/alerts/close skips wire calls; /api/rf/alerts and /api/rf/lookup succeed."""
    r_dry = authed_dry_run_client.client.post(
        "/api/rf/alerts/close",
        json={
            "alert_kind": "playbook",
            "id": "task:pb-dom-001",
            "status": "Resolved",
            "dry_run": True,
        },
        headers=authed_dry_run_client.headers,
    )
    assert r_dry.status_code == 200
    dry_body = r_dry.json()
    assert dry_body["ok"] is True
    assert dry_body["dry_run"] is True
    assert authed_dry_run_client.mocks["rf"].requests_for("/playbook-alert/common/") == []

    r_v3 = authed_v28_client.client.get("/api/rf/alerts?mode=alerts_v3&live=1")
    assert r_v3.status_code == 200
    v3_body = r_v3.json()
    assert v3_body["ok"] is True
    assert any(item.get("id") == "rf-alert-v3-1" for item in v3_body["items"])

    r_pb = authed_v28_client.client.get("/api/rf/alerts?mode=playbook&live=1")
    assert r_pb.status_code == 200
    pb_body = r_pb.json()
    assert pb_body["ok"] is True
    assert any(
        item.get("id") == "task:pb-dom-001" or item.get("playbook_alert_id") == "task:pb-dom-001"
        for item in pb_body["items"]
    )

    r_lookup = authed_v28_client.client.post(
        "/api/rf/lookup",
        json={"entity_type": "ip", "value": "198.51.100.42"},
        headers=authed_v28_client.headers,
    )
    assert r_lookup.status_code == 200
    lookup_body = r_lookup.json()
    assert lookup_body["ok"] is True
    assert lookup_body["result"]["data"]["risk"]["score"] == 89
