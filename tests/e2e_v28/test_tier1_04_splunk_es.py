"""Tier 1 E2E tests — Area 4 (F8, F9, F12, F21): Splunk ES Findings, Closeout & ES 8.5–8.8 Detections."""

from __future__ import annotations

import json

import pytest

from tests.e2e_v28.conftest import V28ClientBundle

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.tier1,
    pytest.mark.feature("F8"),
    pytest.mark.feature("F9"),
    pytest.mark.feature("F12"),
    pytest.mark.feature("F21"),
]


@pytest.mark.feature("F8")
def test_splunk_es_notables_and_closing_schema_live_plus_refresh(
    authed_v28_client: V28ClientBundle,
) -> None:
    """Notables and closing-schema discover live conf-incident_review stanzas and support ?refresh=1."""
    splunk_mock = authed_v28_client.mocks["splunk"]
    splunk_mock.state["incident_review_statuses"].append(
        {
            "status": "7",
            "label": "Closed - Validated Change",
            "end": "1",
            "require_comment": True,
        }
    )

    r_notables = authed_v28_client.client.get("/api/splunk-es/notables?live=1")
    assert r_notables.status_code == 200
    notables_body = r_notables.json()
    assert notables_body["ok"] is True
    assert any(
        item.get("event_id") == "es-fnd-001"
        or item.get("finding_id") == "es-fnd-001@@notable@@1001"
        for item in notables_body["items"]
    )

    r_schema = authed_v28_client.client.get("/api/splunk-es/closing-schema")
    assert r_schema.status_code == 200
    schema_body = r_schema.json()
    assert schema_body["ok"] is True
    assert schema_body["source"] == "live"
    st_7 = next((s for s in schema_body["statuses"] if str(s.get("code")) == "7"), None)
    assert st_7 is not None
    assert st_7["label"] == "Closed - Validated Change"
    assert st_7["is_closed"] is True
    assert st_7["require_comment"] is True
    disp_ids = {d.get("id") for d in schema_body["dispositions"]}
    assert {f"disposition:{i}" for i in range(1, 7)} <= disp_ids

    splunk_mock.state["incident_review_statuses"].append(
        {"status": "8", "label": "Awaiting Vendor", "end": "0", "require_comment": False}
    )
    r_refresh = authed_v28_client.client.get("/api/splunk-es/closing-schema?refresh=1")
    assert r_refresh.status_code == 200
    refresh_body = r_refresh.json()
    assert any(
        str(s.get("code")) == "8" and s.get("label") == "Awaiting Vendor"
        for s in refresh_body["statuses"]
    )


@pytest.mark.feature("F9")
def test_splunk_es_action_hybrid_bulk_update_create_note_and_dry_run(
    authed_v28_client: V28ClientBundle,
) -> None:
    """POST /api/splunk-es/action previews in dry_run and executes MC v2 bulk_update + note live."""
    note = (
        "Trigger: Encoded PowerShell on wkstn-01.\n"
        "Evidence: Correlated S1 and RF IOC.\n"
        "Verdict: True Positive resolved."
    )
    base_payload = {
        "record_ids": ["es-fnd-001@@notable@@1001"],
        "status": "4",
        "disposition": "disposition:1",
        "owner": "soc_analyst",
        "comment": note,
        "create_investigation_note": True,
        "double_confirmed": True,
    }

    r_dry = authed_v28_client.client.post(
        "/api/splunk-es/action",
        json={**base_payload, "dry_run": True},
        headers=authed_v28_client.headers,
    )
    assert r_dry.status_code == 200
    dry_body = r_dry.json()
    assert dry_body["ok"] is True
    assert dry_body["dry_run"] is True
    assert "bulk_update" in dry_body["planned_endpoint"]
    assert "payload" in dry_body

    splunk_mock = authed_v28_client.mocks["splunk"]
    assert (
        splunk_mock.requests_for(
            "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update"
        )
        == []
    )

    r_live = authed_v28_client.client.post(
        "/api/splunk-es/action",
        json={**base_payload, "dry_run": False},
        headers=authed_v28_client.headers,
    )
    assert r_live.status_code == 200
    assert r_live.json()["ok"] is True

    bulk_reqs = splunk_mock.requests_for(
        "/servicesNS/nobody/missioncontrol/public/v2/investigations/bulk_update",
        method="POST",
    )
    assert len(bulk_reqs) >= 1
    note_reqs = splunk_mock.requests_for(
        "/servicesNS/nobody/missioncontrol/public/v2/investigations/es-fnd-001%40%40notable%40%401001/notes",
        method="POST",
    )
    assert len(note_reqs) == 1
    assert note_reqs[0]["json"]["content"] == note

    assert splunk_mock.state["findings"][0]["disposition"] == "disposition:1"
    assert splunk_mock.state["notes"]["es-fnd-001@@notable@@1001"][-1]["content"] == note


@pytest.mark.feature("F9")
def test_splunk_es_action_falls_back_to_es85_notable_update_when_mc_v2_disabled(
    authed_v28_client: V28ClientBundle,
) -> None:
    """When MC v2 is disabled (404), /api/splunk-es/action falls back to /services/notable_update."""
    splunk_mock = authed_v28_client.mocks["splunk"]
    splunk_mock.set_mc_v2_enabled(False)

    resp = authed_v28_client.client.post(
        "/api/splunk-es/action",
        json={
            "record_ids": ["es-fnd-001@@notable@@1001"],
            "status": "4",
            "disposition": "disposition:3",
            "owner": "soc_analyst",
            "comment": "Fallback 8.5 closeout\nLine 2\nLine 3",
            "double_confirmed": True,
        },
        headers=authed_v28_client.headers,
    )
    assert resp.status_code == 200
    assert resp.json()["ok"] is True

    fallback_reqs = splunk_mock.requests_for("/services/notable_update", method="POST")
    assert len(fallback_reqs) >= 1
    assert splunk_mock.state["findings"][0]["status"] == "4"
    assert splunk_mock.state["findings"][0]["disposition"] == "false_positive"


@pytest.mark.feature("F9")
@pytest.mark.feature("F12")
def test_splunk_es_correlation_toggle_and_readonly_spl_search(
    authed_admin_client: V28ClientBundle,
) -> None:
    """Correlation toggle uses POST (never PUT) and read-only SPL search executes cleanly."""
    r_toggle = authed_admin_client.client.post(
        "/api/splunk-es/correlation-toggle",
        json={
            "name": "Access - Brute Force Attempts - Rule",
            "enabled": False,
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert r_toggle.status_code == 200
    toggle_body = r_toggle.json()
    assert toggle_body["ok"] is True
    assert toggle_body["result"]["disabled"] is True

    splunk_mock = authed_admin_client.mocks["splunk"]
    assert splunk_mock.requests_for("/servicesNS/", method="PUT") == []
    assert splunk_mock.requests_for(
        "/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches/",
        method="POST",
    )

    r_search = authed_admin_client.client.post(
        "/api/splunk/search",
        json={
            "spl": "search index=notable | head 5",
            "earliest": "-24h",
            "latest": "now",
        },
        headers=authed_admin_client.headers,
    )
    assert r_search.status_code == 200
    search_body = r_search.json()
    assert search_body["ok"] is True
    assert any(
        row.get("event_id") == "es-fnd-001"
        for row in search_body["result"]["results"]
    )


@pytest.mark.feature("F21")
def test_admin_es_detections_list_ebd_fbd_and_3_state_mode_post_only(
    authed_admin_client: V28ClientBundle,
) -> None:
    """ES detections workbench lists EBD & FBD searches and toggles Testing/On/Off via POST only."""
    splunk_mock = authed_admin_client.mocks["splunk"]
    splunk_mock.state["saved_searches"].append(
        {
            "name": "Risk - Threshold Exceeded - Rule",
            "acl": {"app": "SplunkEnterpriseSecuritySuite", "owner": "nobody"},
            "content": {
                "search": "search index=risk | stats sum(risk_score) as risk_total by risk_object | where risk_total > 100",
                "disabled": False,
                "is_scheduled": True,
                "cron_schedule": "*/5 * * * *",
                "action.correlationsearch.enabled": "1",
                "action.correlationsearch.label": "Risk Threshold Exceeded",
                "action.risk": "1",
                "action.notable": "1",
                "action.risk.param._risk": json.dumps(
                    [{"risk_object_field": "src", "risk_object_type": "system", "risk_score": 50}]
                ),
            },
        }
    )

    r_list = authed_admin_client.client.get("/api/admin/es-detections")
    assert r_list.status_code == 200
    list_body = r_list.json()
    assert list_body["ok"] is True
    by_name = {d["name"]: d for d in list_body["detections"]}
    assert by_name["Access - Brute Force Attempts - Rule"]["detection_type"] == "EBD"
    assert by_name["Risk - Threshold Exceeded - Rule"]["detection_type"] == "FBD"

    det_name = "Risk - Threshold Exceeded - Rule"
    r_testing = authed_admin_client.client.post(
        "/api/admin/es-detections",
        json={
            "action": "set_mode",
            "name": det_name,
            "app": "SplunkEnterpriseSecuritySuite",
            "owner": "nobody",
            "mode": "Testing",
        },
        headers=authed_admin_client.headers,
    )
    assert r_testing.status_code == 200
    testing_body = r_testing.json()
    assert testing_body["ok"] is True
    testing_payload = testing_body["result"]["payload"]
    assert testing_payload["disabled"] == "0"
    assert testing_payload["is_scheduled"] == "1"
    assert testing_payload["action.notable"] == "0"
    assert testing_payload["action.risk"] == "0"
    assert testing_payload["action.test_notable"] == "1"
    assert testing_payload["action.test_risk"] == "1"

    r_on = authed_admin_client.client.post(
        "/api/admin/es-detections",
        json={
            "action": "set_mode",
            "name": det_name,
            "app": "SplunkEnterpriseSecuritySuite",
            "owner": "nobody",
            "mode": "On",
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert r_on.status_code == 200
    on_payload = r_on.json()["result"]["payload"]
    assert on_payload["action.notable"] == "1"
    assert on_payload["action.risk"] == "1"
    assert on_payload["action.test_notable"] == "0"
    assert on_payload["action.test_risk"] == "0"

    r_off = authed_admin_client.client.post(
        "/api/admin/es-detections",
        json={
            "action": "set_mode",
            "name": det_name,
            "app": "SplunkEnterpriseSecuritySuite",
            "owner": "nobody",
            "mode": "Off",
            "double_confirmed": True,
        },
        headers=authed_admin_client.headers,
    )
    assert r_off.status_code == 200
    assert r_off.json()["result"]["payload"]["disabled"] == "1"

    assert [r for r in splunk_mock.requests_log if r["method"] == "PUT" and "/saved/searches" in r["path"]] == []


@pytest.mark.feature("F21")
def test_admin_es_detections_update_rba_mitre_clone_and_diff_versions(
    authed_admin_client: V28ClientBundle,
) -> None:
    """ES detections update (RBA + MITRE), clone_version (Testing), and version diffing via GET list."""
    base_name = "Access - Brute Force Attempts - Rule"
    r_upd = authed_admin_client.client.post(
        "/api/admin/es-detections",
        json={
            "action": "update",
            "name": base_name,
            "app": "SplunkEnterpriseSecuritySuite",
            "owner": "nobody",
            "fields": {
                "rba_modifiers": [
                    {"risk_object_field": "src", "risk_object_type": "system", "risk_score": 45}
                ],
                "annotations": {"mitre_attack": ["T1110", "T1078"]},
            },
        },
        headers=authed_admin_client.headers,
    )
    assert r_upd.status_code == 200
    upd_payload = r_upd.json()["result"]["payload"]
    assert json.loads(upd_payload["action.risk.param._risk"]) == [
        {"risk_object_field": "src", "risk_object_type": "system", "risk_score": 45}
    ]
    assert json.loads(upd_payload["action.correlationsearch.annotations"]) == {
        "mitre_attack": ["T1110", "T1078"]
    }

    r_clone = authed_admin_client.client.post(
        "/api/admin/es-detections",
        json={
            "action": "clone_version",
            "name": base_name,
            "new_version_label": "v2.0",
            "overrides": {"cron_schedule": "*/10 * * * *"},
            "app": "SplunkEnterpriseSecuritySuite",
            "owner": "nobody",
        },
        headers=authed_admin_client.headers,
    )
    assert r_clone.status_code == 200
    clone_res = r_clone.json()["result"]
    cloned_name = f"{base_name} - v2.0"
    assert clone_res["name"] == cloned_name
    assert clone_res["operational_mode"] == "Testing"
    assert clone_res["payload"]["action.test_notable"] == "1"

    r_list = authed_admin_client.client.get("/api/admin/es-detections")
    assert r_list.status_code == 200
    list_body = r_list.json()
    assert list_body["ok"] is True
    by_name = {d["name"]: d for d in list_body["detections"]}
    assert base_name in by_name
    assert cloned_name in by_name

    base_det = by_name[base_name]
    cloned_det = by_name[cloned_name]
    assert base_det["operational_mode"] == "On"
    assert cloned_det["operational_mode"] == "Testing"
    assert cloned_det["version"] == "v2.0"
    assert base_det["version"] != cloned_det["version"]
    assert cloned_det["cron_schedule"] == "*/10 * * * *"
    assert base_det["cron_schedule"] != cloned_det["cron_schedule"]
    assert cloned_det["search"] == base_det["search"]
    assert cloned_det["action_test_notable"] is True
    assert cloned_det["action_notable"] is False

    splunk_mock = authed_admin_client.mocks["splunk"]
    assert [r for r in splunk_mock.requests_log if r["method"] == "PUT" and "/saved/searches" in r["path"]] == []


@pytest.mark.feature("F21")
def test_admin_es_detections_bounded_backfill_dispatch_and_dry_run(
    authed_admin_client: V28ClientBundle,
) -> None:
    """dispatch_backfill honors dry_run and dispatches bounded <=7d rerun via POST .../dispatch."""
    det_name = "Access - Brute Force Attempts - Rule"
    base_req = {
        "action": "dispatch_backfill",
        "name": det_name,
        "app": "SplunkEnterpriseSecuritySuite",
        "owner": "nobody",
        "earliest_time": "-3d",
        "latest_time": "now",
    }

    r_dry = authed_admin_client.client.post(
        "/api/admin/es-detections",
        json={**base_req, "dry_run": True},
        headers=authed_admin_client.headers,
    )
    assert r_dry.status_code == 200
    dry_body = r_dry.json()
    assert dry_body["ok"] is True
    assert dry_body["dry_run"] is True

    splunk_mock = authed_admin_client.mocks["splunk"]
    assert splunk_mock.requests_for(
        "/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches/Access%20-%20Brute%20Force%20Attempts%20-%20Rule/dispatch"
    ) == []

    r_live = authed_admin_client.client.post(
        "/api/admin/es-detections",
        json={**base_req, "dry_run": False, "double_confirmed": True},
        headers=authed_admin_client.headers,
    )
    assert r_live.status_code == 200
    live_body = r_live.json()
    assert live_body["ok"] is True
    sid = live_body.get("sid") or live_body.get("result", {}).get("sid")
    assert isinstance(sid, str) and len(sid) > 0

    dispatch_reqs = splunk_mock.requests_for(
        "/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches/Access%20-%20Brute%20Force%20Attempts%20-%20Rule/dispatch",
        method="POST",
    )
    assert len(dispatch_reqs) == 1
    assert dispatch_reqs[0]["form"]["dispatch.earliest_time"] == ["-3d"]
    assert dispatch_reqs[0]["form"]["dispatch.latest_time"] == ["now"]
    assert dispatch_reqs[0]["form"]["trigger_actions"] == ["1"]
