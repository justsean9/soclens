"""Tier 1 E2E happy-path tests for SOCLens v2.1 Splunk ES 8.6 MC & Custom Fields (V21-F6..V21-F8)."""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

import tests.e2e.v21_mocks as _v21
from soclens.connectors.splunk_es import (
    SplunkESClient,
    extract_custom_fields,
    extract_finding_tenant,
)
from soclens.core_config.config import get_splunk_config

if TYPE_CHECKING:
    from tests.e2e.v21_mocks import MockSplunkESServer

v21_workspace = _v21.v21_workspace
mock_splunk_es_server = _v21.mock_splunk_es_server

pytestmark = [pytest.mark.e2e, pytest.mark.tier1]

def _settings_file_path(workspace: Path) -> Path:
    raw = os.environ.get("SOCLENS_SETTINGS_FILE")
    if raw:
        return Path(raw)
    return workspace / "settings.json"

def _make_es_client() -> SplunkESClient:
    cfg = get_splunk_config(required=True)
    return SplunkESClient(
        host=cfg.host,
        token=cfg.token,
        username=cfg.username,
        password=cfg.password,
        app=cfg.app,
        verify_ssl=cfg.verify_ssl,
    )

# ==============================================================================
# V21-F6: ES Tenant Extraction & Dynamic Custom Fields
# ==============================================================================

@pytest.mark.feature("V21-F6")
def test_v21_f6_tenant_extraction_case_insensitive_aliases_and_custom_field_config(
    v21_workspace: Path,
    mock_splunk_es_server: MockSplunkESServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _make_es_client() as es:
        res = es.query_findings_hybrid(limit=50)

    by_id = {item["event_id"]: item for item in res["items"]}
    assert by_id["fnd-1001-a"]["tenant_id"] == "1001"
    assert by_id["fnd-1002-org"]["tenant_id"] == "1002"
    assert by_id["fnd-2001-cc"]["tenant_id"] == "2001"
    assert by_id["fnd-2001-cust"]["tenant_id"] == "2001"
    assert by_id["fnd-raw-only"]["tenant_id"] == "1001"
    assert by_id["fnd-unassigned"]["tenant_id"] == ""

    monkeypatch.setenv("SPLUNK_ES_TENANT_FIELD", "snow_ticket")
    monkeypatch.setenv("SPLUNK_ES_CUSTOM_FIELDS", "snow_ticket,case_id")

    from soclens.core_config.config import get_splunk_es_tenant_settings

    tenant_cfg = get_splunk_es_tenant_settings()
    assert extract_finding_tenant(by_id["fnd-1001-a"], tenant_cfg) == "INC0010011"

    custom = extract_custom_fields(
        {
            **by_id["fnd-1001-a"],
            "_raw": "raw line",
            "date_hour": "02",
            "splunk_server": "idx1",
        },
        pinned_fields=tenant_cfg.custom_fields,
    )
    assert custom.get("snow_ticket") == "INC0010011"
    assert custom.get("case_id") == "CASE-1001-A"
    assert custom.get("business_unit") == "Finance"
    assert "_raw" not in custom
    assert "date_hour" not in custom
    assert "splunk_server" not in custom

@pytest.mark.feature("V21-F6")
def test_v21_f6_discover_custom_fields_incident_review_and_log_review_fallback(
    v21_workspace: Path,
    mock_splunk_es_server: MockSplunkESServer,
) -> None:
    with _make_es_client() as es:
        fields = es.discover_custom_fields()
        names = {f["field"] for f in fields}
        assert {"tenant_id", "snow_ticket", "case_id", "business_unit"}.issubset(names)

        incident_reqs = [
            r
            for r in mock_splunk_es_server.requests_log
            if "conf-incident_review/incident_review" in r["path"]
        ]
        log_reqs = [
            r
            for r in mock_splunk_es_server.requests_log
            if "conf-log_review/incident_review" in r["path"]
        ]
        assert len(incident_reqs) >= 1
        assert len(log_reqs) >= 1

        mock_splunk_es_server.requests_log.clear()
        mock_splunk_es_server.set_incident_review_404_fallback(False)
        fields_direct = es.discover_custom_fields(force_refresh=True)
        names_direct = {f["field"] for f in fields_direct}
        assert {"tenant_id", "snow_ticket", "case_id", "business_unit"}.issubset(names_direct)

    direct_log_reqs = [
        r
        for r in mock_splunk_es_server.requests_log
        if "conf-log_review/incident_review" in r["path"]
    ]
    assert direct_log_reqs == []

@pytest.mark.feature("V21-F6")
def test_v21_f6_create_finding_with_custom_additional_fields_and_roundtrip(
    v21_workspace: Path,
    mock_splunk_es_server: MockSplunkESServer,
) -> None:
    with _make_es_client() as es:
        created = es.create_finding(
            rule_title="Tenant 1001 Custom Alert",
            security_domain="endpoint",
            risk_object="wkstn-1001-01.example.test",
            additional_fields={
                "tenant_id": "1001",
                "snow_ticket": "INC99901",
                "business_unit": "Finance",
            },
        )
        finding_id = created.get("finding_id") or created.get("event_id")
        assert finding_id

        post_reqs = [
            r
            for r in mock_splunk_es_server.requests_log
            if r["method"] == "POST" and r["path"].endswith("/public/v2/findings")
        ]
        assert len(post_reqs) == 1
        add_fields = post_reqs[0]["json_body"].get("additional_fields")
        assert isinstance(add_fields, list)
        assert {"name": "tenant_id", "value": "1001"} in add_fields

        fetched = es.get_finding(finding_id)
        assert fetched["tenant_id"] == "1001"
        assert fetched["custom_fields"]["snow_ticket"] == "INC99901"

# ==============================================================================
# V21-F7: ES 8.6 MC v2 Primary & 7.x SPL / notable_update Fallback
# ==============================================================================

@pytest.mark.feature("V21-F7")
def test_v21_f7_mc_v2_primary_findings_and_no_unknown_query_params(
    v21_workspace: Path,
    mock_splunk_es_server: MockSplunkESServer,
) -> None:
    mock_splunk_es_server.set_ignore_unknown_finding_params(False)
    with _make_es_client() as es:
        res = es.query_findings_hybrid(urgency="high", tenant_id="1001", limit=50)

    assert res["source_backend"] == "mc_v2"
    assert {item["event_id"] for item in res["items"]} == {
        "fnd-1001-b",
        "fnd-grp-1001",
        "fnd-raw-only",
    }

    v2_gets = [
        r
        for r in mock_splunk_es_server.requests_log
        if r["method"] == "GET" and r["path"].endswith("/public/v2/findings")
    ]
    assert len(v2_gets) == 1
    assert "tenant_id" not in v2_gets[0]["query"]

@pytest.mark.feature("V21-F7")
def test_v21_f7_mc_v2_investigations_array_envelope_notes_history_and_context(
    v21_workspace: Path,
    mock_splunk_es_server: MockSplunkESServer,
) -> None:
    with _make_es_client() as es:
        invs = es.list_investigations()
        inv_guids = {inv.get("investigation_guid") or inv.get("id") for inv in invs}
        assert {"inv-guid-1001", "inv-guid-2001"}.issubset(inv_guids)

        created_inv = es.create_investigation("E2E Inv", finding_ids=["fnd-1001-a"])
        guid = created_inv["investigation_guid"]
        es.add_findings_to_investigation(guid, ["fnd-1001-b"])

        created_note = es.create_note(guid, "Note body", title="T")
        nid = created_note["id"]
        es.update_note(guid, nid, content="Updated")
        notes = es.list_notes(guid)
        assert any(n.get("content") == "Updated" for n in notes.get("items", []))

        history = es.get_history(guid)
        assert isinstance(history, dict)
        es.delete_note(guid, nid)

        queues = es.list_queues()
        assert queues.get("queues")
        asset = es.get_asset("wkstn-1001-01.example.test")
        assert asset
        identity = es.get_identity("jdoe@example.test")
        assert identity
        risk = es.get_risk_scores("wkstn-1001-01.example.test")
        assert risk

@pytest.mark.feature("V21-F7")
def test_v21_f7_mc_v2_404_auto_fallback_to_spl_notable_and_notable_update(
    v21_workspace: Path,
    mock_splunk_es_server: MockSplunkESServer,
) -> None:
    mock_splunk_es_server.set_mc_v2_enabled(False)
    with _make_es_client() as es:
        res = es.query_findings_hybrid(tenant_id="1001", urgency="critical")
        assert res["source_backend"] == "spl_fallback"
        assert [item["event_id"] for item in res["items"]] == ["fnd-1001-a"]

        paths = [r["path"] for r in mock_splunk_es_server.requests_log]
        assert any(p.endswith("/public/v2/findings") for p in paths)
        assert any(p.endswith("/search/jobs") for p in paths)

        triage_res = es.triage_findings_hybrid(
            ["fnd-1001-a@@notable@@1001"],
            status="resolved",
            disposition="disposition:1",
            note="7x close",
            step_through_in_progress=False,
        )
        assert triage_res["backend"] == "notable_update"
        upd_reqs = [
            r
            for r in mock_splunk_es_server.requests_log
            if r["method"] == "POST" and "/services/notable_update" in r["path"]
        ]
        assert len(upd_reqs) == 1

        mock_splunk_es_server.set_mc_v2_enabled(True)
        updated = es.get_finding("fnd-1001-a")
        assert str(updated["status"]) == "4"

@pytest.mark.feature("V21-F7")
def test_v21_f7_spl_only_filters_raw_and_orig_sid_bypass_mc_v2(
    v21_workspace: Path,
    mock_splunk_es_server: MockSplunkESServer,
) -> None:
    with _make_es_client() as es:
        raw_res = es.query_findings_hybrid(raw_query="mimikatz_marker_raw")
        assert raw_res["source_backend"] == "spl_fallback"
        assert [i["event_id"] for i in raw_res["items"]] == ["fnd-raw-only"]
        assert not any(
            "/public/v2/findings" in r["path"] for r in mock_splunk_es_server.requests_log
        )

        mock_splunk_es_server.requests_log.clear()
        sid_res = es.query_findings_hybrid(orig_sid="1700000100.11")
        assert sid_res["source_backend"] == "spl_fallback"
        assert [i["event_id"] for i in sid_res["items"]] == ["fnd-1001-a"]
        assert not any(
            "/public/v2/findings" in r["path"] for r in mock_splunk_es_server.requests_log
        )

@pytest.mark.feature("V21-F7")
def test_v21_f7_mc_v2_bulk_update_and_aq_sid_server_state_update(
    v21_workspace: Path,
    mock_splunk_es_server: MockSplunkESServer,
) -> None:
    with _make_es_client() as es:
        es.bulk_update_findings(
            record_ids=["fnd-1001-a", "fnd-1001-b"],
            status="In Progress",
            owner="soc_analyst",
            disposition="true_positive",
            investigation_note={"title": "Bulk", "content": "Escalated"},
        )
        assert str(es.get_finding("fnd-1001-a")["status"]) == "2"
        assert str(es.get_finding("fnd-1001-b")["status"]) == "2"

        es.bulk_update_findings(aq_sid="1700000100.11", status="Resolved")
        assert str(es.get_finding("fnd-1001-a")["status"]) == "4"

# ==============================================================================
# V21-F8: ES Workbench Queue, Saved Views, Bulk Bar, 6-Tab Inspector, AR, RF & CLI
# ==============================================================================

@pytest.mark.feature("V21-F8")
def test_v21_f8_cli_splunk_es_existing_v200_subcommands(
    v21_workspace: Path,
    mock_splunk_es_server: MockSplunkESServer,
    run_cli: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    commands: list[list[str]] = [
        ["splunk", "es", "notables", "--format", "json"],
        [
            "splunk",
            "es",
            "update-notable",
            "fnd-1001-a@@notable@@1001",
            "--status",
            "in_progress",
            "--comment",
            "CLI update",
        ],
        ["splunk", "es", "correlations", "--format", "json"],
        ["splunk", "es", "toggle-correlation", "ES_Disabled_Test_Rule", "--enable", "--yes"],
        ["splunk", "es", "threat-intel", "ip_intel", "--format", "json"],
        ["splunk", "es", "assets", "--format", "json"],
        ["splunk", "es", "identities", "--format", "json"],
        [
            "splunk",
            "es",
            "risk",
            "--risk-object",
            "wkstn-1001-01.example.test",
            "--format",
            "json",
        ],
    ]
    for cmd in commands:
        proc = run_cli(cmd)
        assert proc.returncode == 0, f"cmd={cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}"

@pytest.mark.feature("V21-F8")
def test_v21_f8_cli_splunk_es_v21_tenant_and_mc_v2_subcommands(
    v21_workspace: Path,
    mock_splunk_es_server: MockSplunkESServer,
    run_cli: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    """Awaits Wave 2 (M4): soclens splunk es v2.1 tenant/MC v2 CLI flags and subcommands."""
    proc = run_cli(["splunk", "es", "notables", "--tenant", "1001", "--format", "json"])
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    payload = json.loads(proc.stdout)
    rows = (
        payload
        if isinstance(payload, list)
        else (payload.get("notables") or payload.get("items") or [])
    )
    assert rows
    assert all(
        str(r.get("tenant_id") or r.get("TENANT_ID") or "") == "1001" for r in rows
    )

    inv_proc = run_cli(["splunk", "es", "investigations", "--format", "json"])
    assert inv_proc.returncode == 0, f"stdout={inv_proc.stdout}\nstderr={inv_proc.stderr}"
    inv_payload = json.loads(inv_proc.stdout)
    inv_rows = (
        inv_payload
        if isinstance(inv_payload, list)
        else (inv_payload.get("investigations") or inv_payload.get("items") or [])
    )
    assert inv_rows
    assert any(
        "/public/v2/investigations" in r["path"] for r in mock_splunk_es_server.requests_log
    )
