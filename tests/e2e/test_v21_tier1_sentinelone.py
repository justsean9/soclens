"""Tier 1 E2E happy-path tests for SOCLens v2.1 SentinelOne Multi-Site & Admin (V21-F9..V21-F12)."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

import tests.e2e.v21_mocks as _v21
from soclens.connectors.sentinelone import SentinelOneClient
from soclens.core_config.config import get_s1_tier_config, get_sentinelone_config

if TYPE_CHECKING:
    from tests.e2e.v21_mocks import MockSentinelOneServer

v21_workspace = _v21.v21_workspace
mock_s1_server = _v21.mock_s1_server

pytestmark = [pytest.mark.e2e, pytest.mark.tier1]

# ==============================================================================
# V21-F9: S1 Hierarchy, Tier Classifier, Tier Pills, 4 Grouping Modes & Guardrails
# ==============================================================================

@pytest.mark.feature("V21-F9")
def test_v21_f9_hierarchy_accounts_sites_groups_and_sites_envelope_variants(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
) -> None:
    cfg = get_sentinelone_config(required=True)
    with SentinelOneClient(config=cfg) as s1:
        info = s1.check_connection()
        assert info

        accounts = s1.list_accounts()
        assert {a["id"] for a in accounts} == {"acc-100", "acc-200"}

        sites = s1.list_sites()
        assert len(sites) == 5

        groups = s1.list_groups(site_ids=["100101"])
        assert any(g["id"] == "grp-100101-ws" for g in groups)

        mock_s1_server.set_sites_as_list(True)
        sites_list_env = s1.list_sites()
        assert len(sites_list_env) == 5

@pytest.mark.feature("V21-F9")
def test_v21_f9_tier_classifier_case_insensitive_custom_rules_and_site_tenant_map(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = get_sentinelone_config(required=True)
    with SentinelOneClient(config=cfg) as s1:
        enriched = s1.enrich_sites_with_tiers(s1.list_sites())
        by_id = {site["id"]: site for site in enriched}
        assert (by_id["100101"]["tier"], by_id["100101"]["tenantId"]) == ("MDR", "1001")
        assert (by_id["200101"]["tier"], by_id["200101"]["tenantId"]) == ("MSSP", "2001")
        assert (by_id["300101"]["tier"], by_id["300101"]["tenantId"]) == ("Other", None)

        assert s1.classify_site("mdr_42") == ("MDR", "42", "42")

        monkeypatch.setenv("S1_TIER_RULES", '{"Enterprise": "(?i)^corp[-_]([a-z0-9-]+)"}')
        monkeypatch.setenv(
            "S1_SITE_TENANT_MAP", '{"Corp-Sandbox-3001": "3001"}'
        )
        tier_cfg = get_s1_tier_config()
        assert tier_cfg.classify_site("Corp-Sandbox-3001") == (
            "Enterprise",
            "Sandbox-3001",
            "3001",
        )
        assert s1.classify_site("Corp-Sandbox-3001") == (
            "Enterprise",
            "Sandbox-3001",
            "3001",
        )

@pytest.mark.feature("V21-F9")
def test_v21_f9_guardrails_cursor_pagination_limit_100_and_429_retry_backoff(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
) -> None:
    base_agent = dict(mock_s1_server.state["agents"][0])
    for idx in range(102):
        clone = dict(base_agent)
        clone["id"] = f"ag-extra-{idx:03d}"
        clone["computerName"] = f"extra-{idx:03d}.example.test"
        mock_s1_server.state["agents"].append(clone)

    cfg = get_sentinelone_config(required=True)
    with SentinelOneClient(config=cfg) as s1:
        agents = s1.list_agents(limit=200)
        assert len(agents) == 107

        agent_gets = [
            r
            for r in mock_s1_server.requests_log
            if r["method"] == "GET" and r["path"] == "/web/api/v2.1/agents"
        ]
        assert len(agent_gets) == 2
        assert all(int(r["query"]["limit"][0]) <= 100 for r in agent_gets)
        assert "cursor" in agent_gets[1]["query"]

        mock_s1_server.requests_log.clear()
        mock_s1_server.queue_fault(
            "/web/api/v2.1/sites",
            429,
            headers={"Retry-After": "0.05"},
            method="GET",
        )
        sites = s1.list_sites()
        assert len(sites) == 5

        site_gets = [
            r
            for r in mock_s1_server.requests_log
            if r["method"] == "GET" and r["path"] == "/web/api/v2.1/sites"
        ]
        assert len(site_gets) == 2

@pytest.mark.feature("V21-F9")
def test_v21_f9_guardrail_non_empty_filter_and_data_ids_on_mutations(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
) -> None:
    cfg = get_sentinelone_config(required=True)
    with SentinelOneClient(config=cfg) as s1:
        s1.update_threat_verdict(["thr-1001-1"], "true_positive")
        s1.disconnect_agent(["ag-1001-1"])
        s1.delete_exclusions(["excl-src-dup"])

    verdict_post = [
        r for r in mock_s1_server.requests_log if r["path"].endswith("/threats/analyst-verdict")
    ][-1]
    assert verdict_post["json_body"]["filter"]["ids"] == ["thr-1001-1"]

    disconnect_post = [
        r for r in mock_s1_server.requests_log if r["path"].endswith("/agents/actions/disconnect")
    ][-1]
    assert disconnect_post["json_body"]["filter"]["ids"] == ["ag-1001-1"]

    del_excl = [
        r
        for r in mock_s1_server.requests_log
        if r["method"] == "DELETE" and r["path"].endswith("/exclusions")
    ][-1]
    assert del_excl["json_body"]["data"]["ids"] == ["excl-src-dup"]

# ==============================================================================
# V21-F10: S1 Alerts & Threats + Cloud/STAR Alerts
# ==============================================================================

@pytest.mark.feature("V21-F10")
def test_v21_f10_threats_list_timeline_verdict_status_mitigate_and_note(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
) -> None:
    cfg = get_sentinelone_config(required=True)
    with SentinelOneClient(config=cfg) as s1:
        unresolved = s1.list_threats(resolved=False)
        assert len(unresolved) == 5

        timeline = s1.get_threat_timeline("thr-1001-1")
        assert len(timeline) == 2

        s1.update_threat_verdict(["thr-1001-1"], "true_positive")
        s1.update_threat_incident_status(["thr-1001-1"], "in_progress")
        s1.add_threat_note("thr-1001-1", "Verified beacon")
        s1.mitigate_threat(["thr-1001-1"], "kill")

        updated_timeline = s1.get_threat_timeline("thr-1001-1")
        assert len(updated_timeline) == 3

    thr_info = mock_s1_server.state["threats"][0]["threatInfo"]
    assert thr_info["analystVerdict"] == "true_positive"
    assert thr_info["incidentStatus"] == "in_progress"
    assert thr_info["mitigationStatus"] == "mitigated:kill"

@pytest.mark.feature("V21-F10")
def test_v21_f10_cloud_star_alerts_filter_verdict_status_and_unified_stream(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
) -> None:
    cfg = get_sentinelone_config(required=True)
    with SentinelOneClient(config=cfg) as s1:
        crit = s1.list_cloud_alerts(severities="critical")
        assert [c["id"] for c in crit] == ["cld-2001-1"]

        s1.update_cloud_alert_verdict(["cld-1001-1"], "true_positive")
        s1.update_cloud_alert_incident_status(["cld-1001-1"], "resolved")

        unified = s1.list_unified_alerts()
        assert len(unified) == 8
        assert all(a.get("tier") in {"MDR", "MSSP", "Other"} for a in unified)
        by_id = {a["id"]: a for a in unified}
        assert by_id["thr-1001-1"]["tenantId"] == "1001"
        assert by_id["cld-2001-1"]["tenantId"] == "2001"

@pytest.mark.feature("V21-F10")
def test_v21_f10_threat_add_to_exclusions_creates_site_exclusion(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
) -> None:
    cfg = get_sentinelone_config(required=True)
    with SentinelOneClient(config=cfg) as s1:
        res = s1.add_threat_to_exclusions(
            ["thr-1001-2"],
            target_scope="site",
            mode="suppress",
            description="Approved IR tool",
        )
        affected = res.get("affected")
        if affected is None and isinstance(res.get("data"), dict):
            affected = res["data"].get("affected")
        assert affected == 1

    assert any(
        e.get("scopeId") == "100101" and e.get("value") == "b" * 40
        for e in mock_s1_server.state["exclusions"]
    )

# ==============================================================================
# V21-F11: S1 Sites Admin & Users/RBAC Admin + Admin View F2 Gating
# ==============================================================================

@pytest.mark.feature("V21-F11")
def test_v21_f11_sites_admin_create_with_policy_copy_duplicate_and_lifecycle(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
) -> None:
    cfg = get_sentinelone_config(required=True)
    with SentinelOneClient(config=cfg) as s1:
        created = s1.create_site(
            name="MDR-5001",
            account_id="acc-100",
            total_licenses=50,
            copy_policy_from_site_id="100101",
        )
        sid = str(created["id"])
        pol = s1.get_site_policy(sid)
        assert pol["mitigationModeSuspicious"] == "protect"
        assert pol["inherits"] is False

        dup = s1.duplicate_site(
            "100101",
            "MDR-5002",
            policy_source="copy_source_site",
            copy_users=True,
        )
        assert dup["name"] == "MDR-5002"

        s1.update_site(sid, description="Updated")
        s1.expire_site(sid)
        s1.reactivate_site(sid, unlimited=True)
        rot = s1.rotate_site_token(sid)
        assert rot
        tok = s1.get_site_token(sid)
        assert tok
        s1.revert_site_policy(sid)
        del_res = s1.delete_site(
            sid,
            confirm_site_name="MDR-5001",
            expected_site_name="MDR-5001",
        )
        assert del_res

@pytest.mark.feature("V21-F11")
def test_v21_f11_users_service_users_rbac_and_clone_permissions(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
) -> None:
    cfg = get_sentinelone_config(required=True)
    with SentinelOneClient(config=cfg) as s1:
        assert len(s1.list_users()) == 3
        assert len(s1.list_service_users()) == 2
        assert len(s1.list_rbac_roles()) == 4

        cloned = s1.clone_user_permissions("usr-mdr-lead", target_site_ids=["100102"])
        created_usr = s1.create_user(
            email="cloned.mdr@example.test",
            full_name="Cloned MDR",
            scope=cloned["scope"],
            scope_roles=cloned["scopeRoles"],
        )
        uid = str(created_usr["id"])
        s1.send_reset_password_email([uid])
        s1.reset_2fa([uid], enroll=False)
        s1.logout_user()
        s1.delete_user(uid)

        svc = s1.create_service_user(
            name="svc-cloned-1002",
            scope="site",
            expiration_date="2027-11-25T00:00:00Z",
            scope_roles=cloned["scopeRoles"],
        )
        svc_id = str(svc["id"])
        tok_res = s1.generate_service_user_token(
            svc_id, expiration_date="2027-11-25T00:00:00Z"
        )
        assert tok_res
        s1.delete_service_user(svc_id)

@pytest.mark.feature("V21-F11")
def test_v21_f11_cli_s1_admin_sites_and_users_lifecycle(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
    run_cli: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    """Awaits Wave 2 (M4): soclens s1 --admin sites/users lifecycle CLI commands."""
    create_site_proc = run_cli(
        [
            "s1",
            "--admin",
            "sites",
            "create",
            "--name",
            "MDR-8001",
            "--account-id",
            "acc-100",
            "--licenses",
            "25",
            "--yes",
            "--json",
        ]
    )
    assert create_site_proc.returncode == 0, (
        f"stdout={create_site_proc.stdout}\nstderr={create_site_proc.stderr}"
    )
    created_site = json.loads(create_site_proc.stdout)
    nested_site = (
        created_site.get("site")
        if isinstance(created_site.get("site"), dict)
        else (created_site.get("data") if isinstance(created_site.get("data"), dict) else {})
    )
    sid = str(created_site.get("id") or nested_site.get("id") or "")
    assert sid

    create_user_proc = run_cli(
        [
            "s1",
            "--admin",
            "users",
            "create",
            "--email",
            "cli.mdr@example.test",
            "--name",
            "CLI MDR",
            "--site-id",
            sid,
            "--yes",
            "--json",
        ]
    )
    assert create_user_proc.returncode == 0, (
        f"stdout={create_user_proc.stdout}\nstderr={create_user_proc.stderr}"
    )
    assert json.loads(create_user_proc.stdout)
    assert any(
        r["method"] == "POST" and r["path"] == "/web/api/v2.1/users"
        for r in mock_s1_server.requests_log
    )

    del_site_proc = run_cli(
        [
            "s1",
            "--admin",
            "sites",
            "delete",
            sid,
            "--confirm-name",
            "MDR-8001",
            "--yes",
            "--json",
        ]
    )
    assert del_site_proc.returncode == 0, (
        f"stdout={del_site_proc.stdout}\nstderr={del_site_proc.stderr}"
    )
    assert json.loads(del_site_proc.stdout)
    assert any(
        r["method"] == "DELETE" and f"/web/api/v2.1/sites/{sid}" in r["path"]
        for r in mock_s1_server.requests_log
    )

# ==============================================================================
# V21-F12: S1 Exclusions & Site-to-Site Cloning, Agents Ops/Admin & Blocklist, CLI
# ==============================================================================

@pytest.mark.feature("V21-F12")
def test_v21_f12_exclusions_clone_dry_run_diff_live_pacing_15_rps_and_500_char_note(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
) -> None:
    cfg = get_sentinelone_config(required=True)
    with SentinelOneClient(config=cfg) as s1:
        plan = s1.plan_clone_exclusions("100101", "100102", source_site_name="MDR-1001")
        assert plan["counts"]["will_create"] == 2
        assert plan["counts"]["skipped_duplicate"] == 1
        assert plan["counts"]["inherited_from_account"] == 1

        excl_gets = [
            r
            for r in mock_s1_server.requests_log
            if r["method"] == "GET" and r["path"] == "/web/api/v2.1/exclusions"
        ]
        assert any(r["query"].get("includeParents") == ["false"] for r in excl_gets)
        assert any(r["query"].get("includeParents") == ["true"] for r in excl_gets)

        for item in plan["will_create"]:
            desc = item["payload"]["description"]
            assert len(desc) <= 500
            if "CERT-EXAMPLE-9988" in str(item["payload"].get("value")):
                assert desc.endswith("[Cloned from MDR-1001]")

        mock_s1_server.seed_bulk_exclusions("100101", 6)
        mock_s1_server.requests_log.clear()
        res = s1.clone_exclusions(
            "100101",
            "100102",
            source_site_name="MDR-1001",
            dry_run=False,
            requests_per_second=15.0,
        )
        assert res["counts"]["created"] == 8

    post_times = [
        r["timestamp"]
        for r in mock_s1_server.requests_log
        if r["method"] == "POST" and r["path"] == "/web/api/v2.1/exclusions"
    ]
    assert len(post_times) == 8
    assert (post_times[-1] - post_times[0]) >= (7 / 15.0 - 0.05)

@pytest.mark.feature("V21-F12")
def test_v21_f12_agents_ops_vs_admin_move_decommission_and_blocklist_crud(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
) -> None:
    cfg = get_sentinelone_config(required=True)
    with SentinelOneClient(config=cfg) as s1:
        s1.disconnect_agent(["ag-1001-1"])
        s1.connect_agent(["ag-1001-1"])
        s1.fetch_logs(["ag-1001-1"])
        s1.move_agents_to_site(["ag-1001-2"], "100102")
        s1.decommission(["ag-3001-1"])

        by_id = {a["id"]: a for a in mock_s1_server.state["agents"]}
        assert by_id["ag-1001-2"]["siteId"] == "100102"
        assert by_id["ag-3001-1"]["isDecommissioned"] is True

        added = s1.add_to_blocklist(
            "f" * 40,
            os_type="windows",
            description="Test IOC",
            site_ids=["100101"],
        )
        entries = s1.list_blocklist(site_ids=["100101"])
        assert any(e.get("value") == "f" * 40 for e in entries)
        bid = str(added.get("id") or entries[-1]["id"])
        s1.remove_from_blocklist([bid])

@pytest.mark.feature("V21-F12")
def test_v21_f12_cli_s1_existing_v200_ops_commands(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
    run_cli: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    commands: list[list[str]] = [
        ["s1", "status", "--json"],
        ["s1", "agents", "--json"],
        ["s1", "threats", "--json"],
        ["s1", "isolate", "ag-1001-1", "--yes", "--json"],
        ["s1", "triage", "thr-1001-1", "--verdict", "true_positive", "--yes", "--json"],
        ["s1", "exclusions", "--json"],
        ["s1", "blocklist", "--json"],
        ["s1", "sites", "--json"],
        ["s1", "activities", "--json"],
    ]
    for cmd in commands:
        proc = run_cli(cmd)
        assert proc.returncode == 0, f"cmd={cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}"

@pytest.mark.feature("V21-F12")
def test_v21_f12_cli_s1_v21_exclusions_clone_dry_run_and_execute(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
    run_cli: Callable[..., subprocess.CompletedProcess[str]],
) -> None:
    """Awaits Wave 2 (M4): soclens s1 --admin exclusions clone CLI command."""
    dry_proc = run_cli(
        [
            "s1",
            "--admin",
            "exclusions",
            "clone",
            "--from-site",
            "100101",
            "--to-site",
            "100102",
            "--dry-run",
            "--json",
        ]
    )
    assert dry_proc.returncode == 0, f"stdout={dry_proc.stdout}\nstderr={dry_proc.stderr}"
    assert json.loads(dry_proc.stdout)
    assert not any(
        r["method"] == "POST" and r["path"] == "/web/api/v2.1/exclusions"
        for r in mock_s1_server.requests_log
    )

    exec_proc = run_cli(
        [
            "s1",
            "--admin",
            "exclusions",
            "clone",
            "--from-site",
            "100101",
            "--to-site",
            "100102",
            "--yes",
            "--json",
        ]
    )
    assert exec_proc.returncode == 0, f"stdout={exec_proc.stdout}\nstderr={exec_proc.stderr}"
    assert json.loads(exec_proc.stdout)
    posts = [
        r
        for r in mock_s1_server.requests_log
        if r["method"] == "POST" and r["path"] == "/web/api/v2.1/exclusions"
    ]
    assert len(posts) == 2

@pytest.mark.feature("V21-F9")
def test_v21_f9_unlimited_pagination_and_newest_first_sorting_e2e(
    v21_workspace: Path,
    mock_s1_server: MockSentinelOneServer,
) -> None:
    base_threat = dict(mock_s1_server.state["threats"][0])
    bulk_base = datetime.now(UTC).replace(microsecond=0) - timedelta(days=45)
    # Seed 260 threats in ascending chronological order (oldest first in server storage)
    for idx in range(260):
        item = json.loads(json.dumps(base_threat))
        item["id"] = f"thr-bulk-{idx:03d}"
        ts = (bulk_base + timedelta(hours=idx)).strftime("%Y-%m-%dT%H:%M:%SZ")
        item["threatInfo"]["threatId"] = item["id"]
        item["threatInfo"]["threatName"] = f"bulk_threat_{idx:03d}.exe"
        item["threatInfo"]["createdAt"] = ts
        mock_s1_server.state["threats"].append(item)

    base_agent = dict(mock_s1_server.state["agents"][0])
    for idx in range(220):
        ag = json.loads(json.dumps(base_agent))
        ag["id"] = f"ag-bulk-{idx:03d}"
        ag["computerName"] = f"bulk-host-{idx:03d}.example.test"
        ag["createdAt"] = (bulk_base + timedelta(hours=idx)).strftime("%Y-%m-%dT%H:%M:%SZ")
        mock_s1_server.state["agents"].append(ag)

    cfg = get_sentinelone_config(required=True)
    with SentinelOneClient(config=cfg) as s1:
        all_threats = s1.list_threats()
        assert len(all_threats) == 266
        # Fixture threats are 2026-11-25 (newest), bulk threats are 2026-10 (descending)
        timestamps = [
            str((t.get("threatInfo") or {}).get("createdAt") or "")
            for t in all_threats
        ]
        assert timestamps == sorted(timestamps, reverse=True)
        assert all_threats[0]["id"] == "thr-1001-2"
        assert all_threats[-1]["id"] == "thr-bulk-000"

        threat_gets = [
            r
            for r in mock_s1_server.requests_log
            if r["method"] == "GET" and r["path"] == "/web/api/v2.1/threats"
        ]
        assert len(threat_gets) == 3
        assert all(int(r["query"]["limit"][0]) <= 100 for r in threat_gets)
        assert all(
            r["query"].get("sortBy") == ["createdAt"] and r["query"].get("sortOrder") == ["desc"]
            for r in threat_gets
        )

        # Capped limit=25 returns the 25 NEWEST threats, not the 25 oldest
        newest_25 = s1.list_threats(limit=25)
        assert len(newest_25) == 25
        assert [t["id"] for t in newest_25[:6]] == [
            "thr-1001-2",
            "thr-2001-1",
            "thr-1002-1",
            "thr-1001-1",
            "thr-2001-2",
            "thr-3001-1",
        ]
        assert newest_25[6]["id"] == "thr-bulk-259"
        assert newest_25[-1]["id"] == "thr-bulk-241"

        # Cloud alerts must send sortBy=alertInfoCreatedAt&sortOrder=desc
        mock_s1_server.requests_log.clear()
        cloud = s1.list_cloud_alerts()
        assert [c["id"] for c in cloud] == ["cld-1001-1", "cld-2001-1"]
        cloud_get = [
            r
            for r in mock_s1_server.requests_log
            if r["method"] == "GET" and r["path"] == "/web/api/v2.1/cloud-detection/alerts"
        ][0]
        assert cloud_get["query"]["sortBy"] == ["alertInfoCreatedAt"]
        assert cloud_get["query"]["sortOrder"] == ["desc"]

        # Agents default pagination retrieves all 225 across >= 3 cursor pages, newest first
        mock_s1_server.requests_log.clear()
        all_agents = s1.list_agents()
        assert len(all_agents) == 225
        assert all_agents[0]["id"] == "ag-bulk-219"
        agent_gets = [
            r
            for r in mock_s1_server.requests_log
            if r["method"] == "GET" and r["path"] == "/web/api/v2.1/agents"
        ]
        assert len(agent_gets) == 3
        assert all(int(r["query"]["limit"][0]) <= 100 for r in agent_gets)

