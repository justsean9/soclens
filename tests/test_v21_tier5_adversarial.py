"""Tier 5 white-box adversarial tests for SentinelOne scoping and role sanitization."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

from soclens.connectors.sentinelone import SentinelOneClient, _sanitize_scope_roles


def test_gap01_s1_scope_params_explicit_isolation() -> None:
    sess = MagicMock()

    def _empty_resp(*args: Any, **kwargs: Any) -> MagicMock:
        resp = MagicMock()
        resp.status_code = 200
        resp.headers = {}
        resp.json.return_value = {"data": [], "pagination": {"nextCursor": None}}
        resp.text = "{}"
        return resp

    sess.request.side_effect = _empty_resp
    client = SentinelOneClient(
        console_url="https://s1.example.test",
        api_token="tok-test",
        account_id="acc-default",
        site_id="site-default",
        session=sess,
    )

    client.list_threats(account_ids=["acc-other"])
    params_threats = sess.request.call_args_list[-1].kwargs["params"]
    assert params_threats["accountIds"] == "acc-other"
    assert "siteIds" not in params_threats
    assert "groupIds" not in params_threats

    client.list_exclusions(site_ids=["site-other"])
    params_excl = sess.request.call_args_list[-1].kwargs["params"]
    assert params_excl["siteIds"] == "site-other"
    assert "accountIds" not in params_excl

    client.list_agents(group_ids=["grp-9"])
    params_agents = sess.request.call_args_list[-1].kwargs["params"]
    assert params_agents["groupIds"] == "grp-9"
    assert "accountIds" not in params_agents
    assert "siteIds" not in params_agents

    client.list_sites(account_ids=["acc-other"])
    params_sites_explicit = sess.request.call_args_list[-1].kwargs["params"]
    assert params_sites_explicit["accountIds"] == "acc-other"

    client.list_sites(account_ids=[])
    params_sites_empty = sess.request.call_args_list[-1].kwargs["params"]
    assert "accountIds" not in params_sites_empty

    client.list_threats()
    params_default = sess.request.call_args_list[-1].kwargs["params"]
    assert params_default["accountIds"] == "acc-default"
    assert params_default["siteIds"] == "site-default"

    client.list_sites()
    params_sites_default = sess.request.call_args_list[-1].kwargs["params"]
    assert params_sites_default["accountIds"] == "acc-default"


def test_gap02_sanitize_scope_roles_preserves_heterogeneous_without_cartesian() -> None:
    orig_roles = [
        {"id": "site-1", "roleId": "role-admin", "name": "MDR-1001"},
        {"id": "site-2", "roleId": "role-viewer", "name": "MDR-1002"},
    ]

    preserved = _sanitize_scope_roles(
        orig_roles,
        scope="site",
        target_site_ids=["site-1", "site-2"],
    )
    assert preserved == [
        {"roleId": "role-admin", "id": "site-1"},
        {"roleId": "role-viewer", "id": "site-2"},
    ]

    subset = _sanitize_scope_roles(
        orig_roles,
        scope="site",
        target_site_ids=["site-2"],
    )
    assert subset == [{"roleId": "role-viewer", "id": "site-2"}]

    cloned_new = _sanitize_scope_roles(
        [{"id": "site-old", "roleId": "role-ir"}],
        scope="site",
        target_site_ids=["site-new-1", "site-new-2"],
    )
    assert cloned_new == [
        {"roleId": "role-ir", "id": "site-new-1"},
        {"roleId": "role-ir", "id": "site-new-2"},
    ]
