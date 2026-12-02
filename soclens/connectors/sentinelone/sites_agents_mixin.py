"""SentinelOne Accounts, Sites, Groups, and Agents operations mixin."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from soclens.connectors.sentinelone.errors_guards import (
    SITE_POLICY_SOURCES,
    SITE_SKUS,
    SITE_TYPES,
    SITE_USAGE_TYPES,
    SentinelOneError,
    _apply_sort_params,
    _csv_param,
    _normalize_agent_tags,
    _normalize_id_list,
    _strip_readonly_policy_keys,
)
from soclens.connectors.sentinelone.transport_base import SentinelOneTransportBase


class SentinelOneSitesAgentsMixin(SentinelOneTransportBase):
    """Mixin for Accounts, Sites, Site Policies, Groups, and Agent actions."""

    def check_connection(self) -> dict[str, Any]:
        """Verify SentinelOne API connectivity and token validity via ``/system/info``."""
        payload = self._request("GET", "system/info")
        data = payload.get("data")
        return data if isinstance(data, dict) else payload


    def list_accounts(
        self,
        *,
        query: str | None = None,
        sort_by: str | None = "createdAt",
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """List SentinelOne accounts visible to the configured API token."""
        params: dict[str, Any] = {}
        if query and query.strip():
            params["query"] = query.strip()
        _apply_sort_params(params, sort_by=sort_by, sort_order=sort_order)
        return self._paginate(
            "accounts",
            params=params,
            limit=limit,
            max_pages=max_pages,
            on_page=on_page,
        )


    def list_sites(
        self,
        *,
        account_ids: Sequence[str] | str | None = None,
        query: str | None = None,
        sort_by: str | None = "createdAt",
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """List SentinelOne sites (handles both list and ``data.sites`` response shapes)."""
        params: dict[str, Any] = {}
        acc = _csv_param(account_ids) if account_ids is not None else self.account_id
        if acc:
            params["accountIds"] = acc
        if query and query.strip():
            params["query"] = query.strip()
        _apply_sort_params(params, sort_by=sort_by, sort_order=sort_order)
        return self._paginate(
            "sites",
            params=params,
            limit=limit,
            max_pages=max_pages,
            nested_data_key="sites",
            on_page=on_page,
        )


    def get_site(self, site_id: str) -> dict[str, Any]:
        """Fetch a single SentinelOne site by ID."""
        clean_id = site_id.strip()
        if not clean_id:
            raise ValueError("site_id must be non-empty.")
        payload = self._request("GET", f"sites/{clean_id}")
        data = payload.get("data")
        return data if isinstance(data, dict) else payload


    def create_site(
        self,
        *,
        name: str,
        account_id: str | None = None,
        site_type: str = "Paid",
        total_licenses: int | None = None,
        unlimited_licenses: bool | None = None,
        unlimited_expiration: bool = True,
        expiration: str | None = None,
        inherit_account_expiration: bool | None = None,
        sku: str | None = None,
        suite: str | None = None,
        description: str = "",
        inherits: bool = True,
        usage_type: str | None = None,
        external_id: str | None = None,
        policy: Mapping[str, Any] | None = None,
        copy_policy_from_site_id: str | None = None,
        clone_exclusions_from_site_id: str | None = None,
    ) -> dict[str, Any]:
        """Create a SentinelOne site with optional policy copy and exclusion cloning."""
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Site name must be non-empty.")
        clean_type = site_type.strip()
        if clean_type not in SITE_TYPES:
            raise ValueError(
                f"Invalid site_type {site_type!r}. Expected one of: {', '.join(sorted(SITE_TYPES))}."
            )
        resolved_sku = (sku or suite or "").strip() or None
        if resolved_sku is not None and resolved_sku not in SITE_SKUS:
            raise ValueError(
                f"Invalid sku/suite {resolved_sku!r}. Expected one of: {', '.join(sorted(SITE_SKUS))}."
            )
        if usage_type is not None and usage_type.strip() not in SITE_USAGE_TYPES:
            raise ValueError(
                f"Invalid usage_type {usage_type!r}. "
                f"Expected one of: {', '.join(sorted(SITE_USAGE_TYPES))}."
            )

        data: dict[str, Any] = {
            "name": clean_name,
            "siteType": clean_type,
            "inherits": bool(inherits),
            "unlimitedExpiration": bool(unlimited_expiration),
        }
        resolved_acc = (account_id or self.account_id or "").strip()
        if resolved_acc:
            data["accountId"] = resolved_acc
        if description.strip():
            data["description"] = description.strip()
        if total_licenses is not None:
            data["totalLicenses"] = int(total_licenses)
        if unlimited_licenses is not None:
            data["unlimitedLicenses"] = bool(unlimited_licenses)
        if expiration and expiration.strip():
            data["expiration"] = expiration.strip()
        if inherit_account_expiration is not None:
            data["inheritAccountExpiration"] = bool(inherit_account_expiration)
        if resolved_sku is not None:
            data["sku"] = resolved_sku
            data["suite"] = resolved_sku
        if usage_type and usage_type.strip():
            data["usageType"] = usage_type.strip()
        if external_id and external_id.strip():
            data["externalId"] = external_id.strip()

        if policy is not None:
            data["policy"] = _strip_readonly_policy_keys(policy)
        elif copy_policy_from_site_id and copy_policy_from_site_id.strip():
            src_policy = self.get_site_policy(copy_policy_from_site_id.strip())
            if src_policy:
                data["policy"] = _strip_readonly_policy_keys(src_policy)
                data["inherits"] = False

        payload = self._request("POST", "sites", json_body={"data": data})
        raw_site = payload.get("data")
        created_site = dict(raw_site) if isinstance(raw_site, dict) else dict(payload)
        created_site_id = str(created_site.get("id") or "").strip()

        if (
            clone_exclusions_from_site_id
            and clone_exclusions_from_site_id.strip()
            and created_site_id
        ):
            clone_result = self.clone_exclusions(
                clone_exclusions_from_site_id.strip(),
                created_site_id,
                dry_run=False,
            )
            created_site["_clonedExclusions"] = clone_result
        return created_site


    def duplicate_site(
        self,
        source_site_id: str | int,
        name: str,
        *,
        policy_source: str = "copy_source_site",
        copy_users: bool = False,
        total_licenses: int | None = None,
        unlimited_licenses: bool | None = None,
        policy: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Duplicate an existing SentinelOne site (``sourceSiteId`` coerced to ``int``)."""
        if isinstance(source_site_id, bool):
            raise ValueError("source_site_id must be a numeric site ID.")
        clean_src = str(source_site_id).strip()
        if not clean_src or not clean_src.isdigit():
            raise ValueError(f"source_site_id must be numeric for duplicate_site: {source_site_id!r}")
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("New site name must be non-empty.")
        clean_policy_source = policy_source.strip()
        if clean_policy_source not in SITE_POLICY_SOURCES:
            raise ValueError(
                f"Invalid policy_source {policy_source!r}. "
                f"Expected one of: {', '.join(sorted(SITE_POLICY_SOURCES))}."
            )

        data: dict[str, Any] = {
            "sourceSiteId": int(clean_src),
            "name": clean_name,
            "policySource": clean_policy_source,
            "copyUsers": bool(copy_users),
        }
        if total_licenses is not None:
            data["totalLicenses"] = int(total_licenses)
        if unlimited_licenses is not None:
            data["unlimitedLicenses"] = bool(unlimited_licenses)
        if policy is not None:
            data["policy"] = _strip_readonly_policy_keys(policy)

        payload = self._request("POST", "sites/duplicate-site", json_body={"data": data})
        raw_site = payload.get("data")
        return dict(raw_site) if isinstance(raw_site, dict) else payload


    def update_site(self, site_id: str, **fields: Any) -> dict[str, Any]:
        """Update properties on an existing SentinelOne site."""
        clean_id = site_id.strip()
        if not clean_id:
            raise ValueError("site_id must be non-empty.")
        field_alias_map = {
            "site_type": "siteType",
            "total_licenses": "totalLicenses",
            "unlimited_licenses": "unlimitedLicenses",
            "unlimited_expiration": "unlimitedExpiration",
            "inherit_account_expiration": "inheritAccountExpiration",
            "external_id": "externalId",
            "usage_type": "usageType",
        }
        data: dict[str, Any] = {}
        for key, value in fields.items():
            if value is None:
                continue
            api_key = field_alias_map.get(key, key)
            if api_key == "policy" and isinstance(value, Mapping):
                data["policy"] = _strip_readonly_policy_keys(value)
            else:
                data[api_key] = value
        if not data:
            raise ValueError("At least one field must be provided to update_site.")
        payload = self._request("PUT", f"sites/{clean_id}", json_body={"data": data})
        raw_site = payload.get("data")
        return dict(raw_site) if isinstance(raw_site, dict) else payload


    def expire_site(self, site_id: str) -> dict[str, Any]:
        """Expire a SentinelOne site immediately."""
        clean_id = site_id.strip()
        if not clean_id:
            raise ValueError("site_id must be non-empty.")
        return self._request("POST", f"sites/{clean_id}/expire-now", json_body={})


    def reactivate_site(
        self,
        site_id: str,
        *,
        unlimited: bool = True,
        expiration: str | None = None,
    ) -> dict[str, Any]:
        """Reactivate an expired SentinelOne site."""
        clean_id = site_id.strip()
        if not clean_id:
            raise ValueError("site_id must be non-empty.")
        data: dict[str, Any] = {"unlimited": bool(unlimited)}
        if expiration and expiration.strip():
            data["expiration"] = expiration.strip()
        return self._request("PUT", f"sites/{clean_id}/reactivate", json_body={"data": data})


    def regenerate_site_key(self, site_id: str) -> dict[str, Any]:
        """Regenerate a SentinelOne site's registration token."""
        clean_id = site_id.strip()
        if not clean_id:
            raise ValueError("site_id must be non-empty.")
        return self._request("PUT", f"sites/{clean_id}/regenerate-key", json_body={})


    def rotate_site_token(self, site_id: str) -> dict[str, Any]:
        """Alias for ``regenerate_site_key``."""
        return self.regenerate_site_key(site_id)


    def get_site_token(self, site_id: str) -> dict[str, Any]:
        """Fetch a SentinelOne site's agent registration token."""
        clean_id = site_id.strip()
        if not clean_id:
            raise ValueError("site_id must be non-empty.")
        return self._request("GET", f"sites/{clean_id}/token")


    def get_site_policy(self, site_id: str) -> dict[str, Any]:
        """Fetch the effective policy configuration for a SentinelOne site."""
        clean_id = site_id.strip()
        if not clean_id:
            raise ValueError("site_id must be non-empty.")
        payload = self._request("GET", f"sites/{clean_id}/policy")
        data = payload.get("data")
        return dict(data) if isinstance(data, dict) else payload


    def update_site_policy(
        self,
        site_id: str,
        policy: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Update a SentinelOne site policy, stripping read-only audit metadata."""
        clean_id = site_id.strip()
        if not clean_id:
            raise ValueError("site_id must be non-empty.")
        cleaned_policy = _strip_readonly_policy_keys(policy)
        if not cleaned_policy:
            raise ValueError("Site policy payload must be non-empty.")
        payload = self._request(
            "PUT",
            f"sites/{clean_id}/policy",
            json_body={"data": cleaned_policy},
        )
        data = payload.get("data")
        return dict(data) if isinstance(data, dict) else payload


    def revert_site_policy(self, site_id: str) -> dict[str, Any]:
        """Revert a SentinelOne site policy to inherit from its parent account."""
        clean_id = site_id.strip()
        if not clean_id:
            raise ValueError("site_id must be non-empty.")
        return self._request("PUT", f"sites/{clean_id}/revert-policy", json_body={})


    def delete_site(
        self,
        site_id: str,
        *,
        confirm_site_name: str | None = None,
        expected_site_name: str | None = None,
    ) -> dict[str, Any]:
        """Delete a SentinelOne site by ID (with optional exact-name confirmation check)."""
        clean_id = site_id.strip()
        if not clean_id:
            raise ValueError("site_id must be non-empty.")
        if expected_site_name is not None and confirm_site_name != expected_site_name:
            raise ValueError(
                f"Site deletion confirmation name mismatch for {expected_site_name!r}."
            )
        return self._request("DELETE", f"sites/{clean_id}")


    def list_groups(
        self,
        *,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        query: str | None = None,
        sort_by: str | None = "createdAt",
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """List SentinelOne endpoint groups."""
        params = self._scope_params(account_ids=account_ids, site_ids=site_ids)
        if query and query.strip():
            params["query"] = query.strip()
        _apply_sort_params(params, sort_by=sort_by, sort_order=sort_order)
        return self._paginate(
            "groups",
            params=params,
            limit=limit,
            max_pages=max_pages,
            on_page=on_page,
        )


    def list_agents(
        self,
        *,
        query: str | None = None,
        computer_name: str | None = None,
        is_active: bool | None = None,
        infected: bool | None = None,
        network_status: str | None = None,
        os_types: Sequence[str] | str | None = None,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        group_ids: Sequence[str] | str | None = None,
        sort_by: str | None = "createdAt",
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """List SentinelOne agents/endpoints with optional filters."""
        params = self._scope_params(
            account_ids=account_ids,
            site_ids=site_ids,
            group_ids=group_ids,
        )
        if query and query.strip():
            params["query"] = query.strip()
        if computer_name and computer_name.strip():
            params["computerName__contains"] = computer_name.strip()
        if is_active is not None:
            params["isActive"] = str(bool(is_active)).lower()
        if infected is not None:
            params["infected"] = str(bool(infected)).lower()
        if network_status and network_status.strip():
            params["networkStatuses"] = network_status.strip()
        os_csv = _csv_param(os_types)
        if os_csv:
            params["osTypes"] = os_csv
        _apply_sort_params(params, sort_by=sort_by, sort_order=sort_order)
        return self._paginate(
            "agents",
            params=params,
            limit=limit,
            max_pages=max_pages,
            on_page=on_page,
        )


    def list_installed_applications(
        self,
        *,
        query: str | None = None,
        application_name: str | None = None,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        group_ids: Sequence[str] | str | None = None,
        limit: int | None = 200,
        max_pages: int | None = 3,
    ) -> list[dict[str, Any]]:
        """List installed software/applications across SentinelOne endpoints (strictly read-only)."""
        params = self._scope_params(
            account_ids=account_ids,
            site_ids=site_ids,
            group_ids=group_ids,
        )
        if query and query.strip():
            params["query"] = query.strip()
        if application_name and application_name.strip():
            params["applicationName__contains"] = application_name.strip()
        for endpoint in ("application-management/inventory", "installed-applications"):
            try:
                return self._paginate(
                    endpoint,
                    params=params,
                    limit=limit,
                    max_pages=max_pages,
                )
            except SentinelOneError as exc:
                if exc.status_code in {403, 404, 405, 501}:
                    continue
                raise
        return []


    def get_agent(self, agent_id: str) -> dict[str, Any]:
        """Fetch a single SentinelOne agent by ID."""
        clean_id = agent_id.strip()
        if not clean_id:
            raise ValueError("agent_id must be non-empty.")
        payload = self._request("GET", "agents", params={"ids": clean_id, "limit": 1})
        data = payload.get("data")
        if isinstance(data, list) and data and isinstance(data[0], dict):
            return data[0]
        raise SentinelOneError(
            f"SentinelOne agent not found: {clean_id}",
            status_code=404,
            endpoint="agents",
        )


    def disconnect_agent(self, agent_ids: Sequence[str] | str) -> dict[str, Any]:
        """Network-isolate one or more SentinelOne endpoints."""
        ids = _normalize_id_list(agent_ids, field_name="agent_ids")
        return self._request("POST", "agents/actions/disconnect", json_body={"filter": {"ids": ids}})


    def connect_agent(self, agent_ids: Sequence[str] | str) -> dict[str, Any]:
        """Reconnect one or more isolated SentinelOne endpoints to the network."""
        ids = _normalize_id_list(agent_ids, field_name="agent_ids")
        return self._request("POST", "agents/actions/connect", json_body={"filter": {"ids": ids}})


    def initiate_scan(self, agent_ids: Sequence[str] | str) -> dict[str, Any]:
        """Initiate a full disk scan on one or more SentinelOne endpoints."""
        ids = _normalize_id_list(agent_ids, field_name="agent_ids")
        return self._request(
            "POST", "agents/actions/initiate-scan", json_body={"filter": {"ids": ids}}
        )


    def abort_scan(self, agent_ids: Sequence[str] | str) -> dict[str, Any]:
        """Abort an in-progress scan on one or more SentinelOne endpoints."""
        ids = _normalize_id_list(agent_ids, field_name="agent_ids")
        return self._request("POST", "agents/actions/abort-scan", json_body={"filter": {"ids": ids}})


    def reboot_agent(self, agent_ids: Sequence[str] | str) -> dict[str, Any]:
        """Restart one or more SentinelOne endpoints."""
        ids = _normalize_id_list(agent_ids, field_name="agent_ids")
        return self._request(
            "POST", "agents/actions/restart-machine", json_body={"filter": {"ids": ids}}
        )


    def move_agents_to_site(
        self,
        agent_ids: Sequence[str] | str,
        target_site_id: str,
    ) -> dict[str, Any]:
        """Move one or more SentinelOne endpoints to a different site."""
        ids = _normalize_id_list(agent_ids, field_name="agent_ids")
        clean_site = target_site_id.strip()
        if not clean_site:
            raise ValueError("target_site_id must be non-empty.")
        return self._request(
            "POST",
            "agents/actions/move-to-site",
            json_body={"filter": {"ids": ids}, "data": {"targetSiteId": clean_site}},
        )


    def uninstall_agent(self, agent_ids: Sequence[str] | str) -> dict[str, Any]:
        """Uninstall the SentinelOne agent from one or more endpoints."""
        ids = _normalize_id_list(agent_ids, field_name="agent_ids")
        return self._request("POST", "agents/actions/uninstall", json_body={"filter": {"ids": ids}})


    def add_agent_tags(
        self,
        agent_ids: Sequence[str] | str,
        tags: Sequence[dict[str, Any] | str],
    ) -> dict[str, Any]:
        """Add tags to one or more SentinelOne endpoints."""
        ids = _normalize_id_list(agent_ids, field_name="agent_ids")
        normalized_tags = _normalize_agent_tags(tags)
        return self._request(
            "POST",
            "agents/actions/manage-tags",
            json_body={
                "filter": {"ids": ids},
                "data": {"operation": "add", "tags": normalized_tags},
            },
        )


    def remove_agent_tags(
        self,
        agent_ids: Sequence[str] | str,
        tags: Sequence[dict[str, Any] | str],
    ) -> dict[str, Any]:
        """Remove tags from one or more SentinelOne endpoints."""
        ids = _normalize_id_list(agent_ids, field_name="agent_ids")
        normalized_tags = _normalize_agent_tags(tags)
        return self._request(
            "POST",
            "agents/actions/manage-tags",
            json_body={
                "filter": {"ids": ids},
                "data": {"operation": "remove", "tags": normalized_tags},
            },
        )


    def fetch_agent_logs(
        self,
        agent_ids: Sequence[str] | str,
        *,
        agent_logs: bool = True,
        customer_facing_logs: bool = True,
        platform_logs: bool = False,
    ) -> dict[str, Any]:
        """Request diagnostic logs from one or more SentinelOne endpoints."""
        ids = _normalize_id_list(agent_ids, field_name="agent_ids")
        return self._request(
            "POST",
            "agents/actions/fetch-logs",
            json_body={
                "filter": {"ids": ids},
                "data": {
                    "agentLogs": bool(agent_logs),
                    "customerFacingLogs": bool(customer_facing_logs),
                    "platformLogs": bool(platform_logs),
                },
            },
        )


    def fetch_logs(
        self,
        agent_ids: Sequence[str] | str,
        *,
        agent_logs: bool = True,
        customer_facing_logs: bool = True,
        platform_logs: bool = False,
    ) -> dict[str, Any]:
        """Alias for ``fetch_agent_logs``."""
        return self.fetch_agent_logs(
            agent_ids,
            agent_logs=agent_logs,
            customer_facing_logs=customer_facing_logs,
            platform_logs=platform_logs,
        )


    def decommission_agents(self, agent_ids: Sequence[str] | str) -> dict[str, Any]:
        """Decommission one or more offline/retired SentinelOne endpoints."""
        ids = _normalize_id_list(agent_ids, field_name="agent_ids")
        return self._request(
            "POST",
            "agents/actions/decommission",
            json_body={"filter": {"ids": ids}},
        )


    def decommission(self, agent_ids: Sequence[str] | str) -> dict[str, Any]:
        """Alias for ``decommission_agents``."""
        return self.decommission_agents(agent_ids)


    def count_agents(
        self,
        *,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        group_ids: Sequence[str] | str | None = None,
        is_active: bool | None = None,
        infected: bool | None = None,
    ) -> int:
        """Count matching SentinelOne agents without fetching full agent records."""
        params = self._scope_params(
            account_ids=account_ids,
            site_ids=site_ids,
            group_ids=group_ids,
        )
        if is_active is not None:
            params["isActive"] = str(bool(is_active)).lower()
        if infected is not None:
            params["infected"] = str(bool(infected)).lower()
        payload = self._request("GET", "agents/count", params=params)
        data = payload.get("data")
        if isinstance(data, dict):
            return int(data.get("total", 0) or 0)
        return 0
