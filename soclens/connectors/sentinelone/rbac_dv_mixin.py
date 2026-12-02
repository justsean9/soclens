"""SentinelOne Users, Service Users, RBAC, Activities, and Deep Visibility mixin."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from soclens.connectors.sentinelone.errors_guards import (
    USER_SCOPES,
    _apply_sort_params,
    _csv_param,
    _normalize_id_list,
    _sanitize_scope_roles,
)
from soclens.connectors.sentinelone.exclusions_blocklist_mixin import (
    SentinelOneExclusionsBlocklistMixin,
)


class SentinelOneRBACDVMixin(SentinelOneExclusionsBlocklistMixin):
    """Mixin for Console Users, Service Users, RBAC Roles, Activities, and Deep Visibility."""

    def list_users(
        self,
        *,
        query: str | None = None,
        email: str | None = None,
        full_name: str | None = None,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        role_ids: Sequence[str] | str | None = None,
        two_fa_enabled: bool | None = None,
        sort_by: str | None = "createdAt",
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """List SentinelOne console users."""
        params = self._scope_params(account_ids=account_ids, site_ids=site_ids)
        if query and query.strip():
            params["query"] = query.strip()
        if email and email.strip():
            params["email"] = email.strip()
        if full_name and full_name.strip():
            params["fullName"] = full_name.strip()
        roles_csv = _csv_param(role_ids)
        if roles_csv:
            params["roleIds"] = roles_csv
        if two_fa_enabled is not None:
            params["twoFaEnabled"] = str(bool(two_fa_enabled)).lower()
        _apply_sort_params(params, sort_by=sort_by, sort_order=sort_order)
        return self._paginate(
            "users",
            params=params,
            limit=limit,
            max_pages=max_pages,
            on_page=on_page,
        )


    def get_user(self, user_id: str) -> dict[str, Any]:
        """Fetch a single SentinelOne console user by ID."""
        clean_id = user_id.strip()
        if not clean_id:
            raise ValueError("user_id must be non-empty.")
        payload = self._request("GET", f"users/{clean_id}")
        data = payload.get("data")
        return dict(data) if isinstance(data, dict) else payload


    def create_user(
        self,
        *,
        email: str,
        full_name: str,
        scope: str,
        scope_roles: Sequence[Mapping[str, Any]] | None = None,
        password: str | None = None,
        two_fa_enabled: bool | None = None,
        allow_remote_shell: bool | None = None,
        force_credential_auth: bool | None = None,
    ) -> dict[str, Any]:
        """Create a SentinelOne console user."""
        clean_email = email.strip()
        clean_name = full_name.strip()
        clean_scope = scope.strip().lower()
        if not clean_email:
            raise ValueError("User email must be non-empty.")
        if not clean_name:
            raise ValueError("User full_name must be non-empty.")
        if clean_scope not in USER_SCOPES:
            raise ValueError(
                f"Invalid user scope {scope!r}. Expected one of: {', '.join(sorted(USER_SCOPES))}."
            )
        data: dict[str, Any] = {
            "email": clean_email,
            "fullName": clean_name,
            "scope": clean_scope,
            "scopeRoles": _sanitize_scope_roles(scope_roles, scope=clean_scope),
        }
        if password:
            data["password"] = password
        if two_fa_enabled is not None:
            data["twoFaEnabled"] = bool(two_fa_enabled)
        if allow_remote_shell is not None:
            data["allowRemoteShell"] = bool(allow_remote_shell)
        if force_credential_auth is not None:
            data["forceCredentialAuth"] = bool(force_credential_auth)
        payload = self._request("POST", "users", json_body={"data": data})
        raw = payload.get("data")
        return dict(raw) if isinstance(raw, dict) else payload


    def update_user(
        self,
        user_id: str,
        *,
        scope: str,
        scope_roles: Sequence[Mapping[str, Any]] | None = None,
        full_name: str | None = None,
        email: str | None = None,
        two_fa_enabled: bool | None = None,
        can_generate_api_token: bool | None = None,
    ) -> dict[str, Any]:
        """Update an existing SentinelOne console user."""
        clean_id = user_id.strip()
        if not clean_id:
            raise ValueError("user_id must be non-empty.")
        clean_scope = scope.strip().lower()
        if clean_scope not in USER_SCOPES:
            raise ValueError(
                f"Invalid user scope {scope!r}. Expected one of: {', '.join(sorted(USER_SCOPES))}."
            )
        data: dict[str, Any] = {
            "scope": clean_scope,
            "scopeRoles": _sanitize_scope_roles(scope_roles, scope=clean_scope),
        }
        if full_name and full_name.strip():
            data["fullName"] = full_name.strip()
        if email and email.strip():
            data["email"] = email.strip()
        if two_fa_enabled is not None:
            data["twoFaEnabled"] = bool(two_fa_enabled)
        if can_generate_api_token is not None:
            data["canGenerateApiToken"] = bool(can_generate_api_token)
        payload = self._request("PUT", f"users/{clean_id}", json_body={"data": data})
        raw = payload.get("data")
        return dict(raw) if isinstance(raw, dict) else payload


    def delete_user(self, user_id: str) -> dict[str, Any]:
        """Delete a single SentinelOne console user by ID."""
        clean_id = user_id.strip()
        if not clean_id:
            raise ValueError("user_id must be non-empty.")
        return self._request("DELETE", f"users/{clean_id}")


    def delete_users(self, user_ids: Sequence[str] | str) -> dict[str, Any]:
        """Bulk delete SentinelOne console users."""
        ids = _normalize_id_list(user_ids, field_name="user_ids")
        return self._request(
            "POST",
            "users/delete-users",
            json_body={"filter": {"ids": ids}, "data": {}},
        )


    def send_reset_password_email(self, user_ids: Sequence[str] | str) -> dict[str, Any]:
        """Send password reset emails to one or more SentinelOne console users."""
        ids = _normalize_id_list(user_ids, field_name="user_ids")
        return self._request(
            "POST",
            "users/login/send-reset-password-email",
            json_body={"filter": {"ids": ids}, "data": {}},
        )


    def reset_2fa(
        self,
        user_ids: Sequence[str] | str,
        *,
        enroll: bool = False,
    ) -> dict[str, Any]:
        """Reset 2FA configuration for one or more SentinelOne console users."""
        ids = _normalize_id_list(user_ids, field_name="user_ids")
        return self._request(
            "POST",
            "users/reset-2fa",
            json_body={"data": {"ids": ids, "enroll": bool(enroll)}},
        )


    def delete_2fa(self, user_ids: Sequence[str] | str) -> dict[str, Any]:
        """Delete 2FA configuration for one or more SentinelOne console users."""
        ids = _normalize_id_list(user_ids, field_name="user_ids")
        return self._request(
            "POST",
            "users/delete-2fa",
            json_body={"data": {"ids": ids}},
        )


    def logout_user(self) -> dict[str, Any]:
        """Log out the currently authenticated SentinelOne API session."""
        return self._request("POST", "users/logout", json_body={})


    def list_service_users(
        self,
        *,
        query: str | None = None,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        role_ids: Sequence[str] | str | None = None,
        sort_by: str | None = "createdAt",
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """List SentinelOne service users."""
        params = self._scope_params(account_ids=account_ids, site_ids=site_ids)
        if query and query.strip():
            params["query"] = query.strip()
        roles_csv = _csv_param(role_ids)
        if roles_csv:
            params["roleIds"] = roles_csv
        _apply_sort_params(params, sort_by=sort_by, sort_order=sort_order)
        return self._paginate(
            "service-users",
            params=params,
            limit=limit,
            max_pages=max_pages,
            on_page=on_page,
        )


    def get_service_user(self, service_user_id: str) -> dict[str, Any]:
        """Fetch a single SentinelOne service user by ID."""
        clean_id = service_user_id.strip()
        if not clean_id:
            raise ValueError("service_user_id must be non-empty.")
        payload = self._request("GET", f"service-users/{clean_id}")
        data = payload.get("data")
        return dict(data) if isinstance(data, dict) else payload


    def create_service_user(
        self,
        *,
        name: str,
        scope: str,
        expiration_date: str,
        description: str | None = None,
        scope_roles: Sequence[Mapping[str, Any]] | None = None,
        force_legacy: bool | None = None,
    ) -> dict[str, Any]:
        """Create a SentinelOne service user."""
        clean_name = name.strip()
        clean_scope = scope.strip().lower()
        clean_exp = expiration_date.strip()
        if not clean_name:
            raise ValueError("Service user name must be non-empty.")
        if clean_scope not in USER_SCOPES:
            raise ValueError(
                f"Invalid scope {scope!r}. Expected one of: {', '.join(sorted(USER_SCOPES))}."
            )
        if not clean_exp:
            raise ValueError("expiration_date must be non-empty.")
        data: dict[str, Any] = {
            "name": clean_name,
            "scope": clean_scope,
            "expirationDate": clean_exp,
            "scopeRoles": _sanitize_scope_roles(scope_roles, scope=clean_scope),
        }
        if description is not None and description.strip():
            data["description"] = description.strip()
        if force_legacy is not None:
            data["forceLegacy"] = bool(force_legacy)
        payload = self._request("POST", "service-users", json_body={"data": data})
        raw = payload.get("data")
        return dict(raw) if isinstance(raw, dict) else payload


    def update_service_user(
        self,
        service_user_id: str,
        *,
        description: str | None = None,
        scope: str | None = None,
        scope_roles: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Update an existing SentinelOne service user."""
        clean_id = service_user_id.strip()
        if not clean_id:
            raise ValueError("service_user_id must be non-empty.")
        data: dict[str, Any] = {}
        resolved_scope = "site"
        if scope is not None:
            resolved_scope = scope.strip().lower()
            if resolved_scope not in USER_SCOPES:
                raise ValueError(
                    f"Invalid scope {scope!r}. Expected one of: {', '.join(sorted(USER_SCOPES))}."
                )
            data["scope"] = resolved_scope
        if scope_roles is not None:
            data["scopeRoles"] = _sanitize_scope_roles(scope_roles, scope=resolved_scope)
        if description is not None:
            data["description"] = description.strip()
        if not data:
            raise ValueError("At least one field must be provided to update_service_user.")
        payload = self._request("PUT", f"service-users/{clean_id}", json_body={"data": data})
        raw = payload.get("data")
        return dict(raw) if isinstance(raw, dict) else payload


    def delete_service_user(self, service_user_id: str) -> dict[str, Any]:
        """Delete a single SentinelOne service user by ID."""
        clean_id = service_user_id.strip()
        if not clean_id:
            raise ValueError("service_user_id must be non-empty.")
        return self._request("DELETE", f"service-users/{clean_id}")


    def delete_service_users(self, service_user_ids: Sequence[str] | str) -> dict[str, Any]:
        """Bulk delete SentinelOne service users."""
        ids = _normalize_id_list(service_user_ids, field_name="service_user_ids")
        return self._request(
            "POST",
            "service-users/delete-service-users",
            json_body={"filter": {"ids": ids}, "data": {}},
        )


    def generate_service_user_token(
        self,
        service_user_id: str,
        *,
        expiration_date: str,
    ) -> dict[str, Any]:
        """Generate a new API token for a SentinelOne service user."""
        clean_id = service_user_id.strip()
        clean_exp = expiration_date.strip()
        if not clean_id:
            raise ValueError("service_user_id must be non-empty.")
        if not clean_exp:
            raise ValueError("expiration_date must be non-empty.")
        return self._request(
            "POST",
            f"service-users/{clean_id}/generate-api-token",
            json_body={"data": {"expirationDate": clean_exp}},
        )


    def list_rbac_roles(
        self,
        *,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        group_ids: Sequence[str] | str | None = None,
        include_parents: bool | None = None,
        include_children: bool | None = None,
        predefined_role: bool | None = None,
        name: str | None = None,
        query: str | None = None,
        sort_by: str | None = "createdAt",
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """List SentinelOne RBAC roles."""
        params = self._scope_params(
            account_ids=account_ids,
            site_ids=site_ids,
            group_ids=group_ids,
        )
        if include_parents is not None:
            params["includeParents"] = str(bool(include_parents)).lower()
        if include_children is not None:
            params["includeChildren"] = str(bool(include_children)).lower()
        if predefined_role is not None:
            params["predefinedRole"] = str(bool(predefined_role)).lower()
        if name and name.strip():
            params["name"] = name.strip()
        if query and query.strip():
            params["query"] = query.strip()
        _apply_sort_params(params, sort_by=sort_by, sort_order=sort_order)
        return self._paginate(
            "rbac/roles",
            params=params,
            limit=limit,
            max_pages=max_pages,
            on_page=on_page,
        )


    def clone_user_permissions(
        self,
        source_user_id: str,
        *,
        target_site_ids: Sequence[str] | str | None = None,
        service_user: bool = False,
    ) -> dict[str, Any]:
        """Fetch a source user's RBAC scope & sanitized ``scopeRoles`` for cloning."""
        source = (
            self.get_service_user(source_user_id)
            if service_user
            else self.get_user(source_user_id)
        )
        scope = str(source.get("scope") or "site").strip().lower()
        if scope not in USER_SCOPES:
            scope = "site"
        if target_site_ids is not None:
            scope = "site"
        raw_roles = source.get("scopeRoles")
        roles_seq = raw_roles if isinstance(raw_roles, Sequence) else []
        sanitized_roles = _sanitize_scope_roles(
            roles_seq,
            scope=scope,
            target_site_ids=target_site_ids,
        )
        return {
            "source_user_id": source_user_id.strip(),
            "scope": scope,
            "scopeRoles": sanitized_roles,
        }


    def list_activities(
        self,
        *,
        activity_types: Sequence[str] | str | None = None,
        agent_ids: Sequence[str] | str | None = None,
        threat_ids: Sequence[str] | str | None = None,
        query: str | None = None,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        sort_by: str | None = "createdAt",
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """List SentinelOne audit/activity log entries."""
        params = self._scope_params(account_ids=account_ids, site_ids=site_ids)
        act_csv = _csv_param(activity_types)
        if act_csv:
            params["activityTypes"] = act_csv
        ag_csv = _csv_param(agent_ids)
        if ag_csv:
            params["agentIds"] = ag_csv
        th_csv = _csv_param(threat_ids)
        if th_csv:
            params["threatIds"] = th_csv
        if query and query.strip():
            params["primaryDescription__contains"] = query.strip()
        _apply_sort_params(params, sort_by=sort_by, sort_order=sort_order)
        return self._paginate(
            "activities",
            params=params,
            limit=limit,
            max_pages=max_pages,
            on_page=on_page,
        )


    def create_dv_query(
        self,
        query: str,
        from_date: str,
        to_date: str,
        *,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        group_ids: Sequence[str] | str | None = None,
        query_type: str = "events",
    ) -> dict[str, Any]:
        """Initiate a SentinelOne Deep Visibility query."""
        clean_query = query.strip()
        if not clean_query:
            raise ValueError("Deep Visibility query must be non-empty.")
        clean_from = from_date.strip()
        clean_to = to_date.strip()
        if not clean_from or not clean_to:
            raise ValueError("from_date and to_date are required for Deep Visibility queries.")

        body: dict[str, Any] = {
            "query": clean_query,
            "fromDate": clean_from,
            "toDate": clean_to,
            "queryType": [query_type.strip() or "events"],
        }
        flt = self._scope_filter_dict(
            account_ids=account_ids,
            site_ids=site_ids,
            group_ids=group_ids,
        )
        body.update(flt)
        return self._request("POST", "dv/init-query", json_body=body)


    def get_dv_query_status(self, query_id: str) -> dict[str, Any]:
        """Check the execution status of a SentinelOne Deep Visibility query."""
        clean_id = query_id.strip()
        if not clean_id:
            raise ValueError("query_id must be non-empty.")
        return self._request("GET", "dv/query-status", params={"queryId": clean_id})


    def get_dv_events(
        self,
        query_id: str,
        *,
        sort_by: str | None = "createdAt",
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve events returned by a completed Deep Visibility query."""
        clean_id = query_id.strip()
        if not clean_id:
            raise ValueError("query_id must be non-empty.")
        params: dict[str, Any] = {"queryId": clean_id}
        _apply_sort_params(params, sort_by=sort_by, sort_order=sort_order)
        return self._paginate(
            "dv/events",
            params=params,
            limit=limit,
            max_pages=max_pages,
            on_page=on_page,
        )
