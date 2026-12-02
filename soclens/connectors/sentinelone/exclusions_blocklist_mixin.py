"""SentinelOne Exclusions, Cloning, and Hash Blocklist mixin."""

from __future__ import annotations

import math
from collections.abc import Callable, Sequence
from typing import Any

from soclens.connectors.sentinelone.errors_guards import (
    _SHA1_RE,
    EXCLUSION_ACTIONS,
    EXCLUSION_DESCRIPTION_MAX_LEN,
    EXCLUSION_MODES,
    EXCLUSION_TYPES,
    MAX_EXCLUSION_CLONE_RPS,
    OS_TYPES,
    PATH_EXCLUSION_TYPES,
    SentinelOneError,
    _apply_sort_params,
    _csv_param,
    _format_cloned_description,
    _normalize_exclusion_dedup_key,
    _normalize_id_list,
    _RatePacer,
)
from soclens.connectors.sentinelone.threats_alerts_mixin import SentinelOneThreatsAlertsMixin


class SentinelOneExclusionsBlocklistMixin(SentinelOneThreatsAlertsMixin):
    """Mixin for Exclusions CRUD/cloning and Hash Blocklist operations."""

    def list_exclusions(
        self,
        *,
        exclusion_type: str | None = None,
        os_types: Sequence[str] | str | None = None,
        query: str | None = None,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        group_ids: Sequence[str] | str | None = None,
        include_parents: bool | None = None,
        include_children: bool | None = None,
        modes: Sequence[str] | str | None = None,
        scopes: Sequence[str] | str | None = None,
        sort_by: str | None = "createdAt",
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """List SentinelOne exclusions with optional hierarchy/mode/scope filters."""
        params = self._scope_params(
            account_ids=account_ids,
            site_ids=site_ids,
            group_ids=group_ids,
        )
        if exclusion_type and exclusion_type.strip():
            params["type"] = exclusion_type.strip()
        os_csv = _csv_param(os_types)
        if os_csv:
            params["osTypes"] = os_csv
        if query and query.strip():
            params["value__contains"] = query.strip()
        if include_parents is not None:
            params["includeParents"] = str(bool(include_parents)).lower()
        if include_children is not None:
            params["includeChildren"] = str(bool(include_children)).lower()
        modes_csv = _csv_param(modes)
        if modes_csv:
            params["modes"] = modes_csv
        scopes_csv = _csv_param(scopes)
        if scopes_csv:
            params["scopes"] = scopes_csv
        _apply_sort_params(params, sort_by=sort_by, sort_order=sort_order)
        return self._paginate(
            "exclusions",
            params=params,
            limit=limit,
            max_pages=max_pages,
            on_page=on_page,
        )


    def create_exclusion(
        self,
        *,
        exclusion_type: str,
        os_type: str,
        value: str,
        description: str = "",
        mode: str = "suppress",
        path_exclusion_type: str | None = None,
        actions: Sequence[str] | str | None = None,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        group_ids: Sequence[str] | str | None = None,
    ) -> dict[str, Any]:
        """Create a scoped SentinelOne exclusion."""
        clean_type = exclusion_type.strip().lower()
        if clean_type not in EXCLUSION_TYPES:
            raise ValueError(
                f"Invalid exclusion_type {exclusion_type!r}. "
                f"Expected one of: {', '.join(sorted(EXCLUSION_TYPES))}."
            )
        clean_os = os_type.strip().lower()
        if clean_os not in OS_TYPES:
            raise ValueError(
                f"Invalid os_type {os_type!r}. Expected one of: {', '.join(sorted(OS_TYPES))}."
            )
        clean_value = value.strip()
        if not clean_value:
            raise ValueError("Exclusion value must be non-empty.")
        clean_mode = (mode or "suppress").strip().lower()
        if clean_mode not in EXCLUSION_MODES:
            raise ValueError(
                f"Invalid exclusion mode {mode!r}. "
                f"Expected one of: {', '.join(sorted(EXCLUSION_MODES))}."
            )

        data: dict[str, Any] = {
            "type": clean_type,
            "osType": clean_os,
            "value": clean_value,
            "description": description.strip()[:EXCLUSION_DESCRIPTION_MAX_LEN],
            "mode": clean_mode,
        }
        if path_exclusion_type and path_exclusion_type.strip():
            clean_path_type = path_exclusion_type.strip().lower()
            if clean_path_type not in PATH_EXCLUSION_TYPES:
                raise ValueError(
                    f"Invalid path_exclusion_type {path_exclusion_type!r}. "
                    f"Expected one of: {', '.join(sorted(PATH_EXCLUSION_TYPES))}."
                )
            data["pathExclusionType"] = clean_path_type
        if actions is not None:
            action_list = [
                a.lower() for a in _normalize_id_list(actions, field_name="actions")
            ]
            invalid = [a for a in action_list if a not in EXCLUSION_ACTIONS]
            if invalid:
                raise ValueError(
                    f"Invalid exclusion actions {invalid!r}. "
                    f"Expected subset of: {', '.join(sorted(EXCLUSION_ACTIONS))}."
                )
            data["actions"] = action_list

        flt = self._scope_filter_dict(
            account_ids=account_ids,
            site_ids=site_ids,
            group_ids=group_ids,
        )
        if not flt:
            raise ValueError(
                "At least one scope (account_ids, site_ids, or group_ids) is required "
                "to create a SentinelOne exclusion."
            )
        body: dict[str, Any] = {"data": data, "filter": flt}
        return self._request("POST", "exclusions", json_body=body)


    def update_exclusion(
        self,
        exclusion_id: str,
        *,
        exclusion_type: str,
        os_type: str,
        value: str | None = None,
        description: str | None = None,
        mode: str | None = None,
        path_exclusion_type: str | None = None,
        actions: Sequence[str] | str | None = None,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        group_ids: Sequence[str] | str | None = None,
    ) -> dict[str, Any]:
        """Update an existing SentinelOne exclusion."""
        clean_id = exclusion_id.strip()
        if not clean_id:
            raise ValueError("exclusion_id must be non-empty.")
        clean_type = exclusion_type.strip().lower()
        if clean_type not in EXCLUSION_TYPES:
            raise ValueError(
                f"Invalid exclusion_type {exclusion_type!r}. "
                f"Expected one of: {', '.join(sorted(EXCLUSION_TYPES))}."
            )
        clean_os = os_type.strip().lower()
        if clean_os not in OS_TYPES:
            raise ValueError(
                f"Invalid os_type {os_type!r}. Expected one of: {', '.join(sorted(OS_TYPES))}."
            )
        data: dict[str, Any] = {
            "id": clean_id,
            "type": clean_type,
            "osType": clean_os,
        }
        if value is not None:
            clean_val = value.strip()
            if not clean_val:
                raise ValueError("Exclusion value must be non-empty.")
            data["value"] = clean_val
        if description is not None:
            data["description"] = description.strip()[:EXCLUSION_DESCRIPTION_MAX_LEN]
        if mode is not None:
            clean_mode = mode.strip().lower()
            if clean_mode not in EXCLUSION_MODES:
                raise ValueError(
                    f"Invalid exclusion mode {mode!r}. "
                    f"Expected one of: {', '.join(sorted(EXCLUSION_MODES))}."
                )
            data["mode"] = clean_mode
        if path_exclusion_type is not None and path_exclusion_type.strip():
            clean_path_type = path_exclusion_type.strip().lower()
            if clean_path_type not in PATH_EXCLUSION_TYPES:
                raise ValueError(
                    f"Invalid path_exclusion_type {path_exclusion_type!r}."
                )
            data["pathExclusionType"] = clean_path_type
        if actions is not None:
            action_list = [
                a.lower() for a in _normalize_id_list(actions, field_name="actions")
            ]
            invalid = [a for a in action_list if a not in EXCLUSION_ACTIONS]
            if invalid:
                raise ValueError(f"Invalid exclusion actions {invalid!r}.")
            data["actions"] = action_list

        del account_ids, site_ids, group_ids  # PutExclusionSchema defines ["data"] only
        body: dict[str, Any] = {"data": data}
        return self._request("PUT", "exclusions", json_body=body)


    def validate_exclusion(
        self,
        *,
        exclusion_type: str,
        os_type: str,
        value: str,
    ) -> dict[str, Any]:
        """Validate an exclusion payload before creation (``white_hash`` -> ``hash``)."""
        clean_type = exclusion_type.strip().lower()
        if clean_type not in EXCLUSION_TYPES and clean_type != "hash":
            raise ValueError(
                f"Invalid exclusion_type {exclusion_type!r}. "
                f"Expected one of: {', '.join(sorted(EXCLUSION_TYPES))}."
            )
        clean_os = os_type.strip().lower()
        if clean_os not in OS_TYPES:
            raise ValueError(
                f"Invalid os_type {os_type!r}. Expected one of: {', '.join(sorted(OS_TYPES))}."
            )
        clean_val = value.strip()
        if not clean_val:
            raise ValueError("Exclusion value must be non-empty.")
        api_type = "hash" if clean_type == "white_hash" else clean_type
        payload = self._request(
            "POST",
            "exclusions/validate",
            json_body={
                "data": {
                    "exclusionType": api_type,
                    "osType": clean_os,
                    "value": clean_val,
                }
            },
        )
        data = payload.get("data")
        return dict(data) if isinstance(data, dict) else payload


    def plan_clone_exclusions(
        self,
        source_site_id: str,
        target_site_id: str,
        *,
        source_site_name: str | None = None,
        include_source_parents: bool = False,
        limit: int | None = None,
        max_pages: int | None = None,
    ) -> dict[str, Any]:
        """Compute a dry-run diff plan for cloning exclusions from source to target site."""
        src_id = source_site_id.strip()
        dst_id = target_site_id.strip()
        if not src_id or not dst_id:
            raise ValueError("Both source_site_id and target_site_id must be non-empty.")
        if src_id == dst_id:
            raise ValueError("source_site_id and target_site_id must be different.")

        src_label = (source_site_name or "").strip() or src_id
        source_exclusions = self.list_exclusions(
            site_ids=[src_id],
            include_parents=include_source_parents,
            limit=limit,
            max_pages=max_pages,
        )
        target_exclusions = self.list_exclusions(
            site_ids=[dst_id],
            include_parents=True,
            limit=limit,
            max_pages=max_pages,
        )

        target_by_key: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        for item in target_exclusions:
            key = _normalize_exclusion_dedup_key(item)
            existing = target_by_key.get(key)
            item_scope = str(item.get("scope") or "").strip().lower()
            if existing is None or item_scope in {"account", "global", "tenant"}:
                target_by_key[key] = item

        will_create: list[dict[str, Any]] = []
        skipped_duplicate: list[dict[str, Any]] = []
        inherited_from_account: list[dict[str, Any]] = []
        seen_source_keys: set[tuple[str, str, str, str]] = set()

        for src_item in source_exclusions:
            key = _normalize_exclusion_dedup_key(src_item)
            if key in seen_source_keys:
                skipped_duplicate.append(
                    {
                        "source": dict(src_item),
                        "reason": "duplicate_in_source",
                        "category": "Skipped Duplicate",
                    }
                )
                continue
            seen_source_keys.add(key)

            matched = target_by_key.get(key)
            if matched is not None:
                matched_scope = str(matched.get("scope") or "").strip().lower()
                if matched_scope in {"account", "global", "tenant"}:
                    inherited_from_account.append(
                        {
                            "source": dict(src_item),
                            "target": dict(matched),
                            "scope": matched_scope,
                            "category": "Inherited from Account",
                        }
                    )
                else:
                    skipped_duplicate.append(
                        {
                            "source": dict(src_item),
                            "target": dict(matched),
                            "scope": matched_scope or "site",
                            "category": "Skipped Duplicate",
                        }
                    )
                continue

            planned_payload: dict[str, Any] = {
                "exclusion_type": str(src_item.get("type") or "").strip().lower(),
                "os_type": str(src_item.get("osType") or "").strip().lower(),
                "value": str(src_item.get("value") or "").strip(),
                "mode": str(src_item.get("mode") or "suppress").strip().lower() or "suppress",
                "description": _format_cloned_description(
                    str(src_item.get("description") or ""),
                    src_label,
                ),
            }
            if src_item.get("pathExclusionType"):
                planned_payload["path_exclusion_type"] = str(src_item["pathExclusionType"]).strip()
            if isinstance(src_item.get("actions"), Sequence) and not isinstance(
                src_item.get("actions"), (str, bytes)
            ):
                planned_payload["actions"] = [str(a) for a in src_item["actions"]]
            will_create.append(
                {
                    "source": dict(src_item),
                    "payload": planned_payload,
                    "category": "Will Create",
                }
            )

        return {
            "source_site_id": src_id,
            "source_site_name": src_label,
            "target_site_id": dst_id,
            "dry_run": True,
            "will_create": will_create,
            "skipped_duplicate": skipped_duplicate,
            "inherited_from_account": inherited_from_account,
            "created": [],
            "failed": [],
            "counts": {
                "source_total": len(source_exclusions),
                "target_total": len(target_exclusions),
                "will_create": len(will_create),
                "skipped_duplicate": len(skipped_duplicate),
                "inherited_from_account": len(inherited_from_account),
                "created": 0,
                "failed": 0,
            },
        }


    def clone_exclusions(
        self,
        source_site_id: str,
        target_site_id: str,
        *,
        source_site_name: str | None = None,
        dry_run: bool = True,
        requests_per_second: float = MAX_EXCLUSION_CLONE_RPS,
        include_source_parents: bool = False,
        continue_on_error: bool = True,
        limit: int | None = None,
        max_pages: int | None = None,
    ) -> dict[str, Any]:
        """Clone site exclusions from ``source_site_id`` to ``target_site_id`` at ``<= 15`` req/s."""
        rps = float(requests_per_second)
        if not math.isfinite(rps) or rps <= 0:
            raise ValueError("requests_per_second must be a finite positive number.")
        effective_rps = min(rps, MAX_EXCLUSION_CLONE_RPS)

        plan = self.plan_clone_exclusions(
            source_site_id,
            target_site_id,
            source_site_name=source_site_name,
            include_source_parents=include_source_parents,
            limit=limit,
            max_pages=max_pages,
        )
        plan["dry_run"] = bool(dry_run)
        plan["requests_per_second"] = effective_rps
        if dry_run:
            return plan

        pacer = _RatePacer(effective_rps, stop_event=self.stop_event)
        created: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        dst_id = plan["target_site_id"]

        for entry in plan["will_create"]:
            if self.stop_event.is_set():
                raise SentinelOneError("SentinelOne exclusion cloning cancelled.", reason="cancelled")
            pacer.acquire()
            payload = dict(entry["payload"])
            try:
                resp = self.create_exclusion(
                    exclusion_type=payload["exclusion_type"],
                    os_type=payload["os_type"],
                    value=payload["value"],
                    description=payload["description"],
                    mode=payload["mode"],
                    path_exclusion_type=payload.get("path_exclusion_type"),
                    actions=payload.get("actions"),
                    site_ids=[dst_id],
                )
                created.append({"payload": payload, "response": resp})
            except SentinelOneError as exc:
                if exc.reason == "cancelled" or not continue_on_error:
                    raise
                failed.append({"payload": payload, "error": exc.message})
            except Exception as exc:
                if not continue_on_error:
                    raise
                failed.append({"payload": payload, "error": str(exc)})

        plan["created"] = created
        plan["failed"] = failed
        plan["counts"]["created"] = len(created)
        plan["counts"]["failed"] = len(failed)
        return plan


    def delete_exclusions(
        self,
        ids: Sequence[str] | str,
        *,
        exclusion_type: str | None = None,
    ) -> dict[str, Any]:
        """Delete one or more SentinelOne exclusions by ID."""
        clean_ids = _normalize_id_list(ids, field_name="ids")
        data: dict[str, Any] = {"ids": clean_ids}
        if exclusion_type and exclusion_type.strip():
            data["type"] = exclusion_type.strip().lower()
        return self._request("DELETE", "exclusions", json_body={"data": data})


    def list_blocklist(
        self,
        *,
        query: str | None = None,
        os_types: Sequence[str] | str | None = None,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        sort_by: str | None = "createdAt",
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """List SentinelOne SHA-1 blocklist (``black_hash``) entries."""
        params = self._scope_params(account_ids=account_ids, site_ids=site_ids)
        params["type"] = "black_hash"
        os_csv = _csv_param(os_types)
        if os_csv:
            params["osTypes"] = os_csv
        if query and query.strip():
            params["value__contains"] = query.strip()
        _apply_sort_params(params, sort_by=sort_by, sort_order=sort_order)
        return self._paginate(
            "restrictions",
            params=params,
            limit=limit,
            max_pages=max_pages,
            on_page=on_page,
        )


    def add_to_blocklist(
        self,
        sha1_hash: str,
        *,
        os_type: str = "windows",
        description: str = "",
        source: str = "soclens",
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        group_ids: Sequence[str] | str | None = None,
    ) -> dict[str, Any]:
        """Add a SHA-1 hash IOC to the scoped SentinelOne blocklist."""
        clean_hash = sha1_hash.strip().lower()
        if not _SHA1_RE.match(clean_hash):
            raise ValueError(
                f"Invalid SHA-1 hash {sha1_hash!r}. SentinelOne blocklist requires a 40-char hex SHA-1."
            )
        clean_os = os_type.strip().lower()
        if clean_os not in OS_TYPES:
            raise ValueError(
                f"Invalid os_type {os_type!r}. Expected one of: {', '.join(sorted(OS_TYPES))}."
            )

        flt = self._scope_filter_dict(
            account_ids=account_ids,
            site_ids=site_ids,
            group_ids=group_ids,
        )
        if not flt:
            raise ValueError(
                "At least one scope (account_ids, site_ids, or group_ids) is required "
                "for SentinelOne blocklist restrictions."
            )
        body: dict[str, Any] = {
            "data": {
                "type": "black_hash",
                "value": clean_hash,
                "osType": clean_os,
                "description": description.strip(),
                "source": source.strip() or "soclens",
            },
            "filter": flt,
        }
        return self._request("POST", "restrictions", json_body=body)


    def update_blocklist(
        self,
        entry_id: str,
        *,
        sha1_hash: str,
        os_type: str = "windows",
        description: str = "",
        source: str = "soclens",
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        group_ids: Sequence[str] | str | None = None,
    ) -> dict[str, Any]:
        """Update an existing SentinelOne SHA-1 blocklist entry."""
        clean_id = entry_id.strip()
        if not clean_id:
            raise ValueError("entry_id must be non-empty.")
        clean_hash = sha1_hash.strip().lower()
        if not _SHA1_RE.match(clean_hash):
            raise ValueError(
                f"Invalid SHA-1 hash {sha1_hash!r}. SentinelOne blocklist requires a 40-char hex SHA-1."
            )
        clean_os = os_type.strip().lower()
        if clean_os not in OS_TYPES:
            raise ValueError(
                f"Invalid os_type {os_type!r}. Expected one of: {', '.join(sorted(OS_TYPES))}."
            )
        flt = self._scope_filter_dict(
            account_ids=account_ids,
            site_ids=site_ids,
            group_ids=group_ids,
        )
        if not flt:
            raise ValueError(
                "At least one scope (account_ids, site_ids, or group_ids) is required "
                "to update a SentinelOne blocklist entry."
            )
        body: dict[str, Any] = {
            "data": {
                "id": clean_id,
                "type": "black_hash",
                "value": clean_hash,
                "osType": clean_os,
                "description": description.strip(),
                "source": source.strip() or "soclens",
            },
            "filter": flt,
        }
        return self._request("PUT", "restrictions", json_body=body)


    def remove_from_blocklist(self, ids: Sequence[str] | str) -> dict[str, Any]:
        """Remove one or more SHA-1 entries from the SentinelOne blocklist by ID."""
        clean_ids = _normalize_id_list(ids, field_name="ids")
        return self._request(
            "DELETE",
            "restrictions",
            json_body={"data": {"ids": clean_ids, "type": "black_hash"}},
        )
