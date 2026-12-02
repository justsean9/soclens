"""Recorded Future Attack Surface Intelligence (ASI), PFI, and RiskRecon mixin."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from soclens.connectors.recorded_future.constants_errors import (
    PFI_PIPELINES,
    _require_non_empty,
)
from soclens.connectors.recorded_future.identity_fusion_taxii_mixin import (
    RecordedFutureIdentityFusionTaxiiMixin,
)


class RecordedFutureExternalSurfacesMixin(RecordedFutureIdentityFusionTaxiiMixin):
    """Mixin for ASI, PFI, and RiskRecon APIs."""

    def asi_list_projects(self, *, sort_direction: str | None = None) -> dict[str, Any]:
        """List Attack Surface Intelligence (ASI) projects."""
        params = {"sort_direction": sort_direction} if sort_direction else None
        return self._get_json_dict("/projects", params=params, auth_mode="asi")


    def asi_find_assets(
        self,
        project_id: str,
        **filters: Any,
    ) -> dict[str, Any]:
        """Find ASI assets using lightweight GET query parameter filters."""
        clean_proj = _require_non_empty(project_id, "project_id")
        params = {k: v for k, v in filters.items() if v is not None}
        return self._get_json_dict(
            f"/projects/{quote(clean_proj, safe='')}/assets",
            params=params or None,
            auth_mode="asi",
        )


    def asi_search_assets(
        self,
        project_id: str,
        *,
        filter_obj: dict[str, Any] | None = None,
        limit: int = 50,
        next_cursor: str | None = None,
        enrichments: list[str] | None = None,
        sort: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Search ASI assets via ``POST /projects/{project_id}/assets/_search``."""
        clean_proj = _require_non_empty(project_id, "project_id")
        pagination: dict[str, Any] = {"limit": max(1, limit)}
        if next_cursor:
            pagination["next_cursor"] = next_cursor
        body: dict[str, Any] = {"pagination": pagination}
        if filter_obj is not None:
            body["filter"] = filter_obj
        if enrichments:
            body["enrichments"] = list(enrichments)
        if sort:
            body["sort"] = list(sort)
        return self._post_json_dict(
            f"/projects/{quote(clean_proj, safe='')}/assets/_search",
            body,
            auth_mode="asi",
        )


    def asi_read_asset(
        self,
        project_id: str,
        asset_id: str,
        *,
        additional_fields: list[str] | None = None,
    ) -> dict[str, Any]:
        """Retrieve detailed ASI information for a specific asset."""
        clean_proj = _require_non_empty(project_id, "project_id")
        clean_asset = _require_non_empty(asset_id, "asset_id")
        params = {"additional_fields": list(additional_fields)} if additional_fields else None
        return self._get_json_dict(
            f"/projects/{quote(clean_proj, safe='')}/assets/{quote(clean_asset, safe='')}",
            params=params,
            auth_mode="asi",
        )


    def asi_list_asset_exposures(self, project_id: str, asset_id: str) -> dict[str, Any]:
        """List exposures discovered on a specific ASI asset."""
        clean_proj = _require_non_empty(project_id, "project_id")
        clean_asset = _require_non_empty(asset_id, "asset_id")
        return self._get_json_dict(
            f"/projects/{quote(clean_proj, safe='')}/assets/{quote(clean_asset, safe='')}/exposures",
            auth_mode="asi",
        )


    def asi_list_exposures(self, project_id: str, **filters: Any) -> dict[str, Any]:
        """List project-level ASI exposure signatures."""
        clean_proj = _require_non_empty(project_id, "project_id")
        params = {k: v for k, v in filters.items() if v is not None}
        return self._get_json_dict(
            f"/projects/{quote(clean_proj, safe='')}/exposures",
            params=params or None,
            auth_mode="asi",
        )


    def asi_get_exposure_assets(
        self,
        project_id: str,
        signature_id: str,
        *,
        limit: int = 50,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve ASI assets affected by a given exposure signature ID."""
        clean_proj = _require_non_empty(project_id, "project_id")
        clean_sig = _require_non_empty(signature_id, "signature_id")
        params: dict[str, Any] = {"limit": max(1, limit)}
        if cursor:
            params["cursor"] = cursor
        return self._get_json_dict(
            f"/projects/{quote(clean_proj, safe='')}/exposures/{quote(clean_sig, safe='')}",
            params=params,
            auth_mode="asi",
        )


    def asi_list_signatures(self, project_id: str, **filters: Any) -> dict[str, Any]:
        """List ASI detection signatures matching filters."""
        clean_proj = _require_non_empty(project_id, "project_id")
        params = {k: v for k, v in filters.items() if v is not None}
        return self._get_json_dict(
            f"/projects/{quote(clean_proj, safe='')}/signatures",
            params=params or None,
            auth_mode="asi",
        )


    def asi_get_signature(
        self,
        project_id: str,
        signature_id: str,
        *,
        additional_fields: list[str] | None = None,
    ) -> dict[str, Any]:
        """Retrieve full details for an ASI exposure signature."""
        clean_proj = _require_non_empty(project_id, "project_id")
        clean_sig = _require_non_empty(signature_id, "signature_id")
        params = {"additional_fields": list(additional_fields)} if additional_fields else None
        return self._get_json_dict(
            f"/projects/{quote(clean_proj, safe='')}/signatures/{quote(clean_sig, safe='')}",
            params=params,
            auth_mode="asi",
        )


    def pfi_list_tasks(self) -> dict[str, Any]:
        """List queued Payment Fraud Intelligence (PFI) tasks."""
        return self._get_json_dict("/task/list", auth_mode="pfi")


    def pfi_get_task_status(self, task_id: str) -> dict[str, Any]:
        """Poll status of a PFI bulk data task."""
        clean_id = _require_non_empty(task_id, "task_id")
        return self._get_json_dict(f"/task/{quote(clean_id, safe='')}", auth_mode="pfi")


    def pfi_query_pipeline(
        self,
        pipeline_name: str,
        *,
        query: str | None = None,
        from_date: str = "now-7d/d",
        to_date: str = "now/d",
        columns: list[str] | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Submit or dry-run a PFI bulk data pipeline query."""
        raw_name = _require_non_empty(pipeline_name, "pipeline_name")
        endpoint = PFI_PIPELINES.get(raw_name.lower(), raw_name)
        if not endpoint.startswith("/"):
            endpoint = f"/pipeline/{endpoint}"
        input_obj: dict[str, Any] = {
            "queryRange": {"from": from_date, "to": to_date},
        }
        if query:
            input_obj["query"] = query
        body: dict[str, Any] = {
            "dryRun": dry_run,
            "input": input_obj,
            "output": {"columns": list(columns) if columns else []},
        }
        response = self._request("PUT", endpoint, json_data=body, auth_mode="pfi")
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, dict) else {}


    def pfi_pickup_data(
        self,
        task_id: str,
        *,
        fmt: str = "json",
        columns: list[str] | None = None,
    ) -> list[dict[str, Any]] | str:
        """Download completed PFI bulk task output via ``POST /file/{id}``."""
        clean_id = _require_non_empty(task_id, "task_id")
        norm_fmt = fmt.strip().lower()
        if norm_fmt not in ("json", "csv"):
            raise ValueError(f"Unsupported PFI output format: {fmt!r}")
        endpoint = f"/file/{quote(clean_id, safe='')}"
        body = {"format": norm_fmt, "columns": list(columns) if columns else []}
        response = self._request("POST", endpoint, json_data=body, auth_mode="pfi")
        raw_text = response.text or ""
        if norm_fmt == "csv":
            return raw_text
        records: list[dict[str, Any]] = []
        for line in raw_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                records.append(parsed)
        return records


    def riskrecon_list_toes(self) -> list[dict[str, Any]]:
        """List Targets of Evaluation (TOEs) in RiskRecon."""
        endpoint = "/v1/toes"
        response = self._request("GET", endpoint, auth_mode="riskrecon")
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, list) else []


    def riskrecon_lookup_by_domain(self, domain: str) -> list[dict[str, Any]]:
        """Look up RiskRecon TOE records by domain or hostname."""
        clean_domain = _require_non_empty(domain, "domain")
        endpoint = "/v1/toes/by_domains"
        response = self._request(
            "GET", endpoint, params={"domain": clean_domain}, auth_mode="riskrecon"
        )
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, list) else []


    def riskrecon_lookup_by_cve(self, cve_id: str) -> list[dict[str, Any]]:
        """Look up RiskRecon TOEs affected by a given CVE."""
        clean_cve = _require_non_empty(cve_id, "cve_id")
        endpoint = "/v1/toes/by_cve"
        response = self._request(
            "GET", endpoint, params={"cve_id": clean_cve}, auth_mode="riskrecon"
        )
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, list) else []


    def riskrecon_get_ratings(
        self,
        toe_id: str,
        *,
        current_rating_only: bool = True,
        page: int = 1,
        per_page: int = 50,
    ) -> dict[str, Any]:
        """Retrieve current or historical security ratings for a RiskRecon TOE."""
        clean_id = _require_non_empty(toe_id, "toe_id")
        params: dict[str, Any] = {
            "current_rating_only": "true" if current_rating_only else "false",
            "page": max(1, page),
            "per_page": max(1, per_page),
        }
        return self._get_json_dict(
            f"/v1/toes/{quote(clean_id, safe='')}/ratings",
            params=params,
            auth_mode="riskrecon",
        )


    def riskrecon_get_findings(
        self,
        toe_id: str,
        *,
        severity: str | None = None,
        page: int = 1,
        per_page: int = 50,
    ) -> dict[str, Any]:
        """Retrieve paginated findings for the latest RiskRecon TOE analysis."""
        clean_id = _require_non_empty(toe_id, "toe_id")
        params: dict[str, Any] = {
            "page": max(1, page),
            "per_page": max(1, per_page),
        }
        if severity:
            params["severity"] = severity
        return self._get_json_dict(
            f"/v1/findings_paginated/{quote(clean_id, safe='')}",
            params=params,
            auth_mode="riskrecon",
        )


    def riskrecon_get_hosts(self, toe_id: str) -> list[dict[str, Any]]:
        """Retrieve discovered hosts for the latest RiskRecon TOE analysis."""
        clean_id = _require_non_empty(toe_id, "toe_id")
        endpoint = f"/v1/hosts/{quote(clean_id, safe='')}"
        response = self._request("GET", endpoint, auth_mode="riskrecon")
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, list) else []


    def riskrecon_get_breach_events(
        self,
        *,
        toe_id: str | None = None,
        page: int = 1,
        per_page: int = 50,
    ) -> dict[str, Any]:
        """Retrieve portfolio data-loss / breach events from RiskRecon."""
        params: dict[str, Any] = {
            "page": max(1, page),
            "per_page": max(1, per_page),
        }
        if toe_id:
            params["toe_id"] = toe_id
        return self._get_json_dict(
            "/v1/portfolio_data_loss_events",
            params=params,
            auth_mode="riskrecon",
        )
