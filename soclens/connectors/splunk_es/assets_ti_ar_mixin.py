"""Splunk ES threat intel, assets, identities, investigations, and adaptive response mixin."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import quote

from soclens.connectors.splunk import _safe_bool
from soclens.connectors.splunk_es.models_normalizers import (
    MC_RISK_ENTITY_TYPES,
    SPLUNK_TI_APP,
    THREAT_INTEL_COLLECTIONS,
    SplunkESError,
    _escape_spl_string,
    _raise_for_es_response,
    _validate_threat_collection,
    normalize_investigation,
    normalize_mc_disposition,
)
from soclens.connectors.splunk_es.notables_detections_mixin import (
    SplunkESNotablesDetectionsMixin,
)
from soclens.core_config.config import get_splunk_es_tenant_settings


class SplunkESAssetsTIARMixin(SplunkESNotablesDetectionsMixin):
    """Mixin for Threat Intel, Assets/Identities, Risk, Investigations, and Adaptive Response."""

    def list_threat_collections(self) -> tuple[str, ...]:
        """Return supported Splunk ES Threat Intelligence KV Store collection names."""
        return THREAT_INTEL_COLLECTIONS


    def query_threat_intel(
        self,
        collection: str,
        *,
        query: dict[str, Any] | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Query entries from a Splunk ES Threat Intelligence KV Store collection."""
        clean_col = _validate_threat_collection(collection)
        endpoint = (
            f"/servicesNS/nobody/{SPLUNK_TI_APP}/storage/collections/data/{clean_col}"
        )
        params: dict[str, Any] = {}
        safe_limit = max(0, int(limit))
        if safe_limit > 0:
            params["limit"] = safe_limit
        if query is not None:
            params["query"] = json.dumps(query, ensure_ascii=False)

        response = self.client._request("GET", endpoint, params=params or None)
        if response.status_code != 200:
            _raise_for_es_response(
                response,
                endpoint,
                f"query threat intelligence collection '{clean_col}'",
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned from threat intel collection '{clean_col}': {exc}",
                endpoint=endpoint,
            ) from exc

        if isinstance(payload, list):
            return [row for row in payload if isinstance(row, dict)]
        return []


    def add_threat_intel_entry(
        self,
        collection: str,
        entry: dict[str, Any],
    ) -> dict[str, Any]:
        """Insert a single indicator entry into a Splunk ES Threat Intel KV Store collection."""
        clean_col = _validate_threat_collection(collection)
        if not isinstance(entry, dict) or not entry:
            raise ValueError("Threat intelligence entry must be a non-empty dictionary.")

        endpoint = (
            f"/servicesNS/nobody/{SPLUNK_TI_APP}/storage/collections/data/{clean_col}"
        )
        response = self.client._request("POST", endpoint, json=entry)
        if response.status_code not in (200, 201):
            _raise_for_es_response(
                response,
                endpoint,
                f"add threat intelligence entry to '{clean_col}'",
            )
        try:
            body = response.json()
        except ValueError:
            body = {}
        if isinstance(body, dict):
            return body
        return {"response": body}


    def lookup_asset(self, query: str = "", limit: int = 50) -> list[dict[str, Any]]:
        """Search the Splunk ES ``asset_lookup_by_str`` lookup table."""
        safe_limit = max(1, int(limit))
        spl = "| inputlookup asset_lookup_by_str"
        if query and query.strip():
            spl += f' | search "*{_escape_spl_string(query)}*"'
        spl += f" | head {safe_limit}"

        res = self.client.run_search(
            spl,
            earliest="-24h",
            latest="now",
            app=self.app,
            count=safe_limit,
        )
        if res.get("status") != "success":
            raise SplunkESError(
                str(res.get("error_message") or "Failed to lookup Splunk ES assets."),
                messages=list(res.get("messages") or []),
            )
        return [row for row in (res.get("results") or []) if isinstance(row, dict)]


    def lookup_identity(self, query: str = "", limit: int = 50) -> list[dict[str, Any]]:
        """Search the Splunk ES ``identity_lookup_expanded`` lookup table."""
        safe_limit = max(1, int(limit))
        spl = "| inputlookup identity_lookup_expanded"
        if query and query.strip():
            spl += f' | search "*{_escape_spl_string(query)}*"'
        spl += f" | head {safe_limit}"

        res = self.client.run_search(
            spl,
            earliest="-24h",
            latest="now",
            app=self.app,
            count=safe_limit,
        )
        if res.get("status") != "success":
            raise SplunkESError(
                str(res.get("error_message") or "Failed to lookup Splunk ES identities."),
                messages=list(res.get("messages") or []),
            )
        return [row for row in (res.get("results") or []) if isinstance(row, dict)]


    def list_risk_events(
        self,
        *,
        risk_object: str | None = None,
        earliest: str = "-24h",
        latest: str = "now",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Query Splunk ES Risk-Based Alerting (RBA) events from ``index=risk``."""
        safe_limit = max(1, int(limit))
        spl = "search index=risk"
        if risk_object and risk_object.strip():
            spl += f' risk_object="{_escape_spl_string(risk_object)}"'
        spl += f" | head {safe_limit}"

        res = self.client.run_search(
            spl,
            earliest=earliest,
            latest=latest,
            app=self.app,
            count=safe_limit,
        )
        if res.get("status") != "success":
            raise SplunkESError(
                str(res.get("error_message") or "Failed to query Splunk ES risk events."),
                messages=list(res.get("messages") or []),
            )
        return [row for row in (res.get("results") or []) if isinstance(row, dict)]


    def list_investigations(
        self,
        *,
        ids: Sequence[str] | str | None = None,
        limit: int = 100,
        offset: int = 0,
        sort: str | None = None,
        disposition: str | None = None,
        status: str | None = None,
        owner: str | None = None,
        urgency: str | None = None,
        sensitivity: str | None = None,
        normalized_risk_object: str | None = None,
        risk_object_type: str | None = None,
        create_time_min: str | None = None,
        create_time_max: str | None = None,
        update_time_min: str | None = None,
        update_time_max: str | None = None,
        normalize: bool = True,
    ) -> list[dict[str, Any]]:
        """List Mission Control v2 investigations, handling bare JSON ``list`` responses."""
        endpoint = self._mc_path("/investigations")
        params: dict[str, Any] = {
            "limit": max(1, int(limit)),
            "offset": max(0, int(offset)),
        }
        if ids is not None:
            params["ids"] = ids if isinstance(ids, str) else ",".join(ids)
        for key, val in (
            ("sort", sort),
            ("disposition", disposition),
            ("status", status),
            ("owner", owner),
            ("urgency", urgency),
            ("sensitivity", sensitivity),
            ("normalized_risk_object", normalized_risk_object),
            ("risk_object_type", risk_object_type),
            ("create_time_min", create_time_min),
            ("create_time_max", create_time_max),
            ("update_time_min", update_time_min),
            ("update_time_max", update_time_max),
        ):
            if val is not None and str(val).strip():
                params[key] = str(val).strip()

        response = self.client._request("GET", endpoint, params=params)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, "list Mission Control v2 investigations")

        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned from investigations endpoint: {exc}",
                endpoint=endpoint,
            ) from exc

        if isinstance(payload, list):
            raw_list = [row for row in payload if isinstance(row, dict)]
        elif isinstance(payload, dict) and isinstance(payload.get("items"), list):
            raw_list = [row for row in payload["items"] if isinstance(row, dict)]
        else:
            raw_list = []

        if not normalize:
            return raw_list
        tenant_cfg = get_splunk_es_tenant_settings()
        return [
            normalize_investigation(
                row,
                tenant_cfg=tenant_cfg,
                pinned_fields=tenant_cfg.custom_fields,
            )
            for row in raw_list
        ]


    def create_investigation(
        self,
        name: str,
        *,
        description: str | None = None,
        investigation_type: str | None = None,
        status: str | None = None,
        disposition: str | None = None,
        owner: str | None = None,
        urgency: str | None = None,
        sensitivity: str | None = None,
        finding_ids: Sequence[str] | None = None,
        finding_times: Sequence[str] | None = None,
        queue_id: str | None = None,
        ensure_enriched: bool | None = None,
    ) -> dict[str, Any]:
        """Create a Mission Control v2 investigation via ``POST /public/v2/investigations``."""
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("Investigation name is required.")
        body: dict[str, Any] = {"name": clean_name}
        for key, val in (
            ("description", description),
            ("investigation_type", investigation_type),
            ("status", status),
            ("owner", owner),
            ("sensitivity", sensitivity),
            ("queue_id", queue_id),
        ):
            if val is not None and str(val).strip():
                body[key] = str(val).strip()
        if urgency and str(urgency).strip():
            body["urgency"] = str(urgency).strip().lower()
        if disposition and str(disposition).strip():
            norm_disp = normalize_mc_disposition(disposition, for_mc_v2=True)
            if norm_disp:
                body["disposition"] = norm_disp
        if finding_ids is not None:
            body["finding_ids"] = [str(fid).strip() for fid in finding_ids if str(fid).strip()]
        if finding_times is not None:
            body["finding_times"] = [str(ft).strip() for ft in finding_times if str(ft).strip()]

        params: dict[str, Any] = {}
        if ensure_enriched is not None:
            params["ensure_enriched"] = "true" if ensure_enriched else "false"

        endpoint = self._mc_path("/investigations")
        response = self.client._request("POST", endpoint, params=params or None, json=body)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, f"create investigation '{clean_name}'")
        try:
            payload = response.json()
        except ValueError:
            payload = {}
        return payload if isinstance(payload, dict) else {"response": payload}


    def update_investigation(
        self,
        investigation_id: str,
        *,
        finding_time: str | None = None,
        name: str | None = None,
        description: str | None = None,
        status: str | None = None,
        owner: str | None = None,
        urgency: str | None = None,
        sensitivity: str | None = None,
        investigation_type: str | None = None,
        queue_id: str | None = None,
        investigation_note: Mapping[str, Any] | str | None = None,
        step_through_in_progress: bool = True,
    ) -> dict[str, Any]:
        """Update an investigation or finding via ``POST /public/v2/investigations/{id}``."""
        encoded_id = self._encode_id(investigation_id)
        endpoint = self._mc_path(f"/investigations/{encoded_id}")
        params: dict[str, Any] = {}
        if finding_time and str(finding_time).strip():
            params["finding_time"] = str(finding_time).strip()

        body: dict[str, Any] = {}
        for key, val in (
            ("name", name),
            ("description", description),
            ("owner", owner),
            ("sensitivity", sensitivity),
            ("investigation_type", investigation_type),
            ("queue_id", queue_id),
        ):
            if val is not None and str(val).strip():
                body[key] = str(val).strip()
        if status is not None and str(status).strip():
            if step_through_in_progress and self.is_closed_status(status):
                in_prog_label, _ = self._resolve_status_label_and_code("2")
                self.update_investigation(
                    investigation_id,
                    finding_time=finding_time,
                    status=in_prog_label,
                    owner=owner,
                    step_through_in_progress=False,
                )
            status_label, _ = self._resolve_status_label_and_code(status)
            body["status"] = status_label
        if urgency and str(urgency).strip():
            body["urgency"] = str(urgency).strip().lower()
        if investigation_note is not None:
            if isinstance(investigation_note, Mapping):
                body["investigation_note"] = dict(investigation_note)
            elif str(investigation_note).strip():
                body["investigation_note"] = {"content": str(investigation_note).strip()}

        if not body:
            raise ValueError("At least one investigation update field is required.")

        response = self.client._request("POST", endpoint, params=params or None, json=body)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, f"update investigation '{investigation_id}'")
        try:
            payload = response.json()
        except ValueError:
            payload = {"investigation_guid": investigation_id}
        return payload if isinstance(payload, dict) else {"response": payload}


    def add_findings_to_investigation(
        self,
        investigation_id: str,
        finding_ids: Sequence[str],
        finding_times: Sequence[str] | None = None,
        *,
        ensure_enriched: bool | None = None,
    ) -> dict[str, Any]:
        """Attach findings to an existing investigation via ``POST /public/v2/investigations/{id}/findings``."""
        clean_fids = [str(fid).strip() for fid in finding_ids if str(fid).strip()]
        if not clean_fids:
            raise ValueError("At least one finding_id is required.")
        clean_times = (
            [str(ft).strip() for ft in finding_times]
            if finding_times is not None
            else [""] * len(clean_fids)
        )
        encoded_id = self._encode_id(investigation_id)
        endpoint = self._mc_path(f"/investigations/{encoded_id}/findings")
        params: dict[str, Any] = {}
        if ensure_enriched is not None:
            params["ensure_enriched"] = "true" if ensure_enriched else "false"
        body: dict[str, Any] = {
            "finding_ids": clean_fids,
            "finding_times": clean_times,
        }
        response = self.client._request("POST", endpoint, params=params or None, json=body)
        if response.status_code not in (200, 201):
            _raise_for_es_response(
                response,
                endpoint,
                f"add findings to investigation '{investigation_id}'",
            )
        try:
            payload = response.json()
        except ValueError:
            payload = {"investigation_guid": investigation_id}
        return payload if isinstance(payload, dict) else {"response": payload}


    def list_queues(self) -> dict[str, Any]:
        """List Mission Control v2 queues via ``GET /public/v2/queues``."""
        endpoint = self._mc_path("/queues")
        response = self.client._request("GET", endpoint)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, "list queues")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(f"Invalid JSON returned for queues: {exc}", endpoint=endpoint) from exc
        if isinstance(payload, dict):
            return {
                "queues": [q for q in (payload.get("queues") or []) if isinstance(q, dict)],
                "last_updated_time": payload.get("last_updated_time"),
            }
        return {"queues": [], "last_updated_time": None}


    def get_asset(self, asset_id: str) -> dict[str, Any]:
        """Fetch an asset record via ``GET /public/v2/assets/{id}``."""
        encoded_id = self._encode_id(asset_id)
        endpoint = self._mc_path(f"/assets/{encoded_id}")
        response = self.client._request("GET", endpoint)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, f"get asset '{asset_id}'")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(f"Invalid JSON returned for asset: {exc}", endpoint=endpoint) from exc
        return payload if isinstance(payload, dict) else {"raw": payload}


    def get_identity(self, identity_id: str) -> dict[str, Any]:
        """Fetch an identity record via ``GET /public/v2/identity/{id}``."""
        encoded_id = self._encode_id(identity_id)
        endpoint = self._mc_path(f"/identity/{encoded_id}")
        response = self.client._request("GET", endpoint)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, f"get identity '{identity_id}'")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(f"Invalid JSON returned for identity: {exc}", endpoint=endpoint) from exc
        return payload if isinstance(payload, dict) else {"raw": payload}


    def get_risk_scores(
        self,
        entity: str,
        *,
        entity_type: str | None = None,
        earliest: str | None = None,
        latest: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Query Mission Control v2 risk scores via ``GET /public/v2/risks/risk_scores/{entity}``."""
        encoded_entity = self._encode_id(entity)
        endpoint = self._mc_path(f"/risks/risk_scores/{encoded_entity}")
        params: dict[str, Any] = {
            "limit": max(1, int(limit)),
            "offset": max(0, int(offset)),
        }
        if entity_type and str(entity_type).strip():
            params["entity_type"] = str(entity_type).strip()
        if earliest and str(earliest).strip():
            params["earliest"] = str(earliest).strip()
        if latest and str(latest).strip():
            params["latest"] = str(latest).strip()

        response = self.client._request("GET", endpoint, params=params)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, f"get risk scores for '{entity}'")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned for risk scores: {exc}",
                endpoint=endpoint,
            ) from exc
        if isinstance(payload, list):
            return [row for row in payload if isinstance(row, dict)]
        if isinstance(payload, dict) and isinstance(payload.get("items"), list):
            return [row for row in payload["items"] if isinstance(row, dict)]
        return []


    def update_risk_score(
        self,
        entity: str,
        risk_modifier: float | int,
        *,
        entity_type: str = "system",
    ) -> dict[str, Any]:
        """Modify an entity's risk score via ``POST /public/v2/risks/risk_scores/{entity}``."""
        clean_type = str(entity_type or "system").strip()
        if clean_type not in MC_RISK_ENTITY_TYPES:
            raise ValueError(
                f"Unsupported risk entity_type '{entity_type}'. "
                f"Valid types: {', '.join(MC_RISK_ENTITY_TYPES)}."
            )
        encoded_entity = self._encode_id(entity)
        endpoint = self._mc_path(f"/risks/risk_scores/{encoded_entity}")
        body = {"risk_modifier": risk_modifier, "entity_type": clean_type}
        response = self.client._request("POST", endpoint, json=body)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, f"update risk score for '{entity}'")
        try:
            payload = response.json()
        except ValueError:
            payload = {"message": "Risk score updated"}
        return payload if isinstance(payload, dict) else {"response": payload}


    def list_users(self, *, count: int = 200) -> list[dict[str, Any]]:
        """List Splunk users for owner assignment pickers."""
        return self.client.list_users(count=count)


    def get_current_user(self) -> str:
        """Return the current authenticated Splunk username."""
        return self.client.get_current_user()


    def list_modaction_invocations(self, sid: str, rid: str) -> list[dict[str, Any]]:
        """List Adaptive Response modular action invocations for ``(sid, rid)``."""
        clean_sid = str(sid or "").strip()
        clean_rid = str(rid or "").strip()
        if not clean_sid or not clean_rid:
            return []

        endpoint = (
            "/servicesNS/nobody/SA-ThreatIntelligence/alerts/modaction_invocations"
            f"?output_mode=json&sid={quote(clean_sid, safe='')}&rid={quote(clean_rid, safe='')}"
        )
        response = self.client._request("GET", endpoint)
        if response.status_code == 404:
            return []
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, "list Adaptive Response invocations")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned from modaction_invocations: {exc}",
                endpoint=endpoint,
            ) from exc
        responses = payload.get("responses") if isinstance(payload, dict) else None
        if isinstance(responses, list):
            return [row for row in responses if isinstance(row, dict)]
        return []


    def list_adaptive_response_actions(
        self,
        *,
        adhoc_only: bool = True,
        count: int = 100,
    ) -> list[dict[str, Any]]:
        """List available Splunk ES Adaptive Response actions parsing ``param._cam``."""
        safe_count = max(0, int(count))
        endpoint = f"/servicesNS/-/-/alerts/alert_actions?output_mode=json&count={safe_count}"
        response = self.client._request("GET", endpoint)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, "list Adaptive Response actions")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned from alert_actions: {exc}",
                endpoint=endpoint,
            ) from exc

        entries = payload.get("entry") if isinstance(payload, dict) else None
        actions: list[dict[str, Any]] = []
        if not isinstance(entries, list):
            return actions

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or "").strip()
            content = entry.get("content")
            if not name or not isinstance(content, dict):
                continue

            raw_cam = content.get("param._cam")
            cam: dict[str, Any] = {}
            if isinstance(raw_cam, str) and raw_cam.strip():
                try:
                    loaded_cam = json.loads(raw_cam)
                    if isinstance(loaded_cam, dict):
                        cam = loaded_cam
                except ValueError:
                    cam = {}
            elif isinstance(raw_cam, dict):
                cam = raw_cam

            supports_adhoc = _safe_bool(cam.get("supports_adhoc"), False)
            if adhoc_only and not supports_adhoc:
                continue

            default_params: dict[str, str] = {}
            for k, v in content.items():
                if isinstance(k, str) and k.startswith("param.") and k != "param._cam":
                    param_key = k[len("param.") :]
                    if v is not None:
                        default_params[param_key] = str(v)

            actions.append(
                {
                    "name": name,
                    "label": str(content.get("label") or name).strip(),
                    "description": str(content.get("description") or "").strip(),
                    "supports_adhoc": supports_adhoc,
                    "category": cam.get("category") or [],
                    "task": cam.get("task") or [],
                    "required_params": list(cam.get("required_params") or []),
                    "field_name_params": list(cam.get("field_name_params") or []),
                    "default_params": default_params,
                }
            )
        return actions


    def dispatch_adaptive_response(
        self,
        action_name: str,
        *,
        sid: str,
        rid: str,
        params: Mapping[str, Any] | None = None,
        index: str | None = None,
    ) -> dict[str, Any]:
        """Dispatch an ad-hoc Adaptive Response action via ``POST /services/alerts/modaction_adhoc``."""
        clean_action = str(action_name or "").strip()
        clean_sid = str(sid or "").strip()
        clean_rid = str(rid or "").strip()
        if not clean_action:
            raise ValueError("Adaptive Response action_name is required.")
        if not clean_sid or not clean_rid:
            raise ValueError("Both sid and rid are required for ad-hoc Adaptive Response dispatch.")

        form_data: dict[str, str] = {
            "action_name": clean_action,
            "sid": clean_sid,
            "rid": clean_rid,
        }
        if index and str(index).strip():
            form_data["index"] = str(index).strip()
        if params:
            for k, v in params.items():
                key = str(k).strip()
                if not key or v is None:
                    continue
                if key.startswith("param."):
                    form_data[key] = str(v)
                else:
                    form_data[f"param.{key}"] = str(v)

        endpoint = "/services/alerts/modaction_adhoc?output_mode=json"
        response = self.client._request("POST", endpoint, data=form_data)
        if response.status_code not in (200, 201, 202):
            _raise_for_es_response(
                response,
                endpoint,
                f"dispatch Adaptive Response action '{clean_action}'",
            )
        try:
            body = response.json()
        except ValueError:
            body = {"success": True, "action_name": clean_action, "sid": clean_sid, "rid": clean_rid}
        return body if isinstance(body, dict) else {"response": body}
