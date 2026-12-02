"""Splunk Enterprise Security (ES) REST API, Mission Control v2, and SPL client."""

from __future__ import annotations

import threading
from collections.abc import Mapping, Sequence
from typing import Any, Self

import requests

from soclens.connectors.splunk import SplunkClient
from soclens.connectors.splunk_es.models_normalizers import (
    SPLUNK_ES_APP,
    SplunkESError,
    _raise_for_es_response,
    normalize_mc_disposition,
)
from soclens.connectors.splunk_es.notes_hybrid_mixin import SplunkESNotesHybridMixin


class SplunkESClient(SplunkESNotesHybridMixin):
    """Splunk Enterprise Security (ES) REST, Mission Control v2, and SPL client."""

    def __init__(
        self,
        *,
        splunk_client: SplunkClient | None = None,
        host: str | None = None,
        token: str | None = None,
        username: str | None = None,
        password: str | None = None,
        app: str | None = SPLUNK_ES_APP,
        verify_ssl: bool | str | None = None,
        session: requests.Session | None = None,
        request_timeout: float = 15.0,
        max_retries: int = 3,
        backoff_base: float = 0.5,
        poll_interval: float = 2.0,
        stop_event: threading.Event | None = None,
        rate_limit_enabled: bool | None = None,
    ) -> None:
        if splunk_client is not None:
            self.client = splunk_client
            self._owns_client = False
            self.app = (app or splunk_client.app or SPLUNK_ES_APP).strip()
            self.stop_event: threading.Event | None = stop_event or getattr(
                splunk_client, "stop_event", None
            )
        else:
            target_app = (app or SPLUNK_ES_APP).strip() or SPLUNK_ES_APP
            self.client = SplunkClient(
                host=host,
                token=token,
                username=username,
                password=password,
                app=target_app,
                verify_ssl=verify_ssl,
                session=session,
                request_timeout=request_timeout,
                max_retries=max_retries,
                backoff_base=backoff_base,
                poll_interval=poll_interval,
                stop_event=stop_event,
                rate_limit_enabled=rate_limit_enabled,
            )
            self._owns_client = True
            self.app = self.client.app
            self.stop_event = getattr(self.client, "stop_event", stop_event)
        self.host = self.client.host
        self._discovered_custom_fields: list[dict[str, str]] | None = None
        self._closing_schema_cache: tuple[float, dict[str, Any]] | None = None
        self._cap_cache: dict[str, tuple[bool, float]] = {}
        self._cap_lock = threading.Lock()


    def close(self) -> None:
        """Close the underlying ``SplunkClient`` if owned by this ES client."""
        if self._owns_client:
            self.client.close()


    def __enter__(self) -> Self:
        return self


    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


    def list_notes(
        self,
        record_id: str,
        *,
        finding_time: str | None = None,
        search: str | None = None,
        note_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
        sort: str | None = None,
    ) -> dict[str, Any]:
        """List Markdown notes on a finding or investigation (URL-encoding ``@@``)."""
        encoded_id = self._encode_id(record_id)
        endpoint = self._mc_path(f"/investigations/{encoded_id}/notes")
        params: dict[str, Any] = {
            "limit": max(1, int(limit)),
            "offset": max(0, int(offset)),
        }
        if finding_time and str(finding_time).strip():
            params["finding_time"] = str(finding_time).strip()
        if search and str(search).strip():
            params["search"] = str(search).strip()
        if note_type and str(note_type).strip():
            params["type"] = str(note_type).strip()
        if sort and str(sort).strip():
            params["sort"] = str(sort).strip()

        response = self.client._request("GET", endpoint, params=params)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, f"list notes for '{record_id}'")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(f"Invalid JSON returned for notes: {exc}", endpoint=endpoint) from exc
        if isinstance(payload, dict):
            return {
                "items": [row for row in (payload.get("items") or []) if isinstance(row, dict)],
                "offset": int(payload.get("offset", offset) or 0),
                "limit": int(payload.get("limit", limit) or limit),
                "total": int(payload.get("total", 0) or 0),
                "has_skipped_comments": bool(payload.get("has_skipped_comments", False)),
            }
        return {"items": [], "offset": 0, "limit": limit, "total": 0, "has_skipped_comments": False}


    def create_note(
        self,
        record_id: str,
        content: str,
        *,
        title: str | None = None,
        files: Sequence[Mapping[str, Any]] | None = None,
        finding_time: str | None = None,
    ) -> dict[str, Any]:
        """Create a Markdown note on a finding or investigation."""
        clean_content = str(content or "").strip()
        if not clean_content:
            raise ValueError("Note content is required.")
        encoded_id = self._encode_id(record_id)
        endpoint = self._mc_path(f"/investigations/{encoded_id}/notes")
        params: dict[str, Any] = {}
        if finding_time and str(finding_time).strip():
            params["finding_time"] = str(finding_time).strip()
        body: dict[str, Any] = {"content": clean_content}
        if title and str(title).strip():
            body["title"] = str(title).strip()
        if files:
            body["files"] = [dict(f) for f in files]

        response = self.client._request("POST", endpoint, params=params or None, json=body)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, f"create note on '{record_id}'")
        try:
            payload = response.json()
        except ValueError:
            payload = {"content": clean_content}
        return payload if isinstance(payload, dict) else {"response": payload}


    def update_note(
        self,
        record_id: str,
        note_id: str,
        *,
        title: str | None = None,
        content: str | None = None,
        files: Sequence[Mapping[str, Any]] | None = None,
        finding_time: str | None = None,
    ) -> dict[str, Any]:
        """Update an existing note on a finding or investigation."""
        encoded_id = self._encode_id(record_id)
        encoded_note = self._encode_id(note_id)
        endpoint = self._mc_path(f"/investigations/{encoded_id}/notes/{encoded_note}")
        params: dict[str, Any] = {}
        if finding_time and str(finding_time).strip():
            params["finding_time"] = str(finding_time).strip()
        body: dict[str, Any] = {}
        if title is not None:
            body["title"] = str(title)
        if content is not None:
            body["content"] = str(content)
        if files is not None:
            body["files"] = [dict(f) for f in files]
        if not body:
            raise ValueError("At least one note field must be provided.")

        response = self.client._request("POST", endpoint, params=params or None, json=body)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, f"update note '{note_id}'")
        try:
            payload = response.json()
        except ValueError:
            payload = {"id": note_id}
        return payload if isinstance(payload, dict) else {"response": payload}


    def delete_note(
        self,
        record_id: str,
        note_id: str,
        *,
        finding_time: str | None = None,
    ) -> dict[str, Any]:
        """Delete a note on a finding or investigation."""
        encoded_id = self._encode_id(record_id)
        encoded_note = self._encode_id(note_id)
        endpoint = self._mc_path(f"/investigations/{encoded_id}/notes/{encoded_note}")
        params: dict[str, Any] = {}
        if finding_time and str(finding_time).strip():
            params["finding_time"] = str(finding_time).strip()

        response = self.client._request("DELETE", endpoint, params=params or None)
        if response.status_code not in (200, 204):
            _raise_for_es_response(response, endpoint, f"delete note '{note_id}'")
        return {"deleted": True, "note_id": note_id}


    def get_history(
        self,
        record_id: str,
        *,
        finding_time: str | None = None,
        limit: int = 100,
        offset: int = 0,
        exclude_sources: Sequence[str] | str | None = None,
        include_findings: bool | None = None,
    ) -> dict[str, Any]:
        """Fetch audit history for a finding or investigation (URL-encoding ``@@``)."""
        encoded_id = self._encode_id(record_id)
        endpoint = self._mc_path(f"/investigations/{encoded_id}/history")
        params: dict[str, Any] = {
            "limit": max(1, min(1000, int(limit))),
            "offset": max(0, int(offset)),
        }
        if finding_time and str(finding_time).strip():
            params["finding_time"] = str(finding_time).strip()
        if exclude_sources is not None:
            params["exclude_sources"] = (
                exclude_sources if isinstance(exclude_sources, str) else ",".join(exclude_sources)
            )
        if include_findings is not None:
            params["include_findings"] = "true" if include_findings else "false"

        response = self.client._request("GET", endpoint, params=params)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, f"get history for '{record_id}'")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned for history: {exc}",
                endpoint=endpoint,
            ) from exc
        if isinstance(payload, dict):
            return {
                "items": [row for row in (payload.get("items") or []) if isinstance(row, dict)],
                "offset": int(payload.get("offset", offset) or 0),
                "limit": int(payload.get("limit", limit) or limit),
                "total": int(payload.get("total", 0) or 0),
            }
        return {"items": [], "offset": 0, "limit": limit, "total": 0}


    def triage_findings_hybrid(
        self,
        record_ids: Sequence[str],
        *,
        status: int | str | None = None,
        urgency: str | None = None,
        owner: str | None = None,
        disposition: str | None = None,
        sensitivity: str | None = None,
        queue_id: str | None = None,
        note: str | None = None,
        earliest: str | None = None,
        latest: str | None = None,
        step_through_in_progress: bool = True,
    ) -> dict[str, Any]:
        """Triage one or more findings/investigations via MC v2 ``bulk_update`` with 404 fallback."""
        clean_ids = [str(rid).strip() for rid in record_ids if str(rid).strip()]
        if not clean_ids:
            raise ValueError("At least one record ID is required.")
        will_step = (
            bool(step_through_in_progress)
            and status is not None
            and str(status).strip() != ""
            and self.is_closed_status(status)
        )
        target_label = (
            self._resolve_status_label_and_code(status)[0]
            if status is not None and str(status).strip() != ""
            else ""
        )
        workflow = (
            [self._resolve_status_label_and_code("2")[0], target_label]
            if will_step
            else ([target_label] if target_label else [])
        )
        try:
            results = self.bulk_update_findings(
                record_ids=clean_ids,
                earliest=earliest,
                latest=latest,
                status=status,
                urgency=urgency,
                owner=owner,
                disposition=disposition,
                sensitivity=sensitivity,
                queue_id=queue_id,
                investigation_note=note,
                step_through_in_progress=step_through_in_progress,
            )
            out: dict[str, Any] = {"backend": "mc_v2", "results": results, "updated_ids": clean_ids}
            if workflow:
                out["status_workflow"] = workflow
            return out
        except SplunkESError as exc:
            if exc.status_code != 404:
                raise
            legacy_disp = normalize_mc_disposition(disposition, for_mc_v2=False)
            legacy_status = status
            if isinstance(legacy_status, str) and legacy_status.strip().lower() == "unassigned":
                legacy_status = None
            res = self.update_notable(
                clean_ids,
                status=legacy_status,
                urgency=urgency,
                owner=owner,
                disposition=legacy_disp,
                comment=note,
                step_through_in_progress=step_through_in_progress,
            )
            out = {"backend": "notable_update", "result": res, "updated_ids": clean_ids}
            if workflow:
                out["status_workflow"] = workflow
            return out
