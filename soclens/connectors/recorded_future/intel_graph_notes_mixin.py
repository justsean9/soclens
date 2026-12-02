"""Recorded Future Links, Analyst Notes, Threat Maps, and Malware Intel mixin."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from soclens.connectors.recorded_future.alerts_cases_mixin import (
    RecordedFutureAlertsCasesMixin,
)
from soclens.connectors.recorded_future.constants_errors import (
    _ANALYST_NOTE_TOPICS_LOWER,
    _MALWARE_INTEL_MIN_START_DATE,
    MALWARE_INTEL_FIELDS,
    _require_non_empty,
)


class RecordedFutureIntelGraphNotesMixin(RecordedFutureAlertsCasesMixin):
    """Mixin for Links, Analyst Notes, Threat Maps, and Malware Intel."""

    def _get_json_dict(
        self,
        endpoint: str,
        *,
        params: dict[str, Any] | None = None,
        is_sandbox: bool = False,
        auth_mode: str | None = None,
    ) -> dict[str, Any]:
        response = self._request(
            "GET",
            endpoint,
            params=params,
            is_sandbox=is_sandbox,
            auth_mode=auth_mode,
        )
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, dict) else {}


    def _post_json_dict(
        self,
        endpoint: str,
        body: dict[str, Any] | None = None,
        *,
        params: dict[str, Any] | None = None,
        auth_mode: str | None = None,
    ) -> dict[str, Any]:
        response = self._request(
            "POST",
            endpoint,
            json_data=body,
            params=params,
            auth_mode=auth_mode,
        )
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, dict) else {}


    @staticmethod
    def _resolve_malware_intel_dates(
        start_date: str | None, end_date: str | None
    ) -> tuple[str, str | None]:
        resolved_start = (
            start_date.strip()
            if isinstance(start_date, str) and start_date.strip()
            else (datetime.now(UTC) - timedelta(days=90)).strftime("%Y-%m-%d")
        )
        if resolved_start < _MALWARE_INTEL_MIN_START_DATE:
            resolved_start = _MALWARE_INTEL_MIN_START_DATE
        resolved_end = (
            end_date.strip() if isinstance(end_date, str) and end_date.strip() else None
        )
        return resolved_start, resolved_end


    @staticmethod
    def _normalize_fusion_path(path: str) -> str:
        clean = _require_non_empty(path, "path")
        if not clean.startswith("/"):
            clean = f"/{clean}"
        return quote(clean, safe="")


    def links_search(
        self,
        entities: list[str],
        *,
        sections: list[str] | None = None,
        entity_types: list[str] | None = None,
        sources: list[str] | None = None,
        timeframe: str | None = None,
        events: list[str] | None = None,
        connected_entities: list[str] | None = None,
        search_scope: str = "medium",
        per_entity_type: int | None = None,
    ) -> dict[str, Any]:
        """Search validated technical and Insikt relationships via ``POST /links/search``."""
        clean_entities = [str(e).strip() for e in entities if str(e).strip()]
        if not clean_entities:
            raise ValueError("Links search requires at least one entity ID.")

        body: dict[str, Any] = {"entities": clean_entities}
        filters: dict[str, Any] = {}
        if sections:
            filters["sections"] = list(sections)
        if entity_types:
            filters["entity_types"] = list(entity_types)
        if sources:
            filters["sources"] = list(sources)

        technical: dict[str, Any] = {}
        if timeframe:
            technical["timeframe"] = timeframe
        if events:
            technical["events"] = list(events)
        if connected_entities:
            technical["connected_entities"] = list(connected_entities)
        if technical:
            filters["technical"] = technical
        if filters:
            body["filters"] = filters

        limits: dict[str, Any] = {}
        if search_scope:
            limits["search_scope"] = search_scope
        if per_entity_type is not None:
            limits["per_entity_type"] = max(1, per_entity_type)
        if limits:
            body["limits"] = limits

        return self._post_json_dict("/links/search", body)


    def links_metadata_entities(self) -> dict[str, Any]:
        """List valid target entity types for Links Graph searches."""
        return self._get_json_dict("/links/metadata/entities")


    def links_metadata_events(self) -> dict[str, Any]:
        """List valid technical analysis event types for Links Graph searches."""
        return self._get_json_dict("/links/metadata/events")


    def links_metadata_sections(self) -> dict[str, Any]:
        """List valid link section categories for Links Graph searches."""
        return self._get_json_dict("/links/metadata/sections")


    def search_analyst_notes(
        self,
        *,
        entity: str | None = None,
        topic: str | None = None,
        title: str | None = None,
        label: str | None = None,
        source: str | None = None,
        published: str | None = None,
        serialization: str = "full",
        tagged_text: bool = False,
        escape_html: bool = False,
        enterprise_only: bool = False,
        limit: int = 20,
        offset: str | None = None,
        paginate: bool = False,
    ) -> dict[str, Any]:
        """Search Insikt Group and enterprise Analyst Notes via ``POST /analyst-note/search``."""
        body: dict[str, Any] = {
            "serialization": serialization,
            "limit": max(1, min(limit, 1000)),
        }
        if entity:
            body["entity"] = entity
        if topic:
            clean_topic = topic.strip()
            body["topic"] = _ANALYST_NOTE_TOPICS_LOWER.get(clean_topic.lower(), clean_topic)
        if title:
            body["title"] = title
        if label:
            body["label"] = label
        if source:
            body["source"] = source
        if published:
            body["published"] = published
        if tagged_text:
            body["tagged_text"] = True
        if escape_html:
            body["escape_html"] = True
        if enterprise_only:
            body["enterprise_only"] = True
        if offset:
            body["from"] = offset

        endpoint = "/analyst-note/search"
        all_items: list[Any] = []
        seen_offsets: set[str] = set()
        last_payload: dict[str, Any] = {}

        while True:
            data = self._post_json_dict(endpoint, body)
            last_payload = data
            batch = data.get("data", [])
            if isinstance(batch, list):
                all_items.extend(batch)
            next_offset = data.get("next_offset")
            if (
                not paginate
                or not isinstance(next_offset, str)
                or not next_offset
                or next_offset in seen_offsets
            ):
                break
            seen_offsets.add(next_offset)
            body["from"] = next_offset

        if paginate:
            result = dict(last_payload)
            result["data"] = all_items
            return result
        return last_payload


    def lookup_analyst_note(
        self,
        note_id: str,
        *,
        serialization: str = "full",
        tagged_text: bool = False,
        escape_html: bool = False,
    ) -> dict[str, Any]:
        """Retrieve a specific Analyst Note via ``POST /analyst-note/lookup/{note_id}``."""
        clean_id = _require_non_empty(note_id, "note_id")
        endpoint = f"/analyst-note/lookup/{quote(clean_id, safe=':')}"
        body: dict[str, Any] = {"serialization": serialization}
        if tagged_text:
            body["tagged_text"] = True
        if escape_html:
            body["escape_html"] = True
        return self._post_json_dict(endpoint, body)


    def get_analyst_note_attachment(self, note_id: str) -> bytes:
        """Download binary attachment associated with an Analyst Note."""
        clean_id = _require_non_empty(note_id, "note_id")
        endpoint = f"/analyst-note/attachment/{quote(clean_id, safe=':')}"
        response = self._request("GET", endpoint)
        return response.content


    def export_analyst_note(self, note_id: str, fmt: str = "html") -> bytes:
        """Export an Analyst Note rendered as ``html`` or ``pdf``."""
        clean_id = _require_non_empty(note_id, "note_id")
        norm_fmt = fmt.strip().lower()
        if norm_fmt not in ("html", "pdf"):
            raise ValueError(f"Unsupported Analyst Note export format: {fmt!r}")
        endpoint = f"/analyst-note/export/{norm_fmt}/{quote(clean_id, safe=':')}"
        response = self._request("GET", endpoint)
        return response.content


    def get_threat_maps(self) -> dict[str, Any]:
        """List all Threat Maps accessible to the current API token."""
        return self._get_json_dict("/threat/maps")


    def _threat_map_request(
        self,
        map_kind: str,
        *,
        org_id: str | None,
        entity_key: str,
        entities: list[str] | None,
        categories: list[str] | None,
        watchlists: list[str] | None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if entities:
            body[entity_key] = list(entities)
        if categories:
            body["categories"] = list(categories)
        if watchlists:
            body["watchlists"] = list(watchlists)
        if org_id and org_id.strip():
            endpoint = f"/threat/map/{quote(org_id.strip(), safe=':')}/{map_kind}"
        else:
            endpoint = f"/threat/map/{map_kind}"
        return self._post_json_dict(endpoint, body)


    def get_threat_actor_map(
        self,
        *,
        org_id: str | None = None,
        actors: list[str] | None = None,
        categories: list[str] | None = None,
        watchlists: list[str] | None = None,
    ) -> dict[str, Any]:
        """Retrieve organizational Threat Actor Threat Map scores (intent & opportunity)."""
        return self._threat_map_request(
            "actors",
            org_id=org_id,
            entity_key="actors",
            entities=actors,
            categories=categories,
            watchlists=watchlists,
        )


    def search_threat_actors(
        self,
        *,
        name: str | None = None,
        limit: int = 25,
        offset: str | None = None,
        paginate: bool = False,
    ) -> dict[str, Any]:
        """Search Recorded Future's threat actor database via ``POST /threat/actor/search``."""
        body: dict[str, Any] = {"limit": max(1, limit)}
        if name is not None and name.strip():
            body["name"] = name.strip()
        if offset is not None:
            body["offset"] = offset

        endpoint = "/threat/actor/search"
        all_items: list[Any] = []
        seen_offsets: set[str] = set()
        last_payload: dict[str, Any] = {}

        while True:
            data = self._post_json_dict(endpoint, body)
            last_payload = data
            batch = data.get("data", [])
            if isinstance(batch, list):
                all_items.extend(batch)
            next_offset = data.get("next_offset")
            if (
                not paginate
                or not isinstance(next_offset, str)
                or not next_offset
                or next_offset in seen_offsets
            ):
                break
            seen_offsets.add(next_offset)
            body["offset"] = next_offset

        if paginate:
            result = dict(last_payload)
            result["data"] = all_items
            return result
        return last_payload


    def get_threat_actor_categories(self) -> dict[str, Any]:
        """Retrieve the Recorded Future Threat Actor category taxonomy."""
        return self._get_json_dict("/threat/actor/categories")


    def get_malware_threat_map(
        self,
        *,
        org_id: str | None = None,
        malware: list[str] | None = None,
        categories: list[str] | None = None,
        watchlists: list[str] | None = None,
    ) -> dict[str, Any]:
        """Retrieve organizational Malware Threat Map scores (prevalence & opportunity)."""
        return self._threat_map_request(
            "malware",
            org_id=org_id,
            entity_key="malware",
            entities=malware,
            categories=categories,
            watchlists=watchlists,
        )


    def get_malware_categories(self) -> dict[str, Any]:
        """Retrieve the Recorded Future Malware category taxonomy."""
        return self._get_json_dict("/threat/malware/categories")


    def _malware_intel_query_payload(
        self,
        *,
        field: str,
        start_date: str | None,
        end_date: str | None,
        my_enterprise: bool,
        page: int,
        sandbox_score: bool,
        links: bool,
        sanitize: bool,
    ) -> dict[str, Any]:
        clean_field = field.strip()
        if clean_field not in MALWARE_INTEL_FIELDS:
            raise ValueError(
                f"Unsupported Malware Intelligence field {field!r}; "
                f"expected one of {MALWARE_INTEL_FIELDS}."
            )
        resolved_start, resolved_end = self._resolve_malware_intel_dates(start_date, end_date)
        body: dict[str, Any] = {
            "field": clean_field,
            "start_date": resolved_start,
            "my_enterprise": my_enterprise,
            "page": max(0, page),
            "sandbox_score": sandbox_score,
            "links": links,
            "sanitize": sanitize,
        }
        if resolved_end is not None:
            body["end_date"] = resolved_end
        return body


    def malware_intel_query(
        self,
        query: str,
        field: str = "sha256",
        *,
        start_date: str | None = None,
        end_date: str | None = None,
        my_enterprise: bool = False,
        page: int = 0,
        sandbox_score: bool = True,
        links: bool = True,
        sanitize: bool = False,
    ) -> dict[str, Any]:
        """Query Malware Intelligence using structured query syntax."""
        clean_query = _require_non_empty(query, "query")
        body = self._malware_intel_query_payload(
            field=field,
            start_date=start_date,
            end_date=end_date,
            my_enterprise=my_enterprise,
            page=page,
            sandbox_score=sandbox_score,
            links=links,
            sanitize=sanitize,
        )
        body["query"] = clean_query
        return self._post_json_dict("/malware-intelligence/v1/query", body)


    def malware_intel_query_nl(
        self,
        query: str,
        field: str = "sha256",
        *,
        start_date: str | None = None,
        end_date: str | None = None,
        my_enterprise: bool = False,
        page: int = 0,
        sandbox_score: bool = True,
        links: bool = True,
        sanitize: bool = False,
    ) -> dict[str, Any]:
        """Query Malware Intelligence using natural language."""
        clean_query = _require_non_empty(query, "query")
        body = self._malware_intel_query_payload(
            field=field,
            start_date=start_date,
            end_date=end_date,
            my_enterprise=my_enterprise,
            page=page,
            sandbox_score=sandbox_score,
            links=links,
            sanitize=sanitize,
        )
        body["query"] = clean_query
        return self._post_json_dict("/malware-intelligence/v1/query_nl", body)


    def malware_intel_query_iocs(
        self,
        *,
        sha256_list: list[str] | None = None,
        ip_list: list[str] | None = None,
        domain_list: list[str] | None = None,
        url_list: list[str] | None = None,
        field: str = "sha256",
        operator: str = "or",
        start_date: str | None = None,
        end_date: str | None = None,
        my_enterprise: bool = False,
        page: int = 0,
        sandbox_score: bool = True,
        links: bool = True,
        sanitize: bool = False,
    ) -> dict[str, Any]:
        """Query Malware Intelligence by IOC lists."""
        body = self._malware_intel_query_payload(
            field=field,
            start_date=start_date,
            end_date=end_date,
            my_enterprise=my_enterprise,
            page=page,
            sandbox_score=sandbox_score,
            links=links,
            sanitize=sanitize,
        )
        norm_op = operator.strip().lower()
        if norm_op not in ("and", "or"):
            raise ValueError(f"Unsupported operator {operator!r}; expected 'and' or 'or'.")
        body["operator"] = norm_op

        has_any = False
        for key, vals in (
            ("sha256_list", sha256_list),
            ("ip_list", ip_list),
            ("domain_list", domain_list),
            ("url_list", url_list),
        ):
            if vals:
                cleaned = [str(v).strip() for v in vals if str(v).strip()]
                if cleaned:
                    body[key] = cleaned
                    has_any = True
        if not has_any:
            raise ValueError(
                "At least one IOC list (sha256_list, ip_list, domain_list, or url_list) is required."
            )
        return self._post_json_dict("/malware-intelligence/v1/query_iocs", body)


    def malware_intel_sandbox_reports(
        self,
        sha256: str,
        query: str,
        *,
        start_date: str | None = None,
        end_date: str | None = None,
        my_enterprise: bool = False,
        limit: int = 10,
        sanitize: bool = False,
    ) -> dict[str, Any]:
        """Fetch top sandbox reports for a SHA-256 matching a Malware Intelligence query."""
        clean_sha = _require_non_empty(sha256, "sha256")
        clean_query = _require_non_empty(query, "query")
        resolved_start, resolved_end = self._resolve_malware_intel_dates(start_date, end_date)
        body: dict[str, Any] = {
            "sha256": clean_sha,
            "query": clean_query,
            "start_date": resolved_start,
            "my_enterprise": my_enterprise,
            "limit": max(1, limit),
            "sanitize": sanitize,
        }
        if resolved_end is not None:
            body["end_date"] = resolved_end
        return self._post_json_dict("/malware-intelligence/v1/reports", body)
