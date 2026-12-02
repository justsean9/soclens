"""Recorded Future Entity Match, SOAR, Connect v2, Risk History, and Collective Insights mixin."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

from soclens.connectors.recorded_future.constants_errors import (
    _V2_FIELDS_TYPES,
    _V2_RISKLIST_TYPES,
    _V2_RISKRULES_TYPES,
    _V2_TYPE_ALIASES,
    MAX_SOAR_IOCS,
    V2_EXTENSION_CATALOG,
    _append_proxysg_safe_slash,
    _require_non_empty,
)
from soclens.connectors.recorded_future.transport_base import RecordedFutureTransportBase


class RecordedFutureSOCCoreMixin(RecordedFutureTransportBase):
    """Mixin for Entity Match, SOAR enrichment, Connect v2, Risk History, and Collective Insights."""

    def entity_match(
        self,
        name: str,
        types: list[str] | None = None,
        limit: int = 10,
        *,
        entity_types: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Resolve a human-readable name to Recorded Future entity IDs."""
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Entity match query name cannot be empty.")

        effective_types = types if types is not None else entity_types
        payload: dict[str, Any] = {
            "name": clean_name,
            "limit": max(1, min(limit, 100)),
        }
        if effective_types:
            payload["type"] = list(effective_types)

        response = self._request("POST", "/entity-match/match", json_data=payload)
        data = self._json_or_raise(response, "/entity-match/match")
        return data if isinstance(data, list) else []


    def entity_lookup(self, entity_id: str) -> dict[str, Any]:
        """Fetch metadata and aliases for a known Recorded Future entity ID."""
        clean_id = _require_non_empty(entity_id, "entity_id")
        if clean_id.lower().startswith("idn:"):
            clean_id = clean_id.rstrip("/")
        encoded_id = quote(clean_id, safe=":")
        endpoint = _append_proxysg_safe_slash(f"/entity-match/entity/{encoded_id}")
        response = self._request("GET", endpoint)
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, dict) else {}


    def _validate_soar_iocs(self, iocs: dict[str, list[str]]) -> dict[str, list[str]]:
        if not iocs:
            raise ValueError("IOC dictionary cannot be empty.")
        cleaned: dict[str, list[str]] = {}
        total = 0
        for key, values in iocs.items():
            if not values:
                continue
            cleaned[key] = list(values)
            total += len(values)
        if total == 0:
            raise ValueError("At least one IOC must be provided.")
        if total > MAX_SOAR_IOCS:
            raise ValueError(
                f"SOAR API supports at most {MAX_SOAR_IOCS} IOCs per request (got {total})."
            )
        return cleaned


    def soar_enrich(
        self,
        iocs: dict[str, list[str]],
        metadata: bool = False,
    ) -> dict[str, Any]:
        """Batch-enrich up to 1,000 IOCs via SOAR v3."""
        body = self._validate_soar_iocs(iocs)
        params = {"metadata": "true" if metadata else "false"}
        response = self._request(
            "POST", "/soar/v3/enrichment", json_data=body, params=params
        )
        data = self._json_or_raise(response, "/soar/v3/enrichment")
        return data if isinstance(data, dict) else {}


    def soar_get_contexts(self) -> dict[str, Any]:
        """Retrieve available SOAR v3 triage contexts and default thresholds."""
        response = self._request("GET", "/soar/v3/triage/contexts")
        data = self._json_or_raise(response, "/soar/v3/triage/contexts")
        return data if isinstance(data, dict) else {}


    def soar_triage(
        self,
        context_name: str,
        iocs: dict[str, list[str]],
        *,
        metadata: bool = False,
        threshold: int | None = None,
        threshold_type: str | None = None,
        fmt: str | None = None,
    ) -> dict[str, Any]:
        """Batch-triage IOCs against a SOAR v3 context (e.g. phishing, malware, c2)."""
        clean_ctx = context_name.strip()
        if not clean_ctx:
            raise ValueError("SOAR triage context_name cannot be empty.")
        body = self._validate_soar_iocs(iocs)
        params: dict[str, Any] = {"metadata": "true" if metadata else "false"}
        if threshold is not None:
            params["threshold"] = threshold
        if threshold_type is not None:
            params["threshold_type"] = threshold_type
        if fmt is not None:
            params["format"] = fmt

        encoded_ctx = quote(clean_ctx, safe="")
        endpoint = f"/soar/v3/triage/contexts/{encoded_ctx}"
        response = self._request("POST", endpoint, json_data=body, params=params)
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, dict) else {}


    def _normalize_v2_type(self, entity_type: str) -> str:
        norm = _V2_TYPE_ALIASES.get(entity_type.strip().lower())
        if not norm:
            raise ValueError(f"Unsupported Connect v2 entity type: {entity_type!r}")
        return norm


    def _encode_v2_entity_id(self, norm_type: str, entity_id: str) -> str:
        clean_id = _require_non_empty(entity_id, "entity_id")
        if norm_type == "domain":
            clean_id = clean_id.rstrip("/")
            if not clean_id:
                raise ValueError("entity_id cannot be empty.")
        if norm_type == "url":
            raw_url = clean_id[4:] if clean_id.lower().startswith("url:") else clean_id
            encoded_url = raw_url if "/" not in raw_url else quote(raw_url, safe="")
            return f"url:{encoded_url}"
        return quote(clean_id, safe=":")


    def v2_lookup(
        self,
        entity_type: str,
        entity_id: str,
        fields: str | list[str] | None = None,
        *,
        metadata: bool = False,
        tagged_text: bool = False,
    ) -> dict[str, Any]:
        """Look up a single entity via Connect API v2 (percent-encoding URL paths)."""
        norm_type = self._normalize_v2_type(entity_type)
        encoded_id = self._encode_v2_entity_id(norm_type, entity_id)

        params: dict[str, Any] = {}
        if fields:
            params["fields"] = ",".join(fields) if isinstance(fields, list) else fields
        if metadata:
            params["metadata"] = "true"
        if tagged_text:
            params["taggedText"] = "true"

        endpoint = f"/v2/{norm_type}/{encoded_id}"
        if norm_type == "domain":
            endpoint = _append_proxysg_safe_slash(endpoint, always=True)
        elif norm_type == "url":
            endpoint = _append_proxysg_safe_slash(endpoint)
        response = self._request("GET", endpoint, params=params or None)
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, dict) else {}


    def v2_fields(self, entity_type: str) -> dict[str, Any]:
        """Retrieve valid ``fields`` parameter names for a Connect v2 entity type."""
        norm_type = self._normalize_v2_type(entity_type)
        if norm_type not in _V2_FIELDS_TYPES:
            raise ValueError(f"Fields endpoint is not supported for type: {norm_type!r}")
        endpoint = f"/v2/{norm_type}/fields"
        return self._get_json_dict(endpoint)


    def v2_lookup_extension(
        self,
        entity_type: str,
        entity_id: str,
        extension: str,
        *,
        metadata: bool = False,
    ) -> dict[str, Any]:
        """Look up third-party Intelligence Card extension data for a Connect v2 entity."""
        norm_type = self._normalize_v2_type(entity_type)
        if norm_type not in V2_EXTENSION_CATALOG:
            raise ValueError(
                f"Extensions are not supported for Connect v2 type: {norm_type!r}"
            )
        clean_ext = _require_non_empty(extension, "extension")
        encoded_id = self._encode_v2_entity_id(norm_type, entity_id)
        params: dict[str, Any] | None = {"metadata": "true"} if metadata else None
        endpoint = f"/v2/{norm_type}/{encoded_id}/extension/{quote(clean_ext, safe='')}"
        return self._get_json_dict(endpoint, params=params)


    def v2_company_by_domain(
        self,
        domain: str,
        fields: str | list[str] | None = None,
        *,
        metadata: bool = False,
    ) -> dict[str, Any]:
        """Resolve a domain name to its owning company via Connect v2."""
        clean_domain = domain.strip().rstrip("/")
        if not clean_domain:
            raise ValueError("Domain cannot be empty.")
        params: dict[str, Any] = {}
        if fields:
            params["fields"] = ",".join(fields) if isinstance(fields, list) else fields
        if metadata:
            params["metadata"] = "true"

        endpoint = _append_proxysg_safe_slash(
            f"/v2/company/by_domain/{quote(clean_domain, safe='')}",
            always=True,
        )
        response = self._request("GET", endpoint, params=params or None)
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, dict) else {}


    def v2_risklist(
        self,
        entity_type: str,
        fmt: str = "csv/splunk",
        list_name: str | None = None,
        gzip: bool = False,
    ) -> bytes | str | dict[str, Any]:
        """Download a Connect v2 Risk List feed in CSV, STIX XML, or STIX 2.1 JSON."""
        norm_type = self._normalize_v2_type(entity_type)
        if norm_type not in _V2_RISKLIST_TYPES:
            raise ValueError(f"Risk lists are not supported for type: {norm_type!r}")

        params: dict[str, Any] = {
            "format": fmt,
            "gzip": "true" if gzip else "false",
        }
        if list_name:
            params["list"] = list_name

        endpoint = f"/v2/{norm_type}/risklist"
        response = self._request("GET", endpoint, params=params)
        if gzip:
            return response.content
        if "json" in fmt.lower():
            data = self._json_or_raise(response, endpoint)
            return data if isinstance(data, dict) else {"data": data}
        return response.text


    def v2_stat_risklist(
        self,
        entity_type: str,
        fmt: str = "csv/splunk",
        list_name: str | None = None,
        gzip: bool = False,
    ) -> dict[str, str]:
        """Perform a HEAD request on a Risk List to check ETag / Last-Modified headers."""
        norm_type = self._normalize_v2_type(entity_type)
        if norm_type not in _V2_RISKLIST_TYPES:
            raise ValueError(f"Risk lists are not supported for type: {norm_type!r}")

        params: dict[str, Any] = {
            "format": fmt,
            "gzip": "true" if gzip else "false",
        }
        if list_name:
            params["list"] = list_name

        endpoint = f"/v2/{norm_type}/risklist"
        response = self._request("HEAD", endpoint, params=params)
        headers = getattr(response, "headers", {})
        if isinstance(headers, Mapping):
            return {str(k): str(v) for k, v in headers.items()}
        return {}


    def v2_riskrules(self, entity_type: str) -> dict[str, Any]:
        """Retrieve available Connect v2 risk rules for an entity type."""
        norm_type = self._normalize_v2_type(entity_type)
        if norm_type not in _V2_RISKRULES_TYPES:
            raise ValueError(f"Risk rules are not supported for type: {norm_type!r}")
        endpoint = f"/v2/{norm_type}/riskrules"
        response = self._request("GET", endpoint)
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, dict) else {}


    def v2_search(self, entity_type: str, **params: Any) -> dict[str, Any]:
        """Search entities via Connect API v2."""
        norm_type = self._normalize_v2_type(entity_type)
        query_params = dict(params)
        fields = query_params.get("fields")
        if isinstance(fields, list):
            if fields:
                query_params["fields"] = ",".join(str(f) for f in fields)
            else:
                query_params.pop("fields", None)
        endpoint = f"/v2/{norm_type}/search"
        response = self._request("GET", endpoint, params=query_params or None)
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, dict) else {}


    def search_risk_history(
        self,
        entities: list[str],
        *,
        start_date: str | None = None,
        end_date: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve historical risk score, criticality, and risk rule change events."""
        clean_entities = [str(e).strip() for e in entities if str(e).strip()]
        if not clean_entities:
            raise ValueError("Risk history requires at least one entity ID.")
        body: dict[str, Any] = {"entities": clean_entities}
        if start_date:
            body["from"] = start_date
        if end_date:
            body["to"] = end_date
        return self._post_json_dict("/risk/history", body)


    def get_active_company_risk_rule(
        self,
        company: str,
        rule_alias: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Fetch enriched evidence for an active company risk rule."""
        clean_company = _require_non_empty(company, "company")
        clean_rule = _require_non_empty(rule_alias, "rule_alias")
        body: dict[str, Any] = {
            "company": clean_company,
            "rule_alias": clean_rule,
            "limit": max(1, limit),
            "offset": max(0, offset),
        }
        return self._post_json_dict("/risk/active/rule", body)


    def search_collective_insights(
        self,
        *,
        filters: dict[str, Any] | None = None,
        limit: int = 50,
        offset: str | None = None,
    ) -> dict[str, Any]:
        """Search enriched Collective Insights events."""
        body: dict[str, Any] = {"limit": max(1, limit)}
        if filters:
            body["filters"] = dict(filters)
        if offset:
            body["offset"] = offset
        return self._post_json_dict("/collective-insights/search", body)


    def list_collective_insights_exclusions(
        self,
        organization: str,
        *,
        limit: int = 50,
        offset: str | None = None,
    ) -> dict[str, Any]:
        """List Collective Insights exclusion items for an organization."""
        clean_org = _require_non_empty(organization, "organization")
        params: dict[str, Any] = {"limit": max(1, limit)}
        if offset:
            params["offset"] = offset
        endpoint = f"/collective-insights/exclusions/{quote(clean_org, safe='')}/all"
        return self._get_json_dict(endpoint, params=params)
