"""Recorded Future Identity, Fusion, Sandbox Reports, ATO, and TAXII 2.1 mixin."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

from soclens.connectors.recorded_future.constants_errors import (
    _require_non_empty,
)
from soclens.connectors.recorded_future.intel_graph_notes_mixin import (
    RecordedFutureIntelGraphNotesMixin,
)


class RecordedFutureIdentityFusionTaxiiMixin(RecordedFutureIntelGraphNotesMixin):
    """Mixin for Identity, Fusion, Sandbox Reports, Account Takeover (ATO), and TAXII 2.1."""

    def identity_detections(
        self,
        *,
        organization_id: list[str] | None = None,
        include_enterprise_level: bool | None = None,
        domains: list[str] | None = None,
        novel_only: bool | None = None,
        malware_only: bool | None = None,
        detection_type: str | None = None,
        created_gte: str | None = None,
        created_lt: str | None = None,
        limit: int = 50,
        offset: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve identity exposure detections via ``POST /identity/detections``."""
        body: dict[str, Any] = {"limit": max(1, limit)}
        if organization_id:
            body["organization_id"] = list(organization_id)
        if include_enterprise_level is not None:
            body["include_enterprise_level"] = include_enterprise_level
        filt: dict[str, Any] = {}
        if novel_only is not None:
            filt["novel_only"] = novel_only
        if malware_only is not None:
            filt["malware_only"] = malware_only
        if domains:
            filt["domains"] = list(domains)
        if detection_type:
            filt["detection_type"] = detection_type
        created: dict[str, str] = {}
        if created_gte:
            created["gte"] = created_gte
        if created_lt:
            created["lt"] = created_lt
        if created:
            filt["created"] = created
        if filt:
            body["filter"] = filt
        if offset:
            body["offset"] = offset
        return self._post_json_dict("/identity/detections", body)


    def identity_search(
        self,
        *,
        domains: list[str] | None = None,
        domain_types: list[str] | None = None,
        organization_id: str | None = None,
        filter_obj: dict[str, Any] | None = None,
        limit: int = 50,
        offset: str | None = None,
    ) -> dict[str, Any]:
        """Search compromised identities for domain(s) via ``POST /identity/credentials/search``."""
        body: dict[str, Any] = {"limit": max(1, limit)}
        if organization_id:
            body["organization_id"] = organization_id
        if domains:
            body["domains"] = list(domains)
        if domain_types:
            body["domain_types"] = list(domain_types)
        if filter_obj:
            body["filter"] = dict(filter_obj)
        if offset:
            body["offset"] = offset
        return self._post_json_dict("/identity/credentials/search", body)


    def identity_lookup(
        self,
        *,
        subjects: list[str] | None = None,
        subjects_sha1: list[str] | None = None,
        subjects_login: list[dict[str, str]] | None = None,
        organization_id: str | None = None,
        filter_obj: dict[str, Any] | None = None,
        limit: int = 50,
        offset: str | None = None,
    ) -> dict[str, Any]:
        """Look up full credential exposure history for specific subjects."""
        body: dict[str, Any] = {"limit": max(1, limit)}
        if organization_id:
            body["organization_id"] = organization_id
        if subjects:
            body["subjects"] = list(subjects)
        if subjects_sha1:
            body["subjects_sha1"] = list(subjects_sha1)
        if subjects_login:
            body["subjects_login"] = [dict(item) for item in subjects_login]
        if filter_obj:
            body["filter"] = dict(filter_obj)
        if offset:
            body["offset"] = offset
        return self._post_json_dict("/identity/credentials/lookup", body)


    def identity_password_lookup(self, passwords: list[dict[str, str]]) -> dict[str, Any]:
        """Check whether cryptographic password hashes or prefixes have been exposed."""
        if not passwords:
            raise ValueError("At least one password hash entry is required.")
        return self._post_json_dict(
            "/identity/password/lookup",
            {"passwords": [dict(p) for p in passwords]},
        )


    def identity_hostname_lookup(
        self,
        hostname: str,
        *,
        organization_id: str | None = None,
        filter_obj: dict[str, Any] | None = None,
        limit: int = 50,
        offset: str | None = None,
    ) -> dict[str, Any]:
        """Look up compromised credentials associated with a specific hostname."""
        clean_host = _require_non_empty(hostname, "hostname")
        body: dict[str, Any] = {"hostname": clean_host, "limit": max(1, limit)}
        if organization_id:
            body["organization_id"] = organization_id
        if filter_obj:
            body["filter"] = dict(filter_obj)
        if offset:
            body["offset"] = offset
        return self._post_json_dict("/identity/hostname/lookup", body)


    def identity_ip_lookup(
        self,
        *,
        ip: str | None = None,
        ip_range: dict[str, str] | None = None,
        organization_id: str | None = None,
        filter_obj: dict[str, Any] | None = None,
        limit: int = 50,
        offset: str | None = None,
    ) -> dict[str, Any]:
        """Look up compromised credentials associated with an IP address or range."""
        if not (ip and ip.strip()) and not ip_range:
            raise ValueError("Provide either 'ip' or 'ip_range' for identity IP lookup.")
        body: dict[str, Any] = {"limit": max(1, limit)}
        if ip and ip.strip():
            body["ip"] = ip.strip()
        if ip_range:
            body["range"] = dict(ip_range)
        if organization_id:
            body["organization_id"] = organization_id
        if filter_obj:
            body["filter"] = dict(filter_obj)
        if offset:
            body["offset"] = offset
        return self._post_json_dict("/identity/ip/lookup", body)


    def identity_incident_report(
        self,
        source: str,
        *,
        include_details: bool = True,
        organization_id: str | None = None,
        limit: int = 50,
        offset: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve an exposure incident report for a specific malware log source."""
        clean_source = _require_non_empty(source, "source")
        body: dict[str, Any] = {
            "source": clean_source,
            "include_details": include_details,
            "limit": max(1, limit),
        }
        if organization_id:
            body["organization_id"] = organization_id
        if offset:
            body["offset"] = offset
        return self._post_json_dict("/identity/incident/report", body)


    def identity_dump_metadata(
        self,
        names: list[str] | None = None,
        *,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Search metadata for breach databases and stealer dumps."""
        body: dict[str, Any] = {"limit": max(1, limit)}
        if names:
            body["names"] = list(names)
        return self._post_json_dict("/identity/metadata/dump/search", body)


    def fusion_list_directory(self, path: str = "/public") -> dict[str, Any]:
        """List files and subdirectories in a Fusion v3 directory."""
        encoded = self._normalize_fusion_path(path)
        return self._get_json_dict(f"/fusion/v3/files/directory/{encoded}")


    def fusion_stat_file(self, path: str) -> dict[str, str]:
        """Check Fusion v3 file metadata (ETag, Last-Modified) via HEAD."""
        encoded = self._normalize_fusion_path(path)
        response = self._request("HEAD", f"/fusion/v3/files/{encoded}")
        headers = getattr(response, "headers", {})
        if isinstance(headers, Mapping):
            return {str(k): str(v) for k, v in headers.items()}
        return {}


    def fusion_get_file(self, path: str) -> bytes:
        """Download a file from the Fusion v3 file system."""
        encoded = self._normalize_fusion_path(path)
        response = self._request("GET", f"/fusion/v3/files/{encoded}")
        return response.content


    def sandbox_list_samples(
        self,
        *,
        subset: str = "org",
        limit: int = 50,
        offset: str | None = None,
    ) -> dict[str, Any]:
        """List Sandbox submissions by ownership scope (``owned``, ``public``, ``org``)."""
        params: dict[str, Any] = {"subset": subset, "limit": max(1, limit)}
        if offset:
            params["offset"] = offset
        return self._get_json_dict("/samples", params=params, is_sandbox=True)


    def sandbox_get_summary(self, sample_id: str) -> dict[str, Any]:
        """Retrieve mid-level summary with per-task metadata for a Sandbox sample."""
        clean_id = _require_non_empty(sample_id, "sample_id")
        return self._get_json_dict(
            f"/samples/{quote(clean_id, safe='')}/summary", is_sandbox=True
        )


    def sandbox_get_static_report(self, sample_id: str) -> dict[str, Any]:
        """Retrieve the static analysis report for a Sandbox sample."""
        clean_id = _require_non_empty(sample_id, "sample_id")
        return self._get_json_dict(
            f"/samples/{quote(clean_id, safe='')}/reports/static", is_sandbox=True
        )


    def sandbox_get_dynamic_report(
        self, sample_id: str, task_id: str = "behavioral1"
    ) -> dict[str, Any]:
        """Retrieve the behavioral dynamic triage report for a Sandbox task."""
        clean_id = _require_non_empty(sample_id, "sample_id")
        clean_task = _require_non_empty(task_id, "task_id")
        return self._get_json_dict(
            f"/samples/{quote(clean_id, safe='')}/{quote(clean_task, safe='')}/report_triage.json",
            is_sandbox=True,
        )


    def sandbox_get_url_scan_report(self, sample_id: str) -> dict[str, Any]:
        """Retrieve URL scan report for a Sandbox URL submission."""
        clean_id = _require_non_empty(sample_id, "sample_id")
        return self._get_json_dict(
            f"/samples/{quote(clean_id, safe='')}/urlscan1/report_urlscan.json",
            is_sandbox=True,
        )


    def sandbox_get_url_scan_screenshot(self, sample_id: str) -> bytes:
        """Retrieve PNG screenshot bytes captured during a Sandbox URL scan."""
        clean_id = _require_non_empty(sample_id, "sample_id")
        response = self._request(
            "GET",
            f"/samples/{quote(clean_id, safe='')}/urlscan1/screenshot.png",
            is_sandbox=True,
            headers_extra={"Accept": "image/png, */*"},
        )
        return response.content


    def sandbox_list_yara_rules(self) -> dict[str, Any]:
        """List accessible custom YARA rules in Recorded Future Sandbox."""
        return self._get_json_dict("/yara", is_sandbox=True)


    def sandbox_get_yara_rule(self, rule_name: str) -> dict[str, Any]:
        """Retrieve a Sandbox custom YARA rule's source and compilation warnings."""
        clean_name = _require_non_empty(rule_name, "rule_name")
        return self._get_json_dict(f"/yara/{quote(clean_name, safe='')}", is_sandbox=True)


    def ato_list_sources(self) -> list[dict[str, Any]]:
        """List custom intelligence sources in Autonomous Threat Operations."""
        endpoint = "/autonomous-threat-operations/v1/sources"
        response = self._request("GET", endpoint)
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, list) else []


    def ato_query_profiles(
        self,
        kind: str = "detection",
        *,
        ids: list[str] | None = None,
        enterprise: str | None = None,
        integration: str | None = None,
    ) -> dict[str, Any]:
        """Query ATO hunting, detection, or prevention profiles."""
        norm_kind = kind.strip().lower()
        if norm_kind not in ("hunting", "detection", "prevention"):
            raise ValueError(f"Unsupported ATO profile kind: {kind!r}")
        body: dict[str, Any] = {}
        if ids:
            body["ids"] = list(ids)
        if enterprise:
            body["enterprise"] = enterprise
        if integration:
            body["integration"] = integration
        return self._post_json_dict(
            f"/autonomous-threat-operations/v1/{norm_kind}/profiles/query", body
        )


    def _ato_profile_action(
        self,
        kind: str,
        profile_id: str,
        suffix: str,
        body: dict[str, Any],
    ) -> dict[str, Any]:
        norm_kind = kind.strip().lower()
        if norm_kind not in ("detection", "prevention"):
            raise ValueError(
                f"ATO profile {suffix} requires 'detection' or 'prevention' (got {kind!r})."
            )
        clean_id = _require_non_empty(profile_id, "profile_id")
        endpoint = (
            f"/autonomous-threat-operations/v1/{norm_kind}/profiles/"
            f"{quote(clean_id, safe='')}/{suffix}"
        )
        return self._post_json_dict(endpoint, body)


    def ato_get_profile_indicators(
        self,
        kind: str,
        profile_id: str,
        *,
        indicator_types: list[str] | None = None,
        algorithms: list[str] | None = None,
        include_risk: bool = True,
        limit: int = 100,
        offset: str | None = None,
    ) -> dict[str, Any]:
        """Fetch indicators from an ATO detection or prevention profile."""
        body: dict[str, Any] = {"limit": max(1, limit)}
        filt: dict[str, Any] = {}
        if indicator_types:
            filt["types"] = list(indicator_types)
        if algorithms:
            filt["algorithms"] = list(algorithms)
        if filt:
            body["filter"] = filt
        if include_risk:
            body["include"] = {"risk": {"score": True, "rules": True}}
        if offset:
            body["offset"] = offset
        return self._ato_profile_action(kind, profile_id, "indicators", body)


    def ato_get_profile_rules(
        self,
        kind: str,
        profile_id: str,
        *,
        rule_types: list[str] | None = None,
    ) -> dict[str, Any]:
        """Fetch deployable detection rules from an ATO detection or prevention profile."""
        types_val = list(rule_types) if rule_types else ["sigma", "snort", "yara"]
        return self._ato_profile_action(
            kind, profile_id, "rules", {"filter": {"types": types_val}}
        )


    def taxii2_discover(self) -> dict[str, Any]:
        """Discover STIX/TAXII 2.1 server info and API roots."""
        return self._get_json_dict("/taxii2/", auth_mode="taxii2")


    def taxii2_get_collections(self, api_root: str = "default") -> dict[str, Any]:
        """List STIX/TAXII 2.1 collections under an API root."""
        clean_root = _require_non_empty(api_root, "api_root")
        return self._get_json_dict(
            f"/taxii2/{quote(clean_root, safe='')}/collections/",
            auth_mode="taxii2",
        )


    def taxii2_get_objects(
        self,
        collection_id: str,
        *,
        api_root: str = "default",
        limit: int = 100,
        next_token: str | None = None,
        added_after: str | None = None,
    ) -> dict[str, Any]:
        """Retrieve STIX 2.1 objects from a TAXII 2.1 collection."""
        clean_root = _require_non_empty(api_root, "api_root")
        clean_col = _require_non_empty(collection_id, "collection_id")
        params: dict[str, Any] = {"limit": max(1, min(limit, 1000))}
        if next_token:
            params["next"] = next_token
        if added_after:
            params["added_after"] = added_after
        return self._get_json_dict(
            f"/taxii2/{quote(clean_root, safe='')}/collections/{quote(clean_col, safe='')}/objects/",
            params=params,
            auth_mode="taxii2",
        )
