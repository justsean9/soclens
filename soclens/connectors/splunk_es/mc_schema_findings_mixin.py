"""Splunk Enterprise Security Mission Control v2 schema and findings mixin."""

from __future__ import annotations

import copy
import json
import re
import sys
import time
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import quote

import requests

from soclens.connectors.splunk import _safe_bool
from soclens.connectors.splunk_es.detection_validation import _CLOSING_SCHEMA_TTL_SECONDS
from soclens.connectors.splunk_es.models_normalizers import (
    MC_DISPOSITIONS,
    MC_FINDING_STATUSES,
    MC_V2_BASE_PATH,
    NOTABLE_STATUS_LABELS,
    NOTABLE_STATUS_MAP,
    NOTABLE_URGENCIES,
    SplunkESCapabilityCacheMixin,
    SplunkESError,
    _raise_for_es_response,
    disposition_label,
    logger,
    normalize_finding,
    normalize_mc_disposition,
    normalize_notable_status,
)
from soclens.core_config.config import get_splunk_es_tenant_settings


def _splunk_monotonic() -> float:
    mod = sys.modules.get("soclens.connectors.splunk_es")
    fn = getattr(getattr(mod, "time", None), "monotonic", None) if mod is not None else None
    return (fn or time.monotonic)()


class SplunkESMCSchemaFindingsMixin(SplunkESCapabilityCacheMixin):
    """Mixin for Mission Control v2 closing schema, findings CRUD, and status resolution."""

    client: Any
    app: str
    stop_event: Any
    host: str
    _discovered_custom_fields: list[dict[str, str]] | None
    _closing_schema_cache: tuple[float, dict[str, Any]] | None

    if TYPE_CHECKING:
        def list_notes(self, *args: Any, **kwargs: Any) -> Any: ...
        def create_note(self, *args: Any, **kwargs: Any) -> Any: ...

    @staticmethod
    def _mc_path(subpath: str) -> str:
        clean = subpath if subpath.startswith("/") else f"/{subpath}"
        return f"{MC_V2_BASE_PATH}{clean}"


    @staticmethod
    def _encode_id(item_id: str) -> str:
        clean = str(item_id or "").strip()
        if not clean:
            raise ValueError("Item ID is required.")
        return quote(clean, safe="")


    @staticmethod
    def _format_additional_fields(
        additional_fields: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None,
    ) -> list[dict[str, str]] | None:
        if additional_fields is None:
            return None
        formatted: list[dict[str, str]] = []
        if isinstance(additional_fields, Mapping):
            for key, value in additional_fields.items():
                k = str(key).strip()
                if k and value is not None:
                    formatted.append({"name": k, "value": str(value)})
        else:
            for item in additional_fields:
                if isinstance(item, Mapping):
                    name = str(item.get("name") or item.get("field") or "").strip()
                    val = item.get("value")
                    if name and val is not None:
                        formatted.append({"name": name, "value": str(val)})
        return formatted or None


    def discover_custom_fields(self, *, force_refresh: bool = False) -> list[dict[str, str]]:
        """Discover registered notable ``event_attributes`` from ES conf REST endpoints.

        Probes ``conf-incident_review/incident_review`` first, falling back on HTTP 404
        to ``conf-log_review/incident_review``. Gracefully returns ``[]`` on 403/404 or
        malformed payloads.
        """
        if not force_refresh and self._discovered_custom_fields is not None:
            return list(self._discovered_custom_fields)

        endpoints = (
            "/servicesNS/-/-/configs/conf-incident_review/incident_review?output_mode=json",
            "/servicesNS/-/-/configs/conf-log_review/incident_review?output_mode=json",
        )
        raw_attrs: Any = None
        for idx, endpoint in enumerate(endpoints):
            try:
                response = self.client._request("GET", endpoint)
            except requests.exceptions.RequestException as exc:
                logger.debug("Custom field discovery failed on %s: %s", endpoint, exc)
                self._discovered_custom_fields = []
                return []

            if response.status_code == 404 and idx == 0:
                continue
            if response.status_code in (403, 404):
                self._discovered_custom_fields = []
                return []
            if response.status_code != 200:
                logger.debug(
                    "Custom field discovery returned HTTP %d on %s",
                    response.status_code,
                    endpoint,
                )
                self._discovered_custom_fields = []
                return []

            try:
                payload = response.json()
            except ValueError:
                self._discovered_custom_fields = []
                return []

            entries = payload.get("entry") if isinstance(payload, dict) else None
            if isinstance(entries, list) and entries and isinstance(entries[0], dict):
                content = entries[0].get("content")
                if isinstance(content, dict) and "event_attributes" in content:
                    raw_attrs = content.get("event_attributes")
                    break

        parsed: list[dict[str, str]] = []
        if isinstance(raw_attrs, str):
            stripped = raw_attrs.strip()
            if stripped:
                try:
                    raw_attrs = json.loads(stripped)
                except ValueError:
                    raw_attrs = None
        if isinstance(raw_attrs, list):
            seen: set[str] = set()
            for entry in raw_attrs:
                if not isinstance(entry, Mapping):
                    continue
                field = str(entry.get("field") or entry.get("name") or "").strip()
                if not field or field in seen:
                    continue
                seen.add(field)
                label = str(entry.get("label") or field).strip() or field
                parsed.append({"field": field, "label": label})

        self._discovered_custom_fields = parsed
        return list(parsed)


    def get_closing_schema(self, *, force_refresh: bool = False) -> dict[str, Any]:
        """Discover Splunk ES closing statuses and dispositions with 5-minute TTL cache.

        Probes ``conf-reviewstatuses`` (canonical ES statuses/dispositions, with
        app-scoped and merged ``/services/configs`` fallbacks when ``-/-/`` returns
        403/404 or empty), ``conf-incident_review``, and ``conf-log_review`` (when
        ``conf-incident_review`` is 404 or empty). Falls back gracefully to built-in
        ``NOTABLE_STATUS_LABELS``, ``MC_FINDING_STATUSES``, and ``MC_DISPOSITIONS``
        on errors without poisoning the 5-minute live cache.
        """
        now_mono = _splunk_monotonic()
        if force_refresh:
            self.reset_capability_cache()
        if not force_refresh and self._closing_schema_cache is not None:
            cached_ts, cached_val = self._closing_schema_cache
            if (
                cached_val.get("source") == "live"
                and (now_mono - cached_ts) < _CLOSING_SCHEMA_TTL_SECONDS
            ):
                return copy.deepcopy(cached_val)

        reviewstatuses_ep = "/servicesNS/-/-/configs/conf-reviewstatuses?output_mode=json&count=0"
        incident_review_ep = "/servicesNS/-/-/configs/conf-incident_review?output_mode=json&count=0"
        log_review_ep = "/servicesNS/-/-/configs/conf-log_review?output_mode=json&count=0"
        clean_app = quote(str(self.app or "SplunkEnterpriseSecuritySuite").strip() or "SplunkEnterpriseSecuritySuite", safe="")
        fallback_reviewstatuses_eps: list[str] = []
        for cand_ep in (
            f"/servicesNS/nobody/{clean_app}/configs/conf-reviewstatuses?output_mode=json&count=0",
            "/servicesNS/nobody/SplunkEnterpriseSecuritySuite/configs/conf-reviewstatuses?output_mode=json&count=0",
            "/servicesNS/nobody/SA-ThreatIntelligence/configs/conf-reviewstatuses?output_mode=json&count=0",
            "/servicesNS/nobody/missioncontrol/configs/conf-reviewstatuses?output_mode=json&count=0",
            "/services/configs/conf-reviewstatuses?output_mode=json&count=0",
        ):
            if cand_ep not in fallback_reviewstatuses_eps:
                fallback_reviewstatuses_eps.append(cand_ep)

        tagged_entries: list[tuple[str, int, dict[str, Any]]] = []
        source: Literal["live", "fallback"] = "fallback"
        probed_endpoint = incident_review_ep
        got_reviewstatuses_entries = False
        got_incident_review_entries = False
        incident_review_status: int | None = None
        probe_errors: list[str] = []
        seq = 0

        def _probe_conf_endpoint(ep: str, ep_tag: str) -> tuple[int | None, list[dict[str, Any]]]:
            try:
                response = self.client._request("GET", ep)
            except requests.exceptions.RequestException as exc:
                msg = f"{ep.split('?', 1)[0]}: {exc}"
                logger.debug("Closing schema discovery failed on %s: %s", ep, exc)
                probe_errors.append(msg)
                return None, []
            if response.status_code != 200:
                logger.debug(
                    "Closing schema discovery returned HTTP %d on %s",
                    response.status_code,
                    ep,
                )
                if response.status_code != 404:
                    probe_errors.append(f"{ep.split('?', 1)[0]}: HTTP {response.status_code}")
                return int(response.status_code), []
            try:
                payload = response.json()
            except ValueError:
                probe_errors.append(f"{ep.split('?', 1)[0]}: invalid JSON response")
                return 200, []
            raw_entries = payload.get("entry") if isinstance(payload, dict) else None
            if isinstance(raw_entries, list):
                valid_entries = [e for e in raw_entries if isinstance(e, dict)]
                return 200, valid_entries
            return 200, []

        rs_status, rs_entries = _probe_conf_endpoint(reviewstatuses_ep, "reviewstatuses")
        if rs_status == 200:
            source = "live"
            probed_endpoint = reviewstatuses_ep
            if rs_entries:
                got_reviewstatuses_entries = True
                for e in rs_entries:
                    tagged_entries.append(("reviewstatuses", seq, e))
                    seq += 1

        if not got_reviewstatuses_entries:
            for alt_rs_ep in fallback_reviewstatuses_eps:
                alt_status, alt_entries = _probe_conf_endpoint(alt_rs_ep, "reviewstatuses")
                if alt_status == 200 and alt_entries:
                    source = "live"
                    probed_endpoint = alt_rs_ep
                    got_reviewstatuses_entries = True
                    for e in alt_entries:
                        tagged_entries.append(("reviewstatuses", seq, e))
                        seq += 1
                    break

        ir_status, ir_entries = _probe_conf_endpoint(incident_review_ep, "incident_review")
        incident_review_status = ir_status
        if ir_status == 200:
            source = "live"
            if probed_endpoint == incident_review_ep:
                probed_endpoint = incident_review_ep
            if ir_entries:
                got_incident_review_entries = True
                for e in ir_entries:
                    tagged_entries.append(("incident_review", seq, e))
                    seq += 1

        allow_log_review_fallback = (
            not got_incident_review_entries
            and (incident_review_status in (None, 200, 404) or got_reviewstatuses_entries)
        )
        if allow_log_review_fallback:
            for lr_ep in (
                log_review_ep,
                "/services/configs/conf-log_review?output_mode=json&count=0",
            ):
                lr_status, lr_entries = _probe_conf_endpoint(lr_ep, "log_review")
                if lr_status == 200:
                    source = "live"
                    if lr_entries:
                        for e in lr_entries:
                            tagged_entries.append(("log_review", seq, e))
                            seq += 1
                        if not got_reviewstatuses_entries and probed_endpoint == incident_review_ep:
                            probed_endpoint = lr_ep
                        break
                    if probed_endpoint == incident_review_ep:
                        probed_endpoint = lr_ep
                if lr_ep == log_review_ep and lr_status not in (403, 404):
                    break

        def _entry_precedence(item: tuple[str, int, dict[str, Any]]) -> tuple[int, int, int]:
            ep_tag, idx, entry = item
            ep_rank = 3 if ep_tag == "reviewstatuses" else (2 if ep_tag == "incident_review" else 1)
            acl = entry.get("eai:acl")
            acl_map = acl if isinstance(acl, Mapping) else {}
            content_raw = entry.get("content")
            content_map = content_raw if isinstance(content_raw, Mapping) else {}
            app_name = str(acl_map.get("app") or content_map.get("eai:appName") or "").strip()
            owner_name = str(
                acl_map.get("owner") or content_map.get("eai:userName") or ""
            ).strip().lower()
            sharing = str(acl_map.get("sharing") or "").strip().lower()
            acl_score = 0
            if app_name or owner_name or sharing:
                if app_name and self.app and app_name == self.app:
                    acl_score += 30
                elif app_name in ("SplunkEnterpriseSecuritySuite", "missioncontrol"):
                    acl_score += 25
                elif app_name == "SA-ThreatIntelligence":
                    acl_score += 10
                else:
                    acl_score += 5
                if sharing in ("global", "app"):
                    acl_score += 2
                if owner_name and owner_name != "nobody":
                    acl_score += 1
            return (ep_rank, acl_score, idx)

        tagged_entries.sort(key=_entry_precedence)

        live_statuses: dict[str, dict[str, Any]] = {}
        disabled_status_keys: set[str] = set()
        live_dispositions: dict[str, dict[str, Any]] = {}
        disabled_disp_ids: set[str] = set()
        global_require_comment = False
        global_comment_min_len = 0
        global_require_disposition = False
        builtin_status_codes = {0, *NOTABLE_STATUS_LABELS.keys()}

        for _ep_tag, _idx, entry in tagged_entries:
            stanza = str(entry.get("name") or "").strip()
            content = entry.get("content")
            if not isinstance(content, Mapping):
                content = {}
            low_stanza = stanza.lower()
            raw_status_type = str(content.get("status_type") or "").strip().lower()
            status_types = {
                tok.strip()
                for tok in re.split(r"[,;\s]+", raw_status_type)
                if tok.strip()
            }

            if low_stanza.startswith(
                ("transitioner:", "transitioner=", "investigation:", "investigation=")
            ) or (status_types and status_types <= {"investigation", "transitioner"}):
                continue

            if low_stanza in {"default", "general", "settings"}:
                continue

            is_disp_stanza = (
                low_stanza.startswith(("disposition:", "disposition="))
                or ("disposition" in status_types and low_stanza != "disposition")
            )
            is_notable_status = low_stanza.startswith(("status=", "status:")) or (
                not is_disp_stanza
                and low_stanza not in {"incident_review", "reviewstatuses", "comment", "disposition"}
                and (
                    bool(status_types & {"notable", "finding"})
                    or (not status_types and stanza.isdigit())
                )
            )

            if is_notable_status:
                if low_stanza.startswith(("status=", "status:")):
                    sep = "=" if "=" in stanza else ":"
                    raw_code = stanza.split(sep, 1)[1].strip()
                else:
                    raw_code = str(content.get("status") or stanza).strip()
                if not raw_code:
                    continue
                key = raw_code.lower()
                is_disabled = (
                    _safe_bool(content.get("disabled"), False)
                    or _safe_bool(content.get("hidden"), False)
                    or ("enabled" in content and not _safe_bool(content.get("enabled"), True))
                )
                if is_disabled:
                    disabled_status_keys.add(key)
                    live_statuses.pop(key, None)
                    continue
                disabled_status_keys.discard(key)
                code_val: int | str = int(raw_code) if raw_code.isdigit() else raw_code
                default_lbl = (
                    NOTABLE_STATUS_LABELS.get(
                        code_val, "Unassigned" if code_val == 0 else str(code_val)
                    )
                    if isinstance(code_val, int)
                    else str(code_val)
                )
                label = (
                    str(
                        content.get("label")
                        or content.get("status_name")
                        or content.get("name")
                        or default_lbl
                    ).strip()
                    or default_lbl
                )
                is_closed = (
                    _safe_bool(content.get("end"), False)
                    or _safe_bool(content.get("is_closed"), False)
                    or (isinstance(code_val, int) and code_val in (4, 5))
                    or label.lower() in {"resolved", "closed", "dismissed"}
                )
                live_statuses[key] = {
                    "code": code_val,
                    "label": label,
                    "description": str(content.get("description") or "").strip(),
                    "enabled": True,
                    "default": _safe_bool(content.get("default"), False),
                    "is_closed": is_closed,
                    "is_custom": not (
                        isinstance(code_val, int) and code_val in builtin_status_codes
                    ),
                    "require_owner": _safe_bool(content.get("require_owner"), False),
                    "require_comment": _safe_bool(content.get("require_comment"), False),
                    "status_type": raw_status_type,
                }
            elif is_disp_stanza:
                if low_stanza.startswith("disposition:"):
                    raw_id = stanza
                elif "=" in stanza:
                    raw_id = f"disposition:{stanza.split('=', 1)[1].strip()}"
                else:
                    raw_id = f"disposition:{stanza}"
                disp_key = raw_id.lower()
                is_disabled = (
                    _safe_bool(content.get("disabled"), False)
                    or _safe_bool(content.get("hidden"), False)
                    or ("enabled" in content and not _safe_bool(content.get("enabled"), True))
                )
                if is_disabled:
                    disabled_disp_ids.add(disp_key)
                    live_dispositions.pop(disp_key, None)
                    continue
                disabled_disp_ids.discard(disp_key)
                label = str(
                    content.get("label") or disposition_label(raw_id, fallback=raw_id)
                ).strip()
                live_dispositions[disp_key] = {
                    "id": raw_id,
                    "label": label or raw_id,
                    "description": str(content.get("description") or "").strip(),
                    "default": _safe_bool(content.get("default"), False),
                }
            elif low_stanza in {"incident_review", "reviewstatuses"}:
                if _safe_bool(content.get("require_comment"), False):
                    global_require_comment = True
                raw_min = content.get("comment_minimum_length")
                if raw_min is not None and str(raw_min).strip().isdigit():
                    global_comment_min_len = int(str(raw_min).strip())
                    if global_comment_min_len > 0:
                        global_require_comment = True
            elif low_stanza == "comment":
                if _safe_bool(content.get("is_required"), False) or _safe_bool(
                    content.get("require_comment"), False
                ):
                    global_require_comment = True
                raw_min = content.get("minimum_length") or content.get("comment_minimum_length")
                if raw_min is not None and str(raw_min).strip().isdigit():
                    global_comment_min_len = int(str(raw_min).strip())
            elif low_stanza == "disposition":
                if _safe_bool(content.get("is_required"), False) or _safe_bool(
                    content.get("require_disposition"), False
                ):
                    global_require_disposition = True

        if source == "live" and not tagged_entries and probe_errors:
            source = "fallback"

        statuses_out: list[dict[str, Any]] = []
        seen_status_keys: set[str] = set()
        for code, lbl in sorted(NOTABLE_STATUS_LABELS.items()):
            k = str(code).lower()
            if k in disabled_status_keys:
                continue
            seen_status_keys.add(k)
            if k in live_statuses:
                statuses_out.append(live_statuses[k])
            else:
                statuses_out.append(
                    {
                        "code": code,
                        "label": lbl,
                        "description": "",
                        "enabled": True,
                        "is_closed": code in (4, 5),
                        "is_custom": False,
                        "require_owner": False,
                        "require_comment": False,
                    }
                )
        for k, entry_dict in live_statuses.items():
            if k in disabled_status_keys or k in seen_status_keys:
                continue
            statuses_out.append(entry_dict)
        statuses_out.sort(
            key=lambda st: (
                (0, int(str(st["code"])))
                if st.get("code") is not None and str(st["code"]).isdigit()
                else (1, str(st.get("code") if st.get("code") is not None else ""))
            )
        )

        dispositions_out: list[dict[str, Any]] = []
        seen_disp_ids: set[str] = set()
        for lbl, disp_id in MC_DISPOSITIONS:
            k = disp_id.lower()
            if k in disabled_disp_ids:
                continue
            if k == "unassigned" and "disposition:0" in disabled_disp_ids and k not in live_dispositions:
                continue
            seen_disp_ids.add(k)
            if k in live_dispositions:
                dispositions_out.append(live_dispositions[k])
            else:
                dispositions_out.append(
                    {
                        "id": disp_id,
                        "label": lbl,
                        "description": "",
                        "default": disp_id == "disposition:6",
                    }
                )
        for k, disp_dict in live_dispositions.items():
            if k in disabled_disp_ids or k in seen_disp_ids:
                continue
            dispositions_out.append(disp_dict)

        schema: dict[str, Any] = {
            "source": source,
            "endpoint": probed_endpoint,
            "statuses": statuses_out,
            "dispositions": dispositions_out,
            "mc_finding_statuses": list(MC_FINDING_STATUSES),
            "notable_status_map": dict(NOTABLE_STATUS_MAP),
            "require_comment": global_require_comment,
            "comment_minimum_length": global_comment_min_len,
            "require_disposition": global_require_disposition,
        }
        if probe_errors:
            schema["probe_errors"] = probe_errors
            if source == "fallback":
                schema["error"] = "; ".join(probe_errors[:3])
        if source == "live":
            self._closing_schema_cache = (_splunk_monotonic(), copy.deepcopy(schema))
        else:
            self._closing_schema_cache = None
        return schema


    def list_findings(
        self,
        *,
        finding_ids: Sequence[str] | str | None = None,
        urgency: str | None = None,
        status: str | int | None = None,
        owner: str | None = None,
        disposition: str | None = None,
        earliest: str | None = None,
        latest: str | None = None,
        rule_title: str | None = None,
        limit: int = 100,
        offset: int = 0,
        sort: str | None = None,
        fields: Sequence[str] | str | None = None,
        search_format: bool | None = None,
        search_finding_groups: bool | None = None,
        normalize: bool = True,
    ) -> dict[str, Any]:
        """Query Mission Control v2 ``GET /public/v2/findings`` with documented query params only."""
        endpoint = self._mc_path("/findings")
        params: dict[str, Any] = {
            "limit": max(1, int(limit)),
            "offset": max(0, int(offset)),
        }
        if finding_ids is not None:
            params["finding_ids"] = (
                finding_ids if isinstance(finding_ids, str) else ",".join(finding_ids)
            )
        if urgency and str(urgency).strip():
            params["urgency"] = str(urgency).strip().lower()
        if status is not None and str(status).strip():
            params["status"] = str(status).strip()
        if owner and str(owner).strip():
            params["owner"] = str(owner).strip()
        if disposition and str(disposition).strip():
            params["disposition"] = str(disposition).strip()
        if earliest and str(earliest).strip():
            params["earliest"] = str(earliest).strip()
        if latest and str(latest).strip():
            params["latest"] = str(latest).strip()
        if rule_title and str(rule_title).strip():
            params["rule_title"] = str(rule_title).strip()
        if sort and str(sort).strip():
            params["sort"] = str(sort).strip()
        if fields is not None:
            params["fields"] = fields if isinstance(fields, str) else ",".join(fields)
        if search_format is not None:
            params["search_format"] = "true" if search_format else "false"
        if search_finding_groups is not None:
            params["search_finding_groups"] = "true" if search_finding_groups else "false"

        response = self.client._request("GET", endpoint, params=params)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, "list Mission Control v2 findings")

        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned from Mission Control v2 findings: {exc}",
                endpoint=endpoint,
            ) from exc

        raw_items: list[dict[str, Any]] = []
        total = 0
        resp_offset = max(0, int(offset))
        resp_limit = max(1, int(limit))
        if isinstance(payload, dict):
            if isinstance(payload.get("items"), list):
                raw_items = [row for row in payload["items"] if isinstance(row, dict)]
                total = int(payload.get("total", len(raw_items)) or 0)
                resp_offset = int(payload.get("offset", resp_offset) or 0)
                resp_limit = int(payload.get("limit", resp_limit) or resp_limit)
            elif isinstance(payload.get("entry"), list):
                for entry in payload["entry"]:
                    if isinstance(entry, dict) and isinstance(entry.get("content"), dict):
                        raw_items.append(entry["content"])
                total = len(raw_items)
        elif isinstance(payload, list):
            raw_items = [row for row in payload if isinstance(row, dict)]
            total = len(raw_items)

        tenant_cfg = get_splunk_es_tenant_settings()
        items = (
            [
                normalize_finding(
                    row,
                    tenant_cfg=tenant_cfg,
                    pinned_fields=tenant_cfg.custom_fields,
                    source_backend="mc_v2",
                )
                for row in raw_items
            ]
            if normalize
            else raw_items
        )
        return {
            "items": items,
            "offset": resp_offset,
            "limit": resp_limit,
            "total": total,
        }


    def get_finding(
        self,
        finding_id: str,
        *,
        earliest: str | None = None,
        latest: str | None = None,
        fields: Sequence[str] | str | None = None,
        search_format: bool | None = None,
        normalize: bool = True,
    ) -> dict[str, Any]:
        """Fetch a single Mission Control v2 finding by ID (URL-encoding ``@@``)."""
        encoded_id = self._encode_id(finding_id)
        endpoint = self._mc_path(f"/findings/{encoded_id}")
        params: dict[str, Any] = {}
        if earliest and str(earliest).strip():
            params["earliest"] = str(earliest).strip()
        if latest and str(latest).strip():
            params["latest"] = str(latest).strip()
        if fields is not None:
            params["fields"] = fields if isinstance(fields, str) else ",".join(fields)
        if search_format is not None:
            params["search_format"] = "true" if search_format else "false"

        response = self.client._request("GET", endpoint, params=params or None)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, f"get finding '{finding_id}'")

        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned for finding '{finding_id}': {exc}",
                endpoint=endpoint,
            ) from exc

        if not isinstance(payload, dict):
            return {"raw": payload}
        if normalize:
            tenant_cfg = get_splunk_es_tenant_settings()
            return normalize_finding(
                payload,
                tenant_cfg=tenant_cfg,
                pinned_fields=tenant_cfg.custom_fields,
                source_backend="mc_v2",
            )
        return payload


    def create_finding(
        self,
        *,
        rule_title: str,
        security_domain: str = "threat",
        rule_description: str | None = None,
        urgency: str | None = None,
        status: str | int | None = None,
        owner: str | None = None,
        disposition: str | None = None,
        risk_object: str | None = None,
        risk_object_type: str | None = None,
        risk_score: float | int | None = None,
        queue_id: str | None = None,
        source: str | None = None,
        additional_fields: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        """Create a manual finding via ``POST /public/v2/findings``."""
        clean_title = str(rule_title or "").strip()
        if not clean_title:
            raise ValueError("rule_title is required to create a finding.")
        clean_domain = str(security_domain or "threat").strip() or "threat"

        body: dict[str, Any] = {
            "rule_title": clean_title,
            "security_domain": clean_domain,
        }
        if rule_description and str(rule_description).strip():
            body["rule_description"] = str(rule_description).strip()
        if urgency and str(urgency).strip():
            body["urgency"] = str(urgency).strip().lower()
        if status is not None and str(status).strip():
            body["status"] = str(status).strip()
        if owner and str(owner).strip():
            body["owner"] = str(owner).strip()
        if disposition and str(disposition).strip():
            norm_disp = normalize_mc_disposition(disposition, for_mc_v2=True)
            if norm_disp:
                body["disposition"] = norm_disp
        if risk_object and str(risk_object).strip():
            body["risk_object"] = str(risk_object).strip()
        if risk_object_type and str(risk_object_type).strip():
            body["risk_object_type"] = str(risk_object_type).strip()
        if risk_score is not None:
            body["risk_score"] = risk_score
        if queue_id and str(queue_id).strip():
            body["queue_id"] = str(queue_id).strip()
        if source and str(source).strip():
            body["source"] = str(source).strip()

        formatted_fields = self._format_additional_fields(additional_fields)
        if formatted_fields is not None:
            body["additional_fields"] = formatted_fields

        for extra_k, extra_v in extra.items():
            if extra_v is not None:
                body[extra_k] = extra_v

        endpoint = self._mc_path("/findings")
        response = self.client._request("POST", endpoint, json=body)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, "create finding")
        try:
            payload = response.json()
        except ValueError:
            payload = {"finding_id": ""}
        return payload if isinstance(payload, dict) else {"response": payload}


    def bulk_create_findings(self, findings: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        """Bulk-create up to 500 manual findings via ``POST /public/v2/findings/bulk_create``."""
        items = list(findings)
        if not items:
            raise ValueError("At least one finding payload is required for bulk_create.")
        if len(items) > 500:
            raise ValueError("Mission Control v2 bulk_create supports at most 500 findings.")

        payload_list: list[dict[str, Any]] = []
        for item in items:
            entry = dict(item)
            if "additional_fields" in entry:
                formatted = self._format_additional_fields(entry.get("additional_fields"))
                if formatted is not None:
                    entry["additional_fields"] = formatted
                else:
                    entry.pop("additional_fields", None)
            payload_list.append(entry)

        endpoint = self._mc_path("/findings/bulk_create")
        response = self.client._request("POST", endpoint, json=payload_list)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, "bulk-create findings")
        try:
            data = response.json()
        except ValueError:
            data = {"status": "success", "created": len(payload_list), "failed": 0}
        return data if isinstance(data, dict) else {"response": data}


    def is_in_progress_status(self, status: int | str | None) -> bool:
        """Return True if ``status`` represents Splunk ES 'In Progress' (code 2)."""
        if status is None or str(status).strip() == "":
            return False
        raw = str(status).strip()
        if raw == "2":
            return True
        norm = re.sub(r"[\s_-]+", "_", raw.lower())
        if norm == "in_progress":
            return True
        schema = (
            self._closing_schema_cache[1]
            if self._closing_schema_cache is not None
            else None
        )
        if isinstance(schema, dict):
            low = raw.lower()
            for st in schema.get("statuses") or []:
                if not isinstance(st, Mapping):
                    continue
                st_code = str(st.get("code") if st.get("code") is not None else "").strip()
                st_label = str(st.get("label") or "").strip().lower()
                if st_code == "2" and (low == "2" or (st_label and low == st_label)):
                    return True
        return False


    def is_closed_status(self, status: int | str | None) -> bool:
        """Return True if ``status`` targets a closing/end state in Splunk ES."""
        if status is None or str(status).strip() == "" or self.is_in_progress_status(status):
            return False
        raw = str(status).strip()
        low = raw.lower()
        norm = re.sub(r"[\s_-]+", "_", low)
        schema = (
            self._closing_schema_cache[1]
            if self._closing_schema_cache is not None
            else None
        )
        builtin_known = {
            "0",
            "1",
            "2",
            "3",
            "4",
            "5",
            "unassigned",
            "new",
            "in_progress",
            "pending",
            "resolved",
            "closed",
            "dismissed",
        }
        if schema is None and low not in builtin_known and norm not in builtin_known:
            try:
                schema = self.get_closing_schema()
            except Exception:
                schema = None
        if isinstance(schema, dict):
            for st in schema.get("statuses") or []:
                if not isinstance(st, Mapping):
                    continue
                st_code = str(st.get("code") if st.get("code") is not None else "").strip().lower()
                st_label = str(st.get("label") or "").strip().lower()
                if low == st_code or (st_label and low == st_label):
                    return bool(st.get("is_closed"))
        return low in {"4", "5"} or norm in {"resolved", "closed", "dismissed"}


    def _resolve_status_label_and_code(self, status: int | str) -> tuple[str, str]:
        """Resolve a built-in or discovered ES status code/label to ``(label, code)``."""
        status_str = str(status).strip()
        if status_str == "0" or status_str.lower() == "unassigned":
            return "Unassigned", "0"
        try:
            code = normalize_notable_status(status_str)
            return NOTABLE_STATUS_LABELS[code], str(code)
        except ValueError:
            pass
        schema: dict[str, Any] | None = None
        if self._closing_schema_cache is not None:
            schema = self._closing_schema_cache[1]
        else:
            try:
                schema = self.get_closing_schema()
            except Exception:
                schema = None
        if isinstance(schema, dict):
            low = status_str.lower()
            for st in schema.get("statuses") or []:
                if not isinstance(st, Mapping):
                    continue
                st_code = str(st.get("code") if st.get("code") is not None else "").strip()
                st_label = str(st.get("label") or "").strip()
                if st_code.lower() == low or (st_label and st_label.lower() == low):
                    return (st_label or st_code or status_str), (st_code or status_str)
        return status_str, status_str


    def bulk_update_findings(
        self,
        *,
        record_ids: Sequence[str] | None = None,
        aq_sid: str | None = None,
        earliest: str | None = None,
        latest: str | None = None,
        status: str | int | None = None,
        urgency: str | None = None,
        owner: str | None = None,
        disposition: str | None = None,
        sensitivity: str | None = None,
        queue_id: str | None = None,
        investigation_note: Mapping[str, Any] | str | None = None,
        name: str | None = None,
        description: str | None = None,
        step_through_in_progress: bool = True,
    ) -> list[dict[str, Any]]:
        """Bulk-update findings or investigations via ``POST /public/v2/investigations/bulk_update``."""
        clean_ids = [str(rid).strip() for rid in (record_ids or ()) if str(rid).strip()]
        clean_sid = str(aq_sid or "").strip()
        if bool(clean_ids) == bool(clean_sid):
            raise ValueError("Provide either 'record_ids' or 'aq_sid' (mutually exclusive).")

        body: dict[str, Any] = {}
        if clean_ids:
            body["record_ids"] = clean_ids
        else:
            body["aq_sid"] = clean_sid

        if earliest and str(earliest).strip():
            body["earliest"] = str(earliest).strip()
        if latest and str(latest).strip():
            body["latest"] = str(latest).strip()

        has_mutation = False
        if status is not None and str(status).strip() != "":
            if step_through_in_progress and self.is_closed_status(status):
                in_prog_label, _ = self._resolve_status_label_and_code("2")
                self.bulk_update_findings(
                    record_ids=clean_ids or None,
                    aq_sid=clean_sid or None,
                    earliest=earliest,
                    latest=latest,
                    status=in_prog_label,
                    owner=owner,
                    step_through_in_progress=False,
                )
            status_label, _ = self._resolve_status_label_and_code(status)
            body["status"] = status_label
            has_mutation = True
        if urgency and str(urgency).strip():
            clean_urg = str(urgency).strip().lower()
            if clean_urg not in NOTABLE_URGENCIES:
                raise ValueError(f"Unsupported urgency '{urgency}'.")
            body["urgency"] = clean_urg
            has_mutation = True
        if owner and str(owner).strip():
            body["owner"] = str(owner).strip()
            has_mutation = True
        if disposition and str(disposition).strip():
            norm_disp = normalize_mc_disposition(disposition, for_mc_v2=True)
            if norm_disp:
                body["disposition"] = norm_disp
                has_mutation = True
        for key, val in (
            ("sensitivity", sensitivity),
            ("queue_id", queue_id),
            ("name", name),
            ("description", description),
        ):
            if val is not None and str(val).strip():
                body[key] = str(val).strip()
                has_mutation = True
        if investigation_note is not None:
            if isinstance(investigation_note, Mapping):
                body["investigation_note"] = dict(investigation_note)
                has_mutation = True
            elif str(investigation_note).strip():
                body["investigation_note"] = {"content": str(investigation_note).strip()}
                has_mutation = True

        if not has_mutation:
            raise ValueError("At least one bulk update field or note must be provided.")

        endpoint = self._mc_path("/investigations/bulk_update")
        response = self.client._request("POST", endpoint, json=body)
        if response.status_code not in (200, 201, 202):
            _raise_for_es_response(response, endpoint, "bulk update findings/investigations")
        try:
            payload = response.json()
        except ValueError:
            return [{"id": rid} for rid in clean_ids]
        if isinstance(payload, list):
            return [row for row in payload if isinstance(row, dict)]
        if isinstance(payload, dict) and isinstance(payload.get("results"), list):
            return [row for row in payload["results"] if isinstance(row, dict)]
        return [{"response": payload}]
