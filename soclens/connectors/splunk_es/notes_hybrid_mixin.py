"""Splunk ES notes, KVStore bulk notes, and hybrid MC v2 + SPL triage mixin."""

from __future__ import annotations

import concurrent.futures
import json
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

from soclens.connectors.splunk_es.models_normalizers import (
    _DISPOSITION_LABELS,
    NOTABLE_STATUS_LABELS,
    NOTABLE_URGENCIES,
    SplunkESError,
    _escape_spl_string,
    _stringify_field,
    disposition_label,
    logger,
    normalize_finding,
    normalize_mc_disposition,
    normalize_notable_status,
)
from soclens.connectors.splunk_es.notes_bulk_helpers import SplunkESBulkNotesMixin
from soclens.core_config.config import get_splunk_es_tenant_settings


class SplunkESNotesHybridMixin(SplunkESBulkNotesMixin):
    """Mixin for hybrid notes, KVStore lookups, and hybrid findings query/triage."""

    def list_notes_hybrid(
        self,
        record_id: str,
        *,
        finding_time: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List notes via MC v2 and fall back to incident_review SPL comments on HTTP 404."""
        clean_id = str(record_id or "").strip()
        if not clean_id:
            return {"items": [], "total": 0, "backend": "none"}
        if self._get_cap("mc_v2_notes") is not False:
            try:
                res = self.list_notes(clean_id, finding_time=finding_time, limit=limit)
                self._set_cap("mc_v2_notes", True)
                return {**res, "backend": "mc_v2"}
            except SplunkESError as exc:
                if exc.status_code != 404 and not (exc.status_code is None and "404" in str(exc)):
                    raise
                self._set_cap("mc_v2_notes", False)
        # Legacy Splunk ES 7.x comment history via incident_review macro/lookup
        escaped_id = _escape_spl_string(clean_id)
        spl = (
            f'`incident_review` | search rule_id="{escaped_id}" OR event_id="{escaped_id}" '
            f"| where isnotnull(comment) AND comment!=\"\" "
            f"| head {max(1, int(limit))}"
        )
        items: list[dict[str, Any]] = []
        try:
            res = self.client.run_search(spl, earliest="-30d", latest="now", app=self.app, count=limit)
            if res.get("status") == "success":
                for row in res.get("results") or []:
                    if not isinstance(row, Mapping):
                        continue
                    comment_txt = str(row.get("comment") or "").strip()
                    if not comment_txt:
                        continue
                    items.append(
                        {
                            "id": str(row.get("_cd") or row.get("_time") or ""),
                            "content": comment_txt,
                            "author": str(row.get("reviewer") or row.get("user") or row.get("owner") or "").strip(),
                            "create_time": str(row.get("_time") or row.get("time") or "").strip(),
                        }
                    )
        except Exception as spl_exc:
            logger.debug("Legacy ES incident_review comment fallback failed for %s: %s", clean_id, spl_exc)
        return {"items": items, "total": len(items), "backend": "spl_fallback"}


    def _query_kvstore_collection(
        self,
        *,
        app: str,
        collection: str,
        query: Mapping[str, Any],
        page_size: int = 500,
    ) -> tuple[int, list[dict[str, Any]]]:
        """Query a Splunk KV Store collection with skip/limit pagination."""
        endpoint = (
            f"/servicesNS/nobody/{quote(app, safe='')}"
            f"/storage/collections/data/{quote(collection, safe='')}"
        )
        query_json = json.dumps(query, separators=(",", ":"), ensure_ascii=False)
        rows: list[dict[str, Any]] = []
        skip = 0
        limit_val = max(1, min(1000, int(page_size)))
        while True:
            if self.stop_event is not None and self.stop_event.is_set():
                return 499, rows
            try:
                response = self.client._request(
                    "GET",
                    endpoint,
                    params={"query": query_json, "limit": limit_val, "skip": skip},
                )
            except Exception as exc:
                if self.stop_event is not None and self.stop_event.is_set():
                    return 499, rows
                sc = getattr(exc, "status_code", None)
                if isinstance(sc, int) and sc > 0:
                    return sc, rows
                logger.debug("KVStore %s/%s query failed (%s); using fallback.", app, collection, exc)
                return 0, rows
            if response.status_code != 200:
                return int(response.status_code), rows
            try:
                payload = response.json()
            except ValueError:
                return 200, rows
            if not isinstance(payload, list):
                return 200, rows
            batch = [dict(r) for r in payload if isinstance(r, Mapping)]
            rows.extend(batch)
            if len(payload) < limit_val:
                break
            skip += len(payload)
        return 200, rows


    def add_note_hybrid(
        self,
        record_id: str,
        content: str,
        *,
        title: str | None = None,
        finding_time: str | None = None,
    ) -> dict[str, Any]:
        """Add an analyst note via MC v2, falling back to ``update_notable(comment=...)`` on 404."""
        clean_id = str(record_id or "").strip()
        clean_content = str(content or "").strip()
        if not clean_id:
            raise ValueError("record_id is required.")
        if not clean_content:
            raise ValueError("Note content is required.")
        try:
            res = self.create_note(
                clean_id,
                clean_content,
                title=title,
                finding_time=finding_time,
            )
            return {**res, "backend": "mc_v2"}
        except SplunkESError as exc:
            if exc.status_code != 404 and "404" not in str(exc):
                raise
        nb = self.update_notable(
            [clean_id],
            comment=clean_content,
            step_through_in_progress=False,
        )
        return {**(nb if isinstance(nb, dict) else {"response": nb}), "content": clean_content, "backend": "spl_fallback"}


    @staticmethod
    def _matches_client_filters(
        item: Mapping[str, Any],
        *,
        tenant_id: str | None = None,
        security_domain: str | None = None,
        severity: str | None = None,
        entity: str | None = None,
        src: str | None = None,
        dest: str | None = None,
        user: str | None = None,
        file_hash: str | None = None,
        min_risk_score: float | None = None,
        rule_name: str | None = None,
        search_text: str | None = None,
        custom_filters: Mapping[str, str] | None = None,
    ) -> bool:
        if tenant_id and str(tenant_id).strip():
            needle = str(tenant_id).strip().casefold()
            item_tenant = str(item.get("tenant_id") or "").strip().casefold()
            if needle not in item_tenant:
                return False
        if security_domain and str(security_domain).strip():
            if str(security_domain).strip().casefold() not in str(
                item.get("security_domain") or ""
            ).casefold():
                return False
        if severity and str(severity).strip():
            if str(severity).strip().casefold() != str(item.get("severity") or "").strip().casefold():
                return False
        if entity and str(entity).strip():
            ent_needle = str(entity).strip().casefold()
            candidates = " ".join(
                str(item.get(k) or "")
                for k in ("entity", "risk_object", "src", "dest", "user")
            ).casefold()
            if ent_needle not in candidates:
                return False
        if src and str(src).strip():
            if str(src).strip().casefold() not in str(item.get("src") or "").casefold():
                return False
        if dest and str(dest).strip():
            if str(dest).strip().casefold() not in str(item.get("dest") or "").casefold():
                return False
        if user and str(user).strip():
            if str(user).strip().casefold() not in str(item.get("user") or "").casefold():
                return False
        if file_hash and str(file_hash).strip():
            fh_needle = str(file_hash).strip().casefold()
            raw_val_fh = item.get("raw")
            raw_obj_fh: Mapping[str, Any] = raw_val_fh if isinstance(raw_val_fh, Mapping) else {}
            cf_val_fh = item.get("custom_fields")
            cf_obj_fh: Mapping[str, Any] = cf_val_fh if isinstance(cf_val_fh, Mapping) else {}
            fh_blob = " ".join(
                str(src_map.get(k) or "")
                for src_map in (item, raw_obj_fh, cf_obj_fh)
                for k in ("file_hash", "sha256", "sha1", "md5")
            ).casefold()
            if fh_needle not in fh_blob:
                return False
        if min_risk_score is not None:
            raw_score = item.get("risk_score")
            try:
                score_val = float(raw_score) if raw_score not in (None, "") else -1.0
            except (TypeError, ValueError):
                score_val = -1.0
            if score_val < float(min_risk_score):
                return False
        if rule_name and str(rule_name).strip():
            rn_needle = str(rule_name).strip().casefold()
            title_blob = f"{item.get('rule_title', '')} {item.get('rule_name', '')}".casefold()
            if rn_needle not in title_blob:
                return False
        if custom_filters:
            raw_val_cf = item.get("raw")
            raw_obj_cf: Mapping[str, Any] = raw_val_cf if isinstance(raw_val_cf, Mapping) else {}
            cf_val_cf = item.get("custom_fields")
            cf_obj_cf: Mapping[str, Any] = cf_val_cf if isinstance(cf_val_cf, Mapping) else {}
            for cf_key, cf_val in custom_filters.items():
                target_k = str(cf_key).strip().casefold()
                target_v = str(cf_val).strip().casefold()
                if not target_k or not target_v:
                    continue
                found_val = ""
                for container in (cf_obj_cf, item, raw_obj_cf):
                    for k, v in container.items():
                        if isinstance(k, str) and k.casefold() == target_k and v is not None:
                            found_val = _stringify_field(v).casefold()
                            break
                    if found_val:
                        break
                if target_v not in found_val:
                    return False
        if search_text and str(search_text).strip():
            q = str(search_text).strip().casefold()
            top_blob = " ".join(
                str(v) for k, v in item.items() if k != "raw" and v is not None
            ).casefold()
            if q not in top_blob:
                raw_obj = item.get("raw")
                raw_blob = json.dumps(raw_obj, default=str).casefold() if raw_obj else ""
                if q not in raw_blob:
                    return False
        return True


    def _query_notables_spl_extended(
        self,
        *,
        earliest: str = "-24h",
        latest: str = "now",
        urgency: str | None = None,
        status: str | None = None,
        owner: str | None = None,
        disposition: str | None = None,
        rule_name: str | None = None,
        search_text: str | None = None,
        tenant_id: str | None = None,
        orig_sid: str | None = None,
        raw_query: str | None = None,
        custom_filters: Mapping[str, str] | None = None,
        limit: int = 100,
        timeout: int = 120,
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, int(limit))
        clauses: list[str] = ["`notable`"]

        if urgency and urgency.strip():
            clean_urgency = urgency.strip().lower()
            if clean_urgency not in NOTABLE_URGENCIES:
                raise ValueError(f"Unsupported urgency '{urgency}'.")
            clauses.append(f'| search urgency="{_escape_spl_string(clean_urgency)}"')
        if status is not None and str(status).strip():
            status_code = normalize_notable_status(status)
            status_lbl = NOTABLE_STATUS_LABELS[status_code]
            clauses.append(
                f'| search (status={status_code} OR status_label="{_escape_spl_string(status_lbl)}")'
            )
        if owner and owner.strip():
            clauses.append(f'| search owner="{_escape_spl_string(owner)}"')
        if disposition and disposition.strip():
            legacy_disp = normalize_mc_disposition(disposition, for_mc_v2=False) or disposition.strip()
            disp_lbl = (
                _DISPOSITION_LABELS.get(disposition.strip().lower())
                or disposition_label(legacy_disp, fallback=disposition.strip())
            )
            clauses.append(
                f'| search (disposition="{_escape_spl_string(legacy_disp)}" '
                f'OR disposition_label="*{_escape_spl_string(disp_lbl)}*")'
            )
        if rule_name and rule_name.strip():
            clauses.append(
                f'| search (rule_name="*{_escape_spl_string(rule_name)}*" '
                f'OR rule_title="*{_escape_spl_string(rule_name)}*")'
            )
        if orig_sid and orig_sid.strip():
            clauses.append(f'| search orig_sid="{_escape_spl_string(orig_sid)}"')
        if raw_query and raw_query.strip():
            clauses.append(f'| search _raw="*{_escape_spl_string(raw_query)}*"')
        if tenant_id and tenant_id.strip():
            cfg = get_splunk_es_tenant_settings()
            esc_tenant = _escape_spl_string(tenant_id)
            tenant_or = " OR ".join(f'{k}="{esc_tenant}"' for k in cfg.all_tenant_keys)
            clauses.append(f"| search ({tenant_or})")
        if custom_filters:
            for cf_k, cf_v in custom_filters.items():
                clean_k = "".join(ch for ch in str(cf_k) if ch.isalnum() or ch in ("_", "."))
                if clean_k and str(cf_v).strip():
                    clauses.append(f'| search {clean_k}="*{_escape_spl_string(str(cf_v))}*"')
        if search_text and search_text.strip():
            clauses.append(f'| search "*{_escape_spl_string(search_text)}*"')

        clauses.append(f"| head {safe_limit}")
        spl = " ".join(clauses)
        res = self.client.run_search(
            spl,
            earliest=earliest,
            latest=latest,
            app=self.app,
            count=safe_limit,
            timeout=timeout,
        )
        if res.get("status") != "success":
            raise SplunkESError(
                str(res.get("error_message") or "Failed to query Splunk ES notable events."),
                messages=list(res.get("messages") or []),
            )
        rows = res.get("results") or []
        tenant_cfg = get_splunk_es_tenant_settings()
        return [
            normalize_finding(
                row,
                tenant_cfg=tenant_cfg,
                pinned_fields=tenant_cfg.custom_fields,
                source_backend="spl_fallback",
            )
            for row in rows
            if isinstance(row, dict)
        ]


    def query_findings_hybrid(
        self,
        *,
        earliest: str = "-24h",
        latest: str = "now",
        urgency: str | None = None,
        status: str | None = None,
        owner: str | None = None,
        disposition: str | None = None,
        rule_name: str | None = None,
        search_text: str | None = None,
        tenant_id: str | None = None,
        security_domain: str | None = None,
        severity: str | None = None,
        entity: str | None = None,
        src: str | None = None,
        dest: str | None = None,
        user: str | None = None,
        file_hash: str | None = None,
        min_risk_score: float | None = None,
        orig_sid: str | None = None,
        raw_query: str | None = None,
        custom_filters: Mapping[str, str] | None = None,
        item_type: str = "all",
        limit: int = 100,
        offset: int = 0,
        sort: str | None = None,
        use_spl: bool = False,
        include_investigations: bool = False,
    ) -> dict[str, Any]:
        """Hybrid ES 8.6 MC v2 primary + 7.x SPL `` `notable` `` fallback query coordinator.

        Mission Control v2 ``/findings`` silently ignores unknown query parameters such as
        ``tenant_id``, ``_raw``, ``orig_sid``, or custom fields. This coordinator NEVER passes
        those parameters to MC v2: SPL-only filters (``_raw``, ``orig_sid``) route directly to
        SPL `` `notable` ``, while client-side filters paginate MC v2 pages and filter locally,
        falling back to SPL on HTTP 404.
        """
        safe_limit = max(1, int(limit))
        safe_offset = max(0, int(offset))
        clean_type = str(item_type or "all").strip().lower()

        has_spl_only = bool(
            use_spl
            or (raw_query and raw_query.strip())
            or (orig_sid and orig_sid.strip())
            or (self._get_cap("mc_v2_findings") is False)
        )
        has_client_filters = any(
            [
                bool(tenant_id and tenant_id.strip()),
                bool(security_domain and security_domain.strip()),
                bool(severity and severity.strip()),
                bool(entity and entity.strip()),
                bool(src and src.strip()),
                bool(dest and dest.strip()),
                bool(user and user.strip()),
                bool(file_hash and file_hash.strip()),
                min_risk_score is not None,
                bool(search_text and search_text.strip()),
                bool(custom_filters),
            ]
        )

        if has_spl_only:
            spl_items = self._query_notables_spl_extended(
                earliest=earliest,
                latest=latest,
                urgency=urgency,
                status=status,
                owner=owner,
                disposition=disposition,
                rule_name=rule_name,
                search_text=search_text,
                tenant_id=tenant_id,
                orig_sid=orig_sid,
                raw_query=raw_query,
                custom_filters=custom_filters,
                limit=safe_limit,
            )
            filtered_spl = [
                it
                for it in spl_items
                if self._matches_client_filters(
                    it,
                    tenant_id=tenant_id,
                    security_domain=security_domain,
                    severity=severity,
                    entity=entity,
                    src=src,
                    dest=dest,
                    user=user,
                    file_hash=file_hash,
                    min_risk_score=min_risk_score,
                    rule_name=rule_name,
                    search_text=search_text,
                    custom_filters=custom_filters,
                )
            ]
            return {
                "items": filtered_spl,
                "offset": 0,
                "limit": safe_limit,
                "total": len(filtered_spl),
                "source_backend": "spl_fallback",
            }

        try:
            collected: list[dict[str, Any]] = []
            total = 0

            if clean_type == "investigations":
                mc_disp = normalize_mc_disposition(disposition, for_mc_v2=True)
                if not has_client_filters:
                    invs = self.list_investigations(
                        limit=safe_limit,
                        offset=safe_offset,
                        sort=sort,
                        disposition=mc_disp,
                        status=status,
                        owner=owner,
                        urgency=urgency,
                    )
                    collected.extend(invs)
                    total = len(invs)
                else:
                    page_size = min(max(safe_limit * 2, 100), 200)
                    cur_offset = 0
                    max_pages = 5
                    for _ in range(max_pages):
                        invs = self.list_investigations(
                            limit=page_size,
                            offset=cur_offset,
                            sort=sort,
                            disposition=mc_disp,
                            status=status,
                            owner=owner,
                            urgency=urgency,
                        )
                        collected.extend(invs)
                        cur_offset += len(invs)
                        if not invs or len(invs) < page_size:
                            break
                    total = len(collected)
            else:
                search_groups: bool | None = None
                if clean_type == "finding_groups":
                    search_groups = True
                elif clean_type == "findings":
                    search_groups = False

                mc_disp = normalize_mc_disposition(disposition, for_mc_v2=True)
                inv_fut: concurrent.futures.Future[list[dict[str, Any]]] | None = None

                def _fetch_invs() -> list[dict[str, Any]]:
                    try:
                        return self.list_investigations(
                            limit=50,
                            offset=0,
                            urgency=urgency,
                            status=status,
                            owner=owner,
                        )
                    except SplunkESError:
                        return []

                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    if clean_type == "all" and include_investigations:
                        inv_fut = pool.submit(_fetch_invs)

                    if not has_client_filters:
                        page = self.list_findings(
                            urgency=urgency,
                            status=status,
                            owner=owner,
                            disposition=mc_disp,
                            earliest=earliest,
                            latest=latest,
                            rule_title=rule_name,
                            limit=safe_limit,
                            offset=safe_offset,
                            sort=sort,
                            search_finding_groups=search_groups,
                        )
                        collected.extend(page["items"])
                        total = int(page.get("total", len(collected)))
                    else:
                        # Paginate MC v2 pages and filter client-side (MC v2 ignores unknown params)
                        page_size = min(max(safe_limit * 2, 100), 200)
                        cur_offset = 0
                        max_pages = 5
                        for _ in range(max_pages):
                            page = self.list_findings(
                                urgency=urgency,
                                status=status,
                                owner=owner,
                                disposition=mc_disp,
                                earliest=earliest,
                                latest=latest,
                                rule_title=rule_name,
                                limit=page_size,
                                offset=cur_offset,
                                sort=sort,
                                search_finding_groups=search_groups,
                            )
                            page_items = page["items"]
                            collected.extend(page_items)
                            total = int(page.get("total", len(collected)))
                            cur_offset += len(page_items)
                            if not page_items or cur_offset >= total or len(page_items) < page_size:
                                break

                    if inv_fut is not None:
                        invs = inv_fut.result()
                        existing_ids = {str(it.get("event_id") or "") for it in collected}
                        for inv in invs:
                            if str(inv.get("event_id") or "") not in existing_ids:
                                collected.append(inv)

            if has_client_filters:
                filtered = [
                    it
                    for it in collected
                    if self._matches_client_filters(
                        it,
                        tenant_id=tenant_id,
                        security_domain=security_domain,
                        severity=severity,
                        entity=entity,
                        src=src,
                        dest=dest,
                        user=user,
                        file_hash=file_hash,
                        min_risk_score=min_risk_score,
                        rule_name=rule_name,
                        search_text=search_text,
                        custom_filters=custom_filters,
                    )
                ]
                paged = filtered[safe_offset : safe_offset + safe_limit]
                return {
                    "items": paged,
                    "offset": safe_offset,
                    "limit": safe_limit,
                    "total": len(filtered),
                    "source_backend": "mc_v2",
                }

            self._set_cap("mc_v2_findings", True)
            return {
                "items": collected[:safe_limit],
                "offset": safe_offset,
                "limit": safe_limit,
                "total": total,
                "source_backend": "mc_v2",
            }
        except SplunkESError as exc:
            if exc.status_code != 404:
                raise
            self._set_cap("mc_v2_findings", False)
            logger.info("Mission Control v2 endpoint returned 404; falling back to SPL `notable`.")
            spl_items = self._query_notables_spl_extended(
                earliest=earliest,
                latest=latest,
                urgency=urgency,
                status=status,
                owner=owner,
                disposition=disposition,
                rule_name=rule_name,
                search_text=search_text,
                tenant_id=tenant_id,
                custom_filters=custom_filters,
                limit=safe_limit,
            )
            filtered_spl = [
                it
                for it in spl_items
                if self._matches_client_filters(
                    it,
                    tenant_id=tenant_id,
                    security_domain=security_domain,
                    severity=severity,
                    entity=entity,
                    src=src,
                    dest=dest,
                    user=user,
                    file_hash=file_hash,
                    min_risk_score=min_risk_score,
                    rule_name=rule_name,
                    search_text=search_text,
                    custom_filters=custom_filters,
                )
            ]
            return {
                "items": filtered_spl,
                "offset": 0,
                "limit": safe_limit,
                "total": len(filtered_spl),
                "source_backend": "spl_fallback",
            }
