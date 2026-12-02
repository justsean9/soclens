"""Splunk ES capability cache mixin and bulk/concurrent note-fetching helpers."""

from __future__ import annotations

import json
import threading
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import TYPE_CHECKING, Any

from soclens.connectors.splunk_es.assets_ti_ar_mixin import SplunkESAssetsTIARMixin
from soclens.connectors.splunk_es.models_normalizers import (
    SPLUNK_TI_APP,
    SplunkESError,
    _escape_spl_string,
    extract_es_finding_time,
    logger,
)


class SplunkESBulkNotesMixin(SplunkESAssetsTIARMixin):
    """Bulk KVStore, batched SPL incident_review, and concurrent per-item note hydration."""

    if TYPE_CHECKING:
        def _query_kvstore_collection(
            self,
            *,
            app: str,
            collection: str,
            query: Mapping[str, Any],
            page_size: int = 200,
        ) -> tuple[int, list[dict[str, Any]]]: ...
        def list_notes_hybrid(
            self,
            record_id: str,
            *,
            finding_time: str | None = None,
            limit: int = 50,
        ) -> dict[str, Any]: ...

    @staticmethod
    def _extract_bulk_note_targets(
        records: Sequence[str | Mapping[str, Any]],
    ) -> tuple[list[tuple[str, list[str]]], list[str]]:
        simple_targets: list[tuple[str, list[str]]] = []
        complex_ids: list[str] = []
        seen: set[str] = set()
        for rec in records:
            if isinstance(rec, str):
                eid = rec.strip()
                if not eid or eid in seen:
                    continue
                seen.add(eid)
                base_ids = [eid]
                if "@@" in eid:
                    prefix = eid.split("@@", 1)[0].strip()
                    if prefix and prefix not in base_ids:
                        base_ids.append(prefix)
                simple_targets.append((eid, base_ids))
                continue
            if not isinstance(rec, Mapping):
                continue
            eid = str(
                rec.get("event_id")
                or rec.get("finding_id")
                or rec.get("investigation_guid")
                or rec.get("id")
                or ""
            ).strip()
            if not eid or eid in seen:
                continue
            seen.add(eid)
            rec_type = str(rec.get("record_type") or "").strip().lower()
            item_type = str(rec.get("item_type") or "").strip().lower()
            is_complex = (
                bool(rec.get("is_investigation"))
                or rec_type == "investigation"
                or item_type in ("investigation", "finding_group")
            )
            if is_complex:
                complex_ids.append(eid)
                continue
            raw_val = rec.get("raw")
            raw_sub: Mapping[str, Any] = raw_val if isinstance(raw_val, Mapping) else {}
            base_ids = [eid]
            if "@@" in eid:
                prefix = eid.split("@@", 1)[0].strip()
                if prefix and prefix not in base_ids:
                    base_ids.append(prefix)
            for alt_k in ("incident_id", "investigation_guid", "investigation_id"):
                for container in (rec, raw_sub):
                    alt_v = str(container.get(alt_k) or "").strip()
                    if alt_v and alt_v not in base_ids:
                        base_ids.append(alt_v)
            simple_targets.append((eid, base_ids))
        return simple_targets, complex_ids

    @staticmethod
    def _chunk_kv_note_targets(
        targets: Sequence[tuple[str, list[str]]],
        *,
        max_items: int = 35,
        max_query_chars: int = 3200,
    ) -> list[list[tuple[str, list[str]]]]:
        chunks: list[list[tuple[str, list[str]]]] = []
        cur: list[tuple[str, list[str]]] = []
        est_chars = 64
        safe_max = max(1, int(max_items))
        for item in targets:
            eid, base_ids = item
            add_chars = len(eid) + sum(len(b) + 4 for b in base_ids) + 6
            if cur and (len(cur) >= safe_max or (est_chars + add_chars) > max_query_chars):
                chunks.append(cur)
                cur = []
                est_chars = 64
            cur.append(item)
            est_chars += add_chars
        if cur:
            chunks.append(cur)
        return chunks

    def _list_notes_bulk_detailed(
        self,
        records: Sequence[str | Mapping[str, Any]],
        *,
        batch_size: int = 60,
        include_legacy_comments: bool = True,
        fallback_to_per_item: bool = True,
    ) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
        """List notes for many findings/investigations in bulk and return ``(results, meta)``."""
        simple_targets, complex_ids = self._extract_bulk_note_targets(records)
        meta: dict[str, Any] = {
            "rate_limited": False,
            "auth_error": False,
            "kv_used": False,
            "fallback_count": 0,
        }
        if not simple_targets and not complex_ids:
            return {}, meta

        item_time_by_eid: dict[str, str | None] = {}
        for rec in records:
            if isinstance(rec, Mapping):
                eid_k = str(
                    rec.get("event_id")
                    or rec.get("finding_id")
                    or rec.get("investigation_guid")
                    or rec.get("id")
                    or ""
                ).strip()
                if eid_k and eid_k not in item_time_by_eid:
                    item_time_by_eid[eid_k] = extract_es_finding_time(rec)

        results: dict[str, dict[str, Any]] = {}
        seen_note_keys: dict[str, set[str]] = {}
        mc_kv_ok = False
        mc_kv_absent = False
        resolved_simple_eids: list[str] = []

        if simple_targets:
            kv_mc_cap = self._get_cap("kv_mc_notes")
            if kv_mc_cap is False:
                mc_kv_absent = True
            else:
                chunks = self._chunk_kv_note_targets(
                    simple_targets, max_items=batch_size, max_query_chars=3600
                )
                kv_abort = threading.Event()

                def _run_mc_chunk(
                    chunk: list[tuple[str, list[str]]],
                ) -> tuple[list[tuple[str, list[str]]], int, list[dict[str, Any]]]:
                    if kv_abort.is_set() or (self.stop_event is not None and self.stop_event.is_set()):
                        return chunk, 499, []
                    chunk_eids = [eid for eid, _ in chunk]
                    chunk_base_ids: list[str] = []
                    seen_base: set[str] = set()
                    for _eid, base_ids in chunk:
                        for b in base_ids:
                            if b not in seen_base:
                                seen_base.add(b)
                                chunk_base_ids.append(b)
                    mc_query = {
                        "$or": [
                            {"notable_id": {"$in": chunk_eids}},
                            {"incident_id": {"$in": chunk_base_ids}},
                        ]
                    }
                    sc, rows = self._query_kvstore_collection(
                        app="missioncontrol",
                        collection="mc_notes",
                        query=mc_query,
                    )
                    if sc in (401, 403, 404, 429):
                        kv_abort.set()
                    return chunk, sc, rows

                chunk_outcomes: list[tuple[list[tuple[str, list[str]]], int, list[dict[str, Any]]]] = []
                if len(chunks) == 1:
                    chunk_outcomes.append(_run_mc_chunk(chunks[0]))
                else:
                    with ThreadPoolExecutor(
                        max_workers=min(3, len(chunks)),
                        thread_name_prefix="soclens-es-kv-mc",
                    ) as kv_pool:
                        mc_futs = [kv_pool.submit(_run_mc_chunk, ch) for ch in chunks]
                        for mc_fut in as_completed(mc_futs):
                            chunk_outcomes.append(mc_fut.result())

                for chunk, status_code, kv_rows in chunk_outcomes:
                    if status_code == 499:
                        continue
                    if status_code == 401:
                        meta["auth_error"] = True
                        break
                    if status_code == 429:
                        meta["rate_limited"] = True
                        break
                    if status_code in (403, 404):
                        self._set_cap("kv_mc_notes", False)
                        mc_kv_absent = True
                        break
                    if status_code != 200:
                        mc_kv_ok = False
                        break

                    self._set_cap("kv_mc_notes", True)
                    mc_kv_ok = True
                    meta["kv_used"] = True
                    chunk_eids = [eid for eid, _ in chunk]
                    eid_set = set(chunk_eids)
                    eids_by_incident: dict[str, list[str]] = {}
                    for eid, base_ids in chunk:
                        for b in base_ids:
                            eids_by_incident.setdefault(b, []).append(eid)
                    for eid in chunk_eids:
                        if eid not in results:
                            results[eid] = {"items": [], "total": 0, "backend": "kv_mc_notes"}
                            seen_note_keys[eid] = set()
                            resolved_simple_eids.append(eid)

                    for nrow in kv_rows:
                        src_type = str(nrow.get("source_type") or "").strip()
                        if src_type and src_type not in ("Incident", "Task"):
                            continue
                        nb_id = str(nrow.get("notable_id") or "").strip()
                        inc_id = str(nrow.get("incident_id") or "").strip()
                        matched_eids: list[str] = []
                        if nb_id and nb_id in eid_set:
                            matched_eids.append(nb_id)
                        if inc_id and inc_id in eids_by_incident:
                            for cand in eids_by_incident[inc_id]:
                                if cand not in matched_eids:
                                    matched_eids.append(cand)
                        if not matched_eids:
                            continue
                        note_id = str(nrow.get("id") or nrow.get("_key") or "").strip()
                        note_copy = dict(nrow)
                        if note_id and not note_copy.get("id"):
                            note_copy["id"] = note_id
                        for target_eid in matched_eids:
                            dedup_k = note_id or json.dumps(
                                [
                                    note_copy.get("title"),
                                    note_copy.get("content"),
                                    note_copy.get("create_time"),
                                ],
                                sort_keys=True,
                                default=str,
                            )
                            if dedup_k in seen_note_keys[target_eid]:
                                continue
                            seen_note_keys[target_eid].add(dedup_k)
                            results[target_eid]["items"].append(dict(note_copy))

            ir_target_eids = (
                resolved_simple_eids
                if mc_kv_ok
                else ([eid for eid, _ in simple_targets] if mc_kv_absent else [])
            )
            kv_ir_cap = self._get_cap("kv_ir")
            if (
                include_legacy_comments
                and ir_target_eids
                and kv_ir_cap is not False
                and not meta["rate_limited"]
                and not meta["auth_error"]
            ):
                ir_chunks = self._chunk_kv_note_targets(
                    [(eid, []) for eid in ir_target_eids],
                    max_items=batch_size,
                    max_query_chars=3600,
                )
                ir_abort = threading.Event()

                def _run_ir_chunk(
                    ir_chunk: list[tuple[str, list[str]]],
                ) -> tuple[list[str], int, list[dict[str, Any]]]:
                    ir_eids = [eid for eid, _ in ir_chunk]
                    if ir_abort.is_set() or (self.stop_event is not None and self.stop_event.is_set()):
                        return ir_eids, 499, []
                    sc, rows = self._query_kvstore_collection(
                        app=SPLUNK_TI_APP,
                        collection="incident_review",
                        query={"rule_id": {"$in": ir_eids}},
                    )
                    if sc in (401, 403, 404, 429):
                        ir_abort.set()
                    return ir_eids, sc, rows

                ir_outcomes: list[tuple[list[str], int, list[dict[str, Any]]]] = []
                if len(ir_chunks) == 1:
                    ir_outcomes.append(_run_ir_chunk(ir_chunks[0]))
                else:
                    with ThreadPoolExecutor(
                        max_workers=min(3, len(ir_chunks)),
                        thread_name_prefix="soclens-es-kv-ir",
                    ) as ir_pool:
                        ir_futs = [ir_pool.submit(_run_ir_chunk, ch) for ch in ir_chunks]
                        for ir_fut in as_completed(ir_futs):
                            ir_outcomes.append(ir_fut.result())

                for ir_eids, ir_status, ir_rows in ir_outcomes:
                    if ir_status == 499:
                        continue
                    if ir_status == 429:
                        meta["rate_limited"] = True
                        break
                    if ir_status in (403, 404):
                        self._set_cap("kv_ir", False)
                        break
                    if ir_status != 200:
                        break
                    self._set_cap("kv_ir", True)
                    meta["kv_used"] = True
                    ir_eid_set = set(ir_eids)
                    if mc_kv_absent:
                        for eid in ir_eids:
                            if eid not in results:
                                results[eid] = {"items": [], "total": 0, "backend": "kv_incident_review"}
                                seen_note_keys[eid] = set()
                    for rrow in ir_rows:
                        comment_txt = str(rrow.get("comment") or "").strip()
                        if not comment_txt:
                            continue
                        rule_id = str(rrow.get("rule_id") or "").strip()
                        if rule_id not in ir_eid_set or rule_id not in results:
                            continue
                        cid = str(rrow.get("_key") or rrow.get("id") or "").strip()
                        user_val = str(rrow.get("user") or rrow.get("reviewer") or "").strip()
                        ts_val = rrow.get("time")
                        dedup_k = f"ir:{cid}" if cid else f"ir:{comment_txt}:{ts_val}"
                        if dedup_k in seen_note_keys[rule_id]:
                            continue
                        seen_note_keys[rule_id].add(dedup_k)
                        results[rule_id]["items"].append(
                            {
                                "id": cid,
                                "title": "ES Comment",
                                "content": comment_txt,
                                "author": {"username": user_val} if user_val else "",
                                "create_time": ts_val,
                                "update_time": ts_val,
                                "read_only": True,
                                "kind": "comment",
                            }
                        )

        if fallback_to_per_item and not meta["rate_limited"] and not meta["auth_error"]:
            unresolved = [eid for eid, _ in simple_targets if eid not in results] + complex_ids
            if unresolved:
                if self._get_cap("mc_v2_notes") is False and len(unresolved) > 1:
                    for start in range(0, len(unresolved), 50):
                        if self.stop_event is not None and self.stop_event.is_set():
                            break
                        batch_ids = unresolved[start : start + 50]
                        meta["fallback_count"] += len(batch_ids)
                        for eid in batch_ids:
                            results.setdefault(eid, {"items": [], "total": 0, "backend": "spl_fallback"})
                        in_clause = ", ".join(f'"{_escape_spl_string(eid)}"' for eid in batch_ids)
                        spl = (
                            f"`incident_review` | search (rule_id IN ({in_clause}) OR event_id IN ({in_clause})) "
                            f'| where isnotnull(comment) AND comment!="" '
                            f"| head {max(200, len(batch_ids) * 10)}"
                        )
                        try:
                            res = self.client.run_search(
                                spl,
                                earliest="-30d",
                                latest="now",
                                app=self.app,
                                count=max(200, len(batch_ids) * 10),
                            )
                            if res.get("status") == "success":
                                for row in res.get("results") or []:
                                    if not isinstance(row, Mapping):
                                        continue
                                    comment_txt = str(row.get("comment") or "").strip()
                                    if not comment_txt:
                                        continue
                                    rid = str(row.get("rule_id") or row.get("event_id") or "").strip()
                                    if rid in results:
                                        results[rid]["items"].append(
                                            {
                                                "id": str(row.get("_cd") or row.get("_time") or ""),
                                                "content": comment_txt,
                                                "author": str(
                                                    row.get("reviewer")
                                                    or row.get("user")
                                                    or row.get("owner")
                                                    or ""
                                                ).strip(),
                                                "create_time": str(
                                                    row.get("_time") or row.get("time") or ""
                                                ).strip(),
                                            }
                                        )
                        except Exception as spl_exc:
                            logger.debug("Batched legacy ES incident_review fallback failed: %s", spl_exc)
                else:
                    fb_abort = threading.Event()

                    def _fb_one(eid_val: str) -> tuple[str, dict[str, Any]]:
                        if fb_abort.is_set() or (self.stop_event is not None and self.stop_event.is_set()):
                            return eid_val, {"items": [], "total": 0}
                        ft_val = item_time_by_eid.get(eid_val)
                        return eid_val, self.list_notes_hybrid(eid_val, finding_time=ft_val)

                    if len(unresolved) == 1:
                        eid = unresolved[0]
                        meta["fallback_count"] += 1
                        try:
                            _e, res_item = _fb_one(eid)
                            results[eid] = res_item
                        except SplunkESError as exc:
                            if exc.status_code in (401, 403):
                                meta["auth_error"] = True
                            elif exc.status_code == 429:
                                meta["rate_limited"] = True
                            else:
                                logger.debug("Bulk ES note fallback skipped %s: %s", eid, exc)
                    else:
                        with ThreadPoolExecutor(
                            max_workers=min(4, len(unresolved)),
                            thread_name_prefix="soclens-es-note-fb",
                        ) as fb_pool:
                            fb_futs = {fb_pool.submit(_fb_one, eid): eid for eid in unresolved}
                            for fb_fut in as_completed(fb_futs):
                                eid = fb_futs[fb_fut]
                                meta["fallback_count"] += 1
                                try:
                                    _e, res_item = fb_fut.result()
                                    results[eid] = res_item
                                except SplunkESError as exc:
                                    if exc.status_code in (401, 403):
                                        fb_abort.set()
                                        meta["auth_error"] = True
                                        for pend in fb_futs:
                                            pend.cancel()
                                        break
                                    if exc.status_code == 429:
                                        fb_abort.set()
                                        meta["rate_limited"] = True
                                        logger.warning(
                                            "Bulk ES note sync paused after HTTP 429 on %s (%d/%d resolved).",
                                            eid,
                                            len(results),
                                            len(simple_targets) + len(complex_ids),
                                        )
                                        for pend in fb_futs:
                                            pend.cancel()
                                        break
                                    logger.debug("Bulk ES note fallback skipped %s: %s", eid, exc)

        for entry in results.values():
            items_list = entry.get("items") or []
            entry["total"] = len(items_list)
        return results, meta

    def list_notes_bulk(
        self,
        records: Sequence[str | Mapping[str, Any]],
        *,
        batch_size: int = 60,
        include_legacy_comments: bool = True,
        fallback_to_per_item: bool = True,
    ) -> dict[str, dict[str, Any]]:
        """List notes for many findings/investigations in bulk using KVStore with safe fallback."""
        results, _meta = self._list_notes_bulk_detailed(
            records,
            batch_size=batch_size,
            include_legacy_comments=include_legacy_comments,
            fallback_to_per_item=fallback_to_per_item,
        )
        return results
