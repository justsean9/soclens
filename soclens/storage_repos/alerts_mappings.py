"""StorageManager domain repository mixin: AlertsMappingsMixin."""

from __future__ import annotations

import hashlib
import json
import logging
import time
from collections.abc import Mapping, Sequence
from typing import Any, TypeVar, cast

from sqlalchemy import (
    and_,
    bindparam,
    case,
    delete,
    func,
    insert,
    or_,
    select,
    text,
    update,
)
from sqlalchemy.engine import CursorResult, RowMapping
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from soclens.agent.audit import redact_sensitive_data
from soclens.platform.identity import normalize_analyst_id
from soclens.storage_repos.engine_base import (
    _dedupe_iocs,
    _dialect_insert,
    _escape_like_pattern,
    _extract_iocs_from_value,
    _flatten_search_strings,
    _json_dumps_safe,
    _parse_timestamp_epoch,
    _upsert_chunk_size,
)
from soclens.storage_repos.tables import (
    _FTS_TOKEN_RE,
    _MYSQL_BOOL_TOKEN_RE,
    alert_snapshots_table,
    alerts_history_table,
    ioc_sightings_table,
    rf_user_mappings_table,
    s1_site_mappings_table,
    user_profiles_table,
)
from soclens.storage_repos.users_auth import UsersAuthMixin

_PyList = list
_T = TypeVar("_T")
logger = logging.getLogger("soclens.storage_repos")

class AlertsMappingsMixin(UsersAuthMixin):
    # ------------------------------------------------------------------
    # Alert Snapshots, Historical Alerts & IOC/CVE Sightings
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_alert_id(item: Mapping[str, Any], index: int) -> str:
        for key in ("id", "finding_id", "event_id", "playbook_alert_id", "alert_id", "threat_id"):
            val = item.get(key)
            if val is not None and str(val).strip():
                return str(val).strip()[:256]
        digest = hashlib.sha256(_json_dumps_safe(item).encode("utf-8", errors="ignore")).hexdigest()[:24]
        return f"item-{index}-{digest}"

    @staticmethod
    def _extract_alert_title(item: Mapping[str, Any]) -> str:
        for key in ("title", "rule_name", "rule_title", "threatName", "name", "summary"):
            val = item.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return ""

    @staticmethod
    def _extract_alert_severity(item: Mapping[str, Any]) -> str:
        for key in ("severity", "priority", "urgency", "confidenceLevel", "risk_score"):
            val = item.get(key)
            if val is not None and str(val).strip():
                return str(val).strip()[:64]
        return ""

    @staticmethod
    def _extract_alert_status(item: Mapping[str, Any]) -> str:
        for key in ("status", "incidentStatus", "state"):
            val = item.get(key)
            if val is not None and str(val).strip():
                return str(val).strip()[:64]
        return ""

    @staticmethod
    def _extract_alert_occurred_at(item: Mapping[str, Any], *, fetched_at: float) -> float:
        for key in ("triggered", "created", "createdAt", "time", "_time", "timestamp", "updated"):
            if key in item and item.get(key) is not None:
                parsed = _parse_timestamp_epoch(item.get(key), fallback=-1.0)
                if parsed > 0:
                    return parsed
        return fetched_at

    @staticmethod
    def _row_to_alert_snapshot(row: Mapping[Any, Any]) -> dict[str, Any]:
        try:
            items = json.loads(row["items_json"] or "[]")
        except ValueError:
            items = []
        try:
            meta = json.loads(row["meta_json"] or "{}")
        except ValueError:
            meta = {}
        return {
            "source": row["source"],
            "timeframe": row["timeframe"],
            "fetched_at": float(row["fetched_at"]),
            "meta": meta if isinstance(meta, dict) else {},
            "items": items if isinstance(items, list) else [],
        }

    def list_alert_snapshot_versions(
        self,
        sources: Sequence[str] | None = None,
        *,
        profile_name: str | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Return lightweight ``{source: {timeframe, fetched_at, updated_at}}`` without payload JSON."""
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        stmt = select(
            alert_snapshots_table.c.source,
            alert_snapshots_table.c.timeframe,
            alert_snapshots_table.c.fetched_at,
            alert_snapshots_table.c.updated_at,
        ).where(alert_snapshots_table.c.profile_name == clean_prof)
        if sources is not None:
            clean_srcs = [str(s or "").strip() for s in sources if str(s or "").strip()]
            if not clean_srcs:
                return {}
            stmt = stmt.where(alert_snapshots_table.c.source.in_(clean_srcs))
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return {
            str(r["source"]): {
                "source": str(r["source"]),
                "timeframe": str(r.get("timeframe") or "last_24h"),
                "fetched_at": float(r.get("fetched_at") or 0.0),
                "updated_at": str(r.get("updated_at") or ""),
            }
            for r in rows
            if str(r.get("source") or "").strip()
        }

    def get_alerts_snapshots(
        self,
        sources: Sequence[str],
        *,
        profile_name: str | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Fetch full cached snapshot dicts for ``sources`` in a single session."""
        clean_srcs = [str(s or "").strip() for s in sources if str(s or "").strip()]
        if not clean_srcs:
            return {}
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        with self.session() as sess:
            rows = (
                sess.execute(
                    select(alert_snapshots_table).where(
                        and_(
                            alert_snapshots_table.c.profile_name == clean_prof,
                            alert_snapshots_table.c.source.in_(clean_srcs),
                        )
                    )
                )
                .mappings()
                .all()
            )
        return {
            str(r["source"]): self._row_to_alert_snapshot(r)
            for r in rows
            if str(r.get("source") or "").strip()
        }

    def get_alerts_snapshot(
        self,
        source: str,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Return latest snapshot dict for ``source`` or ``None`` if absent."""
        self._ensure_ready()
        clean_src = str(source or "").strip()
        if not clean_src:
            return None
        clean_prof = self._effective_profile(profile_name)
        with self.session() as sess:
            row = sess.execute(
                select(alert_snapshots_table).where(
                    and_(
                        alert_snapshots_table.c.profile_name == clean_prof,
                        alert_snapshots_table.c.source == clean_src,
                    )
                )
            ).mappings().first()
        if row is None:
            return None
        return self._row_to_alert_snapshot(row)

    def _bulk_upsert_alerts_history(
        self,
        sess: Session,
        clean_src: str,
        history_rows: Sequence[dict[str, Any]],
    ) -> None:
        if not history_rows:
            return
        if self._dialect in ("postgres", "sqlite"):
            chunk_sz = _upsert_chunk_size(9)
            for start in range(0, len(history_rows), chunk_sz):
                ins = _dialect_insert(self._dialect, alerts_history_table)
                if ins is None:
                    break
                chunk = list(history_rows[start : start + chunk_sz])
                stmt = ins.values(chunk)
                sess.execute(
                    stmt.on_conflict_do_update(
                        index_elements=["source", "alert_id"],
                        set_={
                            "title": stmt.excluded.title,
                            "severity": stmt.excluded.severity,
                            "status": stmt.excluded.status,
                            "occurred_at": stmt.excluded.occurred_at,
                            "fetched_at": stmt.excluded.fetched_at,
                            "payload_json": stmt.excluded.payload_json,
                            "search_text": stmt.excluded.search_text,
                        },
                    )
                )
            if self._dialect == "sqlite":
                row_by_aid: dict[str, dict[str, Any]] = {
                    str(r["alert_id"]): r for r in history_rows
                }
                aids = list(row_by_aid.keys())
                id_lookup = text(
                    "SELECT id, alert_id FROM alerts_history "
                    "WHERE source = :src AND alert_id IN :aids"
                ).bindparams(bindparam("aids", expanding=True))
                fts_rows: list[dict[str, Any]] = []
                rids: list[int] = []
                for start in range(0, len(aids), 400):
                    found = sess.execute(
                        id_lookup, {"src": clean_src, "aids": aids[start : start + 400]}
                    ).all()
                    for rid_raw, aid_raw in found:
                        rid = int(rid_raw)
                        aid_s = str(aid_raw)
                        src_row = row_by_aid.get(aid_s)
                        if src_row is None:
                            continue
                        rids.append(rid)
                        fts_rows.append(
                            {
                                "rid": rid,
                                "src": clean_src,
                                "aid": aid_s,
                                "title": src_row["title"],
                                "stext": src_row["search_text"],
                            }
                        )
                if rids:
                    del_stmt = text(
                        "DELETE FROM alerts_history_fts WHERE alert_row_id IN :rids"
                    ).bindparams(bindparam("rids", expanding=True))
                    for start in range(0, len(rids), 400):
                        sess.execute(del_stmt, {"rids": rids[start : start + 400]})
                    sess.execute(
                        text(
                            "INSERT INTO alerts_history_fts "
                            "(alert_row_id, source, alert_id, title, search_text) "
                            "VALUES (:rid, :src, :aid, :title, :stext)"
                        ),
                        fts_rows,
                    )
            return

        for row_vals in history_rows:
            existing_row = sess.execute(
                select(alerts_history_table.c.id).where(
                    and_(
                        alerts_history_table.c.source == clean_src,
                        alerts_history_table.c.alert_id == row_vals["alert_id"],
                    )
                )
            ).first()
            if existing_row is None:
                sess.execute(insert(alerts_history_table).values(**row_vals))
            else:
                sess.execute(
                    update(alerts_history_table)
                    .where(alerts_history_table.c.id == int(existing_row[0]))
                    .values(
                        title=row_vals["title"],
                        severity=row_vals["severity"],
                        status=row_vals["status"],
                        occurred_at=row_vals["occurred_at"],
                        fetched_at=row_vals["fetched_at"],
                        payload_json=row_vals["payload_json"],
                        search_text=row_vals["search_text"],
                    )
                )

    def _bulk_upsert_ioc_sightings(
        self,
        sess: Session,
        clean_src: str,
        deduped_iocs: Sequence[tuple[str, str, str, str]],
        ts: float,
        is_same_fetched_at: bool,
    ) -> None:
        if not deduped_iocs:
            return
        if self._dialect in ("postgres", "sqlite"):
            min_fn, max_fn = (
                (func.least, func.greatest)
                if self._dialect == "postgres"
                else (func.min, func.max)
            )
            payloads = [
                {
                    "indicator_norm": norm_ind,
                    "indicator_raw": raw_ind,
                    "indicator_type": clean_type,
                    "source": clean_src,
                    "event_key": ev_key,
                    "sighting_count": 1,
                    "first_seen_at": ts,
                    "last_seen_at": ts,
                    "context_json": "{}",
                }
                for norm_ind, raw_ind, clean_type, ev_key in deduped_iocs
            ]
            chunk_sz = _upsert_chunk_size(9)
            for start in range(0, len(payloads), chunk_sz):
                ins = _dialect_insert(self._dialect, ioc_sightings_table)
                if ins is None:
                    break
                chunk = payloads[start : start + chunk_sz]
                stmt = ins.values(chunk)
                sighting_expr = (
                    case(
                        (
                            and_(
                                ioc_sightings_table.c.last_seen_at.is_not(None),
                                func.abs(ioc_sightings_table.c.last_seen_at - ts) < 1e-6,
                            ),
                            ioc_sightings_table.c.sighting_count,
                        ),
                        else_=ioc_sightings_table.c.sighting_count + 1,
                    )
                    if is_same_fetched_at
                    else (ioc_sightings_table.c.sighting_count + 1)
                )
                sess.execute(
                    stmt.on_conflict_do_update(
                        index_elements=["indicator_norm", "source", "event_key"],
                        set_={
                            "indicator_raw": stmt.excluded.indicator_raw,
                            "indicator_type": stmt.excluded.indicator_type,
                            "sighting_count": sighting_expr,
                            "first_seen_at": min_fn(
                                func.coalesce(ioc_sightings_table.c.first_seen_at, ts),
                                stmt.excluded.first_seen_at,
                            ),
                            "last_seen_at": max_fn(
                                func.coalesce(ioc_sightings_table.c.last_seen_at, ts),
                                stmt.excluded.last_seen_at,
                            ),
                        },
                    )
                )
            return

        norm_inds = sorted({entry[0] for entry in deduped_iocs})
        existing_by_key: dict[tuple[str, str], RowMapping] = {}
        ioc_select_stmt = text(
            "SELECT id, indicator_norm, event_key, sighting_count, first_seen_at, last_seen_at "
            "FROM ioc_sightings WHERE source = :src AND indicator_norm IN :inds"
        ).bindparams(bindparam("inds", expanding=True))
        for chunk_start in range(0, len(norm_inds), 400):
            ind_chunk = norm_inds[chunk_start : chunk_start + 400]
            existing_rows = sess.execute(
                ioc_select_stmt,
                {"src": clean_src, "inds": ind_chunk},
            ).mappings().all()
            for r in existing_rows:
                existing_by_key[(str(r["indicator_norm"]), str(r["event_key"]))] = r

        to_insert: list[dict[str, Any]] = []
        for norm_ind, raw_ind, clean_type, ev_key in deduped_iocs:
            existing_ioc = existing_by_key.get((norm_ind, ev_key))
            if existing_ioc is None:
                to_insert.append(
                    {
                        "indicator_norm": norm_ind,
                        "indicator_raw": raw_ind,
                        "indicator_type": clean_type,
                        "source": clean_src,
                        "event_key": ev_key,
                        "sighting_count": 1,
                        "first_seen_at": ts,
                        "last_seen_at": ts,
                        "context_json": "{}",
                    }
                )
            else:
                raw_prev_last = existing_ioc.get("last_seen_at")
                prev_last = (
                    _parse_timestamp_epoch(raw_prev_last, fallback=ts)
                    if raw_prev_last is not None
                    else ts
                )
                if (
                    is_same_fetched_at
                    and raw_prev_last is not None
                    and abs(prev_last - ts) < 1e-6
                ):
                    continue
                new_count = int(existing_ioc["sighting_count"] or 0) + 1
                raw_first = existing_ioc.get("first_seen_at")
                first_seen = (
                    min(_parse_timestamp_epoch(raw_first, fallback=ts), ts)
                    if raw_first is not None
                    else ts
                )
                last_seen = max(prev_last, ts)
                update_vals: dict[str, Any] = {
                    "indicator_raw": raw_ind,
                    "indicator_type": clean_type,
                    "sighting_count": new_count,
                    "last_seen_at": last_seen,
                }
                if raw_first is not None:
                    update_vals["first_seen_at"] = first_seen
                sess.execute(
                    update(ioc_sightings_table)
                    .where(ioc_sightings_table.c.id == existing_ioc["id"])
                    .values(**update_vals)
                )
        if to_insert:
            sess.execute(insert(ioc_sightings_table), to_insert)

    def upsert_alerts_snapshot(
        self,
        source: str,
        items: Sequence[Mapping[str, Any]],
        *,
        timeframe: str = "last_24h",
        meta: Mapping[str, Any] | None = None,
        fetched_at: float | None = None,
        changed_ids: set[str] | Sequence[str] | None = None,
    ) -> int:
        """Persist redacted alert snapshot, rolling historical records, and IOC/CVE sightings."""
        self._ensure_ready()
        clean_src = str(source or "").strip()
        if not clean_src:
            return 0
        ts = float(fetched_at) if fetched_at is not None else time.time()
        now = time.time()

        redacted_items_raw = redact_sensitive_data([dict(it) for it in items if isinstance(it, Mapping)])
        redacted_items: list[dict[str, Any]] = (
            [dict(it) for it in redacted_items_raw if isinstance(it, Mapping)]
            if isinstance(redacted_items_raw, list)
            else []
        )
        redacted_meta_raw = redact_sensitive_data(dict(meta) if meta else {})
        redacted_meta: dict[str, Any] = (
            dict(redacted_meta_raw) if isinstance(redacted_meta_raw, Mapping) else {}
        )

        items_json = _json_dumps_safe(redacted_items)
        meta_json = _json_dumps_safe(redacted_meta)

        changed_id_set: set[str] | None = (
            {str(x).strip() for x in changed_ids if str(x).strip()}
            if changed_ids is not None
            else None
        )
        history_by_id: dict[str, dict[str, Any]] = {}
        deduped_iocs: list[tuple[str, str, str, str]] = []
        seen_ioc_keys: set[tuple[str, str]] = set()
        if changed_id_set is None or changed_id_set:
            for idx, item in enumerate(redacted_items):
                alert_id = self._extract_alert_id(item, idx)
                if changed_id_set is not None and alert_id not in changed_id_set:
                    continue
                history_by_id[alert_id] = {
                    "source": clean_src,
                    "alert_id": alert_id,
                    "title": self._extract_alert_title(item),
                    "severity": self._extract_alert_severity(item),
                    "status": self._extract_alert_status(item),
                    "occurred_at": self._extract_alert_occurred_at(item, fetched_at=ts),
                    "fetched_at": ts,
                    "payload_json": _json_dumps_safe(item),
                    "search_text": " ".join(_flatten_search_strings(item)),
                }
                ev_key = f"{clean_src}::{alert_id}"
                for ind_raw, ind_type in _dedupe_iocs(_extract_iocs_from_value(item)):
                    raw_ind = str(ind_raw or "").strip()
                    norm_ind = raw_ind.lower()
                    if not norm_ind:
                        continue
                    dedup_key = (norm_ind, ev_key)
                    if dedup_key in seen_ioc_keys:
                        continue
                    seen_ioc_keys.add(dedup_key)
                    clean_type = str(ind_type or "").strip().lower() or "ioc"
                    deduped_iocs.append((norm_ind, raw_ind, clean_type, ev_key))
        history_rows = list(history_by_id.values())

        clean_prof = self._effective_profile()

        def _tx(sess: Session) -> None:
            existing_snap = sess.execute(
                text(
                    "SELECT source, fetched_at FROM alert_snapshots "
                    "WHERE profile_name = :prof AND source = :src"
                ),
                {"prof": clean_prof, "src": clean_src},
            ).first()
            snap_prev_ts = (
                _parse_timestamp_epoch(existing_snap[1], fallback=-1.0)
                if existing_snap is not None and existing_snap[1] is not None
                else -1.0
            )
            is_same_fetched_at = snap_prev_ts > 0 and abs(snap_prev_ts - ts) < 1e-6
            snap_values = {
                "profile_name": clean_prof,
                "source": clean_src,
                "timeframe": str(timeframe or "last_24h"),
                "fetched_at": ts,
                "meta_json": meta_json,
                "items_json": items_json,
                "updated_at": now,
            }
            snap_ins = _dialect_insert(self._dialect, alert_snapshots_table)
            if snap_ins is not None:
                stmt_snap = snap_ins.values(**snap_values)
                sess.execute(
                    stmt_snap.on_conflict_do_update(
                        index_elements=["profile_name", "source"],
                        set_={
                            "timeframe": stmt_snap.excluded.timeframe,
                            "fetched_at": stmt_snap.excluded.fetched_at,
                            "meta_json": stmt_snap.excluded.meta_json,
                            "items_json": stmt_snap.excluded.items_json,
                            "updated_at": stmt_snap.excluded.updated_at,
                        },
                    )
                )
            elif existing_snap is None:
                sess.execute(insert(alert_snapshots_table).values(**snap_values))
            else:
                sess.execute(
                    update(alert_snapshots_table)
                    .where(
                        and_(
                            alert_snapshots_table.c.profile_name == clean_prof,
                            alert_snapshots_table.c.source == clean_src,
                        )
                    )
                    .values(
                        timeframe=snap_values["timeframe"],
                        fetched_at=ts,
                        meta_json=meta_json,
                        items_json=items_json,
                        updated_at=now,
                    )
                )

            self._bulk_upsert_alerts_history(sess, clean_src, history_rows)
            self._bulk_upsert_ioc_sightings(sess, clean_src, deduped_iocs, ts, is_same_fetched_at)

        self._run_write_tx(_tx)

        return len(redacted_items)

    def delete_alerts_snapshot(
        self,
        source: str | None = None,
        *,
        profile_name: str | None = None,
    ) -> None:
        """Delete cached snapshot rows for ``source`` or all sources (history remains)."""
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)

        def _tx(sess: Session) -> None:
            if source is None:
                sess.execute(
                    delete(alert_snapshots_table).where(
                        alert_snapshots_table.c.profile_name == clean_prof
                    )
                )
            else:
                sess.execute(
                    delete(alert_snapshots_table).where(
                        and_(
                            alert_snapshots_table.c.profile_name == clean_prof,
                            alert_snapshots_table.c.source == str(source).strip(),
                        )
                    )
                )

        self._run_write_tx(_tx)

    @staticmethod
    def _row_to_alert_result(row: Mapping[Any, Any]) -> dict[str, Any]:
        payload: dict[str, Any]
        try:
            loaded = json.loads(row.get("payload_json") or "{}")
            payload = dict(loaded) if isinstance(loaded, Mapping) else {}
        except ValueError:
            payload = {}
        result: dict[str, Any] = dict(payload)
        result.setdefault("id", row.get("alert_id"))
        result["source"] = row.get("source")
        result["alert_id"] = row.get("alert_id")
        if row.get("title"):
            result.setdefault("title", row.get("title"))
        if row.get("severity"):
            result.setdefault("severity", row.get("severity"))
        if row.get("status"):
            result.setdefault("status", row.get("status"))
        result["occurred_at"] = float(row.get("occurred_at") or 0.0)
        result["fetched_at"] = float(row.get("fetched_at") or 0.0)
        return result

    def search_alerts_history(
        self,
        query: str,
        *,
        source: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Dialect-aware FTS/keyword search across historical alerts."""
        clean_q = (query or "").strip()
        if not clean_q:
            return []
        eff_limit = max(1, min(int(limit), 500))
        clean_src = str(source).strip() if source and str(source).strip() else None
        self._ensure_ready()

        rows: list[RowMapping] = []
        with self.session() as sess:
            if self._dialect == "sqlite":
                tokens = _FTS_TOKEN_RE.findall(clean_q)
                if tokens:
                    fts_expr = " AND ".join(f'"{tok}"' for tok in tokens[:8])
                    sql_str = (
                        "SELECT h.id, h.source, h.alert_id, h.title, h.severity, h.status, "
                        "h.occurred_at, h.fetched_at, h.payload_json "
                        "FROM alerts_history h "
                        "JOIN alerts_history_fts f ON f.alert_row_id = h.id "
                        "WHERE alerts_history_fts MATCH :fts_q "
                    )
                    params: dict[str, Any] = {"fts_q": fts_expr, "lim": eff_limit}
                    if clean_src is not None:
                        sql_str += "AND h.source = :src "
                        params["src"] = clean_src
                    sql_str += "ORDER BY h.occurred_at DESC LIMIT :lim"
                    try:
                        rows = list(sess.execute(text(sql_str), params).mappings().all())
                    except SQLAlchemyError:
                        rows = []
                if not rows:
                    like_pat = f"%{_escape_like_pattern(clean_q)}%"
                    stmt = select(alerts_history_table).where(
                        or_(
                            alerts_history_table.c.title.like(like_pat, escape="|"),
                            alerts_history_table.c.search_text.like(like_pat, escape="|"),
                            alerts_history_table.c.alert_id.like(like_pat, escape="|"),
                        )
                    )
                    if clean_src is not None:
                        stmt = stmt.where(alerts_history_table.c.source == clean_src)
                    stmt = stmt.order_by(alerts_history_table.c.occurred_at.desc()).limit(eff_limit)
                    rows = list(sess.execute(stmt).mappings().all())

            elif self._dialect == "postgres":
                like_pat = f"%{_escape_like_pattern(clean_q)}%"
                sql_pg = (
                    "SELECT id, source, alert_id, title, severity, status, "
                    "occurred_at, fetched_at, payload_json "
                    "FROM alerts_history "
                    "WHERE (to_tsvector('english', coalesce(title, '') || ' ' || coalesce(search_text, '')) "
                    "@@ plainto_tsquery('english', :q) "
                    "OR title ILIKE :like_pat ESCAPE '|' "
                    "OR search_text ILIKE :like_pat ESCAPE '|') "
                )
                params_pg: dict[str, Any] = {
                    "q": clean_q,
                    "like_pat": like_pat,
                    "lim": eff_limit,
                }
                if clean_src is not None:
                    sql_pg += "AND source = :src "
                    params_pg["src"] = clean_src
                sql_pg += "ORDER BY occurred_at DESC LIMIT :lim"
                rows = list(sess.execute(text(sql_pg), params_pg).mappings().all())

            elif self._dialect == "mysql":
                like_pat = f"%{_escape_like_pattern(clean_q)}%"
                bool_tokens = _MYSQL_BOOL_TOKEN_RE.findall(clean_q)
                if bool_tokens:
                    bool_q = " ".join(f"+{tok}*" for tok in bool_tokens[:8])
                    sql_mysql = (
                        "SELECT id, source, alert_id, title, severity, status, "
                        "occurred_at, fetched_at, payload_json "
                        "FROM alerts_history "
                        "WHERE (MATCH(title, search_text) AGAINST (:mq IN BOOLEAN MODE) "
                        "OR title LIKE :like_pat ESCAPE '|' "
                        "OR search_text LIKE :like_pat ESCAPE '|') "
                    )
                    params_mysql: dict[str, Any] = {
                        "mq": bool_q,
                        "like_pat": like_pat,
                        "lim": eff_limit,
                    }
                else:
                    sql_mysql = (
                        "SELECT id, source, alert_id, title, severity, status, "
                        "occurred_at, fetched_at, payload_json "
                        "FROM alerts_history "
                        "WHERE (title LIKE :like_pat ESCAPE '|' "
                        "OR search_text LIKE :like_pat ESCAPE '|') "
                    )
                    params_mysql = {
                        "like_pat": like_pat,
                        "lim": eff_limit,
                    }
                if clean_src is not None:
                    sql_mysql += "AND source = :src "
                    params_mysql["src"] = clean_src
                sql_mysql += "ORDER BY occurred_at DESC LIMIT :lim"
                rows = list(sess.execute(text(sql_mysql), params_mysql).mappings().all())

            else:
                like_pat = f"%{_escape_like_pattern(clean_q)}%"
                stmt = select(alerts_history_table).where(
                    or_(
                        alerts_history_table.c.title.like(like_pat, escape="|"),
                        alerts_history_table.c.search_text.like(like_pat, escape="|"),
                    )
                )
                if clean_src is not None:
                    stmt = stmt.where(alerts_history_table.c.source == clean_src)
                stmt = stmt.order_by(alerts_history_table.c.occurred_at.desc()).limit(eff_limit)
                rows = list(sess.execute(stmt).mappings().all())

        return [self._row_to_alert_result(r) for r in rows]

    def list_recent_alerts_history(
        self,
        *,
        source: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Return most recent historical alert records across dialects."""
        eff_limit = max(1, min(int(limit), 2000))
        clean_src = str(source).strip() if source and str(source).strip() else None
        self._ensure_ready()
        stmt = select(alerts_history_table)
        if clean_src is not None:
            stmt = stmt.where(alerts_history_table.c.source == clean_src)
        stmt = stmt.order_by(
            alerts_history_table.c.occurred_at.desc(),
            alerts_history_table.c.id.desc(),
        ).limit(eff_limit)
        with self.session() as sess:
            rows = list(sess.execute(stmt).mappings().all())
        return [self._row_to_alert_result(r) for r in rows]

    _S1_SITE_MAP_SOURCE_RANK: dict[str, int] = {
        "manual_override": 100,
        "settings_map": 95,
        "s1_sites_api": 90,
        "s1_agent_api": 85,
        "s1_alert_self": 80,
        "splunk_es_site_id": 75,
        "splunk_es_asset": 70,
        "splunk_es_host": 65,
        "splunk_es_ip": 55,
        "splunk_es_domain": 50,
        "auto": 40,
    }

    @staticmethod
    def _row_to_s1_site_mapping(row: Mapping[Any, Any]) -> dict[str, Any]:
        evidence: dict[str, Any] = {}
        try:
            loaded = json.loads(row.get("evidence_json") or "{}")
            if isinstance(loaded, Mapping):
                evidence = dict(loaded)
        except ValueError:
            evidence = {}
        return {
            "id": int(row.get("id") or 0),
            "instance_id": str(row.get("instance_id") or "primary"),
            "site_id": str(row.get("site_id") or ""),
            "site_name": str(row.get("site_name") or ""),
            "tenant_id": str(row.get("tenant_id") or ""),
            "account_id": str(row.get("account_id") or ""),
            "account_name": str(row.get("account_name") or ""),
            "tier": str(row.get("tier") or ""),
            "site_code": str(row.get("site_code") or ""),
            "source": str(row.get("source") or "auto"),
            "confidence": float(row.get("confidence") or 0.0),
            "evidence": evidence,
            "locked": bool(row.get("locked", False)),
            "first_seen_at": float(row.get("first_seen_at") or 0.0),
            "last_seen_at": float(row.get("last_seen_at") or 0.0),
            "updated_at": float(row.get("updated_at") or 0.0),
        }

    def list_s1_site_mappings(
        self,
        *,
        instance_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List persisted SentinelOne site-to-tenant/name mappings."""
        self._ensure_ready()
        stmt = select(s1_site_mappings_table)
        clean_inst = str(instance_id or "").strip()
        if clean_inst:
            stmt = stmt.where(s1_site_mappings_table.c.instance_id == clean_inst)
        stmt = stmt.order_by(
            s1_site_mappings_table.c.locked.desc(),
            s1_site_mappings_table.c.updated_at.desc(),
            s1_site_mappings_table.c.site_id.asc(),
        )
        with self.session() as sess:
            rows = list(sess.execute(stmt).mappings().all())
        return [self._row_to_s1_site_mapping(r) for r in rows]

    def get_s1_site_mapping(
        self,
        site_id: str,
        *,
        instance_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Return a single persisted S1 site mapping by ``site_id`` (and optional ``instance_id``)."""
        clean_sid = str(site_id or "").strip()
        if not clean_sid:
            return None
        self._ensure_ready()
        clean_inst = str(instance_id or "").strip()
        with self.session() as sess:
            if clean_inst:
                row = sess.execute(
                    select(s1_site_mappings_table).where(
                        and_(
                            s1_site_mappings_table.c.instance_id == clean_inst,
                            s1_site_mappings_table.c.site_id == clean_sid,
                        )
                    )
                ).mappings().first()
                if row is not None:
                    return self._row_to_s1_site_mapping(row)
            rows = list(
                sess.execute(
                    select(s1_site_mappings_table)
                    .where(s1_site_mappings_table.c.site_id == clean_sid)
                    .order_by(
                        s1_site_mappings_table.c.locked.desc(),
                        s1_site_mappings_table.c.updated_at.desc(),
                    )
                )
                .mappings()
                .all()
            )
        if not rows:
            return None
        if clean_inst and clean_inst != "primary":
            # Do not leak another instance's non-unique site_id unless only one exists
            if len(rows) > 1:
                return None
        return self._row_to_s1_site_mapping(rows[0])

    def _upsert_s1_site_mapping_in_sess(
        self,
        sess: Session,
        entry: Mapping[str, Any],
        *,
        now: float,
    ) -> dict[str, Any] | None:
        clean_sid = str(entry.get("site_id") or "").strip()[:128]
        if not clean_sid:
            return None
        clean_inst = str(entry.get("instance_id") or "primary").strip()[:128] or "primary"
        clean_name = str(entry.get("site_name") or "").strip()[:256]
        if clean_name == clean_sid:
            clean_name = ""
        clean_tenant = str(entry.get("tenant_id") or "").strip()[:256]
        clean_acc_id = str(entry.get("account_id") or "").strip()[:128]
        clean_acc_name = str(entry.get("account_name") or "").strip()[:256]
        clean_tier = str(entry.get("tier") or "").strip()[:64]
        clean_code = str(entry.get("site_code") or "").strip()[:128]
        clean_src = str(entry.get("source") or "auto").strip()[:64] or "auto"
        raw_conf = entry.get("confidence", 0.0)
        try:
            conf = max(0.0, min(1.0, float(raw_conf)))
        except (TypeError, ValueError):
            conf = 0.0
        in_locked = bool(entry.get("locked", False))
        raw_ev = entry.get("evidence")
        clean_ev_raw = redact_sensitive_data(dict(raw_ev) if isinstance(raw_ev, Mapping) else {})
        clean_ev = dict(clean_ev_raw) if isinstance(clean_ev_raw, Mapping) else {}
        ev_json = _json_dumps_safe(clean_ev)

        existing = sess.execute(
            select(s1_site_mappings_table).where(
                and_(
                    s1_site_mappings_table.c.instance_id == clean_inst,
                    s1_site_mappings_table.c.site_id == clean_sid,
                )
            )
        ).mappings().first()

        if existing is None:
            values = {
                "instance_id": clean_inst,
                "site_id": clean_sid,
                "site_name": clean_name,
                "tenant_id": clean_tenant,
                "account_id": clean_acc_id,
                "account_name": clean_acc_name,
                "tier": clean_tier,
                "site_code": clean_code,
                "source": clean_src,
                "confidence": conf,
                "evidence_json": ev_json,
                "locked": in_locked,
                "first_seen_at": now,
                "last_seen_at": now,
                "updated_at": now,
            }
            res = cast(
                CursorResult[Any],
                sess.execute(insert(s1_site_mappings_table).values(**values)),
            )
            row_id = int(res.inserted_primary_key[0]) if res.inserted_primary_key else 0
            return self._row_to_s1_site_mapping({"id": row_id, **values})

        ex_dict = self._row_to_s1_site_mapping(existing)
        ex_locked = bool(ex_dict["locked"])
        allow_unlock = bool(entry.get("unlock"))
        ex_rank = self._S1_SITE_MAP_SOURCE_RANK.get(ex_dict["source"], 40)
        in_rank = self._S1_SITE_MAP_SOURCE_RANK.get(clean_src, 40)

        if ex_locked and not in_locked and not allow_unlock:
            # Preserve manually pinned values; only backfill missing secondary fields
            updates: dict[str, Any] = {
                "last_seen_at": now,
            }
            if not ex_dict["account_id"] and clean_acc_id:
                updates["account_id"] = clean_acc_id
            if not ex_dict["account_name"] and clean_acc_name:
                updates["account_name"] = clean_acc_name
            if not ex_dict["site_name"] and clean_name:
                updates["site_name"] = clean_name
            sess.execute(
                update(s1_site_mappings_table)
                .where(s1_site_mappings_table.c.id == ex_dict["id"])
                .values(**updates)
            )
            merged = {**ex_dict, **updates}
            return merged

        if in_locked:
            # Explicit manual override/pin
            next_name = clean_name if clean_name or entry.get("clear_empty") else ex_dict["site_name"]
            next_tenant = clean_tenant if clean_tenant or entry.get("clear_empty") else ex_dict["tenant_id"]
            next_tier = clean_tier or ex_dict["tier"]
            next_code = clean_code or ex_dict["site_code"]
            next_acc_id = clean_acc_id or ex_dict["account_id"]
            next_acc_name = clean_acc_name or ex_dict["account_name"]
            next_src = clean_src
            next_conf = conf or 1.0
            next_ev_json = ev_json if clean_ev else existing["evidence_json"]
            next_locked = False if allow_unlock else True
        else:
            stronger = (in_rank > ex_rank) or (in_rank == ex_rank and conf >= ex_dict["confidence"])
            next_name = (
                clean_name
                if clean_name and (not ex_dict["site_name"] or stronger)
                else ex_dict["site_name"]
            )
            next_tenant = (
                clean_tenant
                if clean_tenant and (not ex_dict["tenant_id"] or stronger)
                else ex_dict["tenant_id"]
            )
            next_tier = clean_tier if clean_tier and (not ex_dict["tier"] or stronger) else ex_dict["tier"]
            next_code = clean_code if clean_code and (not ex_dict["site_code"] or stronger) else ex_dict["site_code"]
            next_acc_id = clean_acc_id or ex_dict["account_id"]
            next_acc_name = clean_acc_name or ex_dict["account_name"]
            if stronger and (clean_name or clean_tenant):
                next_src = clean_src
                next_conf = conf
                merged_ev = dict(ex_dict["evidence"])
                merged_ev.update(clean_ev)
                next_ev_json = _json_dumps_safe(merged_ev)
            else:
                next_src = ex_dict["source"]
                next_conf = max(ex_dict["confidence"], conf) if (clean_name or clean_tenant) else ex_dict["confidence"]
                merged_ev = dict(ex_dict["evidence"])
                merged_ev.update(clean_ev)
                next_ev_json = _json_dumps_safe(merged_ev)
            next_locked = False if allow_unlock else ex_locked

        updates = {
            "site_name": next_name,
            "tenant_id": next_tenant,
            "account_id": next_acc_id,
            "account_name": next_acc_name,
            "tier": next_tier,
            "site_code": next_code,
            "source": next_src,
            "confidence": next_conf,
            "evidence_json": next_ev_json,
            "locked": next_locked,
            "last_seen_at": now,
            "updated_at": now,
        }
        sess.execute(
            update(s1_site_mappings_table)
            .where(s1_site_mappings_table.c.id == ex_dict["id"])
            .values(**updates)
        )
        return self._row_to_s1_site_mapping(
            {
                "id": ex_dict["id"],
                "instance_id": clean_inst,
                "site_id": clean_sid,
                "first_seen_at": ex_dict["first_seen_at"],
                **updates,
            }
        )

    def upsert_s1_site_mapping(
        self,
        *,
        site_id: str,
        instance_id: str = "primary",
        site_name: str = "",
        tenant_id: str = "",
        account_id: str = "",
        account_name: str = "",
        tier: str = "",
        site_code: str = "",
        source: str = "auto",
        confidence: float = 0.0,
        evidence: Mapping[str, Any] | None = None,
        locked: bool = False,
        unlock: bool = False,
        clear_empty: bool = False,
    ) -> dict[str, Any] | None:
        """Insert or merge-update a SentinelOne site/tenant mapping in the DB."""
        self._ensure_ready()
        now = time.time()
        entry = {
            "site_id": site_id,
            "instance_id": instance_id,
            "site_name": site_name,
            "tenant_id": tenant_id,
            "account_id": account_id,
            "account_name": account_name,
            "tier": tier,
            "site_code": site_code,
            "source": source,
            "confidence": confidence,
            "evidence": dict(evidence) if isinstance(evidence, Mapping) else {},
            "locked": locked,
            "unlock": unlock,
            "clear_empty": clear_empty,
        }

        def _tx(sess: Session) -> dict[str, Any] | None:
            return self._upsert_s1_site_mapping_in_sess(sess, entry, now=now)

        return self._run_write_tx(_tx)

    def upsert_s1_site_mappings_batch(
        self,
        entries: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        """Batch-upsert SentinelOne site/tenant mappings in a single transaction."""
        if not entries:
            return []
        self._ensure_ready()
        now = time.time()

        def _tx(sess: Session) -> list[dict[str, Any]]:
            saved: list[dict[str, Any]] = []
            for entry in entries:
                if not isinstance(entry, Mapping):
                    continue
                res = self._upsert_s1_site_mapping_in_sess(sess, entry, now=now)
                if res is not None:
                    saved.append(res)
            return saved

        return self._run_write_tx(_tx)

    def delete_s1_site_mapping(
        self,
        site_id: str,
        *,
        instance_id: str | None = None,
    ) -> bool:
        """Delete a persisted SentinelOne site mapping by ``site_id`` (and optional ``instance_id``)."""
        clean_sid = str(site_id or "").strip()
        if not clean_sid:
            return False
        self._ensure_ready()
        clean_inst = str(instance_id or "").strip()

        def _tx(sess: Session) -> bool:
            cond = (
                and_(
                    s1_site_mappings_table.c.instance_id == clean_inst,
                    s1_site_mappings_table.c.site_id == clean_sid,
                )
                if clean_inst
                else (s1_site_mappings_table.c.site_id == clean_sid)
            )
            res = cast(
                CursorResult[Any],
                sess.execute(delete(s1_site_mappings_table).where(cond)),
            )
            return int(res.rowcount or 0) > 0

        return self._run_write_tx(_tx)

    @staticmethod
    def _row_to_rf_user_mapping(row: Mapping[Any, Any]) -> dict[str, Any]:
        return {
            "id": int(row.get("id") or 0),
            "analyst_id": str(row.get("analyst_id") or ""),
            "instance_id": str(row.get("instance_id") or "primary"),
            "rf_user_id": str(row.get("rf_user_id") or ""),
            "rf_username": str(row.get("rf_username") or ""),
            "rf_email": str(row.get("rf_email") or ""),
            "rf_display_name": str(row.get("rf_display_name") or ""),
            "source": str(row.get("source") or "auto"),
            "confidence": float(row.get("confidence") or 0.0),
            "locked": bool(row.get("locked", False)),
            "created_at": float(row.get("created_at") or 0.0),
            "updated_at": float(row.get("updated_at") or 0.0),
        }

    def list_rf_user_mappings(
        self,
        *,
        instance_id: str | None = None,
        analyst_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List persisted Recorded Future user-to-analyst mappings."""
        self._ensure_ready()
        stmt = select(rf_user_mappings_table)
        clean_inst = str(instance_id or "").strip()
        if clean_inst:
            stmt = stmt.where(rf_user_mappings_table.c.instance_id == clean_inst)
        clean_analyst = normalize_analyst_id(analyst_id or "") if analyst_id else ""
        if clean_analyst:
            stmt = stmt.where(rf_user_mappings_table.c.analyst_id == clean_analyst)
        stmt = stmt.order_by(
            rf_user_mappings_table.c.analyst_id.asc(),
            rf_user_mappings_table.c.instance_id.asc(),
        )
        with self.session() as sess:
            rows = list(sess.execute(stmt).mappings().all())
        return [self._row_to_rf_user_mapping(r) for r in rows]

    def get_rf_user_mapping(
        self,
        analyst_id: str,
        *,
        instance_id: str = "primary",
    ) -> dict[str, Any] | None:
        """Return persisted Recorded Future mapping for an analyst (with primary fallback)."""
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id:
            return None
        clean_inst = str(instance_id or "").strip() or "primary"
        self._ensure_ready()
        with self.session() as sess:
            row = sess.execute(
                select(rf_user_mappings_table).where(
                    and_(
                        rf_user_mappings_table.c.analyst_id == clean_id,
                        rf_user_mappings_table.c.instance_id == clean_inst,
                    )
                )
            ).mappings().first()
            if row is not None:
                return self._row_to_rf_user_mapping(row)
            if clean_inst != "primary":
                primary_row = sess.execute(
                    select(rf_user_mappings_table).where(
                        and_(
                            rf_user_mappings_table.c.analyst_id == clean_id,
                            rf_user_mappings_table.c.instance_id == "primary",
                        )
                    )
                ).mappings().first()
                if primary_row is not None:
                    return self._row_to_rf_user_mapping(primary_row)
        return None

    def resolve_rf_user_for_analyst(
        self,
        analyst_id: str,
        *,
        instance_id: str = "primary",
    ) -> str:
        """Return preferred Recorded Future assignee identifier for ``analyst_id``."""
        mapping = self.get_rf_user_mapping(analyst_id, instance_id=instance_id)
        if mapping:
            for val in (
                mapping.get("rf_user_id"),
                mapping.get("rf_email"),
                mapping.get("rf_username"),
                mapping.get("rf_display_name"),
            ):
                cleaned = str(val or "").strip()
                if cleaned:
                    return cleaned
        prof = self.get_user_profile(analyst_id)
        if prof:
            cleaned = str(prof.get("rf_user") or "").strip()
            if cleaned:
                return cleaned
        return ""

    def upsert_rf_user_mapping(
        self,
        analyst_id: str,
        *,
        instance_id: str = "primary",
        rf_user_id: str = "",
        rf_username: str = "",
        rf_email: str = "",
        rf_display_name: str = "",
        source: str = "manual",
        confidence: float = 1.0,
        locked: bool = True,
        respect_locked: bool = False,
    ) -> dict[str, Any]:
        """Insert or update a Recorded Future user mapping for an analyst."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id:
            raise ValueError("analyst_id is required.")
        clean_inst = str(instance_id or "").strip() or "primary"
        clean_rf_id = str(rf_user_id or "").strip()[:256]
        clean_rf_user = str(rf_username or "").strip()[:256]
        clean_rf_email = str(rf_email or "").strip()[:256]
        clean_rf_disp = str(rf_display_name or "").strip()[:256]
        if not (clean_rf_id or clean_rf_user or clean_rf_email or clean_rf_disp):
            raise ValueError("At least one Recorded Future user identifier is required.")
        now = time.time()
        preferred = clean_rf_id or clean_rf_email or clean_rf_user or clean_rf_disp

        def _tx(sess: Session) -> dict[str, Any]:
            existing = sess.execute(
                select(rf_user_mappings_table).where(
                    and_(
                        rf_user_mappings_table.c.analyst_id == clean_id,
                        rf_user_mappings_table.c.instance_id == clean_inst,
                    )
                )
            ).mappings().first()
            if existing is not None:
                if respect_locked and bool(existing.get("locked", False)):
                    return self._row_to_rf_user_mapping(existing)
                sess.execute(
                    update(rf_user_mappings_table)
                    .where(rf_user_mappings_table.c.id == existing["id"])
                    .values(
                        rf_user_id=clean_rf_id,
                        rf_username=clean_rf_user,
                        rf_email=clean_rf_email,
                        rf_display_name=clean_rf_disp,
                        source=str(source or "manual").strip()[:64] or "manual",
                        confidence=float(confidence or 0.0),
                        locked=bool(locked),
                        updated_at=now,
                    )
                )
                row_id = existing["id"]
            else:
                res = cast(
                    CursorResult[Any],
                    sess.execute(
                        insert(rf_user_mappings_table).values(
                            analyst_id=clean_id,
                            instance_id=clean_inst,
                            rf_user_id=clean_rf_id,
                            rf_username=clean_rf_user,
                            rf_email=clean_rf_email,
                            rf_display_name=clean_rf_disp,
                            source=str(source or "manual").strip()[:64] or "manual",
                            confidence=float(confidence or 0.0),
                            locked=bool(locked),
                            created_at=now,
                            updated_at=now,
                        )
                    ),
                )
                row_id = int(res.inserted_primary_key[0]) if res.inserted_primary_key else 0

            if clean_inst == "primary":
                sess.execute(
                    update(user_profiles_table)
                    .where(user_profiles_table.c.analyst_id == clean_id)
                    .values(rf_user=preferred[:255], updated_at=now)
                )

            out_row = sess.execute(
                select(rf_user_mappings_table).where(
                    rf_user_mappings_table.c.id == row_id
                    if row_id
                    else and_(
                        rf_user_mappings_table.c.analyst_id == clean_id,
                        rf_user_mappings_table.c.instance_id == clean_inst,
                    )
                )
            ).mappings().first()
            assert out_row is not None
            return self._row_to_rf_user_mapping(out_row)

        return self._run_write_tx(_tx)

    def delete_rf_user_mapping(
        self,
        analyst_id: str,
        *,
        instance_id: str = "primary",
    ) -> bool:
        """Delete a Recorded Future user mapping for an analyst."""
        clean_id = normalize_analyst_id(analyst_id)
        if not clean_id:
            return False
        clean_inst = str(instance_id or "").strip() or "primary"
        self._ensure_ready()
        now = time.time()

        def _tx(sess: Session) -> bool:
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(rf_user_mappings_table).where(
                        and_(
                            rf_user_mappings_table.c.analyst_id == clean_id,
                            rf_user_mappings_table.c.instance_id == clean_inst,
                        )
                    )
                ),
            )
            if clean_inst == "primary":
                sess.execute(
                    update(user_profiles_table)
                    .where(user_profiles_table.c.analyst_id == clean_id)
                    .values(rf_user="", updated_at=now)
                )
            return int(res.rowcount or 0) > 0

        return self._run_write_tx(_tx)

    def upsert_ioc_sighting(
        self,
        *,
        indicator: str,
        indicator_type: str = "",
        source: str = "",
        event_key: str = "",
        context: Mapping[str, Any] | None = None,
        seen_at: float | None = None,
    ) -> dict[str, Any]:
        """Record or increment an extracted IOC/CVE sighting (case-normalized)."""
        self._ensure_ready()
        raw_ind = str(indicator or "").strip()
        norm_ind = raw_ind.lower()
        if not norm_ind:
            return {}
        clean_type = str(indicator_type or "").strip().lower() or "ioc"
        clean_src = str(source or "").strip() or "unknown"
        clean_ev = str(event_key or "").strip() or ""
        ts = float(seen_at) if seen_at is not None else time.time()

        redacted_ctx_raw = redact_sensitive_data(dict(context) if context else {})
        redacted_ctx: dict[str, Any] = (
            dict(redacted_ctx_raw) if isinstance(redacted_ctx_raw, Mapping) else {}
        )
        ctx_json = _json_dumps_safe(redacted_ctx)

        def _tx(sess: Session) -> tuple[int, float, float]:
            ins_factory = _dialect_insert(self._dialect, ioc_sightings_table)
            if ins_factory is not None:
                min_fn, max_fn = (
                    (func.least, func.greatest)
                    if self._dialect == "postgres"
                    else (func.min, func.max)
                )
                stmt = ins_factory.values(
                    indicator_norm=norm_ind,
                    indicator_raw=raw_ind,
                    indicator_type=clean_type,
                    source=clean_src,
                    event_key=clean_ev,
                    sighting_count=1,
                    first_seen_at=ts,
                    last_seen_at=ts,
                    context_json=ctx_json,
                )
                set_vals: dict[str, Any] = {
                    "indicator_raw": stmt.excluded.indicator_raw,
                    "indicator_type": stmt.excluded.indicator_type,
                    "sighting_count": ioc_sightings_table.c.sighting_count + 1,
                    "first_seen_at": min_fn(
                        func.coalesce(ioc_sightings_table.c.first_seen_at, ts),
                        stmt.excluded.first_seen_at,
                    ),
                    "last_seen_at": max_fn(
                        func.coalesce(ioc_sightings_table.c.last_seen_at, ts),
                        stmt.excluded.last_seen_at,
                    ),
                }
                if redacted_ctx:
                    set_vals["context_json"] = stmt.excluded.context_json
                res_row = sess.execute(
                    stmt.on_conflict_do_update(
                        index_elements=["indicator_norm", "source", "event_key"],
                        set_=set_vals,
                    ).returning(
                        ioc_sightings_table.c.sighting_count,
                        ioc_sightings_table.c.first_seen_at,
                        ioc_sightings_table.c.last_seen_at,
                    )
                ).one()
                return (
                    int(res_row[0] or 1),
                    _parse_timestamp_epoch(res_row[1], fallback=ts),
                    _parse_timestamp_epoch(res_row[2], fallback=ts),
                )

            existing = sess.execute(
                select(ioc_sightings_table).where(
                    and_(
                        ioc_sightings_table.c.indicator_norm == norm_ind,
                        ioc_sightings_table.c.source == clean_src,
                        ioc_sightings_table.c.event_key == clean_ev,
                    )
                )
            ).mappings().first()
            if existing is None:
                sess.execute(
                    insert(ioc_sightings_table).values(
                        indicator_norm=norm_ind,
                        indicator_raw=raw_ind,
                        indicator_type=clean_type,
                        source=clean_src,
                        event_key=clean_ev,
                        sighting_count=1,
                        first_seen_at=ts,
                        last_seen_at=ts,
                        context_json=ctx_json,
                    )
                )
                return 1, ts, ts
            next_count = int(existing["sighting_count"] or 0) + 1
            f_seen = min(_parse_timestamp_epoch(existing["first_seen_at"], fallback=ts), ts)
            l_seen = max(_parse_timestamp_epoch(existing["last_seen_at"], fallback=ts), ts)
            sess.execute(
                update(ioc_sightings_table)
                .where(ioc_sightings_table.c.id == existing["id"])
                .values(
                    indicator_raw=raw_ind,
                    indicator_type=clean_type,
                    sighting_count=next_count,
                    first_seen_at=f_seen,
                    last_seen_at=l_seen,
                    context_json=ctx_json if redacted_ctx else existing["context_json"],
                )
            )
            return next_count, f_seen, l_seen

        count, first_seen, last_seen = self._run_write_tx(_tx)
        return {
            "indicator": raw_ind,
            "indicator_norm": norm_ind,
            "indicator_type": clean_type,
            "source": clean_src,
            "event_key": clean_ev,
            "sighting_count": count,
            "count": count,
            "first_seen_at": first_seen,
            "last_seen_at": last_seen,
            "context": redacted_ctx,
        }

    def lookup_ioc_sightings(
        self,
        indicator: str,
        *,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Case-insensitive lookup of IOC/CVE sightings."""
        clean_ind = (indicator or "").strip().lower()
        if not clean_ind:
            return []
        eff_limit = max(1, min(int(limit), 500))
        self._ensure_ready()

        with self.session() as sess:
            rows = sess.execute(
                select(ioc_sightings_table)
                .where(ioc_sightings_table.c.indicator_norm == clean_ind)
                .order_by(ioc_sightings_table.c.last_seen_at.desc())
                .limit(eff_limit)
            ).mappings().all()

        results: list[dict[str, Any]] = []
        for row in rows:
            try:
                ctx = json.loads(row.get("context_json") or "{}")
            except ValueError:
                ctx = {}
            cnt = int(row.get("sighting_count") or 1)
            results.append(
                {
                    "indicator": row["indicator_raw"],
                    "indicator_norm": row["indicator_norm"],
                    "indicator_type": row["indicator_type"],
                    "source": row["source"],
                    "event_key": row["event_key"],
                    "sighting_count": cnt,
                    "count": cnt,
                    "first_seen_at": float(row["first_seen_at"]),
                    "last_seen_at": float(row["last_seen_at"]),
                    "context": ctx if isinstance(ctx, dict) else {},
                }
            )
        return results

    # ------------------------------------------------------------------
