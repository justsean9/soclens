"""StorageManager domain repository mixin: KnowledgeMaintenanceMixin."""

from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar, cast

from sqlalchemy import (
    and_,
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

from soclens.agent.audit import AuditEntry, redact_sensitive_data
from soclens.storage_repos.engine_base import (
    _escape_like_pattern,
    _json_dumps_safe,
    _parse_timestamp_epoch,
)
from soclens.storage_repos.events_audit_policy import EventsAuditPolicyMixin
from soclens.storage_repos.tables import (
    _FTS_TOKEN_RE,
    _MYSQL_BOOL_TOKEN_RE,
    alert_snapshots_table,
    alerts_history_table,
    audit_logs_table,
    discovered_tenants_table,
    event_ai_panels_table,
    ioc_sightings_table,
    soc_learning_revisions_table,
    soc_learnings_table,
    unique_events_table,
)

_PyList = list
_T = TypeVar("_T")
logger = logging.getLogger("soclens.storage_repos")

class KnowledgeMaintenanceMixin(EventsAuditPolicyMixin):
    # ------------------------------------------------------------------
    # Global SOC Learnings Repository (M2/M3 Compatible)
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_learning_dict(row: Mapping[Any, Any]) -> dict[str, Any]:
        try:
            tags = json.loads(row.get("tags_json") or "[]")
        except ValueError:
            tags = []
        try:
            metadata = json.loads(row.get("metadata_json") or "{}")
        except ValueError:
            metadata = {}
        raw_tid = str(row.get("tenant_id") or "").strip()
        raw_tfield = str(row.get("tenant_field") or "").strip()
        raw_tscope = str(row.get("tenant_scope") or "").strip().lower()
        if raw_tid:
            eff_scope = "tenant"
        elif raw_tscope in ("global", "tenant", "unmapped"):
            eff_scope = raw_tscope
        else:
            eff_scope = "unmapped"
        return {
            "id": row["id"],
            "fingerprint": row["fingerprint"],
            "category": row["category"],
            "title": row["title"],
            "content": row["content"],
            "source": row["source"],
            "status": row["status"],
            "confidence": float(row["confidence"]),
            "seen_count": int(row["seen_count"]),
            "use_count": int(row["use_count"]),
            "pinned": bool(row["pinned"]),
            "locked": bool(row.get("locked", False)),
            "metadata": dict(metadata) if isinstance(metadata, dict) else {},
            "tags": [str(t) for t in tags] if isinstance(tags, list) else [],
            "tenant_id": raw_tid,
            "tenant_field": raw_tfield,
            "tenant_scope": eff_scope,
            "created_by": row["created_by"],
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
        }

    def upsert_learning(
        self,
        *,
        entry_id: str | None = None,
        fingerprint: str | None = None,
        category: str = "environment_fact",
        title: str = "",
        content: str = "",
        source: str = "manual_learn",
        status: str = "active",
        confidence: float = 1.0,
        seen_count: int = 1,
        use_count: int = 0,
        pinned: bool = False,
        locked: bool | None = None,
        metadata: Mapping[str, Any] | None = None,
        tags: Sequence[str] | None = None,
        tenant_id: str | None = None,
        tenant_field: str | None = None,
        tenant_scope: str | None = None,
        created_by: str = "",
        created_at: float | None = None,
        updated_at: float | None = None,
        dedupe_by_fingerprint: bool = False,
    ) -> dict[str, Any]:
        """Insert or update a SOC learning entry (globally shared, redacted)."""
        self._ensure_ready()
        now = time.time()
        clean_title = str(
            redact_sensitive_data(title or "", preserve_env_var_refs=True)
        ).strip()
        clean_content = str(
            redact_sensitive_data(content or "", preserve_env_var_refs=True)
        ).strip()
        clean_tags_raw = redact_sensitive_data(
            list(tags) if tags else [],
            preserve_env_var_refs=True,
        )
        clean_tags = (
            [str(t).strip() for t in clean_tags_raw if str(t).strip()]
            if isinstance(clean_tags_raw, list)
            else []
        )
        tags_text = " ".join(clean_tags)
        explicit_eid = (entry_id or "").strip()
        fp = (fingerprint or "").strip() or hashlib.sha256(
            f"{category}:{clean_title.lower()}:{clean_content.lower()}".encode()
        ).hexdigest()[:32]
        c_at = float(created_at) if created_at is not None else now
        u_at = float(updated_at) if updated_at is not None else now

        def _tx(sess: Session) -> dict[str, Any]:
            existing = None
            eid = explicit_eid
            if eid:
                existing = sess.execute(
                    select(soc_learnings_table).where(soc_learnings_table.c.id == eid)
                ).mappings().first()
            elif dedupe_by_fingerprint:
                existing = sess.execute(
                    select(soc_learnings_table).where(
                        soc_learnings_table.c.fingerprint == fp[:256]
                    )
                ).mappings().first()
                if existing is not None:
                    eid = str(existing["id"])
            if not eid:
                eid = uuid.uuid4().hex[:16]

            if tenant_id is not None:
                eff_tid = str(
                    redact_sensitive_data(str(tenant_id).strip(), preserve_env_var_refs=True)
                ).strip()[:256]
            elif existing is not None:
                eff_tid = str(existing.get("tenant_id") or "").strip()[:256]
            else:
                eff_tid = ""

            if tenant_field is not None:
                eff_tfield = str(
                    redact_sensitive_data(str(tenant_field).strip(), preserve_env_var_refs=True)
                ).strip()[:128]
            elif existing is not None:
                eff_tfield = str(existing.get("tenant_field") or "").strip()[:128]
            else:
                eff_tfield = ""

            if eff_tid:
                eff_tscope = "tenant"
            elif tenant_scope is not None:
                cand_scope = str(tenant_scope).strip().lower()
                eff_tscope = cand_scope if cand_scope in ("global", "unmapped", "tenant") else "unmapped"
                if eff_tscope == "tenant":
                    eff_tscope = "unmapped"
            elif existing is not None:
                prev_scope = str(existing.get("tenant_scope") or "unmapped").strip().lower()
                eff_tscope = prev_scope if prev_scope in ("global", "unmapped") else "unmapped"
            else:
                eff_tscope = "unmapped"

            if metadata is not None:
                safe_meta = redact_sensitive_data(dict(metadata), preserve_env_var_refs=True)
                eff_meta_json = _json_dumps_safe(safe_meta if isinstance(safe_meta, Mapping) else {})
            elif existing is not None:
                eff_meta_json = str(existing.get("metadata_json") or "{}")
            else:
                eff_meta_json = "{}"

            if locked is not None:
                eff_locked = bool(locked)
            elif existing is not None:
                eff_locked = bool(existing.get("locked", False))
            else:
                eff_locked = False

            values = {
                "fingerprint": fp[:256],
                "category": str(category or "environment_fact")[:64],
                "title": clean_title,
                "content": clean_content,
                "source": str(source or "manual_learn")[:64],
                "status": str(status or "active")[:32],
                "confidence": float(confidence),
                "seen_count": max(1, int(seen_count)),
                "use_count": max(0, int(use_count)),
                "pinned": bool(pinned),
                "locked": eff_locked,
                "metadata_json": eff_meta_json,
                "tags_json": _json_dumps_safe(clean_tags),
                "tags_text": tags_text,
                "tenant_id": eff_tid,
                "tenant_field": eff_tfield if eff_tid else "",
                "tenant_scope": eff_tscope,
                "created_by": str(redact_sensitive_data(created_by or self._config.analyst_id))[:128],
                "updated_at": u_at,
            }
            if existing is None:
                sess.execute(
                    insert(soc_learnings_table).values(
                        id=eid,
                        created_at=c_at,
                        **values,
                    )
                )
            else:
                sess.execute(
                    update(soc_learnings_table)
                    .where(soc_learnings_table.c.id == eid)
                    .values(**values)
                )

            if self._dialect == "sqlite":
                sess.execute(
                    text("DELETE FROM soc_learnings_fts WHERE learning_id = :lid"),
                    {"lid": eid},
                )
                sess.execute(
                    text(
                        "INSERT INTO soc_learnings_fts (learning_id, title, content, tags_text) "
                        "VALUES (:lid, :title, :content, :tags)"
                    ),
                    {
                        "lid": eid,
                        "title": clean_title,
                        "content": clean_content,
                        "tags": tags_text,
                    },
                )
            saved = sess.execute(
                select(soc_learnings_table).where(soc_learnings_table.c.id == eid)
            ).mappings().one()
            return self._row_to_learning_dict(saved)

        return self._run_write_tx(_tx)

    def get_learning(self, learning_id: str) -> dict[str, Any] | None:
        clean_id = str(learning_id or "").strip()
        if not clean_id:
            return None
        self._ensure_ready()
        with self.session() as sess:
            row = sess.execute(
                select(soc_learnings_table).where(soc_learnings_table.c.id == clean_id)
            ).mappings().first()
        return self._row_to_learning_dict(row) if row is not None else None

    def get_learning_by_fingerprint(self, fingerprint: str) -> dict[str, Any] | None:
        clean_fp = str(fingerprint or "").strip()
        if not clean_fp:
            return None
        self._ensure_ready()
        with self.session() as sess:
            row = sess.execute(
                select(soc_learnings_table).where(soc_learnings_table.c.fingerprint == clean_fp)
            ).mappings().first()
        return self._row_to_learning_dict(row) if row is not None else None

    def get_learnings_counts(self) -> dict[str, int]:
        """Return aggregate status/scope counts for ``soc_learnings`` via SQL GROUP BY."""
        self._ensure_ready()

        def _read(sess: Session) -> dict[str, int]:
            rows = sess.execute(
                select(
                    soc_learnings_table.c.status,
                    soc_learnings_table.c.tenant_scope,
                    soc_learnings_table.c.tenant_id,
                    func.count(soc_learnings_table.c.id),
                ).group_by(
                    soc_learnings_table.c.status,
                    soc_learnings_table.c.tenant_scope,
                    soc_learnings_table.c.tenant_id,
                )
            ).all()
            total = 0
            pending = 0
            active = 0
            tenant_mapped = 0
            global_count = 0
            for status_v, scope_v, tid_v, cnt_v in rows:
                cnt = int(cnt_v or 0)
                total += cnt
                if status_v == "pending":
                    pending += cnt
                elif status_v == "active":
                    active += cnt
                if scope_v == "tenant" and str(tid_v or "").strip():
                    tenant_mapped += cnt
                elif scope_v == "global":
                    global_count += cnt
            unassigned = max(0, total - tenant_mapped - global_count)
            return {
                "total": total,
                "pending": pending,
                "active": active,
                "tenant": tenant_mapped,
                "global": global_count,
                "unassigned": unassigned,
            }

        return self._run_read_op(_read)

    def list_learnings(
        self,
        *,
        status: str | None = None,
        category: str | None = None,
        source: str | None = None,
        tenant_id: str | None = None,
        tenant_scope: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        self._ensure_ready()
        stmt = select(soc_learnings_table)
        if status is not None:
            stmt = stmt.where(soc_learnings_table.c.status == str(status).strip())
        if category is not None:
            stmt = stmt.where(soc_learnings_table.c.category == str(category).strip())
        if source is not None:
            stmt = stmt.where(soc_learnings_table.c.source == str(source).strip())
        if tenant_id is not None and str(tenant_id).strip():
            stmt = stmt.where(
                func.lower(soc_learnings_table.c.tenant_id) == str(tenant_id).strip().lower()
            )
        if tenant_scope is not None and str(tenant_scope).strip():
            stmt = stmt.where(
                soc_learnings_table.c.tenant_scope == str(tenant_scope).strip().lower()
            )
        stmt = stmt.order_by(
            soc_learnings_table.c.pinned.desc(),
            soc_learnings_table.c.confidence.desc(),
            soc_learnings_table.c.updated_at.desc(),
        ).limit(int(limit))
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_learning_dict(r) for r in rows]

    def search_learnings(
        self,
        query: str,
        *,
        status: str | None = "active",
        category: str | None = None,
        tenant_id: str | None = None,
        include_global: bool = True,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """Dialect-aware FTS/keyword search over global or tenant-isolated SOC learnings."""
        clean_q = (query or "").strip()
        if not clean_q:
            return []
        eff_limit = max(1, min(int(limit), 200))
        clean_status = str(status).strip() if status is not None and str(status).strip() else None
        clean_cat = str(category).strip() if category is not None and str(category).strip() else None
        clean_tid = str(tenant_id).strip().lower() if tenant_id is not None and str(tenant_id).strip() else None
        self._ensure_ready()

        rows: list[RowMapping] = []
        with self.session() as sess:
            if self._dialect == "sqlite":
                tokens = _FTS_TOKEN_RE.findall(clean_q)
                if tokens:
                    fts_expr = " AND ".join(f'"{tok}"' for tok in tokens[:8])
                    sql_str = (
                        "SELECT l.* FROM soc_learnings l "
                        "JOIN soc_learnings_fts f ON f.learning_id = l.id "
                        "WHERE soc_learnings_fts MATCH :fts_q "
                    )
                    params: dict[str, Any] = {"fts_q": fts_expr, "lim": eff_limit}
                    if clean_status is not None:
                        sql_str += "AND l.status = :st "
                        params["st"] = clean_status
                    if clean_cat is not None:
                        sql_str += "AND l.category = :cat "
                        params["cat"] = clean_cat
                    if clean_tid is not None:
                        if include_global:
                            sql_str += "AND (LOWER(l.tenant_id) = :tid OR l.tenant_scope = 'global') "
                        else:
                            sql_str += "AND LOWER(l.tenant_id) = :tid "
                        params["tid"] = clean_tid
                    sql_str += "ORDER BY l.pinned DESC, l.confidence DESC, l.updated_at DESC LIMIT :lim"
                    try:
                        rows = list(sess.execute(text(sql_str), params).mappings().all())
                    except SQLAlchemyError:
                        rows = []
                if not rows:
                    like_pat = f"%{_escape_like_pattern(clean_q)}%"
                    stmt = select(soc_learnings_table).where(
                        or_(
                            soc_learnings_table.c.title.like(like_pat, escape="|"),
                            soc_learnings_table.c.content.like(like_pat, escape="|"),
                            soc_learnings_table.c.tags_text.like(like_pat, escape="|"),
                        )
                    )
                    if clean_status is not None:
                        stmt = stmt.where(soc_learnings_table.c.status == clean_status)
                    if clean_cat is not None:
                        stmt = stmt.where(soc_learnings_table.c.category == clean_cat)
                    if clean_tid is not None:
                        if include_global:
                            stmt = stmt.where(
                                or_(
                                    func.lower(soc_learnings_table.c.tenant_id) == clean_tid,
                                    soc_learnings_table.c.tenant_scope == "global",
                                )
                            )
                        else:
                            stmt = stmt.where(func.lower(soc_learnings_table.c.tenant_id) == clean_tid)
                    stmt = stmt.order_by(
                        soc_learnings_table.c.pinned.desc(),
                        soc_learnings_table.c.confidence.desc(),
                        soc_learnings_table.c.updated_at.desc(),
                    ).limit(eff_limit)
                    rows = list(sess.execute(stmt).mappings().all())

            elif self._dialect == "postgres":
                like_pat = f"%{_escape_like_pattern(clean_q)}%"
                sql_pg = (
                    "SELECT * FROM soc_learnings "
                    "WHERE (to_tsvector('english', coalesce(title, '') || ' ' || coalesce(content, '') || ' ' || coalesce(tags_text, '')) "
                    "@@ plainto_tsquery('english', :q) "
                    "OR title ILIKE :like_pat ESCAPE '|' "
                    "OR content ILIKE :like_pat ESCAPE '|' "
                    "OR tags_text ILIKE :like_pat ESCAPE '|') "
                )
                params_pg: dict[str, Any] = {"q": clean_q, "like_pat": like_pat, "lim": eff_limit}
                if clean_status is not None:
                    sql_pg += "AND status = :st "
                    params_pg["st"] = clean_status
                if clean_cat is not None:
                    sql_pg += "AND category = :cat "
                    params_pg["cat"] = clean_cat
                if clean_tid is not None:
                    if include_global:
                        sql_pg += "AND (LOWER(tenant_id) = :tid OR tenant_scope = 'global') "
                    else:
                        sql_pg += "AND LOWER(tenant_id) = :tid "
                    params_pg["tid"] = clean_tid
                sql_pg += "ORDER BY pinned DESC, confidence DESC, updated_at DESC LIMIT :lim"
                rows = list(sess.execute(text(sql_pg), params_pg).mappings().all())

            elif self._dialect == "mysql":
                like_pat = f"%{_escape_like_pattern(clean_q)}%"
                bool_tokens = _MYSQL_BOOL_TOKEN_RE.findall(clean_q)
                if bool_tokens:
                    bool_q = " ".join(f"+{tok}*" for tok in bool_tokens[:8])
                    sql_mysql = (
                        "SELECT * FROM soc_learnings "
                        "WHERE (MATCH(title, content) AGAINST (:mq IN BOOLEAN MODE) "
                        "OR title LIKE :like_pat ESCAPE '|' "
                        "OR content LIKE :like_pat ESCAPE '|' "
                        "OR tags_text LIKE :like_pat ESCAPE '|') "
                    )
                    params_mysql: dict[str, Any] = {"mq": bool_q, "like_pat": like_pat, "lim": eff_limit}
                else:
                    sql_mysql = (
                        "SELECT * FROM soc_learnings "
                        "WHERE (title LIKE :like_pat ESCAPE '|' "
                        "OR content LIKE :like_pat ESCAPE '|' "
                        "OR tags_text LIKE :like_pat ESCAPE '|') "
                    )
                    params_mysql = {"like_pat": like_pat, "lim": eff_limit}
                if clean_status is not None:
                    sql_mysql += "AND status = :st "
                    params_mysql["st"] = clean_status
                if clean_cat is not None:
                    sql_mysql += "AND category = :cat "
                    params_mysql["cat"] = clean_cat
                if clean_tid is not None:
                    if include_global:
                        sql_mysql += "AND (LOWER(tenant_id) = :tid OR tenant_scope = 'global') "
                    else:
                        sql_mysql += "AND LOWER(tenant_id) = :tid "
                    params_mysql["tid"] = clean_tid
                sql_mysql += "ORDER BY pinned DESC, confidence DESC, updated_at DESC LIMIT :lim"
                rows = list(sess.execute(text(sql_mysql), params_mysql).mappings().all())

            else:
                like_pat = f"%{_escape_like_pattern(clean_q)}%"
                stmt = select(soc_learnings_table).where(
                    or_(
                        soc_learnings_table.c.title.like(like_pat, escape="|"),
                        soc_learnings_table.c.content.like(like_pat, escape="|"),
                        soc_learnings_table.c.tags_text.like(like_pat, escape="|"),
                    )
                )
                if clean_status is not None:
                    stmt = stmt.where(soc_learnings_table.c.status == clean_status)
                if clean_cat is not None:
                    stmt = stmt.where(soc_learnings_table.c.category == clean_cat)
                if clean_tid is not None:
                    if include_global:
                        stmt = stmt.where(
                            or_(
                                func.lower(soc_learnings_table.c.tenant_id) == clean_tid,
                                soc_learnings_table.c.tenant_scope == "global",
                            )
                        )
                    else:
                        stmt = stmt.where(func.lower(soc_learnings_table.c.tenant_id) == clean_tid)
                stmt = stmt.order_by(
                    soc_learnings_table.c.pinned.desc(),
                    soc_learnings_table.c.confidence.desc(),
                    soc_learnings_table.c.updated_at.desc(),
                ).limit(eff_limit)
                rows = list(sess.execute(stmt).mappings().all())

        return [self._row_to_learning_dict(r) for r in rows]

    def increment_learning_use(self, learning_id: str, delta: int = 1) -> bool:
        """Increment ``use_count`` on a SOC learning entry without altering its content."""
        clean_id = str(learning_id or "").strip()
        step = max(1, int(delta))
        if not clean_id:
            return False
        self._ensure_ready()
        def _tx(sess: Session) -> bool:
            res = cast(
                CursorResult[Any],
                sess.execute(
                    update(soc_learnings_table)
                    .where(soc_learnings_table.c.id == clean_id)
                    .values(use_count=soc_learnings_table.c.use_count + step)
                ),
            )
            return bool(res.rowcount and res.rowcount > 0)

        return self._run_write_tx(_tx)

    def increment_learning_use_batch(
        self,
        learning_ids: Sequence[str],
        delta: int = 1,
    ) -> int:
        """Increment ``use_count`` for multiple learning entries in a single transaction."""
        clean_ids = [str(lid or "").strip() for lid in learning_ids if str(lid or "").strip()]
        if not clean_ids:
            return 0
        step = max(1, int(delta))
        self._ensure_ready()

        def _tx(sess: Session) -> int:
            res = cast(
                CursorResult[Any],
                sess.execute(
                    update(soc_learnings_table)
                    .where(soc_learnings_table.c.id.in_(clean_ids))
                    .values(use_count=soc_learnings_table.c.use_count + step)
                ),
            )
            return int(res.rowcount or 0)

        return self._run_write_tx(_tx)

    def delete_learning(self, learning_id: str) -> bool:
        clean_id = str(learning_id or "").strip()
        if not clean_id:
            return False
        self._ensure_ready()

        def _tx(sess: Session) -> bool:
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(soc_learnings_table).where(soc_learnings_table.c.id == clean_id)
                ),
            )
            if self._dialect == "sqlite":
                sess.execute(
                    text("DELETE FROM soc_learnings_fts WHERE learning_id = :lid"),
                    {"lid": clean_id},
                )
            return bool(res.rowcount and res.rowcount > 0)

        return self._run_write_tx(_tx)

    # ------------------------------------------------------------------
    # Discovered Tenants Registry
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_discovered_tenant(row: Mapping[Any, Any]) -> dict[str, Any]:
        def _parse_list(key: str) -> list[str]:
            try:
                parsed = json.loads(row.get(key) or "[]")
            except ValueError:
                parsed = []
            if not isinstance(parsed, list):
                return []
            return [str(x).strip() for x in parsed if str(x).strip()]

        return {
            "tenant_id": str(row.get("tenant_id") or "").strip(),
            "display_name": str(row.get("display_name") or "").strip(),
            "tenant_field": str(row.get("tenant_field") or "tenant").strip() or "tenant",
            "aliases": _parse_list("aliases_json"),
            "sources": _parse_list("sources_json"),
            "indexes": _parse_list("indexes_json"),
            "s1_sites": _parse_list("s1_sites_json"),
            "hosts": _parse_list("hosts_json"),
            "users": _parse_list("users_json"),
            "roles": _parse_list("roles_json"),
            "first_seen_at": float(row.get("first_seen_at") or 0.0),
            "last_seen_at": float(row.get("last_seen_at") or 0.0),
            "updated_at": float(row.get("updated_at") or 0.0),
        }

    def upsert_discovered_tenant(
        self,
        *,
        tenant_id: str,
        display_name: str = "",
        tenant_field: str = "",
        aliases: Sequence[str] = (),
        sources: Sequence[str] = (),
        indexes: Sequence[str] = (),
        s1_sites: Sequence[str] = (),
        hosts: Sequence[str] = (),
        users: Sequence[str] = (),
        roles: Sequence[str] = (),
        seen_at: float | None = None,
    ) -> dict[str, Any] | None:
        """Insert or merge-update a discovered tenant record in ``discovered_tenants``."""
        raw_tid = str(redact_sensitive_data(str(tenant_id or "").strip(), preserve_env_var_refs=True)).strip()
        if not raw_tid:
            return None
        clean_tid = raw_tid[:256]
        clean_disp = str(redact_sensitive_data(str(display_name or "").strip(), preserve_env_var_refs=True)).strip()[:256]
        clean_tfield = str(redact_sensitive_data(str(tenant_field or "").strip(), preserve_env_var_refs=True)).strip()[:128]
        now = float(seen_at) if seen_at is not None else time.time()
        self._ensure_ready()

        def _merge_unique(existing_vals: Sequence[str], new_vals: Sequence[str], cap: int = 50) -> list[str]:
            out: list[str] = []
            seen_low: set[str] = set()
            for item in (*existing_vals, *new_vals):
                s = str(redact_sensitive_data(str(item or "").strip(), preserve_env_var_refs=True)).strip()
                if not s:
                    continue
                low = s.lower()
                if low in seen_low:
                    continue
                seen_low.add(low)
                out.append(s[:160])
                if len(out) >= cap:
                    break
            return out

        def _tx(sess: Session) -> dict[str, Any]:
            existing = sess.execute(
                select(discovered_tenants_table).where(
                    func.lower(discovered_tenants_table.c.tenant_id) == clean_tid.lower()
                )
            ).mappings().first()

            if existing is None:
                values = {
                    "tenant_id": clean_tid,
                    "display_name": clean_disp or clean_tid,
                    "tenant_field": clean_tfield or "tenant",
                    "aliases_json": _json_dumps_safe(_merge_unique((), aliases)),
                    "sources_json": _json_dumps_safe(_merge_unique((), sources)),
                    "indexes_json": _json_dumps_safe(_merge_unique((), indexes)),
                    "s1_sites_json": _json_dumps_safe(_merge_unique((), s1_sites)),
                    "hosts_json": _json_dumps_safe(_merge_unique((), hosts)),
                    "users_json": _json_dumps_safe(_merge_unique((), users)),
                    "roles_json": _json_dumps_safe(_merge_unique((), roles)),
                    "first_seen_at": now,
                    "last_seen_at": now,
                    "updated_at": time.time(),
                }
                sess.execute(insert(discovered_tenants_table).values(**values))
                saved = sess.execute(
                    select(discovered_tenants_table).where(discovered_tenants_table.c.tenant_id == clean_tid)
                ).mappings().one()
                return self._row_to_discovered_tenant(saved)

            ex = self._row_to_discovered_tenant(existing)
            canonical_tid = ex["tenant_id"]
            next_disp = clean_disp if (clean_disp and (not ex["display_name"] or ex["display_name"] == canonical_tid)) else ex["display_name"]
            next_tfield = clean_tfield if (clean_tfield and (not ex["tenant_field"] or ex["tenant_field"] == "tenant")) else ex["tenant_field"]
            values = {
                "display_name": next_disp or canonical_tid,
                "tenant_field": next_tfield or "tenant",
                "aliases_json": _json_dumps_safe(_merge_unique(ex["aliases"], aliases)),
                "sources_json": _json_dumps_safe(_merge_unique(ex["sources"], sources)),
                "indexes_json": _json_dumps_safe(_merge_unique(ex["indexes"], indexes)),
                "s1_sites_json": _json_dumps_safe(_merge_unique(ex["s1_sites"], s1_sites)),
                "hosts_json": _json_dumps_safe(_merge_unique(ex["hosts"], hosts)),
                "users_json": _json_dumps_safe(_merge_unique(ex["users"], users)),
                "roles_json": _json_dumps_safe(_merge_unique(ex["roles"], roles)),
                "last_seen_at": max(float(ex["last_seen_at"] or 0.0), now),
                "updated_at": time.time(),
            }
            sess.execute(
                update(discovered_tenants_table)
                .where(discovered_tenants_table.c.tenant_id == canonical_tid)
                .values(**values)
            )
            saved = sess.execute(
                select(discovered_tenants_table).where(discovered_tenants_table.c.tenant_id == canonical_tid)
            ).mappings().one()
            return self._row_to_discovered_tenant(saved)

        return self._run_write_tx(_tx)

    def list_discovered_tenants(self, *, limit: int = 500) -> list[dict[str, Any]]:
        """List discovered tenants ordered by most recently seen."""
        if limit <= 0:
            return []
        self._ensure_ready()
        stmt = (
            select(discovered_tenants_table)
            .order_by(
                discovered_tenants_table.c.last_seen_at.desc(),
                discovered_tenants_table.c.tenant_id.asc(),
            )
            .limit(int(limit))
        )
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_discovered_tenant(r) for r in rows]

    def get_discovered_tenant(self, tenant_id: str) -> dict[str, Any] | None:
        """Fetch a discovered tenant by ``tenant_id`` (case-insensitive)."""
        clean_tid = str(tenant_id or "").strip()
        if not clean_tid:
            return None
        self._ensure_ready()
        with self.session() as sess:
            row = sess.execute(
                select(discovered_tenants_table).where(
                    func.lower(discovered_tenants_table.c.tenant_id) == clean_tid.lower()
                )
            ).mappings().first()
        return self._row_to_discovered_tenant(row) if row is not None else None

    def clear_all_knowledge(self) -> dict[str, int]:
        """Delete all rows from ``soc_learning_revisions``, ``soc_learnings``, and ``discovered_tenants``."""
        self._ensure_ready()

        def _tx(sess: Session) -> dict[str, int]:
            revs = cast(CursorResult[Any], sess.execute(delete(soc_learning_revisions_table))).rowcount or 0
            learns = cast(CursorResult[Any], sess.execute(delete(soc_learnings_table))).rowcount or 0
            tenants = cast(CursorResult[Any], sess.execute(delete(discovered_tenants_table))).rowcount or 0
            if self._dialect == "sqlite":
                sess.execute(text("DELETE FROM soc_learnings_fts"))
            return {
                "soc_learning_revisions": int(revs),
                "soc_learnings": int(learns),
                "discovered_tenants": int(tenants),
            }

        return self._run_write_tx(_tx)

    def record_learning_revision(
        self,
        *,
        learning_id: str,
        action: str,
        actor: str = "",
        previous_content: str = "",
        new_content: str = "",
        previous_status: str = "",
        new_status: str = "",
        snapshot: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append an immutable revision entry for learning rollback & auditability."""
        self._ensure_ready()
        clean_id = str(learning_id or "").strip()
        now = time.time()
        redacted_snap_raw = redact_sensitive_data(
            dict(snapshot) if snapshot else {},
            preserve_env_var_refs=True,
        )
        redacted_snap = dict(redacted_snap_raw) if isinstance(redacted_snap_raw, Mapping) else {}

        def _tx(sess: Session) -> int:
            prev_rev = sess.execute(
                select(soc_learning_revisions_table.c.revision_no)
                .where(soc_learning_revisions_table.c.learning_id == clean_id)
                .order_by(soc_learning_revisions_table.c.revision_no.desc())
                .limit(1)
            ).first()
            n_rev = int(prev_rev[0]) + 1 if prev_rev is not None else 1
            sess.execute(
                insert(soc_learning_revisions_table).values(
                    learning_id=clean_id,
                    revision_no=n_rev,
                    action=str(action or "edit")[:64],
                    actor=str(redact_sensitive_data(actor or self._config.analyst_id))[:128],
                    previous_content=str(
                        redact_sensitive_data(previous_content or "", preserve_env_var_refs=True)
                    ),
                    new_content=str(
                        redact_sensitive_data(new_content or "", preserve_env_var_refs=True)
                    ),
                    previous_status=str(previous_status or "")[:32],
                    new_status=str(new_status or "")[:32],
                    snapshot_json=_json_dumps_safe(redacted_snap),
                    created_at=now,
                )
            )
            return n_rev

        next_rev = self._run_write_tx(_tx)
        return {
            "learning_id": clean_id,
            "revision_no": next_rev,
            "action": action,
            "created_at": now,
        }

    def get_learning_revisions(self, learning_id: str) -> list[dict[str, Any]]:
        clean_id = str(learning_id or "").strip()
        if not clean_id:
            return []
        self._ensure_ready()
        with self.session() as sess:
            rows = sess.execute(
                select(soc_learning_revisions_table)
                .where(soc_learning_revisions_table.c.learning_id == clean_id)
                .order_by(soc_learning_revisions_table.c.revision_no.desc())
            ).mappings().all()
        out: list[dict[str, Any]] = []
        for row in rows:
            try:
                snap = json.loads(row.get("snapshot_json") or "{}")
            except ValueError:
                snap = {}
            out.append(
                {
                    "learning_id": row["learning_id"],
                    "revision_no": int(row["revision_no"]),
                    "action": row["action"],
                    "actor": row["actor"],
                    "previous_content": row["previous_content"],
                    "new_content": row["new_content"],
                    "previous_status": row["previous_status"],
                    "new_status": row["new_status"],
                    "snapshot": snap if isinstance(snap, dict) else {},
                    "created_at": float(row["created_at"]),
                }
            )
        return out

    # ------------------------------------------------------------------
    # Idempotent Legacy File Migration & Rolling Retention Pruning
    # ------------------------------------------------------------------

    def migrate_legacy_files(self, cache_dir: Path | str) -> dict[str, int]:
        """Idempotently import ``alerts/*.json``, ``event_ai_panels.json``, ``ai_policy.json``, ``ai_audit.jsonl``."""
        self._ensure_ready()
        root = Path(cache_dir).expanduser()
        counts: dict[str, int] = {
            "alerts_sources": 0,
            "alert_items": 0,
            "events": 0,
            "panels": 0,
            "policies": 0,
            "audits": 0,
        }
        if not root.exists():
            return counts

        alerts_dir = root if root.name == "alerts" else (root / "alerts")
        if alerts_dir.is_dir():
            for json_path in sorted(alerts_dir.glob("*.json")):
                if json_path.name == "unavailable_images.json":
                    continue
                try:
                    raw_text = json_path.read_text(encoding="utf-8", errors="replace").strip()
                    if not raw_text:
                        continue
                    parsed = json.loads(raw_text)
                except Exception as exc:
                    logger.debug("Skipping unreadable legacy alert cache %s: %s", json_path, exc)
                    continue
                if not isinstance(parsed, Mapping):
                    continue
                raw_items = parsed.get("items")
                if not isinstance(raw_items, list):
                    continue
                source_name = str(parsed.get("source") or json_path.stem).strip() or json_path.stem
                timeframe = str(parsed.get("timeframe") or "last_24h").strip() or "last_24h"
                meta = parsed.get("meta")
                try:
                    fetched_at = float(parsed.get("fetched_at") or json_path.stat().st_mtime)
                except (TypeError, ValueError, OSError):
                    fetched_at = time.time()
                valid_items = [it for it in raw_items if isinstance(it, Mapping)]
                if self.get_alerts_snapshot(source_name) is None:
                    self.upsert_alerts_snapshot(
                        source_name,
                        valid_items,
                        timeframe=timeframe,
                        meta=meta if isinstance(meta, Mapping) else None,
                        fetched_at=fetched_at,
                    )
                    counts["alerts_sources"] += 1
                    counts["alert_items"] += len(valid_items)

        panels_path = root / "event_ai_panels.json"
        if panels_path.is_file():
            try:
                raw_text = panels_path.read_text(encoding="utf-8", errors="replace").strip()
                parsed_panels = json.loads(raw_text) if raw_text else None
            except Exception as exc:
                logger.debug("Skipping corrupt legacy event_ai_panels.json %s: %s", panels_path, exc)
                parsed_panels = None
            if isinstance(parsed_panels, Mapping):
                events_raw = parsed_panels.get("events")
                if isinstance(events_raw, Mapping):
                    for map_key, rec in events_raw.items():
                        if not isinstance(rec, Mapping):
                            continue
                        ev_candidate = rec.get("event")
                        ev_raw: Mapping[str, Any] = (
                            ev_candidate if isinstance(ev_candidate, Mapping) else rec
                        )
                        ev_dict = dict(ev_raw)
                        ev_key = str(ev_dict.get("event_key") or map_key or "").strip()
                        if not ev_key:
                            continue
                        ev_dict["event_key"] = ev_key
                        if self.get_unique_event(ev_key) is None:
                            if self.upsert_unique_event(ev_dict):
                                counts["events"] += 1
                        panels_raw = rec.get("panels")
                        if isinstance(panels_raw, list):
                            existing_ids = {
                                str(p.get("entry_id") or "")
                                for p in self.get_event_panels(ev_key)
                            }
                            for p_raw in panels_raw:
                                if not isinstance(p_raw, Mapping):
                                    continue
                                pid = str(p_raw.get("entry_id") or "").strip()
                                if pid and pid in existing_ids:
                                    continue
                                self.add_event_panel(ev_key, p_raw)
                                if pid:
                                    existing_ids.add(pid)
                                counts["panels"] += 1

        policy_path = root / "ai_policy.json"
        if policy_path.is_file():
            try:
                raw_text = policy_path.read_text(encoding="utf-8", errors="replace").strip()
                parsed_policy = json.loads(raw_text) if raw_text else None
            except Exception as exc:
                logger.debug("Skipping corrupt legacy ai_policy.json %s: %s", policy_path, exc)
                parsed_policy = None
            if isinstance(parsed_policy, Mapping) and self.load_ai_policy() is None:
                from soclens.agent.policy import AIPolicyConfig

                normalized_pol = AIPolicyConfig.from_dict(parsed_policy)
                self.save_ai_policy(normalized_pol.to_dict())
                counts["policies"] += 1

        audit_path = root / "ai_audit.jsonl"
        if audit_path.is_file():
            try:
                lines = audit_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError as exc:
                logger.debug("Skipping unreadable legacy ai_audit.jsonl %s: %s", audit_path, exc)
                lines = []
            parsed_entries: list[AuditEntry] = []
            seen_file_ids: set[str] = set()
            for line in lines:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    raw_obj = json.loads(stripped)
                except ValueError:
                    continue
                if not isinstance(raw_obj, Mapping):
                    continue
                entry = AuditEntry.from_dict(raw_obj)
                if entry is None:
                    continue
                eid = entry.entry_id.strip() if isinstance(entry.entry_id, str) else ""
                if not eid:
                    eid = uuid.uuid4().hex[:16]
                if eid in seen_file_ids:
                    continue
                seen_file_ids.add(eid)
                parsed_entries.append(
                    AuditEntry(
                        entry_id=eid,
                        timestamp=entry.timestamp,
                        run_id=entry.run_id,
                        event_key=entry.event_key,
                        provider=entry.provider,
                        mode=entry.mode,
                        event_type=entry.event_type,
                        tool_name=entry.tool_name,
                        allowed=entry.allowed,
                        reason=entry.reason,
                        payload=entry.payload,
                        analyst_id=entry.analyst_id,
                        workstation_id=entry.workstation_id,
                    )
                )
            if parsed_entries:
                def _audit_tx(sess: Session) -> int:
                    existing_audit_ids = {
                        str(r[0])
                        for r in sess.execute(select(audit_logs_table.c.entry_id)).all()
                    }
                    audit_rows: list[dict[str, Any]] = []
                    for entry in parsed_entries:
                        if entry.entry_id in existing_audit_ids:
                            continue
                        existing_audit_ids.add(entry.entry_id)
                        ts_str = (
                            entry.timestamp.strip()
                            if isinstance(entry.timestamp, str)
                            else ""
                        )
                        if not ts_str:
                            ts_str = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
                        created_at = _parse_timestamp_epoch(ts_str, fallback=time.time())
                        raw_payload = (
                            dict(entry.payload)
                            if isinstance(entry.payload, Mapping)
                            else {}
                        )
                        redacted_payload_obj = redact_sensitive_data(raw_payload)
                        redacted_payload: dict[str, Any] = (
                            dict(redacted_payload_obj)
                            if isinstance(redacted_payload_obj, Mapping)
                            else {}
                        )
                        analyst_id = (
                            getattr(entry, "analyst_id", "") or ""
                        ).strip() or self._config.analyst_id
                        workstation_id = (
                            getattr(entry, "workstation_id", "") or ""
                        ).strip() or self._config.workstation_id
                        sanitized_entry = AuditEntry(
                            entry_id=entry.entry_id,
                            timestamp=ts_str,
                            run_id=str(entry.run_id or "")[:128],
                            event_key=str(redact_sensitive_data(entry.event_key or ""))[:512],
                            provider=str(redact_sensitive_data(entry.provider or ""))[:64],
                            mode=str(entry.mode or "")[:64],
                            event_type=entry.event_type,
                            tool_name=str(redact_sensitive_data(entry.tool_name or ""))[:128],
                            allowed=entry.allowed,
                            reason=str(redact_sensitive_data(entry.reason or "")),
                            payload=redacted_payload,
                            analyst_id=str(redact_sensitive_data(analyst_id))[:128],
                            workstation_id=str(redact_sensitive_data(workstation_id))[:128],
                        )
                        audit_rows.append(
                            {
                                "entry_id": sanitized_entry.entry_id,
                                "profile_name": self._effective_profile(),
                                "timestamp": sanitized_entry.timestamp,
                                "created_at": created_at,
                                "run_id": sanitized_entry.run_id,
                                "event_key": sanitized_entry.event_key,
                                "provider": sanitized_entry.provider,
                                "mode": sanitized_entry.mode,
                                "event_type": sanitized_entry.event_type[:64],
                                "tool_name": sanitized_entry.tool_name,
                                "allowed": sanitized_entry.allowed,
                                "reason": sanitized_entry.reason,
                                "payload_json": _json_dumps_safe(sanitized_entry.payload),
                                "ocsf_json": _json_dumps_safe(sanitized_entry.to_ocsf()),
                                "analyst_id": sanitized_entry.analyst_id,
                                "workstation_id": sanitized_entry.workstation_id,
                            }
                        )
                    if audit_rows:
                        self._insert_audit_rows(sess, audit_rows)
                    return len(audit_rows)

                counts["audits"] += self._run_write_tx(_audit_tx)

        return counts

    def prune_expired(
        self,
        *,
        retention_days: int | None = None,
        alert_max_days: int | None = None,
    ) -> dict[str, int]:
        """Prune historical alerts, IOC sightings, panels, and audit logs older than ``retention_days``.

        When ``alert_max_days`` is provided (e.g. 30 days max DB alert cache), alert history and
        cached ``alert_snapshots`` items are capped at ``min(retention_days, alert_max_days)``.
        Never deletes ``soc_learnings`` with ``source == "base_seed"`` or ``pinned == True``.
        """
        eff_days = self._config.retention_days if retention_days is None else int(retention_days)
        if eff_days <= 0:
            return {
                "alerts_history": 0,
                "alert_snapshots_items_pruned": 0,
                "ioc_sightings": 0,
                "event_ai_panels": 0,
                "unique_events": 0,
                "audit_logs": 0,
            }
        self._ensure_ready()
        now_ts = time.time()
        cutoff = now_ts - (eff_days * 86400.0)
        if alert_max_days is not None and int(alert_max_days) > 0:
            eff_alert_days = min(eff_days, int(alert_max_days))
            alert_cutoff = now_ts - (eff_alert_days * 86400.0)
            alert_filter = or_(
                alerts_history_table.c.fetched_at < alert_cutoff,
                alerts_history_table.c.occurred_at < alert_cutoff,
            )
        else:
            eff_alert_days = eff_days
            alert_cutoff = cutoff
            alert_filter = alerts_history_table.c.fetched_at < alert_cutoff

        def _tx(sess: Session) -> dict[str, int]:
            counts_out: dict[str, int] = {}
            if self._dialect == "sqlite":
                expired_alert_ids = [
                    int(r[0])
                    for r in sess.execute(
                        select(alerts_history_table.c.id).where(alert_filter)
                    ).all()
                ]
                if expired_alert_ids:
                    for rid in expired_alert_ids:
                        sess.execute(
                            text("DELETE FROM alerts_history_fts WHERE alert_row_id = :rid"),
                            {"rid": rid},
                        )
            res_alerts = cast(
                CursorResult[Any],
                sess.execute(delete(alerts_history_table).where(alert_filter)),
            )
            counts_out["alerts_history"] = int(res_alerts.rowcount or 0)

            snap_items_pruned = 0
            if alert_max_days is not None and int(alert_max_days) > 0:
                from soclens.events import (
                    canonical_timeframe_for_seconds,
                    filter_items_within_max_age,
                    normalize_covered_ranges,
                    timeframe_window_seconds,
                )

                max_alert_secs = float(eff_alert_days * 86400.0)
                snap_rows = (
                    sess.execute(
                        select(
                            alert_snapshots_table.c.profile_name,
                            alert_snapshots_table.c.source,
                            alert_snapshots_table.c.timeframe,
                            alert_snapshots_table.c.meta_json,
                            alert_snapshots_table.c.items_json,
                        )
                    )
                    .mappings()
                    .all()
                )
                for srow in snap_rows:
                    try:
                        raw_items = json.loads(srow["items_json"] or "[]")
                    except ValueError:
                        continue
                    if not isinstance(raw_items, list):
                        continue
                    kept_items = filter_items_within_max_age(
                        raw_items, max_age_seconds=max_alert_secs, now=now_ts
                    )
                    try:
                        meta_obj = json.loads(srow["meta_json"] or "{}")
                        if not isinstance(meta_obj, dict):
                            meta_obj = {}
                    except ValueError:
                        meta_obj = {}
                    meta_changed = False
                    if "covered_seconds" in meta_obj and meta_obj["covered_seconds"] is not None:
                        try:
                            cov_s = float(meta_obj["covered_seconds"])
                            if cov_s > max_alert_secs:
                                meta_obj["covered_seconds"] = max_alert_secs
                                meta_obj["covered_timeframe"] = canonical_timeframe_for_seconds(max_alert_secs)
                                meta_changed = True
                        except (TypeError, ValueError):
                            pass
                    if "covered_ranges" in meta_obj:
                        norm_ranges = normalize_covered_ranges(
                            meta_obj["covered_ranges"],
                            min_epoch=alert_cutoff,
                            max_epoch=now_ts,
                        )
                        if norm_ranges != meta_obj["covered_ranges"]:
                            meta_obj["covered_ranges"] = norm_ranges
                            meta_changed = True
                    trimmed_cnt = max(0, len(raw_items) - len(kept_items))
                    cur_tf_str = str(srow.get("timeframe") or "")
                    cur_tf_secs = timeframe_window_seconds(cur_tf_str)
                    if (
                        not meta_obj.get("covered_timeframe")
                        and ((cur_tf_secs is not None and cur_tf_secs > max_alert_secs) or cur_tf_str == "any")
                    ):
                        meta_obj["covered_seconds"] = max_alert_secs
                        meta_obj["covered_timeframe"] = canonical_timeframe_for_seconds(max_alert_secs)
                        meta_changed = True
                    if trimmed_cnt > 0 or meta_changed:
                        snap_items_pruned += trimmed_cnt
                        upd_vals: dict[str, Any] = {
                            "items_json": _json_dumps_safe(kept_items),
                            "meta_json": _json_dumps_safe(meta_obj),
                            "updated_at": now_ts,
                        }
                        if meta_obj.get("covered_timeframe"):
                            upd_vals["timeframe"] = str(meta_obj["covered_timeframe"])
                        sess.execute(
                            update(alert_snapshots_table)
                            .where(
                                and_(
                                    alert_snapshots_table.c.profile_name
                                    == str(srow.get("profile_name") or "default"),
                                    alert_snapshots_table.c.source == srow["source"],
                                )
                            )
                            .values(**upd_vals)
                        )
            counts_out["alert_snapshots_items_pruned"] = snap_items_pruned

            res_iocs = cast(
                CursorResult[Any],
                sess.execute(
                    delete(ioc_sightings_table).where(ioc_sightings_table.c.last_seen_at < cutoff)
                ),
            )
            counts_out["ioc_sightings"] = int(res_iocs.rowcount or 0)

            res_panels = cast(
                CursorResult[Any],
                sess.execute(
                    delete(event_ai_panels_table).where(event_ai_panels_table.c.created_at < cutoff)
                ),
            )
            counts_out["event_ai_panels"] = int(res_panels.rowcount or 0)

            remaining_panel_keys = select(event_ai_panels_table.c.event_key).distinct()
            res_events = cast(
                CursorResult[Any],
                sess.execute(
                    delete(unique_events_table).where(
                        and_(
                            unique_events_table.c.updated_at < cutoff,
                            ~unique_events_table.c.event_key.in_(remaining_panel_keys),
                        )
                    )
                ),
            )
            counts_out["unique_events"] = int(res_events.rowcount or 0)

            res_audits = cast(
                CursorResult[Any],
                sess.execute(
                    delete(audit_logs_table).where(audit_logs_table.c.created_at < cutoff)
                ),
            )
            counts_out["audit_logs"] = int(res_audits.rowcount or 0)
            return counts_out

        return self._run_write_tx(_tx)

    # ------------------------------------------------------------------
