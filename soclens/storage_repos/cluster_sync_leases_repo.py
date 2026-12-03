"""StorageManager domain repository mixin: ClusterSyncLeasesRepoMixin."""

from __future__ import annotations

import logging
import time
from typing import Any, TypeVar, cast

from sqlalchemy import (
    and_,
    delete,
    func,
    insert,
    or_,
    select,
    update,
)
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from soclens.agent.audit import redact_sensitive_data
from soclens.platform.identity import normalize_analyst_id
from soclens.storage_repos.query_telemetry_repo import QueryTelemetryRepoMixin
from soclens.storage_repos.tables import (
    ai_runs_table,
    alert_snapshots_table,
    chat_live_states_table,
    discovered_tenants_table,
    event_ai_panels_table,
    freeform_messages_table,
    freeform_threads_table,
    queue_item_chats_table,
    rf_user_mappings_table,
    sync_leases_table,
    ui_branding_table,
    user_credentials_table,
    user_profiles_table,
)

_PyList = list
_T = TypeVar("_T")
logger = logging.getLogger("soclens.storage_repos")


class ClusterSyncLeasesRepoMixin(QueryTelemetryRepoMixin):
    def list_profile_share_users(self, profile_name: str | None = None) -> _PyList[dict[str, str]]:
        """Return known analysts/users in the given profile for targeted chat sharing."""
        self._ensure_ready()
        clean_prof = str(profile_name or self.config.profile_name or "default").strip() or "default"
        by_id: dict[str, dict[str, str]] = {}
        with self.session() as sess:
            for r in sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                )
            ).all():
                aid = normalize_analyst_id(str(r[0] or ""))
                if aid:
                    by_id[aid] = {"analyst_id": aid, "display_name": str(r[1] or "")}
            for r in sess.execute(
                select(user_credentials_table.c.analyst_id)
                .where(user_credentials_table.c.profile_name == clean_prof)
                .distinct()
            ).all():
                aid = normalize_analyst_id(str(r[0] or ""))
                if aid and aid not in by_id:
                    by_id[aid] = {"analyst_id": aid, "display_name": ""}
            for r in sess.execute(
                select(freeform_threads_table.c.owner_id)
                .where(freeform_threads_table.c.profile_name == clean_prof)
                .distinct()
            ).all():
                aid = normalize_analyst_id(str(r[0] or ""))
                if aid and aid not in by_id:
                    by_id[aid] = {"analyst_id": aid, "display_name": ""}
        return sorted(by_id.values(), key=lambda x: x["analyst_id"])

    def get_live_sync_watermark(
        self,
        *,
        viewer_id: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Return compact change signatures for multi-instance PostgreSQL/SQLite live sync."""
        self._ensure_ready()
        prof = self._effective_profile(profile_name)
        eff_viewer = (
            str(viewer_id).strip()
            if viewer_id is not None
            else str(self._config.analyst_id or "").strip()
        )
        norm_viewer = eff_viewer.lower()
        now = time.time()
        cache_key = (prof, norm_viewer)
        sqlite_tok = self._get_sqlite_change_token()
        if sqlite_tok is not None:
            cached = self._watermark_cache.get(cache_key)
            if cached is not None:
                c_tok, c_snap = cached
                if (
                    c_tok == sqlite_tok
                    and not c_snap.get("live_states")
                    and not c_snap.get("sync_leases")
                    and not any(
                        isinstance(v, tuple) and len(v) >= 4 and v[3] in ("queued", "running", "cancelling")
                        for v in (c_snap.get("ai_runs") or {}).values()
                    )
                ):
                    return dict(c_snap)

        def _read(sess: Session) -> dict[str, Any]:
            t_stmt = select(
                freeform_threads_table.c.id,
                freeform_threads_table.c.updated_at,
                freeform_threads_table.c.is_shared,
                freeform_threads_table.c.shared_with_json,
                freeform_threads_table.c.owner_id,
                freeform_threads_table.c.title,
            ).where(freeform_threads_table.c.profile_name == prof)
            if norm_viewer:
                t_stmt = t_stmt.where(
                    or_(
                        func.lower(freeform_threads_table.c.owner_id) == norm_viewer,
                        freeform_threads_table.c.is_shared.is_(True),
                    )
                )
            else:
                t_stmt = t_stmt.where(freeform_threads_table.c.is_shared.is_(True))
            t_stmt = t_stmt.order_by(freeform_threads_table.c.updated_at.desc()).limit(100)
            t_rows = [
                r
                for r in sess.execute(t_stmt).mappings().all()
                if self._thread_visible_to(r, eff_viewer)
            ]

            thread_ids = [str(r["id"]) for r in t_rows]
            msg_counts: dict[str, int] = {}
            if thread_ids:
                cnt_rows = sess.execute(
                    select(
                        freeform_messages_table.c.thread_id,
                        func.count(freeform_messages_table.c.id),
                    )
                    .where(freeform_messages_table.c.thread_id.in_(thread_ids))
                    .group_by(freeform_messages_table.c.thread_id)
                ).all()
                msg_counts = {str(tid): int(cnt) for tid, cnt in cnt_rows}

            qc_rows = (
                sess.execute(
                    select(
                        queue_item_chats_table.c.chat_id,
                        queue_item_chats_table.c.event_key,
                        queue_item_chats_table.c.title,
                        queue_item_chats_table.c.updated_at,
                    )
                    .where(queue_item_chats_table.c.profile_name == prof)
                    .order_by(queue_item_chats_table.c.updated_at.desc())
                    .limit(100)
                )
                .mappings()
                .all()
            )

            panel_rows = sess.execute(
                select(
                    event_ai_panels_table.c.event_key,
                    func.count(event_ai_panels_table.c.entry_id).label("cnt"),
                    func.max(event_ai_panels_table.c.created_at).label("max_cr"),
                )
                .where(event_ai_panels_table.c.profile_name == prof)
                .group_by(event_ai_panels_table.c.event_key)
                .order_by(func.max(event_ai_panels_table.c.created_at).desc())
                .limit(100)
            ).all()

            live_rows = (
                sess.execute(
                    select(chat_live_states_table)
                    .where(
                        and_(
                            chat_live_states_table.c.profile_name == prof,
                            chat_live_states_table.c.expires_at > now,
                        )
                    )
                    .order_by(chat_live_states_table.c.updated_at.asc())
                )
                .mappings()
                .all()
            )

            snap_rows = (
                sess.execute(
                    select(
                        alert_snapshots_table.c.source,
                        alert_snapshots_table.c.timeframe,
                        alert_snapshots_table.c.fetched_at,
                        alert_snapshots_table.c.updated_at,
                    ).where(alert_snapshots_table.c.profile_name == prof)
                )
                .mappings()
                .all()
            )

            lease_rows = (
                sess.execute(
                    select(sync_leases_table).where(
                        and_(
                            sync_leases_table.c.scope == "alert_refresh",
                            sync_leases_table.c.status == "running",
                            sync_leases_table.c.expires_at > now,
                        )
                    )
                )
                .mappings()
                .all()
            )

            fast_poll_rows = (
                sess.execute(
                    select(sync_leases_table).where(
                        sync_leases_table.c.scope == "alert_15m_poll"
                    )
                )
                .mappings()
                .all()
            )

            branding_row = sess.execute(
                select(
                    ui_branding_table.c.updated_at,
                    ui_branding_table.c.updated_by,
                ).where(ui_branding_table.c.profile_name == prof)
            ).first()
            ai_run_rows = (
                sess.execute(
                    select(
                        ai_runs_table.c.run_id,
                        ai_runs_table.c.scope_type,
                        ai_runs_table.c.scope_id,
                        ai_runs_table.c.sub_id,
                        ai_runs_table.c.status,
                        ai_runs_table.c.phase,
                        ai_runs_table.c.active_tool,
                        ai_runs_table.c.updated_at,
                    )
                    .where(
                        and_(
                            ai_runs_table.c.profile_name == prof,
                            or_(
                                ai_runs_table.c.status.in_(("queued", "running", "cancelling")),
                                ai_runs_table.c.updated_at >= (now - 180.0),
                            ),
                        )
                    )
                    .order_by(ai_runs_table.c.updated_at.desc())
                    .limit(100)
                )
                .mappings()
                .all()
            )
            return {
                "threads": {
                    str(r["id"]): (
                        str(r["updated_at"] or ""),
                        bool(r.get("is_shared")),
                        str(r.get("title") or ""),
                        msg_counts.get(str(r["id"]), 0),
                    )
                    for r in t_rows
                },
                "queue_chats": {
                    f"{str(r['event_key'] or '')}::{str(r['chat_id'])}": (
                        str(r["event_key"] or ""),
                        str(r["chat_id"] or ""),
                        str(r["title"] or ""),
                        str(r["updated_at"] or ""),
                    )
                    for r in qc_rows
                },
                "panels": {
                    str(ev_key): (int(cnt or 0), float(max_cr or 0.0))
                    for ev_key, cnt, max_cr in panel_rows
                },
                "live_states": {
                    str(r["live_key"]): self._row_to_live_state(r) for r in live_rows
                },
                "alert_snapshots": {
                    str(r["source"]): (
                        str(r.get("timeframe") or "last_24h"),
                        float(r.get("fetched_at") or 0.0),
                        float(r.get("updated_at") or 0.0),
                    )
                    for r in snap_rows
                },
                "sync_leases": {
                    str(r["lease_key"]): self._row_to_sync_lease(r) for r in lease_rows
                },
                "fast_poll_leases": {
                    str(r["lease_key"]): self._row_to_sync_lease(r) for r in fast_poll_rows
                },
                "ui_branding": (
                    (float(branding_row[0] or 0.0), str(branding_row[1] or ""))
                    if branding_row is not None
                    else None
                ),
                "ai_runs": {
                    str(r["run_id"]): (
                        str(r["scope_type"] or ""),
                        str(r["scope_id"] or ""),
                        str(r["sub_id"] or ""),
                        str(r["status"] or ""),
                        str(r["phase"] or ""),
                        str(r["active_tool"] or ""),
                        float(r["updated_at"] or 0.0),
                    )
                    for r in ai_run_rows
                },
            }

        result = self._run_read_op(_read)
        if sqlite_tok is not None:
            post_tok = self._get_sqlite_change_token()
            if post_tok == sqlite_tok:
                self._watermark_cache[cache_key] = (sqlite_tok, result)
        return result

    def get_runtime_status_metadata(
        self,
        analyst_id: str | None = None,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Fetch branding, profile summaries, credential count, and tenant count in one DB session."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        clean_id = normalize_analyst_id(analyst_id or "")
        def _read(sess: Session) -> dict[str, Any]:
            branding_row = sess.execute(
                select(
                    ui_branding_table.c.branding_json,
                    ui_branding_table.c.updated_by,
                    ui_branding_table.c.updated_at,
                ).where(ui_branding_table.c.profile_name == prof)
            ).first()
            profile_rows = sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                    user_profiles_table.c.password_hash,
                ).order_by(user_profiles_table.c.analyst_id)
            ).all()
            cred_count = 0
            if clean_id:
                cred_count = int(
                    sess.execute(
                        select(func.count(user_credentials_table.c.id)).where(
                            and_(
                                user_credentials_table.c.analyst_id == clean_id,
                                user_credentials_table.c.profile_name == prof,
                                user_credentials_table.c.secret_enc != "",
                            )
                        )
                    ).scalar_one()
                    or 0
                )
            tenants_cnt = int(
                sess.execute(
                    select(func.count(discovered_tenants_table.c.tenant_id))
                ).scalar_one()
                or 0
            )
            return {
                "branding_row": branding_row,
                "profile_rows": profile_rows,
                "cred_count": cred_count,
                "tenants_cnt": tenants_cnt,
            }

        meta = self._run_read_op(_read)
        branding_row = meta["branding_row"]
        profile_rows = meta["profile_rows"]
        cred_count = meta["cred_count"]
        tenants_cnt = meta["tenants_cnt"]
        known_profiles = [
            {
                "analyst_id": str(r[0]),
                "display_name": str(r[1] or ""),
                "password_configured": bool(str(r[2] or "").strip()),
            }
            for r in profile_rows
            if r[0]
        ]
        return {
            "branding": self._decode_ui_branding_row(prof, branding_row),
            "any_user_password_configured": any(p["password_configured"] for p in known_profiles),
            "known_user_profiles": known_profiles,
            "user_cred_db_count": cred_count,
            "discovered_tenants_count": min(500, tenants_cnt),
        }

    def get_user_profile_bundle(
        self,
        analyst_id: str,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Fetch user profile, known profiles, RF mapping, and credential metadata in one session."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        clean_prof = str(profile_name or self._config.profile_name or "default").strip() or "default"
        with self.session() as sess:
            prof_rows = sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                    user_profiles_table.c.password_hash,
                    user_profiles_table.c.splunk_es_user,
                    user_profiles_table.c.rf_user,
                    user_profiles_table.c.token_expiry_warn_days,
                    user_profiles_table.c.created_at,
                    user_profiles_table.c.updated_at,
                ).order_by(user_profiles_table.c.analyst_id)
            ).all()
            rf_row = (
                sess.execute(
                    select(rf_user_mappings_table).where(
                        and_(
                            rf_user_mappings_table.c.analyst_id == clean_id,
                            rf_user_mappings_table.c.instance_id == "primary",
                        )
                    )
                )
                .mappings()
                .first()
                if clean_id
                else None
            )
            cred_rows = (
                sess.execute(
                    select(
                        user_credentials_table.c.profile_name,
                        user_credentials_table.c.service,
                        user_credentials_table.c.instance_id,
                        user_credentials_table.c.username,
                        user_credentials_table.c.secret_enc,
                        user_credentials_table.c.input_at,
                        user_credentials_table.c.expires_at,
                        user_credentials_table.c.updated_at,
                    )
                    .where(user_credentials_table.c.analyst_id == clean_id)
                    .order_by(
                        user_credentials_table.c.profile_name,
                        user_credentials_table.c.service,
                        user_credentials_table.c.instance_id,
                    )
                ).all()
                if clean_id
                else []
            )

        known_profiles: list[dict[str, Any]] = []
        active_profile: dict[str, Any] | None = None
        for r in prof_rows:
            aid = str(r[0] or "")
            if not aid:
                continue
            item_p = {
                "analyst_id": aid,
                "display_name": str(r[1] or ""),
                "password_configured": bool(str(r[2] or "").strip()),
                "splunk_es_user": str(r[3] or ""),
                "rf_user": str(r[4] or ""),
                "token_expiry_warn_days": int(r[5] if r[5] is not None else 14),
                "created_at": float(r[6] or 0.0),
                "updated_at": float(r[7] or 0.0),
            }
            known_profiles.append(item_p)
            if clean_id and aid == clean_id:
                active_profile = item_p

        raw_creds: list[dict[str, Any]] = []
        other_by_prof: dict[str, dict[str, Any]] = {}
        for r in cred_rows:
            pname = str(r[0] or "default").strip() or "default"
            enc = str(r[4] or "")
            if pname == clean_prof:
                raw_creds.append(
                    {
                        "profile_name": clean_prof,
                        "service": str(r[1]),
                        "instance_id": str(r[2]),
                        "username": str(r[3] or ""),
                        "cred_configured": bool(enc),
                        "input_at": float(r[5] or 0.0),
                        "expires_at": float(r[6]) if r[6] is not None else None,
                        "updated_at": float(r[7] or 0.0),
                    }
                )
            elif enc.strip():
                rec = other_by_prof.setdefault(
                    pname, {"profile_name": pname, "count": 0, "services": []}
                )
                rec["count"] = int(rec["count"]) + 1
                svc = str(r[1] or "").strip()
                if svc and svc not in rec["services"]:
                    rec["services"].append(svc)

        return {
            "any_user_password_configured": any(
                bool(p.get("password_configured")) for p in known_profiles
            ),
            "known_user_profiles": known_profiles,
            "profile": active_profile,
            "rf_user_mapping": self._row_to_rf_user_mapping(rf_row) if rf_row is not None else None,
            "raw_creds": raw_creds,
            "other_profiles_with_credentials": list(other_by_prof.values()),
        }

    def get_cluster_status_snapshot(
        self,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Fetch sync leases, peers, snapshot ages, and live chat states in a single session."""
        now = time.time()
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        with self.session() as sess:
            lease_rows = (
                sess.execute(
                    select(sync_leases_table).order_by(sync_leases_table.c.started_at.asc())
                )
                .mappings()
                .all()
            )
            snap_rows = (
                sess.execute(
                    select(
                        alert_snapshots_table.c.source,
                        alert_snapshots_table.c.timeframe,
                        alert_snapshots_table.c.fetched_at,
                        alert_snapshots_table.c.updated_at,
                    ).where(alert_snapshots_table.c.profile_name == clean_prof)
                )
                .mappings()
                .all()
            )
            live_rows = (
                sess.execute(
                    select(chat_live_states_table)
                    .where(
                        and_(
                            chat_live_states_table.c.profile_name == clean_prof,
                            chat_live_states_table.c.expires_at > now,
                        )
                    )
                    .order_by(chat_live_states_table.c.updated_at.asc())
                )
                .mappings()
                .all()
            )

        all_leases = [self._row_to_sync_lease(r) for r in lease_rows]
        peers = [
            lease
            for lease in all_leases
            if lease["scope"] == "peer_heartbeat"
            and lease["status"] == "alive"
            and lease["expires_at"] > now
        ]
        peers.sort(key=lambda r: (float(r.get("started_at") or 0.0), str(r.get("instance_id") or "")))
        return {
            "peers": peers,
            "all_leases": all_leases,
            "alert_snapshots": {
                str(r["source"]): (
                    str(r.get("timeframe") or "last_24h"),
                    float(r.get("fetched_at") or 0.0),
                    float(r.get("updated_at") or 0.0),
                )
                for r in snap_rows
            },
            "live_states": [self._row_to_live_state(r) for r in live_rows],
        }

    @staticmethod
    def _row_to_sync_lease(row: Any) -> dict[str, Any]:
        return {
            "lease_key": str(row.get("lease_key") or ""),
            "scope": str(row.get("scope") or "alert_refresh"),
            "source": str(row.get("source") or ""),
            "timeframe": str(row.get("timeframe") or "last_24h"),
            "holder_id": str(row.get("holder_id") or ""),
            "workstation_id": str(row.get("workstation_id") or ""),
            "instance_id": str(row.get("instance_id") or ""),
            "status": str(row.get("status") or "idle"),
            "started_at": float(row.get("started_at") or 0.0),
            "updated_at": float(row.get("updated_at") or 0.0),
            "expires_at": float(row.get("expires_at") or 0.0),
            "last_fetched_at": float(row.get("last_fetched_at") or 0.0),
            "error_message": str(row.get("error_message") or ""),
        }

    def get_sync_lease(self, lease_key: str) -> dict[str, Any] | None:
        """Return the current sync lease record for ``lease_key`` or ``None``."""
        clean_key = str(lease_key or "").strip()[:128]
        if not clean_key:
            return None
        self._ensure_ready()
        with self.session() as sess:
            row = (
                sess.execute(
                    select(sync_leases_table).where(sync_leases_table.c.lease_key == clean_key)
                )
                .mappings()
                .first()
            )
        return self._row_to_sync_lease(row) if row is not None else None

    def list_sync_leases(self, *, scope: str | None = None) -> _PyList[dict[str, Any]]:
        """Return all sync lease records optionally filtered by ``scope``."""
        self._ensure_ready()
        stmt = select(sync_leases_table)
        if scope is not None:
            stmt = stmt.where(sync_leases_table.c.scope == str(scope).strip())
        stmt = stmt.order_by(sync_leases_table.c.started_at.asc())
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_sync_lease(r) for r in rows]

    def list_active_sync_leases(self, *, scope: str | None = None) -> _PyList[dict[str, Any]]:
        """Return all non-expired active (running) sync leases."""
        now = time.time()
        self._ensure_ready()
        stmt = select(sync_leases_table).where(
            and_(
                sync_leases_table.c.status == "running",
                sync_leases_table.c.expires_at > now,
            )
        )
        if scope is not None:
            stmt = stmt.where(sync_leases_table.c.scope == str(scope).strip())
        stmt = stmt.order_by(sync_leases_table.c.started_at.asc())
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_sync_lease(r) for r in rows]

    def try_acquire_sync_lease(
        self,
        lease_key: str,
        *,
        scope: str = "alert_refresh",
        source: str = "",
        timeframe: str = "last_24h",
        holder_id: str = "",
        workstation_id: str = "",
        instance_id: str = "",
        ttl_seconds: float = 60.0,
    ) -> tuple[bool, dict[str, Any]]:
        """Atomically acquire or renew a distributed sync lease across DB clients."""
        clean_key = str(lease_key or "").strip()[:128]
        if not clean_key:
            return False, {}
        clean_scope = str(scope or "alert_refresh").strip()[:64] or "alert_refresh"
        clean_src = str(source or "").strip()[:64]
        clean_tf = str(timeframe or "last_24h").strip()[:64] or "last_24h"
        clean_holder = str(holder_id or self._config.analyst_id or "").strip()[:128]
        clean_ws = str(workstation_id or self._config.workstation_id or "").strip()[:128]
        clean_inst = str(instance_id or "").strip()[:128]
        ttl = max(5.0, min(float(ttl_seconds), 600.0))
        self._ensure_ready()

        def _attempt_tx(sess: Session) -> tuple[bool, dict[str, Any]]:
            now = time.time()
            sel = select(sync_leases_table).where(sync_leases_table.c.lease_key == clean_key)
            if self._dialect in ("postgres", "mysql"):
                sel = sel.with_for_update()
            existing = sess.execute(sel).mappings().first()

            if existing is None:
                vals = {
                    "lease_key": clean_key,
                    "scope": clean_scope,
                    "source": clean_src,
                    "timeframe": clean_tf,
                    "holder_id": clean_holder,
                    "workstation_id": clean_ws,
                    "instance_id": clean_inst,
                    "status": "running",
                    "started_at": now,
                    "updated_at": now,
                    "expires_at": now + ttl,
                    "last_fetched_at": 0.0,
                    "error_message": "",
                }
                sess.execute(insert(sync_leases_table).values(**vals))
                return True, self._row_to_sync_lease(vals)

            cur = self._row_to_sync_lease(existing)
            is_held_by_other = (
                cur["status"] == "running"
                and cur["expires_at"] > now
                and (not clean_inst or cur["instance_id"] != clean_inst)
            )
            if is_held_by_other:
                return False, cur

            upd = {
                "scope": clean_scope,
                "source": clean_src,
                "timeframe": clean_tf,
                "holder_id": clean_holder,
                "workstation_id": clean_ws,
                "instance_id": clean_inst,
                "status": "running",
                "started_at": now,
                "updated_at": now,
                "expires_at": now + ttl,
                "error_message": "",
            }
            sess.execute(
                update(sync_leases_table)
                .where(sync_leases_table.c.lease_key == clean_key)
                .values(**upd)
            )
            merged = {**cur, **upd}
            return True, merged

        try:
            return self._run_write_tx(_attempt_tx)
        except IntegrityError:
            # Concurrent insert on Postgres/MySQL: row now exists, retry once with FOR UPDATE.
            return self._run_write_tx(_attempt_tx)

    def release_sync_lease(
        self,
        lease_key: str,
        *,
        instance_id: str = "",
        status: str = "idle",
        last_fetched_at: float | None = None,
        error_message: str = "",
    ) -> bool:
        """Release a distributed sync lease if owned by ``instance_id`` (or forced)."""
        clean_key = str(lease_key or "").strip()[:128]
        if not clean_key:
            return False
        clean_inst = str(instance_id or "").strip()[:128]
        clean_status = str(status or "idle").strip()[:32] or "idle"
        safe_err = str(redact_sensitive_data(error_message or ""))[:1000]
        now = time.time()
        self._ensure_ready()

        def _tx(sess: Session) -> bool:
            stmt = (
                update(sync_leases_table)
                .where(sync_leases_table.c.lease_key == clean_key)
            )
            if clean_inst:
                stmt = stmt.where(sync_leases_table.c.instance_id == clean_inst)
            vals: dict[str, Any] = {
                "status": clean_status,
                "updated_at": now,
                "expires_at": 0.0,
                "error_message": safe_err,
            }
            if last_fetched_at is not None:
                vals["last_fetched_at"] = float(last_fetched_at)
            res = cast(CursorResult[Any], sess.execute(stmt.values(**vals)))
            return int(res.rowcount or 0) > 0

        return self._run_write_tx(_tx)

    def upsert_sync_peer_heartbeat(
        self,
        instance_id: str,
        *,
        holder_id: str = "",
        workstation_id: str = "",
        ttl_seconds: float = 45.0,
    ) -> dict[str, Any]:
        """Register or renew this runtime instance as an active cluster peer."""
        clean_inst = str(instance_id or "").strip()[:128]
        if not clean_inst:
            return {}
        lease_key = f"peer:{clean_inst}"[:128]
        clean_holder = str(holder_id or self._config.analyst_id or "").strip()[:128]
        clean_ws = str(workstation_id or self._config.workstation_id or "").strip()[:128]
        ttl = max(10.0, min(float(ttl_seconds), 300.0))
        self._ensure_ready()

        def _tx(sess: Session) -> dict[str, Any]:
            now = time.time()
            sel = select(sync_leases_table).where(sync_leases_table.c.lease_key == lease_key)
            if self._dialect in ("postgres", "mysql"):
                sel = sel.with_for_update()
            existing = sess.execute(sel).mappings().first()
            if existing is None:
                vals = {
                    "lease_key": lease_key,
                    "scope": "peer_heartbeat",
                    "source": "",
                    "timeframe": "",
                    "holder_id": clean_holder,
                    "workstation_id": clean_ws,
                    "instance_id": clean_inst,
                    "status": "alive",
                    "started_at": now,
                    "updated_at": now,
                    "expires_at": now + ttl,
                    "last_fetched_at": 0.0,
                    "error_message": "",
                }
                sess.execute(insert(sync_leases_table).values(**vals))
                return self._row_to_sync_lease(vals)
            upd = {
                "scope": "peer_heartbeat",
                "holder_id": clean_holder,
                "workstation_id": clean_ws,
                "status": "alive",
                "updated_at": now,
                "expires_at": now + ttl,
            }
            sess.execute(
                update(sync_leases_table)
                .where(sync_leases_table.c.lease_key == lease_key)
                .values(**upd)
            )
            return {**self._row_to_sync_lease(existing), **upd}

        try:
            return self._run_write_tx(_tx)
        except IntegrityError:
            return self._run_write_tx(_tx)

    def remove_sync_peer_heartbeat(self, instance_id: str) -> bool:
        """Remove this instance's peer heartbeat row on clean shutdown."""
        clean_inst = str(instance_id or "").strip()[:128]
        if not clean_inst:
            return False
        lease_key = f"peer:{clean_inst}"[:128]
        self._ensure_ready()

        def _tx(sess: Session) -> bool:
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(sync_leases_table).where(sync_leases_table.c.lease_key == lease_key)
                ),
            )
            return int(res.rowcount or 0) > 0

        return self._run_write_tx(_tx)

    def list_active_sync_peers(self) -> _PyList[dict[str, Any]]:
        """List active connected instances in deterministic round-robin order."""
        now = time.time()
        self._ensure_ready()
        stmt = (
            select(sync_leases_table)
            .where(
                and_(
                    sync_leases_table.c.scope == "peer_heartbeat",
                    sync_leases_table.c.status == "alive",
                    sync_leases_table.c.expires_at > now,
                )
            )
            .order_by(sync_leases_table.c.started_at.asc(), sync_leases_table.c.instance_id.asc())
        )
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_sync_lease(r) for r in rows]
