"""StorageManager domain repository mixin: EntityGraphRepoMixin."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Mapping, Sequence
from typing import Any

from sqlalchemy import and_, delete, insert, or_, select, text, update
from sqlalchemy.orm import Session

from soclens.agent.audit import redact_sensitive_data
from soclens.storage_repos.migrations import emit_postgres_sync_notify
from soclens.storage_repos.personas_repo import PersonasRepoMixin
from soclens.storage_repos.tables import (
    soc_entities_table,
    soc_entity_edges_table,
)

_VOLATILE_1TO1_RELS: frozenset[str] = frozenset({"assigned_ip", "nat_translation_of"})
_SOURCE_RANK: dict[str, int] = {
    "manual_pin": 100,
    "splunk_es_asset": 80,
    "splunk_es_identity": 80,
    "splunk_es_risk": 75,
    "sentinelone": 70,
    "recorded_future": 65,
    "splunk_cim": 60,
    "passive_discovery": 50,
    "alias_resolver": 40,
}


class EntityGraphRepoMixin(PersonasRepoMixin):
    """Durable persistence for temporal SOC entities and edges."""

    @staticmethod
    def _row_to_entity_dict(row: Mapping[Any, Any]) -> dict[str, Any]:
        try:
            aliases = json.loads(row.get("aliases_json") or "[]")
        except ValueError:
            aliases = []
        try:
            attrs = json.loads(row.get("attributes_json") or "{}")
        except ValueError:
            attrs = {}
        return {
            "entity_id": str(row.get("entity_id") or ""),
            "entity_type": str(row.get("entity_type") or ""),
            "canonical_name": str(row.get("canonical_name") or ""),
            "display_name": str(row.get("display_name") or ""),
            "cim_entity_zone": str(row.get("cim_entity_zone") or ""),
            "aliases": [str(a) for a in aliases] if isinstance(aliases, list) else [],
            "attributes": dict(attrs) if isinstance(attrs, dict) else {},
            "tenant_id": str(row.get("tenant_id") or ""),
            "tenant_field": str(row.get("tenant_field") or ""),
            "source": str(row.get("source") or "passive_discovery"),
            "confidence": float(row.get("confidence") or 0.75),
            "locked": bool(row.get("locked", False)),
            "sighting_count": int(row.get("sighting_count") or 1),
            "first_seen_at": float(row.get("first_seen_at") or 0.0),
            "last_seen_at": float(row.get("last_seen_at") or 0.0),
            "updated_at": float(row.get("updated_at") or 0.0),
        }

    @staticmethod
    def _row_to_edge_dict(row: Mapping[Any, Any]) -> dict[str, Any]:
        try:
            ev = json.loads(row.get("evidence_json") or "{}")
        except ValueError:
            ev = {}
        vu = row.get("valid_until")
        return {
            "edge_id": str(row.get("edge_id") or ""),
            "src_entity_id": str(row.get("src_entity_id") or ""),
            "rel_type": str(row.get("rel_type") or ""),
            "dst_entity_id": str(row.get("dst_entity_id") or ""),
            "tenant_id": str(row.get("tenant_id") or ""),
            "cim_entity_zone": str(row.get("cim_entity_zone") or ""),
            "source_tool": str(row.get("source_tool") or ""),
            "evidence_event_key": str(row.get("evidence_event_key") or ""),
            "evidence": dict(ev) if isinstance(ev, dict) else {},
            "confidence": float(row.get("confidence") or 0.75),
            "observation_count": int(row.get("observation_count") or 1),
            "locked": bool(row.get("locked", False)),
            "first_seen_at": float(row.get("first_seen_at") or 0.0),
            "last_seen_at": float(row.get("last_seen_at") or 0.0),
            "valid_until": float(vu) if vu is not None else None,
        }

    def upsert_entity(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Insert or merge a SOC entity, honoring ``locked=True`` pins and source precedence."""
        self._ensure_ready()
        entity_id = str(payload.get("entity_id") or "").strip()[:256]
        if not entity_id:
            raise ValueError("entity_id is required")
        now = float(payload.get("event_epoch") or time.time())
        clean_type = str(payload.get("entity_type") or "unknown").strip()[:64]
        clean_name = str(
            redact_sensitive_data(str(payload.get("canonical_name") or "").strip(), preserve_env_var_refs=True)
        )[:256]
        clean_disp = str(
            redact_sensitive_data(str(payload.get("display_name") or clean_name).strip(), preserve_env_var_refs=True)
        )[:256]
        clean_zone = str(payload.get("cim_entity_zone") or "").strip()[:128]
        clean_tid = str(payload.get("tenant_id") or "").strip()[:256]
        clean_tfield = str(payload.get("tenant_field") or "").strip()[:128]
        clean_src = str(payload.get("source") or "passive_discovery").strip()[:64]
        conf = max(0.0, min(1.0, float(payload.get("confidence") or 0.75)))
        raw_aliases = payload.get("aliases") or []
        new_aliases = [
            str(redact_sensitive_data(str(a).strip(), preserve_env_var_refs=True))
            for a in raw_aliases
            if str(a).strip()
        ] if isinstance(raw_aliases, Sequence) and not isinstance(raw_aliases, (str, bytes)) else []
        raw_attrs = payload.get("attributes") or {}
        safe_attrs = redact_sensitive_data(dict(raw_attrs), preserve_env_var_refs=True)
        new_attrs = dict(safe_attrs) if isinstance(safe_attrs, Mapping) else {}

        def _tx(sess: Session) -> dict[str, Any]:
            existing = (
                sess.execute(select(soc_entities_table).where(soc_entities_table.c.entity_id == entity_id))
                .mappings()
                .first()
            )
            if existing is None:
                aliases_json = json.dumps(list(dict.fromkeys(new_aliases)), ensure_ascii=False)
                attrs_json = json.dumps(new_attrs, ensure_ascii=False, default=str)
                sess.execute(
                    insert(soc_entities_table).values(
                        entity_id=entity_id,
                        entity_type=clean_type,
                        canonical_name=clean_name,
                        display_name=clean_disp,
                        cim_entity_zone=clean_zone,
                        aliases_json=aliases_json,
                        attributes_json=attrs_json,
                        tenant_id=clean_tid,
                        tenant_field=clean_tfield,
                        source=clean_src,
                        confidence=conf,
                        locked=bool(payload.get("locked", False)),
                        sighting_count=1,
                        first_seen_at=now,
                        last_seen_at=now,
                        updated_at=time.time(),
                    )
                )
            else:
                ex_locked = bool(existing.get("locked", False))
                ex_aliases = json.loads(existing.get("aliases_json") or "[]")
                merged_aliases = list(dict.fromkeys([*(ex_aliases if isinstance(ex_aliases, list) else []), *new_aliases]))
                ex_attrs = json.loads(existing.get("attributes_json") or "{}")
                merged_attrs = dict(ex_attrs) if isinstance(ex_attrs, dict) else {}
                if not ex_locked:
                    for k, v in new_attrs.items():
                        if v is not None and v != "" and v != []:
                            merged_attrs[k] = v
                ex_rank = _SOURCE_RANK.get(str(existing.get("source") or ""), 10)
                new_rank = _SOURCE_RANK.get(clean_src, 10)
                eff_disp = str(existing.get("display_name") or "")
                if not ex_locked and clean_disp and (new_rank >= ex_rank or not eff_disp):
                    eff_disp = clean_disp
                eff_tid = str(existing.get("tenant_id") or "") or clean_tid
                eff_tfield = str(existing.get("tenant_field") or "") or clean_tfield
                eff_zone = str(existing.get("cim_entity_zone") or "") or clean_zone
                sess.execute(
                    update(soc_entities_table)
                    .where(soc_entities_table.c.entity_id == entity_id)
                    .values(
                        display_name=eff_disp,
                        cim_entity_zone=eff_zone,
                        aliases_json=json.dumps(merged_aliases, ensure_ascii=False),
                        attributes_json=json.dumps(merged_attrs, ensure_ascii=False, default=str),
                        tenant_id=eff_tid,
                        tenant_field=eff_tfield,
                        source=clean_src if (not ex_locked and new_rank >= ex_rank) else str(existing.get("source") or ""),
                        confidence=max(float(existing.get("confidence") or 0.0), conf),
                        sighting_count=int(existing.get("sighting_count") or 1) + 1,
                        last_seen_at=max(float(existing.get("last_seen_at") or 0.0), now),
                        updated_at=time.time(),
                    )
                )
                aliases_json = json.dumps(merged_aliases, ensure_ascii=False)
                attrs_json = json.dumps(merged_attrs, ensure_ascii=False, default=str)

            if self._dialect == "sqlite":
                sess.execute(text("DELETE FROM soc_entities_fts WHERE entity_id = :eid"), {"eid": entity_id})
                sess.execute(
                    text(
                        "INSERT INTO soc_entities_fts "
                        "(entity_id, entity_type, canonical_name, display_name, aliases_text, attributes_text) "
                        "VALUES (:eid, :etype, :cname, :dname, :aliases, :attrs)"
                    ),
                    {
                        "eid": entity_id,
                        "etype": clean_type,
                        "cname": clean_name,
                        "dname": clean_disp,
                        "aliases": aliases_json,
                        "attrs": attrs_json,
                    },
                )
            emit_postgres_sync_notify(sess, self._dialect, "entity_graph", extra={"entity_id": entity_id})
            saved = (
                sess.execute(select(soc_entities_table).where(soc_entities_table.c.entity_id == entity_id))
                .mappings()
                .one()
            )
            return self._row_to_entity_dict(saved)

        return self._run_write_tx(_tx)

    def upsert_edge(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Insert or increment an entity relationship edge, superseding volatile 1:1 edges."""
        self._ensure_ready()
        src_id = str(payload.get("src_entity_id") or "").strip()[:256]
        rel = str(payload.get("rel_type") or "").strip()[:64]
        dst_id = str(payload.get("dst_entity_id") or "").strip()[:256]
        if not src_id or not rel or not dst_id:
            raise ValueError("src_entity_id, rel_type, and dst_entity_id are required")
        now = float(payload.get("event_epoch") or time.time())
        clean_tid = str(payload.get("tenant_id") or "").strip()[:256]
        clean_zone = str(payload.get("cim_entity_zone") or "").strip()[:128]
        edge_id = str(payload.get("edge_id") or "").strip() or hashlib.sha256(
            f"{src_id}|{rel}|{dst_id}|{clean_tid}|{clean_zone}".encode()
        ).hexdigest()[:48]
        raw_ev = payload.get("evidence") or {}
        safe_ev = redact_sensitive_data(dict(raw_ev), preserve_env_var_refs=True)
        ev_dict = dict(safe_ev) if isinstance(safe_ev, Mapping) else {}

        def _tx(sess: Session) -> dict[str, Any]:
            # Temporal superseding for volatile 1:1 mappings (e.g. DHCP assigned_ip)
            if rel in _VOLATILE_1TO1_RELS:
                sup_stmt = (
                    update(soc_entity_edges_table)
                    .where(
                        and_(
                            soc_entity_edges_table.c.src_entity_id == src_id,
                            soc_entity_edges_table.c.rel_type == rel,
                            soc_entity_edges_table.c.dst_entity_id != dst_id,
                            soc_entity_edges_table.c.valid_until.is_(None),
                            soc_entity_edges_table.c.locked.is_(False),
                        )
                    )
                    .values(valid_until=now)
                )
                sess.execute(sup_stmt)

            existing = (
                sess.execute(select(soc_entity_edges_table).where(soc_entity_edges_table.c.edge_id == edge_id))
                .mappings()
                .first()
            )
            if existing is None:
                sess.execute(
                    insert(soc_entity_edges_table).values(
                        edge_id=edge_id,
                        src_entity_id=src_id,
                        rel_type=rel,
                        dst_entity_id=dst_id,
                        tenant_id=clean_tid,
                        cim_entity_zone=clean_zone,
                        source_tool=str(payload.get("source_tool") or "")[:128],
                        evidence_event_key=str(payload.get("evidence_event_key") or "")[:512],
                        evidence_json=json.dumps(ev_dict, ensure_ascii=False, default=str),
                        confidence=max(0.0, min(1.0, float(payload.get("confidence") or 0.75))),
                        observation_count=1,
                        locked=bool(payload.get("locked", False)),
                        first_seen_at=now,
                        last_seen_at=now,
                        valid_until=payload.get("valid_until"),
                    )
                )
            else:
                sess.execute(
                    update(soc_entity_edges_table)
                    .where(soc_entity_edges_table.c.edge_id == edge_id)
                    .values(
                        observation_count=int(existing.get("observation_count") or 1) + 1,
                        last_seen_at=max(float(existing.get("last_seen_at") or 0.0), now),
                        valid_until=None if payload.get("valid_until") is None else payload.get("valid_until"),
                        confidence=max(float(existing.get("confidence") or 0.0), float(payload.get("confidence") or 0.75)),
                    )
                )
            emit_postgres_sync_notify(sess, self._dialect, "entity_graph", extra={"edge_id": edge_id})
            saved = (
                sess.execute(select(soc_entity_edges_table).where(soc_entity_edges_table.c.edge_id == edge_id))
                .mappings()
                .one()
            )
            return self._row_to_edge_dict(saved)

        return self._run_write_tx(_tx)

    def get_entity(self, entity_id: str) -> dict[str, Any] | None:
        self._ensure_ready()
        with self.session() as sess:
            row = (
                sess.execute(select(soc_entities_table).where(soc_entities_table.c.entity_id == entity_id))
                .mappings()
                .first()
            )
        return self._row_to_entity_dict(row) if row is not None else None

    def list_entities(
        self,
        *,
        entity_type: str | None = None,
        tenant_id: str | None = None,
        query: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        self._ensure_ready()
        stmt = select(soc_entities_table)
        if entity_type:
            stmt = stmt.where(soc_entities_table.c.entity_type == str(entity_type).strip())
        if tenant_id:
            stmt = stmt.where(
                or_(soc_entities_table.c.tenant_id == str(tenant_id).strip(), soc_entities_table.c.tenant_id == "")
            )
        if query:
            pat = f"%{str(query).strip()}%"
            stmt = stmt.where(
                or_(
                    soc_entities_table.c.canonical_name.ilike(pat),
                    soc_entities_table.c.display_name.ilike(pat),
                    soc_entities_table.c.aliases_json.ilike(pat),
                )
            )
        stmt = stmt.order_by(soc_entities_table.c.last_seen_at.desc()).limit(max(1, min(int(limit), 2000)))
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_entity_dict(r) for r in rows]

    def list_entity_edges(
        self,
        *,
        as_of_epoch: float | None = None,
        tenant_id: str | None = None,
        limit: int = 5000,
    ) -> list[dict[str, Any]]:
        self._ensure_ready()
        stmt = select(soc_entity_edges_table)
        if as_of_epoch is not None:
            ts = float(as_of_epoch)
            stmt = stmt.where(
                and_(
                    soc_entity_edges_table.c.first_seen_at <= ts,
                    or_(soc_entity_edges_table.c.valid_until.is_(None), soc_entity_edges_table.c.valid_until > ts),
                )
            )
        else:
            stmt = stmt.where(soc_entity_edges_table.c.valid_until.is_(None))
        if tenant_id:
            stmt = stmt.where(
                or_(soc_entity_edges_table.c.tenant_id == str(tenant_id).strip(), soc_entity_edges_table.c.tenant_id == "")
            )
        stmt = stmt.limit(max(1, min(int(limit), 10000)))
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_edge_dict(r) for r in rows]

    def set_entity_locked(self, entity_id: str, locked: bool) -> dict[str, Any] | None:
        self._ensure_ready()

        def _tx(sess: Session) -> dict[str, Any] | None:
            ex = sess.execute(select(soc_entities_table).where(soc_entities_table.c.entity_id == entity_id)).mappings().first()
            if ex is None:
                return None
            sess.execute(
                update(soc_entities_table)
                .where(soc_entities_table.c.entity_id == entity_id)
                .values(locked=bool(locked), updated_at=time.time())
            )
            saved = sess.execute(select(soc_entities_table).where(soc_entities_table.c.entity_id == entity_id)).mappings().one()
            return self._row_to_entity_dict(saved)

        return self._run_write_tx(_tx)

    def merge_entities(self, source_entity_id: str, target_entity_id: str) -> dict[str, Any] | None:
        """Merge ``source_entity_id`` into ``target_entity_id`` and repoint edges."""
        self._ensure_ready()
        if source_entity_id == target_entity_id:
            return self.get_entity(target_entity_id)

        def _tx(sess: Session) -> dict[str, Any] | None:
            src = sess.execute(select(soc_entities_table).where(soc_entities_table.c.entity_id == source_entity_id)).mappings().first()
            dst = sess.execute(select(soc_entities_table).where(soc_entities_table.c.entity_id == target_entity_id)).mappings().first()
            if src is None or dst is None:
                return None
            src_aliases = json.loads(src.get("aliases_json") or "[]")
            dst_aliases = json.loads(dst.get("aliases_json") or "[]")
            merged_aliases = list(dict.fromkeys([*dst_aliases, *src_aliases, str(src["canonical_name"])]))
            sess.execute(
                update(soc_entities_table)
                .where(soc_entities_table.c.entity_id == target_entity_id)
                .values(
                    aliases_json=json.dumps(merged_aliases, ensure_ascii=False),
                    sighting_count=int(dst.get("sighting_count") or 1) + int(src.get("sighting_count") or 1),
                    updated_at=time.time(),
                )
            )
            sess.execute(
                update(soc_entity_edges_table)
                .where(soc_entity_edges_table.c.src_entity_id == source_entity_id)
                .values(src_entity_id=target_entity_id)
            )
            sess.execute(
                update(soc_entity_edges_table)
                .where(soc_entity_edges_table.c.dst_entity_id == source_entity_id)
                .values(dst_entity_id=target_entity_id)
            )
            sess.execute(delete(soc_entities_table).where(soc_entities_table.c.entity_id == source_entity_id))
            saved = sess.execute(select(soc_entities_table).where(soc_entities_table.c.entity_id == target_entity_id)).mappings().one()
            return self._row_to_entity_dict(saved)

        return self._run_write_tx(_tx)
