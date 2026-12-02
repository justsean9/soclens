"""SOCLearningManager governance, revisions, and tenant reconciliation mixin."""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

from soclens.knowledge_ai import (
    extract_tenant_info,
    resolve_tenant_binding,
    strip_speculative_recommendations,
)

if TYPE_CHECKING:
    pass


from soclens.agent.learning.models import (
    SOCLearningEntry,
    _normalize_category,
)
from soclens.agent.learning.retrieval_base_mixin import LearningRetrievalBaseMixin


class LearningGovernanceTenantsMixin(LearningRetrievalBaseMixin):
    def list_entries(
        self,
        *,
        status: str | None = None,
        category: str | None = None,
        source: str | None = None,
        tenant_id: str | None = None,
        tenant_scope: str | None = None,
        limit: int = 200,
    ) -> list[SOCLearningEntry]:
        """List persisted learning entries with optional status/category/source/tenant filters."""
        stor = self._resolve_storage()
        rows = stor.list_learnings(
            status=status,
            category=category,
            source=source,
            tenant_id=tenant_id,
            tenant_scope=tenant_scope,
            limit=limit,
        )
        return [SOCLearningEntry.from_dict(r) for r in rows]

    def get_entry(self, entry_id: str) -> SOCLearningEntry | None:
        """Fetch a single learning entry by ID, or ``None`` if not found."""
        stor = self._resolve_storage()
        row = stor.get_learning(entry_id)
        return SOCLearningEntry.from_dict(row) if row is not None else None

    def get_revisions(self, entry_id: str) -> list[dict[str, Any]]:
        """Return ordered revision history for ``entry_id`` (newest first)."""
        stor = self._resolve_storage()
        return list(stor.get_learning_revisions(entry_id))

    def approve_entry(self, entry_id: str, *, actor: str = "analyst") -> SOCLearningEntry:
        """Promote a pending/rolled-back learning entry to ``status='active'``."""
        stor = self._resolve_storage()
        with self._lock:
            existing = stor.get_learning(entry_id)
            if existing is None:
                raise KeyError(f"Learning entry not found: {entry_id!r}")
            prev_status = str(existing.get("status") or "")
            saved = stor.upsert_learning(
                entry_id=str(existing["id"]),
                fingerprint=str(existing["fingerprint"]),
                category=str(existing["category"]),
                title=str(existing["title"]),
                content=str(existing["content"]),
                source=str(existing["source"]),
                status="active",
                confidence=float(existing.get("confidence", 1.0)),
                seen_count=int(existing.get("seen_count", 1)),
                use_count=int(existing.get("use_count", 0)),
                pinned=bool(existing.get("pinned", False)),
                tags=list(existing.get("tags") or []),
                created_by=str(existing.get("created_by") or actor),
                created_at=float(existing.get("created_at") or time.time()),
            )
            stor.record_learning_revision(
                learning_id=str(saved["id"]),
                action="approve",
                actor=actor,
                previous_content=str(existing.get("content") or ""),
                new_content=str(saved["content"]),
                previous_status=prev_status,
                new_status="active",
                snapshot=saved,
            )
            self._audit(
                event_type="decision",
                allowed=True,
                tool_name="learning_manager",
                event_key=str(saved["id"]),
                reason=f"Approved learning entry {saved['id']}: {saved['title']}",
                actor=actor,
                payload={
                    "action": "approve",
                    "learning_id": saved["id"],
                    "previous_status": prev_status,
                    "new_status": "active",
                },
            )
        return SOCLearningEntry.from_dict(saved)

    def edit_entry(
        self,
        entry_id: str,
        *,
        title: str | None = None,
        content: str | None = None,
        category: str | None = None,
        tags: Sequence[str] | None = None,
        tenant_id: str | None = None,
        tenant_field: str | None = None,
        tenant_scope: str | None = None,
        actor: str = "analyst",
    ) -> SOCLearningEntry:
        """Edit an entry after guard scanning & redaction, recording a revision snapshot."""
        stor = self._resolve_storage()
        with self._lock:
            existing = stor.get_learning(entry_id)
            if existing is None:
                raise KeyError(f"Learning entry not found: {entry_id!r}")
            new_title = str(existing["title"]) if title is None else str(title).strip()
            new_content = str(existing["content"]) if content is None else str(content).strip()
            if not new_title or not new_content:
                raise ValueError("Edited learning title and content must not be empty.")
            guard = self.scan_candidate(f"{new_title}\n{new_content}")
            if not guard.allowed:
                self._audit(
                    event_type="blocked_action",
                    allowed=False,
                    tool_name="edit_entry",
                    event_key=str(existing["id"]),
                    reason="Blocked unsafe learning edit: " + "; ".join(guard.blocked_reasons),
                    actor=actor,
                    payload={"action": "blocked_edit", "learning_id": existing["id"], "reasons": guard.blocked_reasons},
                )
                raise ValueError("; ".join(guard.blocked_reasons))

            clean_title = str(self._guard.redact_text(new_title)).strip()
            clean_content = str(self._guard.redact_text(new_content)).strip()
            eff_cat = _normalize_category(category) if category is not None else str(existing["category"])
            eff_tags = (
                [str(self._guard.redact_text(str(t))).strip() for t in tags if str(t).strip()]
                if tags is not None
                else list(existing.get("tags") or [])
            )
            if tenant_id is not None or tenant_scope is not None:
                res_tid, res_tfield, res_tscope = self._resolve_tenant_for_entry(
                    stor=stor,
                    explicit_tenant_id=str(tenant_id if tenant_id is not None else existing.get("tenant_id") or ""),
                    explicit_tenant_field=str(tenant_field if tenant_field is not None else existing.get("tenant_field") or ""),
                    explicit_scope=str(tenant_scope if tenant_scope is not None else existing.get("tenant_scope") or ""),
                    text=f"{clean_title}\n{clean_content}",
                    tags=eff_tags,
                    source=str(existing["source"]),
                    category=eff_cat,
                )
            else:
                res_tid = str(existing.get("tenant_id") or "")
                res_tfield = str(existing.get("tenant_field") or "")
                res_tscope = str(existing.get("tenant_scope") or "unmapped")
            saved = stor.upsert_learning(
                entry_id=str(existing["id"]),
                fingerprint=str(existing["fingerprint"]),
                category=eff_cat,
                title=clean_title,
                content=clean_content,
                source=str(existing["source"]),
                status=str(existing["status"]),
                confidence=float(existing.get("confidence", 1.0)),
                seen_count=int(existing.get("seen_count", 1)),
                use_count=int(existing.get("use_count", 0)),
                pinned=bool(existing.get("pinned", False)),
                tags=eff_tags,
                tenant_id=res_tid,
                tenant_field=res_tfield,
                tenant_scope=res_tscope,
                created_by=str(existing.get("created_by") or actor),
                created_at=float(existing.get("created_at") or time.time()),
            )
            stor.record_learning_revision(
                learning_id=str(saved["id"]),
                action="edit",
                actor=actor,
                previous_content=str(existing.get("content") or ""),
                new_content=clean_content,
                previous_status=str(existing.get("status") or ""),
                new_status=str(saved["status"]),
                snapshot=saved,
            )
            self._audit(
                event_type="decision",
                allowed=True,
                tool_name="learning_manager",
                event_key=str(saved["id"]),
                reason=f"Edited learning entry {saved['id']}: {clean_title}",
                actor=actor,
                payload={"action": "edit", "learning_id": saved["id"], "title": clean_title},
            )
        return SOCLearningEntry.from_dict(saved)

    def pin_entry(
        self,
        entry_id: str,
        pinned: bool = True,
        *,
        actor: str = "analyst",
    ) -> SOCLearningEntry:
        """Pin or unpin a learning entry to protect it from automatic updates."""
        stor = self._resolve_storage()
        with self._lock:
            existing = stor.get_learning(entry_id)
            if existing is None:
                raise KeyError(f"Learning entry not found: {entry_id!r}")
            new_pinned = bool(pinned)
            saved = stor.upsert_learning(
                entry_id=str(existing["id"]),
                fingerprint=str(existing["fingerprint"]),
                category=str(existing["category"]),
                title=str(existing["title"]),
                content=str(existing["content"]),
                source=str(existing["source"]),
                status=str(existing["status"]),
                confidence=float(existing.get("confidence", 1.0)),
                seen_count=int(existing.get("seen_count", 1)),
                use_count=int(existing.get("use_count", 0)),
                pinned=new_pinned,
                tags=list(existing.get("tags") or []),
                created_by=str(existing.get("created_by") or actor),
                created_at=float(existing.get("created_at") or time.time()),
            )
            stor.record_learning_revision(
                learning_id=str(saved["id"]),
                action="pin" if new_pinned else "unpin",
                actor=actor,
                previous_content=str(existing.get("content") or ""),
                new_content=str(saved["content"]),
                previous_status=str(existing.get("status") or ""),
                new_status=str(saved["status"]),
                snapshot=saved,
            )
            self._audit(
                event_type="decision",
                allowed=True,
                tool_name="learning_manager",
                event_key=str(saved["id"]),
                reason=f"{'Pinned' if new_pinned else 'Unpinned'} learning entry {saved['id']}",
                actor=actor,
                payload={"action": "pin" if new_pinned else "unpin", "learning_id": saved["id"], "pinned": new_pinned},
            )
        return SOCLearningEntry.from_dict(saved)

    def rollback_entry(self, entry_id: str, *, actor: str = "analyst") -> SOCLearningEntry:
        """Roll back an entry (restoring prior revision content when present & setting ``rolled_back``)."""
        stor = self._resolve_storage()
        with self._lock:
            existing = stor.get_learning(entry_id)
            if existing is None:
                raise KeyError(f"Learning entry not found: {entry_id!r}")
            revisions = stor.get_learning_revisions(str(existing["id"]))

            cur_content = str(existing.get("content") or "")
            restored_content = cur_content
            restored_title = str(existing.get("title") or "")
            restored_category = str(existing.get("category") or "environment_fact")
            restored_tags = list(existing.get("tags") or [])

            for rev in revisions:
                prev_c = str(rev.get("previous_content") or "").strip()
                if prev_c and prev_c != cur_content:
                    restored_content = prev_c
                    break
                snap = rev.get("snapshot")
                if isinstance(snap, Mapping):
                    snap_c = str(snap.get("content") or "").strip()
                    if snap_c and snap_c != cur_content:
                        restored_content = snap_c
                        if snap.get("title"):
                            restored_title = str(snap["title"])
                        if snap.get("category"):
                            restored_category = str(snap["category"])
                        if isinstance(snap.get("tags"), list):
                            restored_tags = [str(t) for t in snap["tags"]]
                        break

            prev_status = str(existing.get("status") or "")
            saved = stor.upsert_learning(
                entry_id=str(existing["id"]),
                fingerprint=str(existing["fingerprint"]),
                category=restored_category,
                title=restored_title,
                content=restored_content,
                source=str(existing["source"]),
                status="rolled_back",
                confidence=float(existing.get("confidence", 1.0)),
                seen_count=int(existing.get("seen_count", 1)),
                use_count=int(existing.get("use_count", 0)),
                pinned=bool(existing.get("pinned", False)),
                tags=restored_tags,
                created_by=str(existing.get("created_by") or actor),
                created_at=float(existing.get("created_at") or time.time()),
            )
            stor.record_learning_revision(
                learning_id=str(saved["id"]),
                action="rollback",
                actor=actor,
                previous_content=cur_content,
                new_content=restored_content,
                previous_status=prev_status,
                new_status="rolled_back",
                snapshot=saved,
            )
            self._audit(
                event_type="decision",
                allowed=True,
                tool_name="learning_manager",
                event_key=str(saved["id"]),
                reason=f"Rolled back learning entry {saved['id']}: {restored_title}",
                actor=actor,
                payload={
                    "action": "rollback",
                    "learning_id": saved["id"],
                    "previous_status": prev_status,
                    "new_status": "rolled_back",
                },
            )
        return SOCLearningEntry.from_dict(saved)

    def delete_entry(self, entry_id: str, *, actor: str = "analyst") -> bool:
        """Delete a learning entry by ID and record an audit log entry."""
        stor = self._resolve_storage()
        with self._lock:
            existing = stor.get_learning(entry_id)
            if existing is None:
                return False
            deleted = bool(stor.delete_learning(str(existing["id"])))
            if deleted:
                self._audit(
                    event_type="decision",
                    allowed=True,
                    tool_name="learning_manager",
                    event_key=str(existing["id"]),
                    reason=f"Deleted learning entry {existing['id']}: {existing.get('title', '')}",
                    actor=actor,
                    payload={
                        "action": "delete",
                        "learning_id": existing["id"],
                        "title": existing.get("title", ""),
                    },
                )
            return deleted

    def _resolve_tenant_for_entry(
        self,
        *,
        stor: Any,
        explicit_tenant_id: str = "",
        explicit_tenant_field: str = "",
        explicit_scope: str = "",
        data: Mapping[str, Any] | None = None,
        text: str = "",
        tags: Sequence[str] = (),
        source: str = "",
        category: str = "",
        tenant_fields: Sequence[str] | None = None,
        indexes: Sequence[str] = (),
        hosts: Sequence[str] = (),
        users: Sequence[str] = (),
    ) -> tuple[str, str, str]:
        """Resolve and register a tenant binding for a knowledge entry."""
        eff_fields = tenant_fields
        if eff_fields is None:
            try:
                eff_fields = list(getattr(self._resolve_policy_store().load(), "env_tenant_fields", ()))
            except Exception:
                eff_fields = None

        try:
            known_tenants = stor.list_discovered_tenants(limit=500) if hasattr(stor, "list_discovered_tenants") else []
        except Exception:
            known_tenants = []
        try:
            s1_maps = stor.list_s1_site_mappings(limit=500) if hasattr(stor, "list_s1_site_mappings") else []
        except Exception:
            s1_maps = []

        tid, tfield, tscope = resolve_tenant_binding(
            explicit_tenant_id=explicit_tenant_id,
            explicit_tenant_field=explicit_tenant_field,
            explicit_scope=explicit_scope,
            data=data,
            text=text,
            tags=tags,
            source=source,
            category=category,
            configured_fields=eff_fields,
            known_tenants=known_tenants,
            s1_site_mappings=s1_maps,
        )
        if tid and hasattr(stor, "upsert_discovered_tenant"):
            try:
                stor.upsert_discovered_tenant(
                    tenant_id=tid,
                    display_name=tid,
                    tenant_field=tfield or "tenant",
                    sources=[source] if source else (),
                    indexes=indexes,
                    hosts=hosts,
                    users=users,
                )
            except Exception:
                pass
        return tid, tfield, tscope

    def sync_discovered_tenants_from_sources(
        self,
        *,
        tenant_fields: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Aggregate and persist discovered tenants from S1 site mappings, env scan, alerts, and learnings."""
        stor = self._resolve_storage()
        if not hasattr(stor, "upsert_discovered_tenant"):
            return []
        eff_fields = tenant_fields
        if eff_fields is None:
            try:
                eff_fields = list(getattr(self._resolve_policy_store().load(), "env_tenant_fields", ()))
            except Exception:
                eff_fields = None

        # 1. SentinelOne site mappings
        try:
            s1_maps = stor.list_s1_site_mappings(limit=500) if hasattr(stor, "list_s1_site_mappings") else []
        except Exception:
            s1_maps = []
        for sm in s1_maps:
            if not isinstance(sm, Mapping):
                continue
            tid = str(sm.get("tenant_id") or "").strip()
            if not tid:
                continue
            sname = str(sm.get("site_name") or "").strip()
            sid = str(sm.get("site_id") or "").strip()
            stor.upsert_discovered_tenant(
                tenant_id=tid,
                display_name=tid,
                tenant_field="s1_site",
                aliases=[x for x in (sname,) if x],
                sources=["s1_site_mapping"],
                s1_sites=[x for x in (sname, sid) if x],
            )

        # 2. Last environment scan report
        report = self.get_environment_scan_report() or {}
        for ten in report.get("discovered_tenants") or ():
            if not isinstance(ten, Mapping):
                continue
            tval = str(ten.get("value") or "").strip()
            if not tval:
                continue
            stor.upsert_discovered_tenant(
                tenant_id=tval,
                display_name=tval,
                tenant_field=str(ten.get("field") or "tenant"),
                aliases=ten.get("aliases") or (),
                sources=ten.get("sources") or ("env_scan",),
                indexes=ten.get("indexes") or (),
                s1_sites=ten.get("s1_sites") or (),
                hosts=ten.get("hosts") or (),
                users=ten.get("users") or (),
                roles=ten.get("roles") or (),
            )

        pending_tenants: dict[str, dict[str, Any]] = {}

        def _stage_tenant(tid: str, tfield: str, source_tag: str) -> None:
            key = tid.lower()
            entry = pending_tenants.get(key)
            if entry is None:
                pending_tenants[key] = {
                    "tenant_id": tid,
                    "display_name": tid,
                    "tenant_field": tfield,
                    "sources": {source_tag},
                }
            else:
                entry["sources"].add(source_tag)

        # 3. Historical alerts
        try:
            alerts = stor.list_recent_alerts_history(limit=400) if hasattr(stor, "list_recent_alerts_history") else []
        except Exception:
            alerts = []
        for al in alerts:
            if not isinstance(al, Mapping):
                continue
            raw_obj = al.get("raw") if isinstance(al.get("raw"), Mapping) else al
            tf, tv = extract_tenant_info(raw_obj, eff_fields)
            if not (tf and tv):
                tf, tv = extract_tenant_info(f"{al.get('title') or ''} {al.get('summary') or ''}", eff_fields)
            if tf and tv:
                src = str(al.get("source") or "alert").strip()
                _stage_tenant(tv, tf, f"alert:{src}")

        # 4. Existing soc_learnings entries
        try:
            rows = stor.list_learnings(limit=1000)
        except Exception:
            rows = []
        for row in rows:
            tid = str(row.get("tenant_id") or "").strip()
            tfield = str(row.get("tenant_field") or "tenant").strip()
            if tid:
                _stage_tenant(tid, tfield, f"knowledge:{row.get('source') or 'entry'}")

        for ten_data in pending_tenants.values():
            stor.upsert_discovered_tenant(
                tenant_id=ten_data["tenant_id"],
                display_name=ten_data["display_name"],
                tenant_field=ten_data["tenant_field"],
                sources=sorted(ten_data["sources"]),
            )

        return list(stor.list_discovered_tenants(limit=500))

    def reconcile_tenant_knowledge(
        self,
        *,
        actor: str = "tenant_mapper",
        tenant_fields: Sequence[str] | None = None,
        force_recheck: bool = False,
        strip_speculation: bool = True,
    ) -> dict[str, Any]:
        """Map all knowledge entries back to discovered tenants (or global) and strip legacy speculation."""
        stor = self._resolve_storage()
        known_tenants = self.sync_discovered_tenants_from_sources(tenant_fields=tenant_fields)
        try:
            s1_maps = stor.list_s1_site_mappings(limit=500) if hasattr(stor, "list_s1_site_mappings") else []
        except Exception:
            s1_maps = []
        eff_fields = tenant_fields
        if eff_fields is None:
            try:
                eff_fields = list(getattr(self._resolve_policy_store().load(), "env_tenant_fields", ()))
            except Exception:
                eff_fields = None

        rows = stor.list_learnings(limit=1000)
        updated = 0
        mapped_to_tenant = 0
        marked_global = 0
        still_unmapped = 0
        stripped_spec = 0
        changes: list[dict[str, Any]] = []

        with self._lock:
            for row in rows:
                eid = str(row.get("id") or "")
                cur_tid = str(row.get("tenant_id") or "").strip()
                cur_tfield = str(row.get("tenant_field") or "").strip()
                cur_scope = str(row.get("tenant_scope") or "unmapped").strip().lower()
                cur_content = str(row.get("content") or "")
                cur_cat = str(row.get("category") or "environment_fact")
                cur_src = str(row.get("source") or "manual_learn")
                is_pinned = bool(row.get("pinned"))

                new_tid, new_tfield, new_scope = cur_tid, cur_tfield, cur_scope
                if cur_scope == "unmapped" or force_recheck or (cur_src == "base_seed" and cur_scope != "global"):
                    if not (is_pinned and cur_tid and not force_recheck):
                        new_tid, new_tfield, new_scope = resolve_tenant_binding(
                            explicit_tenant_id=cur_tid if is_pinned else "",
                            explicit_tenant_field=cur_tfield if is_pinned else "",
                            text=f"{row.get('title') or ''}\n{cur_content}",
                            tags=row.get("tags") or (),
                            source=cur_src,
                            category=cur_cat,
                            configured_fields=eff_fields,
                            known_tenants=known_tenants,
                            s1_site_mappings=s1_maps,
                        )
                        if not new_tid and cur_tid and is_pinned:
                            new_tid, new_tfield, new_scope = cur_tid, cur_tfield, "tenant"

                new_content = cur_content
                if strip_speculation and not is_pinned and cur_src != "base_seed":
                    cleaned = strip_speculative_recommendations(
                        cur_content,
                        preserve_playbook=(cur_cat in ("playbook", "escalation_rule")),
                    )
                    if cleaned and cleaned != cur_content:
                        new_content = cleaned
                        stripped_spec += 1

                if new_scope == "tenant" and new_tid:
                    mapped_to_tenant += 1
                elif new_scope == "global":
                    marked_global += 1
                else:
                    still_unmapped += 1

                changed = (
                    new_tid != cur_tid
                    or new_tfield != cur_tfield
                    or new_scope != cur_scope
                    or new_content != cur_content
                )
                if not changed:
                    continue

                saved = stor.upsert_learning(
                    entry_id=eid,
                    fingerprint=str(row["fingerprint"]),
                    category=cur_cat,
                    title=str(row["title"]),
                    content=new_content,
                    source=cur_src,
                    status=str(row["status"]),
                    confidence=float(row.get("confidence", 1.0)),
                    seen_count=int(row.get("seen_count", 1)),
                    use_count=int(row.get("use_count", 0)),
                    pinned=is_pinned,
                    tags=list(row.get("tags") or []),
                    tenant_id=new_tid,
                    tenant_field=new_tfield,
                    tenant_scope=new_scope,
                    created_by=str(row.get("created_by") or actor),
                    created_at=float(row.get("created_at") or time.time()),
                )
                stor.record_learning_revision(
                    learning_id=eid,
                    action="tenant_map",
                    actor=actor,
                    previous_content=cur_content,
                    new_content=new_content,
                    previous_status=str(row["status"]),
                    new_status=str(saved["status"]),
                    snapshot=saved,
                )
                updated += 1
                if len(changes) < 50:
                    changes.append(
                        {
                            "id": eid,
                            "title": str(row.get("title") or ""),
                            "previous_scope": cur_scope,
                            "previous_tenant_id": cur_tid,
                            "new_scope": new_scope,
                            "new_tenant_id": new_tid,
                        }
                    )
            self._frozen_entries = None

        self._audit(
            event_type="decision",
            allowed=True,
            tool_name="reconcile_tenant_knowledge",
            reason=(
                f"Tenant knowledge reconciliation complete: {updated}/{len(rows)} updated "
                f"({mapped_to_tenant} tenant-mapped, {marked_global} global, {still_unmapped} unmapped)."
            ),
            actor=actor,
            payload={
                "action": "reconcile_tenant_knowledge",
                "scanned": len(rows),
                "updated": updated,
                "mapped_to_tenant": mapped_to_tenant,
                "marked_global": marked_global,
                "still_unmapped": still_unmapped,
                "stripped_speculation": stripped_spec,
                "tenants_discovered": len(known_tenants),
            },
        )
        return {
            "ok": True,
            "scanned": len(rows),
            "updated": updated,
            "mapped_to_tenant": mapped_to_tenant,
            "marked_global": marked_global,
            "still_unmapped": still_unmapped,
            "stripped_speculation": stripped_spec,
            "tenants_discovered": len(known_tenants),
            "changes": changes,
        }

    def get_tenant_knowledge_overview(
        self,
        *,
        tenant_fields: Sequence[str] | None = None,
        stale_days: int = 90,
    ) -> dict[str, Any]:
        """Return macro + per-tenant knowledge overview across discovered tenants."""
        stor = self._resolve_storage()
        known_tenants = list(stor.list_discovered_tenants(limit=500)) if hasattr(stor, "list_discovered_tenants") else []
        rows = stor.list_learnings(limit=1000)
        now = time.time()
        stale_cutoff = now - (max(1, int(stale_days)) * 86400.0)

        tenant_buckets: dict[str, dict[str, Any]] = {}
        for t in known_tenants:
            tid = str(t.get("tenant_id") or "").strip()
            if not tid:
                continue
            tenant_buckets[tid.lower()] = {
                **t,
                "knowledge": {
                    "total": 0,
                    "active": 0,
                    "pending": 0,
                    "stale": 0,
                    "by_category": {},
                    "entries_preview": [],
                },
            }

        global_stats: dict[str, Any] = {"total": 0, "active": 0, "pending": 0, "by_category": {}}
        unmapped_stats: dict[str, Any] = {"total": 0, "active": 0, "pending": 0, "by_category": {}}
        active_cnt = 0
        pending_cnt = 0
        pinned_cnt = 0
        tenant_mapped_cnt = 0
        global_cnt = 0
        unmapped_cnt = 0
        stale_cnt = 0

        for r in rows:
            st = str(r.get("status") or "pending")
            cat = str(r.get("category") or "environment_fact")
            tid = str(r.get("tenant_id") or "").strip()
            scope = str(r.get("tenant_scope") or ("tenant" if tid else "unmapped")).lower()
            is_stale = float(r.get("updated_at") or 0.0) > 0 and float(r.get("updated_at") or 0.0) < stale_cutoff

            if st == "active":
                active_cnt += 1
            elif st == "pending":
                pending_cnt += 1
            if r.get("pinned"):
                pinned_cnt += 1
            if is_stale:
                stale_cnt += 1

            if scope == "tenant" and tid:
                tenant_mapped_cnt += 1
                key = tid.lower()
                if key not in tenant_buckets:
                    tenant_buckets[key] = {
                        "tenant_id": tid,
                        "display_name": tid,
                        "tenant_field": str(r.get("tenant_field") or "tenant"),
                        "aliases": [],
                        "sources": [f"knowledge:{r.get('source') or 'entry'}"],
                        "indexes": [],
                        "s1_sites": [],
                        "hosts": [],
                        "users": [],
                        "roles": [],
                        "first_seen_at": float(r.get("created_at") or now),
                        "last_seen_at": float(r.get("updated_at") or now),
                        "updated_at": float(r.get("updated_at") or now),
                        "knowledge": {
                            "total": 0,
                            "active": 0,
                            "pending": 0,
                            "stale": 0,
                            "by_category": {},
                            "entries_preview": [],
                        },
                    }
                kn = tenant_buckets[key]["knowledge"]
                kn["total"] += 1
                if st == "active":
                    kn["active"] += 1
                elif st == "pending":
                    kn["pending"] += 1
                if is_stale:
                    kn["stale"] += 1
                kn["by_category"][cat] = kn["by_category"].get(cat, 0) + 1
                if len(kn["entries_preview"]) < 8:
                    kn["entries_preview"].append(
                        {
                            "id": r.get("id"),
                            "title": r.get("title"),
                            "category": cat,
                            "status": st,
                            "confidence": r.get("confidence"),
                            "updated_at": r.get("updated_at"),
                        }
                    )
            elif scope == "global":
                global_cnt += 1
                global_stats["total"] += 1
                if st == "active":
                    global_stats["active"] += 1
                elif st == "pending":
                    global_stats["pending"] += 1
                global_stats["by_category"][cat] = global_stats["by_category"].get(cat, 0) + 1
            else:
                unmapped_cnt += 1
                unmapped_stats["total"] += 1
                if st == "active":
                    unmapped_stats["active"] += 1
                elif st == "pending":
                    unmapped_stats["pending"] += 1
                unmapped_stats["by_category"][cat] = unmapped_stats["by_category"].get(cat, 0) + 1

        tenants_sorted = sorted(
            tenant_buckets.values(),
            key=lambda x: (-int(x["knowledge"]["total"]), -float(x.get("last_seen_at") or 0.0), str(x.get("tenant_id") or "")),
        )
        total_entries = len(rows)
        mapped_pct = round(((tenant_mapped_cnt + global_cnt) / total_entries) * 100.0, 1) if total_entries > 0 else 100.0
        report = self.get_environment_scan_report() or {}
        try:
            s1_sites_mapped = len(stor.list_s1_site_mappings(limit=500)) if hasattr(stor, "list_s1_site_mappings") else 0
        except Exception:
            s1_sites_mapped = 0

        return {
            "ok": True,
            "summary": {
                "total_entries": total_entries,
                "active_entries": active_cnt,
                "pending_entries": pending_cnt,
                "pinned_entries": pinned_cnt,
                "tenant_mapped_entries": tenant_mapped_cnt,
                "global_entries": global_cnt,
                "unmapped_entries": unmapped_cnt,
                "mapped_pct": mapped_pct,
                "stale_entries": stale_cnt,
                "discovered_tenants_count": len(tenants_sorted),
                "s1_sites_mapped": s1_sites_mapped,
                "concrete_indexes_count": len(self.get_index_sourcetype_map()),
                "last_scan_at": float(report.get("last_scan_at") or 0.0),
            },
            "tenants": tenants_sorted,
            "global_knowledge": global_stats,
            "unmapped_knowledge": unmapped_stats,
        }

    def get_tenant_detail(self, tenant_id: str) -> dict[str, Any] | None:
        """Return full discovered profile and all mapped knowledge entries for ``tenant_id``."""
        clean_tid = str(tenant_id or "").strip()
        if not clean_tid:
            return None
        stor = self._resolve_storage()
        tenant = stor.get_discovered_tenant(clean_tid) if hasattr(stor, "get_discovered_tenant") else None
        entries = [e.to_dict() for e in self.list_entries(tenant_id=clean_tid, limit=500)]
        if tenant is None and not entries:
            return None
        if tenant is None:
            tenant = {
                "tenant_id": clean_tid,
                "display_name": clean_tid,
                "tenant_field": entries[0].get("tenant_field") or "tenant",
                "aliases": [],
                "sources": [],
                "indexes": [],
                "s1_sites": [],
                "hosts": [],
                "users": [],
                "roles": [],
            }
        return {
            "ok": True,
            "tenant": tenant,
            "entries": entries,
            "count": len(entries),
        }

    def clear_all_knowledge(self, *, actor: str = "admin") -> dict[str, Any]:
        """Wipe all persisted knowledge, revisions, discovered tenants, and in-memory scan report."""
        stor = self._resolve_storage()
        with self._lock:
            cleared = (
                stor.clear_all_knowledge()
                if hasattr(stor, "clear_all_knowledge")
                else {"soc_learning_revisions": 0, "soc_learnings": 0, "discovered_tenants": 0}
            )
            self._frozen_entries = None
            if hasattr(self._env_scanner, "reset_report"):
                self._env_scanner.reset_report()
        self._audit(
            event_type="decision",
            allowed=True,
            tool_name="clear_all_knowledge",
            reason=(
                f"Cleared all SOC knowledge ({cleared.get('soc_learnings', 0)} entries, "
                f"{cleared.get('soc_learning_revisions', 0)} revisions, "
                f"{cleared.get('discovered_tenants', 0)} discovered tenants)."
            ),
            actor=actor,
            payload={"action": "clear_all_knowledge", "cleared": cleared},
        )
        return {"ok": True, "cleared": cleared}
