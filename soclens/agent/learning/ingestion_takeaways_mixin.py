"""SOCLearningManager passive discovery ingestion, takeaways, and manual learn mixin."""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from soclens.agent.policy import (
    _normalize_learning_mode,
)
from soclens.knowledge import (
    draft_lesson_with_ai,
    is_concrete_splunk_index,
    sanitize_knowledge_tags,
    synthesize_chat_turn_lesson,
    synthesize_takeaway_lesson,
)

if TYPE_CHECKING:
    pass


from soclens.agent.learning.governance_tenants_mixin import LearningGovernanceTenantsMixin
from soclens.agent.learning.models import (
    VALID_LEARNING_SOURCES,
    SOCLearningEntry,
    _clamp_confidence,
    _compute_fingerprint,
    _normalize_category,
)


class LearningIngestionTakeawaysMixin(LearningGovernanceTenantsMixin):
    @staticmethod
    def _merge_index_map_content(existing_content: str, new_content: str) -> str:
        """Merge newly discovered sourcetypes/fields into an existing Splunk Index Map entry."""
        def _split_index_block(text: str) -> tuple[str, dict[str, dict[str, Any]]]:
            lines = [ln.rstrip() for ln in str(text or "").splitlines()]
            header_lines: list[str] = []
            st_map: dict[str, dict[str, Any]] = {}
            in_mapped = False
            for ln in lines:
                stripped = ln.strip()
                if stripped.lower().startswith("mapped sourcetypes:"):
                    in_mapped = True
                    continue
                if not in_mapped:
                    if stripped:
                        header_lines.append(stripped)
                    continue
                if stripped.startswith("- "):
                    body = stripped[2:].strip()
                    parts = [p.strip() for p in body.split("|")]
                    st_name = parts[0].strip()
                    if not st_name or st_name == "*":
                        continue
                    rec = st_map.setdefault(st_name, {"events": "", "fields": [], "query": ""})
                    for part in parts[1:]:
                        low_p = part.lower()
                        if low_p.startswith("events="):
                            rec["events"] = part
                        elif low_p.startswith("fields:"):
                            raw_f = part[7:].strip()
                            for fld in raw_f.split(","):
                                fclean = fld.strip()
                                if fclean and fclean not in rec["fields"]:
                                    rec["fields"].append(fclean)
                        elif low_p.startswith("query:"):
                            rec["query"] = part[6:].strip()
            return " ".join(header_lines).strip(), st_map

        old_header, old_map = _split_index_block(existing_content)
        new_header, new_map = _split_index_block(new_content)
        # Prefer richer header (e.g. one with event count/datatype) when available.
        eff_header = new_header
        if old_header and ("events=" in old_header or "datatype=" in old_header) and "events=" not in new_header:
            eff_header = old_header
        elif not eff_header:
            eff_header = old_header

        merged_map: dict[str, dict[str, Any]] = dict(old_map)
        for st_name, new_rec in new_map.items():
            cur = merged_map.setdefault(st_name, {"events": "", "fields": [], "query": ""})
            if new_rec.get("events"):
                cur["events"] = new_rec["events"]
            for fld in new_rec.get("fields") or []:
                if fld not in cur["fields"]:
                    cur["fields"].append(fld)
            if new_rec.get("query"):
                cur["query"] = new_rec["query"]

        if not merged_map:
            return new_content
        bullets: list[str] = []
        for st_name, rec in list(merged_map.items())[:40]:
            segs = [st_name]
            if rec.get("events"):
                segs.append(rec["events"])
            if rec.get("fields"):
                segs.append("fields: " + ", ".join(rec["fields"][:12]))
            if rec.get("query"):
                segs.append("query: " + rec["query"])
            bullets.append("- " + " | ".join(segs))
        return f"{eff_header}\nMapped Sourcetypes:\n" + "\n".join(bullets)

    def record_passive_discovery(
        self,
        *,
        tool_name: str,
        tool_args: Mapping[str, Any] | None = None,
        tool_output: Any = None,
        learning_mode: str | None = None,
        actor: str = "passive_discovery",
        tenant_fields: Sequence[str] | None = None,
    ) -> list[SOCLearningEntry]:
        """Extract environment facts from read-only tool outputs with zero extra API calls."""
        eff_tenants = tenant_fields
        if eff_tenants is None:
            try:
                eff_tenants = list(getattr(self._resolve_policy_store().load(), "env_tenant_fields", ()))
            except Exception:
                eff_tenants = None
        stor = self._resolve_storage()
        if stor is not None and callable(getattr(self._discoverer, "extract_entity_graph", None)):
            try:
                self._discoverer.extract_entity_graph(
                    tool_name=tool_name,
                    tool_output=tool_output,
                    storage=stor,
                    tenant_fields=eff_tenants,
                )
            except Exception:
                pass
        candidates = self._discoverer.extract(
            tool_name=tool_name,
            tool_args=tool_args,
            tool_output=tool_output,
            tenant_fields=eff_tenants,
        )
        if not candidates:
            return []

        eff_mode = _normalize_learning_mode(
            learning_mode if learning_mode is not None else self.get_learning_mode()
        )
        stor = self._resolve_storage()
        results: list[SOCLearningEntry] = []

        with self._lock:
            for cand in candidates:
                raw_blob = str(cand.get("raw_blob") or "")
                candidate_text = f"{cand['title']}\n{cand['content']}\n{raw_blob}"
                guard = self.scan_candidate(candidate_text)
                if not guard.allowed:
                    self._audit(
                        event_type="blocked_action",
                        allowed=False,
                        tool_name=tool_name,
                        event_key=str(cand["fingerprint"]),
                        reason=(
                            f"Blocked poisoned passive discovery from {tool_name}: "
                            + "; ".join(guard.blocked_reasons)
                        ),
                        actor=actor,
                        payload={
                            "action": "blocked_passive_discovery",
                            "tool_name": tool_name,
                            "reasons": guard.blocked_reasons,
                            "redacted_preview": guard.redacted_content[:300],
                        },
                    )
                    continue

                clean_title = str(self._guard.redact_text(str(cand["title"]))).strip()
                clean_content = str(self._guard.redact_text(str(cand["content"]))).strip()
                fp = str(cand["fingerprint"])
                conf = float(cand["confidence"])
                category = _normalize_category(cand["category"])
                tags = sanitize_knowledge_tags([str(t) for t in cand.get("tags") or []], max_tags=8)
                entity_tokens = [str(t).lower() for t in cand.get("entity_tokens") or []]
                merge_mode = str(cand.get("merge_mode") or "")
                res_tid, res_tfield, res_tscope = self._resolve_tenant_for_entry(
                    stor=stor,
                    explicit_tenant_id=str(cand.get("tenant_id") or ""),
                    explicit_tenant_field=str(cand.get("tenant_field") or ""),
                    explicit_scope=str(cand.get("tenant_scope") or ""),
                    text=f"{clean_title}\n{clean_content}",
                    tags=tags,
                    source="passive_discovery",
                    category=category,
                    tenant_fields=eff_tenants,
                    indexes=cand.get("tenant_indexes") or (),
                    hosts=cand.get("tenant_hosts") or (),
                    users=cand.get("tenant_users") or (),
                )

                existing = stor.get_learning_by_fingerprint(fp)
                if existing is not None:
                    # Immutable protection for base_seed and user-pinned entries.
                    if existing.get("pinned") or existing.get("source") == "base_seed":
                        results.append(SOCLearningEntry.from_dict(existing))
                        continue

                    if merge_mode == "index_map":
                        clean_content = self._merge_index_map_content(
                            str(existing.get("content") or ""),
                            clean_content,
                        )
                        merged_tags = sanitize_knowledge_tags(
                            [*(existing.get("tags") or []), *tags],
                            max_tags=12,
                        )
                        if merged_tags:
                            tags = merged_tags

                    prev_status = str(existing.get("status") or "pending")
                    new_seen = int(existing.get("seen_count", 1)) + 1
                    new_conf = max(float(existing.get("confidence", 0.0)), conf)
                    new_status = prev_status
                    if prev_status == "pending" and eff_mode == "auto":
                        if new_conf >= 0.80 or new_seen >= 2:
                            new_status = "active"

                    saved = stor.upsert_learning(
                        entry_id=str(existing["id"]),
                        fingerprint=fp,
                        category=category,
                        title=clean_title,
                        content=clean_content,
                        source=str(existing.get("source") or "passive_discovery"),
                        status=new_status,
                        confidence=new_conf,
                        seen_count=new_seen,
                        use_count=int(existing.get("use_count", 0)),
                        pinned=False,
                        tags=tags,
                        tenant_id=res_tid,
                        tenant_field=res_tfield,
                        tenant_scope=res_tscope,
                        created_by=str(existing.get("created_by") or actor),
                        created_at=float(existing.get("created_at") or time.time()),
                    )
                    action_name = (
                        "auto_promote"
                        if prev_status != "active" and new_status == "active"
                        else "passive_refresh"
                    )
                    stor.record_learning_revision(
                        learning_id=str(saved["id"]),
                        action=action_name,
                        actor=actor,
                        previous_content=str(existing.get("content") or ""),
                        new_content=clean_content,
                        previous_status=prev_status,
                        new_status=new_status,
                        snapshot=saved,
                    )
                    self._audit(
                        event_type="decision",
                        allowed=True,
                        tool_name="learning_manager",
                        event_key=str(saved["id"]),
                        reason=f"Passive discovery {action_name}: {clean_title} (status={new_status}, seen={new_seen})",
                        actor=actor,
                        payload={
                            "action": action_name,
                            "learning_id": saved["id"],
                            "source_tool": tool_name,
                            "status": new_status,
                            "seen_count": new_seen,
                            "confidence": new_conf,
                        },
                    )
                    results.append(SOCLearningEntry.from_dict(saved))
                    continue

                if self._matches_protected_entry(stor, entity_tokens):
                    self._audit(
                        event_type="decision",
                        allowed=True,
                        tool_name="learning_manager",
                        event_key=fp,
                        reason=f"Skipped passive discovery '{clean_title}' due to pinned/base protection.",
                        actor=actor,
                        payload={"action": "protected_skip", "tool_name": tool_name},
                    )
                    continue

                initial_status = (
                    "active" if (eff_mode == "auto" and conf >= 0.80) else "pending"
                )
                saved = stor.upsert_learning(
                    fingerprint=fp,
                    category=category,
                    title=clean_title,
                    content=clean_content,
                    source="passive_discovery",
                    status=initial_status,
                    confidence=conf,
                    seen_count=1,
                    use_count=0,
                    pinned=False,
                    tags=tags,
                    tenant_id=res_tid,
                    tenant_field=res_tfield,
                    tenant_scope=res_tscope,
                    created_by=actor,
                    dedupe_by_fingerprint=True,
                )
                action_name = "auto_promote" if initial_status == "active" else "stage_pending"
                stor.record_learning_revision(
                    learning_id=str(saved["id"]),
                    action=action_name,
                    actor=actor,
                    previous_content="",
                    new_content=clean_content,
                    previous_status="",
                    new_status=initial_status,
                    snapshot=saved,
                )
                self._audit(
                    event_type="decision",
                    allowed=True,
                    tool_name="learning_manager",
                    event_key=str(saved["id"]),
                    reason=f"Passive discovery {action_name}: {clean_title} (status={initial_status})",
                    actor=actor,
                    payload={
                        "action": action_name,
                        "learning_id": saved["id"],
                        "source_tool": tool_name,
                        "status": initial_status,
                        "confidence": conf,
                    },
                )
                results.append(SOCLearningEntry.from_dict(saved))

        return results

    def upsert_discovery_lesson(
        self,
        *,
        fingerprint_key: str,
        category: str,
        title: str,
        content: str,
        tags: Sequence[str] = (),
        confidence: float = 0.82,
        learning_mode: str | None = None,
        actor: str = "env_auto_discovery",
        source: str = "passive_discovery",
        tenant_id: str | None = None,
        tenant_field: str | None = None,
        tenant_scope: str | None = None,
        force_pending: bool = False,
    ) -> SOCLearningEntry | None:
        """Persist a guard-checked human-readable discovery lesson (respecting learning_mode)."""
        clean_title = str(self._guard.redact_text(str(title or ""))).strip()
        clean_content = str(self._guard.redact_text(str(content or ""))).strip()
        if not clean_title or not clean_content:
            return None
        guard = self.scan_candidate(f"{clean_title}\n{clean_content}")
        if not guard.allowed:
            self._audit(
                event_type="blocked_action",
                allowed=False,
                tool_name="env_auto_discovery",
                event_key=fingerprint_key,
                reason="Blocked unsafe environment discovery lesson: " + "; ".join(guard.blocked_reasons),
                actor=actor,
                payload={"action": "blocked_env_discovery", "reasons": guard.blocked_reasons},
            )
            return None

        eff_cat = _normalize_category(category)
        eff_source = source if source in VALID_LEARNING_SOURCES else "passive_discovery"
        eff_mode = _normalize_learning_mode(
            learning_mode if learning_mode is not None else self.get_learning_mode()
        )
        eff_conf = _clamp_confidence(confidence, 0.82)
        clean_tags = sanitize_knowledge_tags(tags, max_tags=8) or [eff_cat]
        fp = _compute_fingerprint(eff_cat, fingerprint_key)
        stor = self._resolve_storage()

        res_tid, res_tfield, res_tscope = self._resolve_tenant_for_entry(
            stor=stor,
            explicit_tenant_id=str(tenant_id or ""),
            explicit_tenant_field=str(tenant_field or ""),
            explicit_scope=str(tenant_scope or ""),
            text=f"{clean_title}\n{clean_content}",
            tags=clean_tags,
            source=eff_source,
            category=eff_cat,
        )

        with self._lock:
            existing = stor.get_learning_by_fingerprint(fp)
            if existing is not None:
                if existing.get("pinned") or existing.get("source") == "base_seed":
                    return SOCLearningEntry.from_dict(existing)
                prev_status = str(existing.get("status") or "pending")
                new_seen = int(existing.get("seen_count", 1)) + 1
                new_conf = max(float(existing.get("confidence", 0.0)), eff_conf)
                new_status = (
                    "active"
                    if (not force_pending and prev_status == "pending" and eff_mode == "auto" and (new_conf >= 0.80 or new_seen >= 2))
                    else prev_status
                )
                saved = stor.upsert_learning(
                    entry_id=str(existing["id"]),
                    fingerprint=fp,
                    category=eff_cat,
                    title=clean_title,
                    content=clean_content,
                    source=eff_source,
                    status=new_status,
                    confidence=new_conf,
                    seen_count=new_seen,
                    use_count=int(existing.get("use_count", 0)),
                    pinned=False,
                    tags=clean_tags,
                    tenant_id=res_tid or str(existing.get("tenant_id") or ""),
                    tenant_field=res_tfield or str(existing.get("tenant_field") or ""),
                    tenant_scope=res_tscope if (res_tid or res_tscope == "global") else str(existing.get("tenant_scope") or "unmapped"),
                    created_by=str(existing.get("created_by") or actor),
                    created_at=float(existing.get("created_at") or time.time()),
                )
                action_name = (
                    "auto_promote"
                    if prev_status != "active" and new_status == "active"
                    else "passive_refresh"
                )
            else:
                initial_status = "pending" if force_pending else ("active" if (eff_mode == "auto" and eff_conf >= 0.80) else "pending")
                saved = stor.upsert_learning(
                    fingerprint=fp,
                    category=eff_cat,
                    title=clean_title,
                    content=clean_content,
                    source=eff_source,
                    status=initial_status,
                    confidence=eff_conf,
                    seen_count=1,
                    use_count=0,
                    pinned=False,
                    tags=clean_tags,
                    tenant_id=res_tid,
                    tenant_field=res_tfield,
                    tenant_scope=res_tscope,
                    created_by=actor,
                    dedupe_by_fingerprint=True,
                )
                action_name = "auto_promote" if initial_status == "active" else "stage_pending"

            stor.record_learning_revision(
                learning_id=str(saved["id"]),
                action=action_name,
                actor=actor,
                previous_content=str(existing.get("content") or "") if existing else "",
                new_content=clean_content,
                previous_status=str(existing.get("status") or "") if existing else "",
                new_status=str(saved["status"]),
                snapshot=saved,
            )
        return SOCLearningEntry.from_dict(saved)

    def draft_lesson_with_ai(
        self,
        *,
        note: str,
        disposition: str = "",
        context: str = "",
        category_hint: str = "",
        refinement: str = "",
        previous_draft: Mapping[str, Any] | None = None,
        tenant_fields: Sequence[str] | None = None,
        llm_client: Any = None,
        llm_client_factory: Callable[[], Any] | None = None,
        provider: str | None = None,
        model: str | None = None,
    ) -> dict[str, Any]:
        """Generate an AI-authored title, tags, category, and lesson body for analyst review."""
        eff_tenants = tenant_fields
        if eff_tenants is None:
            try:
                eff_tenants = list(getattr(self._resolve_policy_store().load(), "env_tenant_fields", ()))
            except Exception:
                eff_tenants = None
        return draft_lesson_with_ai(
            note=note,
            disposition=disposition,
            context=context,
            category_hint=category_hint,
            refinement=refinement,
            previous_draft=previous_draft,
            tenant_fields=eff_tenants,
            llm_client=llm_client,
            llm_client_factory=llm_client_factory,
            provider=provider,
            model=model,
        )

    def run_environment_scan(
        self,
        *,
        splunk_clients: Sequence[tuple[str, str, Any]] = (),
        splunk_es_clients: Sequence[tuple[str, str, Any]] = (),
        s1_clients: Sequence[tuple[str, str, Any]] = (),
        llm_client: Any = None,
        llm_client_factory: Callable[[], Any] | None = None,
        earliest: str = "-7d",
        max_indexes: int = 25,
        sample_fields: bool = True,
        learning_mode: str | None = None,
        actor: str = "env_auto_discovery",
        tenant_fields: Sequence[str] | None = None,
        storage: Any = None,
        include_splunk: bool = True,
        include_s1: bool = True,
        include_tickets: bool = True,
        cancel_check: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        """Run a full read-only Splunk/ES/S1/ticket scan mapping indexes, apps, tenants & FP baselines."""
        eff_tenants = tenant_fields
        if eff_tenants is None:
            try:
                eff_tenants = list(getattr(self._resolve_policy_store().load(), "env_tenant_fields", ()))
            except Exception:
                eff_tenants = None
        eff_storage = storage if storage is not None else self._resolve_storage()
        report = self._env_scanner.scan(
            splunk_clients=splunk_clients,
            splunk_es_clients=splunk_es_clients,
            s1_clients=s1_clients,
            llm_client=llm_client,
            llm_client_factory=llm_client_factory,
            earliest=earliest,
            max_indexes=max_indexes,
            sample_fields=sample_fields,
            learning_mode=learning_mode,
            actor=actor,
            tenant_fields=eff_tenants,
            storage=eff_storage,
            include_splunk=include_splunk,
            include_s1=include_s1,
            include_tickets=include_tickets,
            cancel_check=cancel_check,
        )
        self._audit(
            event_type="decision",
            allowed=True,
            tool_name="env_auto_discovery",
            reason=(
                f"Environment scan complete: {report.get('indexes_discovered', 0)} index(es), "
                f"{report.get('sourcetypes_mapped', 0)} sourcetype(s), "
                f"{report.get('entities_profiled', 0)} entity profile(s), "
                f"{len(report.get('discovered_tenants') or ())} tenant(s)."
            ),
            actor=actor,
            payload={
                "action": "env_auto_discovery",
                "indexes_discovered": report.get("indexes_discovered", 0),
                "sourcetypes_mapped": report.get("sourcetypes_mapped", 0),
                "entities_profiled": report.get("entities_profiled", 0),
                "entries_saved": report.get("entries_saved", 0),
                "include_splunk": bool(include_splunk),
                "include_s1": bool(include_s1),
                "tenants_count": len(report.get("discovered_tenants") or ()),
                "unmapped_count": len(report.get("unmapped_data") or ()),
            },
        )
        return report

    def get_environment_scan_report(self) -> dict[str, Any]:
        """Return the latest environment scan report plus live index->sourcetype map from DB."""
        report = self._env_scanner.get_last_report()
        report["persisted_index_map"] = self.get_index_sourcetype_map()
        return report

    def get_index_sourcetype_map(self) -> list[dict[str, Any]]:
        """Build a structured index -> sourcetypes catalog from persisted knowledge entries."""
        entries = self.list_entries(limit=400)
        index_rows: list[dict[str, Any]] = []
        for entry in entries:
            if entry.status in {"rolled_back", "blocked"}:
                continue
            if not (
                entry.title.startswith("Splunk Index Map:")
                or entry.title.startswith("Splunk Index:")
            ):
                continue
            idx_name = (
                entry.title.split(":", 1)[1].split("(", 1)[0].strip()
                if ":" in entry.title
                else ""
            )
            if not is_concrete_splunk_index(idx_name):
                continue
            sourcetypes: list[dict[str, Any]] = []
            for line in entry.content.splitlines():
                stripped = line.strip()
                if not stripped.startswith("- "):
                    continue
                parts = [p.strip() for p in stripped[2:].split("|")]
                st_name = parts[0].strip()
                if not st_name or st_name == "*":
                    continue
                ev_cnt: int | None = None
                fields_list: list[str] = []
                query_str = f'index={idx_name} sourcetype="{st_name}"'
                for part in parts[1:]:
                    low_p = part.lower()
                    if low_p.startswith("events="):
                        try:
                            ev_cnt = int(part.split("=", 1)[1].strip())
                        except ValueError:
                            pass
                    elif low_p.startswith("fields:"):
                        fields_list = [f.strip() for f in part[7:].split(",") if f.strip()]
                    elif low_p.startswith("query:"):
                        query_str = part[6:].strip()
                sourcetypes.append(
                    {
                        "sourcetype": st_name,
                        "event_count": ev_cnt,
                        "fields": fields_list,
                        "query": query_str,
                    }
                )
            index_rows.append(
                {
                    "entry_id": entry.id,
                    "index": idx_name,
                    "title": entry.title,
                    "status": entry.status,
                    "pinned": entry.pinned,
                    "confidence": entry.confidence,
                    "sourcetypes": sourcetypes,
                    "updated_at": entry.updated_at,
                }
            )
        index_rows.sort(key=lambda r: (0 if r["status"] == "active" else 1, r["index"]))
        return index_rows

    def cleanup_legacy_unhelpful_entries(self, *, actor: str = "analyst") -> dict[str, Any]:
        """Remove legacy uninformative tool-list takeaways and ``index=*`` sourcetype entries."""
        removed_ids: list[str] = []
        stor = self._resolve_storage()
        with self._lock:
            all_entries = [SOCLearningEntry.from_dict(r) for r in stor.list_learnings(limit=500)]
            for entry in all_entries:
                if entry.pinned or entry.source == "base_seed":
                    continue
                body = str(entry.content or "")
                title = str(entry.title or "")
                is_legacy_corrob = (
                    entry.source == "ai_takeaway"
                    and "[corroborated via:" in body.lower()
                )
                is_wildcard_st = (
                    entry.source == "passive_discovery"
                    and ("index=* sourcetype=" in body.lower() or "index=* sourcetype=" in title.lower())
                )
                if is_legacy_corrob or is_wildcard_st:
                    if stor.delete_learning(entry.id):
                        removed_ids.append(entry.id)
            if removed_ids:
                self._frozen_entries = None
                self._audit(
                    event_type="decision",
                    allowed=True,
                    tool_name="learning_manager",
                    reason=f"Cleaned {len(removed_ids)} legacy unhelpful knowledge entry/entries.",
                    actor=actor,
                    payload={"action": "cleanup_legacy_knowledge", "removed_ids": removed_ids},
                )
        return {
            "ok": True,
            "removed_count": len(removed_ids),
            "deleted": len(removed_ids),
            "removed_ids": removed_ids,
        }

    def record_post_investigation_takeaway(
        self,
        *,
        event_key: str,
        mode: str,
        answer_markdown: str,
        tool_calls: Sequence[Mapping[str, Any]],
        learning_mode: str | None = None,
        actor: str = "ai_takeaway",
        event_context: str = "",
        observations: Sequence[str] = (),
        tenant_id: str | None = None,
        tenant_field: str | None = None,
        tenant_fields: Sequence[str] | None = None,
        llm_client: Any = None,
        llm_client_factory: Callable[[], Any] | None = None,
        provider: str | None = None,
        model: str | None = None,
    ) -> SOCLearningEntry | None:
        """Distill a human-readable AI institutional knowledge takeaway from an investigation."""
        if mode != "full_investigation":
            return None
        if not event_key or event_key.startswith("freeform_chat::"):
            return None
        clean_answer = str(answer_markdown or "").strip()
        if not clean_answer:
            return None
        ok_tools = [
            str(tc.get("tool_name") or "").strip()
            for tc in tool_calls
            if isinstance(tc, Mapping) and tc.get("ok") is True and tc.get("tool_name")
        ]
        if not ok_tools:
            return None

        synthesized = synthesize_takeaway_lesson(
            event_key=event_key,
            answer_markdown=clean_answer,
            event_context=event_context,
            observations=observations,
            llm_client=llm_client,
            llm_client_factory=llm_client_factory,
            provider=provider,
            model=model,
        )
        if not synthesized:
            return None

        title = str(synthesized["title"]).strip()
        content = str(synthesized["content"]).strip()
        category = _normalize_category(synthesized.get("category") or "takeaway")
        tags = sanitize_knowledge_tags(synthesized.get("tags"), max_tags=8) or [category]
        conf = _clamp_confidence(synthesized.get("confidence"), 0.82)
        fp_key = str(synthesized.get("fingerprint_key") or title).strip()

        guard = self.scan_candidate(f"{title}\n{content}")
        if not guard.allowed:
            self._audit(
                event_type="blocked_action",
                allowed=False,
                tool_name="record_post_investigation_takeaway",
                event_key=event_key,
                reason="Blocked unsafe post-investigation takeaway: " + "; ".join(guard.blocked_reasons),
                actor=actor,
                payload={"action": "blocked_takeaway", "reasons": guard.blocked_reasons},
            )
            return None

        eff_mode = _normalize_learning_mode(
            learning_mode if learning_mode is not None else self.get_learning_mode()
        )
        clean_title = str(self._guard.redact_text(title)).strip()
        clean_content = str(self._guard.redact_text(content)).strip()
        fp = _compute_fingerprint(category, f"takeaway:{fp_key}")
        stor = self._resolve_storage()
        res_tid, res_tfield, res_tscope = self._resolve_tenant_for_entry(
            stor=stor,
            explicit_tenant_id=str(tenant_id or ""),
            explicit_tenant_field=str(tenant_field or ""),
            text=f"{clean_title}\n{clean_content}\n{event_context}",
            tags=tags,
            source="ai_takeaway",
            category=category,
            tenant_fields=tenant_fields,
        )

        with self._lock:
            existing = stor.get_learning_by_fingerprint(fp)
            if existing is not None:
                if existing.get("pinned") or existing.get("source") == "base_seed":
                    return SOCLearningEntry.from_dict(existing)
                prev_status = str(existing.get("status") or "pending")
                new_seen = int(existing.get("seen_count", 1)) + 1
                new_conf = max(float(existing.get("confidence", 0.80)), conf)
                new_status = "active" if (eff_mode == "auto" and prev_status == "pending") else prev_status
                saved = stor.upsert_learning(
                    entry_id=str(existing["id"]),
                    fingerprint=fp,
                    category=category,
                    title=clean_title,
                    content=clean_content,
                    source="ai_takeaway",
                    status=new_status,
                    confidence=new_conf,
                    seen_count=new_seen,
                    use_count=int(existing.get("use_count", 0)),
                    pinned=False,
                    tags=tags,
                    tenant_id=res_tid or str(existing.get("tenant_id") or ""),
                    tenant_field=res_tfield or str(existing.get("tenant_field") or ""),
                    tenant_scope=res_tscope if (res_tid or res_tscope == "global") else str(existing.get("tenant_scope") or "unmapped"),
                    created_by=actor,
                    created_at=float(existing.get("created_at") or time.time()),
                )
            else:
                initial_status = "active" if eff_mode == "auto" else "pending"
                saved = stor.upsert_learning(
                    fingerprint=fp,
                    category=category,
                    title=clean_title,
                    content=clean_content,
                    source="ai_takeaway",
                    status=initial_status,
                    confidence=conf,
                    seen_count=1,
                    use_count=0,
                    pinned=False,
                    tags=tags,
                    tenant_id=res_tid,
                    tenant_field=res_tfield,
                    tenant_scope=res_tscope,
                    created_by=actor,
                    dedupe_by_fingerprint=True,
                )
            stor.record_learning_revision(
                learning_id=str(saved["id"]),
                action="takeaway",
                actor=actor,
                previous_content=str(existing.get("content") or "") if existing else "",
                new_content=clean_content,
                previous_status=str(existing.get("status") or "") if existing else "",
                new_status=str(saved["status"]),
                snapshot=saved,
            )
            self._audit(
                event_type="decision",
                allowed=True,
                tool_name="learning_manager",
                event_key=str(saved["id"]),
                reason=f"Post-investigation takeaway saved: {clean_title} (status={saved['status']})",
                actor=actor,
                payload={
                    "action": "post_investigation_takeaway",
                    "learning_id": saved["id"],
                    "status": saved["status"],
                    "ai_generated": bool(synthesized.get("ai_generated")),
                },
            )
        return SOCLearningEntry.from_dict(saved)

    def record_chat_turn_learning(
        self,
        *,
        user_prompt: str,
        answer_markdown: str,
        history: Sequence[Mapping[str, Any]] | None = None,
        attached_context: str = "",
        tenant_id: str | None = None,
        tenant_field: str | None = None,
        tenant_fields: Sequence[str] | None = None,
        learning_mode: str | None = None,
        actor: str = "ai_chat_learning",
        llm_client: Any = None,
        llm_client_factory: Callable[[], Any] | None = None,
        provider: str | None = None,
        model: str | None = None,
    ) -> SOCLearningEntry | None:
        """Optimistically capture reusable institutional SOC knowledge from chat Q&A turns."""
        eff_tenants = tenant_fields
        if eff_tenants is None:
            try:
                eff_tenants = list(getattr(self._resolve_policy_store().load(), "env_tenant_fields", ()))
            except Exception:
                eff_tenants = None
        synthesized = synthesize_chat_turn_lesson(
            user_prompt=user_prompt,
            answer_markdown=answer_markdown,
            history=history,
            attached_context=attached_context,
            tenant_fields=eff_tenants,
            llm_client=llm_client,
            llm_client_factory=llm_client_factory,
            provider=provider,
            model=model,
        )
        if not synthesized:
            return None
        saved = self.upsert_discovery_lesson(
            fingerprint_key=f"chat_turn:{synthesized.get('fingerprint_key') or synthesized['title']}",
            category=str(synthesized.get("category") or "environment_fact"),
            title=str(synthesized["title"]),
            content=str(synthesized["content"]),
            tags=synthesized.get("tags") or (),
            confidence=_clamp_confidence(synthesized.get("confidence"), 0.80),
            learning_mode=learning_mode,
            actor=actor,
            source="ai_takeaway",
            tenant_id=str(tenant_id or synthesized.get("tenant_id") or ""),
            tenant_field=str(tenant_field or synthesized.get("tenant_field") or ""),
        )
        return saved

    def submit_manual_learn(
        self,
        *,
        title: str,
        content: str,
        category: str = "environment_fact",
        tags: Sequence[str] = (),
        tenant_id: str | None = None,
        tenant_field: str | None = None,
        tenant_scope: str | None = None,
        actor: str = "analyst",
        llm_client: Any = None,
        llm_client_factory: Callable[[], Any] | None = None,
    ) -> SOCLearningEntry:
        """Validate, guard-scan, redact, and persist an analyst-taught ``status='active'`` entry."""
        raw_content = str(content or "").strip()
        raw_title = str(title or "").strip()
        if not raw_content:
            raise ValueError("Learning content must not be empty.")

        guard = self.scan_candidate(f"{raw_title}\n{raw_content}" if raw_title else raw_content)
        if not guard.allowed:
            self._audit(
                event_type="blocked_action",
                allowed=False,
                tool_name="submit_manual_learn",
                reason="Blocked unsafe manual learning input: " + "; ".join(guard.blocked_reasons),
                actor=actor,
                payload={
                    "action": "blocked_manual_learn",
                    "title": str(self._guard.redact_text(raw_title or raw_content[:80]))[:120],
                    "reasons": guard.blocked_reasons,
                },
            )
            raise ValueError("; ".join(guard.blocked_reasons))

        raw_tags = [str(t).strip() for t in tags if str(t).strip()]
        if not raw_title or not raw_tags:
            try:
                drafted = draft_lesson_with_ai(
                    note=raw_content,
                    category_hint=category,
                    llm_client=llm_client,
                    llm_client_factory=llm_client_factory,
                )["draft"]
                if not raw_title:
                    raw_title = str(drafted.get("title") or "").strip()
                if not raw_tags:
                    raw_tags = list(drafted.get("tags") or [])
            except Exception:
                pass

        if not raw_title:
            first_line = raw_content.splitlines()[0].strip()
            raw_title = first_line[:80] if first_line else "Analyst Lesson"

        clean_title = str(self._guard.redact_text(raw_title)).strip()
        clean_content = str(self._guard.redact_text(raw_content)).strip()
        eff_cat = _normalize_category(category)
        clean_tags = sanitize_knowledge_tags(
            [str(self._guard.redact_text(str(t))).strip() for t in raw_tags],
            max_tags=8,
        )
        fp = _compute_fingerprint(eff_cat, f"{clean_title}:{clean_content}")
        stor = self._resolve_storage()
        res_tid, res_tfield, res_tscope = self._resolve_tenant_for_entry(
            stor=stor,
            explicit_tenant_id=str(tenant_id or ""),
            explicit_tenant_field=str(tenant_field or ""),
            explicit_scope=str(tenant_scope or ""),
            text=f"{clean_title}\n{clean_content}",
            tags=clean_tags,
            source="manual_learn",
            category=eff_cat,
        )

        with self._lock:
            existing = stor.get_learning_by_fingerprint(fp)
            if existing is not None and not existing.get("pinned") and existing.get("source") != "base_seed":
                saved = stor.upsert_learning(
                    entry_id=str(existing["id"]),
                    fingerprint=fp,
                    category=eff_cat,
                    title=clean_title,
                    content=clean_content,
                    source="manual_learn",
                    status="active",
                    confidence=1.0,
                    seen_count=int(existing.get("seen_count", 1)) + 1,
                    use_count=int(existing.get("use_count", 0)),
                    pinned=bool(existing.get("pinned", False)),
                    tags=clean_tags,
                    tenant_id=res_tid,
                    tenant_field=res_tfield,
                    tenant_scope=res_tscope,
                    created_by=actor or "analyst",
                    created_at=float(existing.get("created_at") or time.time()),
                )
            else:
                saved = stor.upsert_learning(
                    entry_id=uuid.uuid4().hex[:16] if existing is not None else None,
                    fingerprint=fp,
                    category=eff_cat,
                    title=clean_title,
                    content=clean_content,
                    source="manual_learn",
                    status="active",
                    confidence=1.0,
                    seen_count=1,
                    use_count=0,
                    pinned=False,
                    tags=clean_tags,
                    tenant_id=res_tid,
                    tenant_field=res_tfield,
                    tenant_scope=res_tscope,
                    created_by=actor or "analyst",
                )
            stor.record_learning_revision(
                learning_id=str(saved["id"]),
                action="manual_learn",
                actor=actor or "analyst",
                previous_content=str(existing.get("content") or "") if existing else "",
                new_content=clean_content,
                previous_status=str(existing.get("status") or "") if existing else "",
                new_status="active",
                snapshot=saved,
            )
            self._audit(
                event_type="decision",
                allowed=True,
                tool_name="learning_manager",
                event_key=str(saved["id"]),
                reason=f"Manual learning saved active: {clean_title}",
                actor=actor or "analyst",
                payload={
                    "action": "manual_learn",
                    "learning_id": saved["id"],
                    "title": clean_title,
                    "category": eff_cat,
                },
            )
        return SOCLearningEntry.from_dict(saved)
