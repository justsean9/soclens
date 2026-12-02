"""SOCLearningManager retrieval, base seeding, and frozen snapshot mixin."""

from __future__ import annotations

import time
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from soclens.agent.audit import AuditEntry, AuditLogStore, redact_sensitive_data
from soclens.agent.guards import (
    LearningGuardResult,
)
from soclens.agent.policy import (
    AIPolicyStore,
    LearningMode,
    _normalize_learning_mode,
)

if TYPE_CHECKING:
    pass


from soclens.agent.learning.models import (
    _MD_HEADING_RE,
    _QUERY_TOKEN_RE,
    SOCLearningEntry,
    _compute_fingerprint,
)


class LearningRetrievalBaseMixin:
    _workspace_dir: Path
    _lock: Any
    _storage_ref: Any
    _policy_store: Any
    _audit_store: Any
    _frozen_entries: list[SOCLearningEntry] | None
    _base_cache: list[SOCLearningEntry] | None
    _fallback_storage: Any
    _fallback_policy_store: Any
    _fallback_audit_store: Any
    _guard: Any
    _env_scanner: Any
    _discoverer: Any

    if TYPE_CHECKING:
        def get_environment_scan_report(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...
        def get_index_sourcetype_map(self) -> list[dict[str, Any]]: ...

    @property
    def workspace_dir(self) -> Path:
        return self._workspace_dir

    def rebind_workspace(self, workspace_dir: Path | str) -> None:
        """Update the workspace root for Base Info loading and reset the frozen snapshot."""
        with self._lock:
            self._workspace_dir = Path(workspace_dir).expanduser()
            self._frozen_entries = None

    def _resolve_storage(self) -> Any:
        raw = self._storage_ref
        if raw is not None:
            if hasattr(raw, "_mock_return_value"):
                return raw
            if callable(raw):
                try:
                    resolved = raw()
                    if resolved is not None:
                        return resolved
                except Exception:
                    pass
            else:
                return raw
        if self._fallback_storage is None:
            from soclens.storage_repos import DatabaseConfig, StorageManager

            db_path = self._workspace_dir / ".soclens_cache" / "soclens.db"
            stor = StorageManager(DatabaseConfig(sqlite_path=db_path))
            stor.ensure_schema()
            self._fallback_storage = stor
        return self._fallback_storage

    def _resolve_policy_store(self) -> AIPolicyStore:
        if self._policy_store is not None:
            return self._policy_store
        if self._fallback_policy_store is None:
            stor = self._resolve_storage()
            self._fallback_policy_store = AIPolicyStore(storage=stor)
        return self._fallback_policy_store

    def _resolve_audit_store(self) -> AuditLogStore:
        if self._audit_store is not None:
            return self._audit_store
        if self._fallback_audit_store is None:
            stor = self._resolve_storage()
            self._fallback_audit_store = AuditLogStore(storage=stor)
        return self._fallback_audit_store

    def _audit(
        self,
        *,
        event_type: Literal["decision", "policy_change", "blocked_action"],
        reason: str,
        allowed: bool | None = True,
        tool_name: str = "learning_manager",
        event_key: str = "",
        actor: str = "",
        payload: dict[str, Any] | None = None,
    ) -> None:
        audit_store = self._resolve_audit_store()
        safe_payload = dict(payload or {})
        if actor:
            safe_payload["actor"] = actor
        audit_store.append(
            AuditEntry(
                entry_id="",
                timestamp="",
                run_id="learning",
                event_key=event_key,
                provider="soclens",
                mode="learning",
                event_type=event_type,
                tool_name=tool_name,
                allowed=allowed,
                reason=str(redact_sensitive_data(reason)),
                payload=safe_payload,
                analyst_id=actor,
            )
        )

    def get_learning_mode(self) -> LearningMode:
        """Return the active learning mode (``'manual'`` default or ``'auto'``)."""
        try:
            policy = self._resolve_policy_store().load()
            return _normalize_learning_mode(getattr(policy, "learning_mode", "manual"))
        except Exception:
            return "manual"

    def set_learning_mode(self, mode: str, *, actor: str = "analyst") -> LearningMode:
        """Persist ``learning_mode`` (``'manual'`` or ``'auto'``) and record an audit event."""
        raw_clean = str(mode or "").strip().lower()
        if raw_clean not in {"manual", "auto"}:
            raise ValueError(f"Invalid learning_mode {mode!r}; expected 'manual' or 'auto'.")
        normalized: LearningMode = "auto" if raw_clean == "auto" else "manual"
        self._resolve_policy_store().update(learning_mode=normalized)
        self._audit(
            event_type="policy_change",
            tool_name="learning_mode",
            allowed=None,
            reason=f"Learning mode set to {normalized!r}",
            actor=actor,
            payload={"field": "learning_mode", "value": normalized},
        )
        return normalized

    def scan_candidate(self, text: str) -> LearningGuardResult:
        """Run invisible-Unicode, prompt-injection, and credential redaction guards."""
        return self._guard.scan_candidate(text)

    def reset_frozen_snapshot(self) -> None:
        """Clear the session-cached frozen snapshot so the next call rebuilds it."""
        with self._lock:
            self._frozen_entries = None

    def load_base_knowledge(
        self, workspace_dir: Path | str | None = None
    ) -> list[SOCLearningEntry]:
        """Load ``BASE_ENVIRONMENT.md`` and ``playbooks/*.md`` into ``source='base_seed'``."""
        root = Path(workspace_dir).expanduser() if workspace_dir is not None else self._workspace_dir
        knowledge_dir = root / ".soclens_cache" / "knowledge"
        with self._lock:
            self._workspace_dir = root
            self._frozen_entries = None
            if not knowledge_dir.is_dir():
                return []

            files_to_read: list[tuple[Path, str, str]] = []
            base_file = knowledge_dir / "BASE_ENVIRONMENT.md"
            if base_file.is_file():
                files_to_read.append((base_file, "BASE_ENVIRONMENT.md", "environment_fact"))
            playbooks_dir = knowledge_dir / "playbooks"
            if playbooks_dir.is_dir():
                for pb_path in sorted(playbooks_dir.glob("*.md")):
                    if pb_path.is_file():
                        files_to_read.append(
                            (pb_path, f"playbooks/{pb_path.name}", "playbook")
                        )

            if not files_to_read:
                return []

            stor = self._resolve_storage()
            loaded_entries: list[SOCLearningEntry] = []

            for file_path, rel_name, category in files_to_read:
                try:
                    raw_text = file_path.read_text(encoding="utf-8-sig").lstrip("\ufeff").strip()
                except OSError:
                    continue
                if not raw_text:
                    continue

                lines = raw_text.splitlines()
                first_heading = ""
                for line in lines:
                    m = _MD_HEADING_RE.match(line)
                    if m:
                        first_heading = m.group(1).strip()
                        break
                title = first_heading or file_path.stem.replace("_", " ").replace("-", " ").title()

                guard = self.scan_candidate(f"{title}\n{raw_text}")
                if not guard.allowed:
                    self._audit(
                        event_type="blocked_action",
                        allowed=False,
                        tool_name="load_base_knowledge",
                        event_key=f"base_seed:{rel_name}",
                        reason=(
                            f"Quarantined poisoned base knowledge file {rel_name}: "
                            + "; ".join(guard.blocked_reasons)
                        ),
                        actor="base_knowledge_loader",
                        payload={
                            "action": "quarantine_base_seed",
                            "file": rel_name,
                            "reasons": guard.blocked_reasons,
                        },
                    )
                    continue

                clean_title = str(self._guard.redact_text(title)).strip()
                clean_content = str(self._guard.redact_text(raw_text)).strip()
                fp = _compute_fingerprint("base_seed", rel_name)
                existing = stor.get_learning_by_fingerprint(fp)
                if existing is not None:
                    # Never mutate pinned or non-base_seed entries.
                    if existing.get("pinned") or existing.get("source") != "base_seed":
                        loaded_entries.append(SOCLearningEntry.from_dict(existing))
                        continue
                    if (
                        existing.get("title") == clean_title
                        and existing.get("content") == clean_content
                        and existing.get("status") == "active"
                    ):
                        loaded_entries.append(SOCLearningEntry.from_dict(existing))
                        continue
                    saved = stor.upsert_learning(
                        entry_id=str(existing["id"]),
                        fingerprint=fp,
                        category=category,
                        title=clean_title,
                        content=clean_content,
                        source="base_seed",
                        status="active",
                        confidence=1.0,
                        seen_count=int(existing.get("seen_count", 1)),
                        use_count=int(existing.get("use_count", 0)),
                        pinned=False,
                        tags=["base_seed", rel_name],
                        tenant_id="",
                        tenant_field="",
                        tenant_scope="global",
                        created_by="base_seed",
                        created_at=float(existing.get("created_at") or time.time()),
                    )
                    stor.record_learning_revision(
                        learning_id=str(saved["id"]),
                        action="base_sync",
                        actor="base_seed",
                        previous_content=str(existing.get("content") or ""),
                        new_content=clean_content,
                        previous_status=str(existing.get("status") or ""),
                        new_status="active",
                        snapshot=saved,
                    )
                else:
                    saved = stor.upsert_learning(
                        fingerprint=fp,
                        category=category,
                        title=clean_title,
                        content=clean_content,
                        source="base_seed",
                        status="active",
                        confidence=1.0,
                        seen_count=1,
                        use_count=0,
                        pinned=False,
                        tags=["base_seed", rel_name],
                        tenant_id="",
                        tenant_field="",
                        tenant_scope="global",
                        created_by="base_seed",
                        dedupe_by_fingerprint=True,
                    )
                    stor.record_learning_revision(
                        learning_id=str(saved["id"]),
                        action="base_seed",
                        actor="base_seed",
                        previous_content="",
                        new_content=clean_content,
                        previous_status="",
                        new_status="active",
                        snapshot=saved,
                    )
                loaded_entries.append(SOCLearningEntry.from_dict(saved))

            if loaded_entries:
                self._audit(
                    event_type="decision",
                    allowed=True,
                    tool_name="load_base_knowledge",
                    reason=f"Loaded {len(loaded_entries)} base knowledge entries from {knowledge_dir}",
                    actor="base_knowledge_loader",
                    payload={
                        "action": "load_base_knowledge",
                        "count": len(loaded_entries),
                        "titles": [e.title for e in loaded_entries[:10]],
                    },
                )
            return loaded_entries

    def build_frozen_snapshot(
        self,
        max_chars: int = 2500,
        *,
        tenant_id: str | None = None,
    ) -> str:
        """Build a session-frozen, prefix-stable, character-bounded active knowledge snapshot."""
        if max_chars <= 0:
            return ""
        clean_tid = str(tenant_id or "").strip().lower()
        with self._lock:
            if self._frozen_entries is None:
                stor = self._resolve_storage()
                rows = stor.list_learnings(status="active", limit=200)
                entries = [SOCLearningEntry.from_dict(r) for r in rows]
                # Stable deterministic ordering: base_seed first, then pinned, confidence, id
                entries.sort(
                    key=lambda e: (
                        0 if e.source == "base_seed" else 1,
                        0 if e.pinned else 1,
                        -float(e.confidence),
                        e.id,
                    )
                )
                self._frozen_entries = entries
            raw_frozen = list(self._frozen_entries)

        if clean_tid:
            frozen = [
                e
                for e in raw_frozen
                if e.source == "base_seed"
                or e.tenant_scope == "global"
                or (e.tenant_id and e.tenant_id.lower() == clean_tid)
                or (e.pinned and e.tenant_scope != "tenant")
            ]
        else:
            # Exclude unpinned single-tenant baselines from the global prefix so Tenant A never leaks into Tenant B.
            frozen = [
                e
                for e in raw_frozen
                if e.source == "base_seed"
                or e.tenant_scope != "tenant"
                or e.pinned
            ]

        if not frozen:
            return ""

        parts: list[str] = []
        total_len = 0
        for entry in frozen:
            scope_lbl = f":{entry.tenant_id}" if entry.tenant_id else ""
            block = f"[{entry.category}:{entry.source}{scope_lbl}] {entry.title}\n{entry.content}".strip()
            sep_len = 2 if parts else 0
            if total_len + sep_len + len(block) <= max_chars:
                parts.append(block)
                total_len += sep_len + len(block)
            else:
                remaining = max_chars - total_len - sep_len
                if remaining > 12:
                    clipped = block[: max(1, remaining - 3)].rstrip() + "..."
                    parts.append(clipped[:remaining])
                elif not parts:
                    parts.append(block[:max_chars])
                break

        result = "\n\n".join(parts)
        if len(result) > max_chars:
            result = result[:max_chars]
        return result

    def match_relevant_entries(
        self,
        query: str,
        max_chars: int = 2000,
        *,
        limit: int = 10,
        tenant_id: str | None = None,
    ) -> list[SOCLearningEntry]:
        """Search active SOC learnings and return entries strictly within ``max_chars``.

        When ``tenant_id`` is provided, strictly isolates results to that tenant plus
        ``global`` / ``base_seed`` entries (never returning another tenant's baselines).
        """
        clean_q = str(query or "").strip()
        if max_chars <= 0 or not clean_q:
            return []

        clean_tid = str(tenant_id or "").strip().lower()
        stor = self._resolve_storage()
        seen_ids: set[str] = set()
        candidates: list[SOCLearningEntry] = []

        def _is_allowed_for_tenant(entry: SOCLearningEntry) -> bool:
            if not clean_tid:
                return True
            if entry.tenant_id:
                return entry.tenant_id.lower() == clean_tid
            return entry.tenant_scope == "global" or entry.source == "base_seed"

        try:
            search_kwargs: dict[str, Any] = {"status": "active", "limit": max(limit * 3, 25)}
            if clean_tid:
                search_kwargs["tenant_id"] = clean_tid
                search_kwargs["include_global"] = True
            fts_rows = stor.search_learnings(clean_q, **search_kwargs)
        except Exception:
            fts_rows = []
        for row in fts_rows:
            entry = SOCLearningEntry.from_dict(row)
            if entry.id and entry.id not in seen_ids and _is_allowed_for_tenant(entry):
                seen_ids.add(entry.id)
                candidates.append(entry)

        # Keyword-overlap fallback so partial multi-term queries (e.g. "PsExec lateral movement 7045")
        # still retrieve matching playbooks even when SQLite FTS5 AND misses one token.
        q_tokens = [tok for tok in _QUERY_TOKEN_RE.findall(clean_q.lower()) if len(tok) >= 2]
        if q_tokens and len(candidates) < limit:
            try:
                all_active = stor.list_learnings(status="active", limit=200)
            except Exception:
                all_active = []
            scored: list[tuple[int, int, float, SOCLearningEntry]] = []
            for row in all_active:
                entry = SOCLearningEntry.from_dict(row)
                if not entry.id or entry.id in seen_ids or not _is_allowed_for_tenant(entry):
                    continue
                haystack = f"{entry.title} {entry.content} {' '.join(entry.tags)} {entry.tenant_id}".lower()
                hits = sum(1 for tok in set(q_tokens) if tok in haystack)
                if hits > 0:
                    tenant_prio = 1 if (clean_tid and entry.tenant_id.lower() == clean_tid) else 0
                    scored.append((tenant_prio, hits, float(entry.confidence), entry))
            scored.sort(key=lambda item: (-item[0], -item[1], -item[2], item[3].id))
            for _prio, _hits, _conf, entry in scored:
                seen_ids.add(entry.id)
                candidates.append(entry)

        if clean_tid:
            # Ensure exact-tenant entries rank ahead of global entries from FTS5 as well.
            candidates.sort(
                key=lambda e: (
                    0 if e.tenant_id.lower() == clean_tid else 1,
                    0 if e.pinned else 1,
                    -float(e.confidence),
                )
            )

        matched: list[SOCLearningEntry] = []
        used_chars = 0
        for entry in candidates:
            entry_cost = len(entry.title) + len(entry.content)
            if used_chars + entry_cost > max_chars:
                continue
            matched.append(entry)
            used_chars += entry_cost
            if len(matched) >= limit:
                break

        if matched:
            matched_ids = [e.id for e in matched]
            batch_fn = getattr(stor, "increment_learning_use_batch", None)
            if callable(batch_fn):
                try:
                    batch_fn(matched_ids, delta=1)
                except Exception:
                    pass
            else:
                inc_fn = getattr(stor, "increment_learning_use", None)
                if callable(inc_fn):
                    for eid in matched_ids:
                        try:
                            inc_fn(eid, delta=1)
                        except Exception:
                            pass
        return matched

    def _matches_protected_entry(
        self, stor: Any, entity_tokens: Sequence[str]
    ) -> bool:
        if not entity_tokens:
            return False
        try:
            active_rows = stor.list_learnings(limit=200)
        except Exception:
            return False
        for row in active_rows:
            if not (row.get("pinned") or row.get("source") == "base_seed"):
                continue
            haystack = f"{row.get('title', '')} {row.get('content', '')}".lower()
            if any(tok in haystack for tok in entity_tokens if len(tok) >= 4):
                # Only treat as protected conflict if it's a pinned/base_seed rule for the same tool/entity
                if row.get("pinned") and row.get("category") in {"benign_tool", "escalation_rule", "watchlist"}:
                    return True
        return False
