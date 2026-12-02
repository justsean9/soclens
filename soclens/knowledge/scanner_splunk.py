"""Splunk, SentinelOne, and ticket-history environment scanner."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from soclens.agent_guards import PromptAndSecretGuard
from soclens.knowledge.scanner_s1_tickets import _S1TicketsScannerMixin
from soclens.knowledge.synthesis import _classify_asset_role, _classify_identity_role
from soclens.knowledge.tenant_hygiene import (
    _DEFAULT_TENANT_FIELD_HINTS,
    _format_schedule_window,
    detect_unmapped_fields,
    extract_tenant_info,
    infer_concrete_index_from_spl,
    is_concrete_splunk_index,
    sanitize_knowledge_tags,
)

if TYPE_CHECKING:
    from soclens.agent_learning import SOCLearningManager

logger = logging.getLogger("soclens.knowledge_ai")

class SplunkEnvironmentScanner(_S1TicketsScannerMixin):
    """Strictly read-only scanner mapping Splunk, ES, S1, and ticket baselines & SOC roles."""

    def __init__(self, learning_manager: SOCLearningManager) -> None:
        self._lm = learning_manager
        self._lock = threading.RLock()
        self._last_report: dict[str, Any] = {
            "status": "idle",
            "last_scan_at": 0.0,
            "instances_scanned": 0,
            "indexes_discovered": 0,
            "sourcetypes_mapped": 0,
            "entities_profiled": 0,
            "entries_saved": 0,
            "index_sourcetype_map": {},
            "discovered_entities": [],
            "discovered_tenants": [],
            "unmapped_data": [],
            "s1_summary": {},
            "ticket_fp_summary": {},
            "errors": [],
        }

    def get_last_report(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._last_report)

    def reset_report(self) -> None:
        """Reset in-memory environment scan report back to clean idle state."""
        with self._lock:
            self._last_report = {
                "status": "idle",
                "last_scan_at": 0.0,
                "instances_scanned": 0,
                "indexes_discovered": 0,
                "sourcetypes_mapped": 0,
                "entities_profiled": 0,
                "entries_saved": 0,
                "index_sourcetype_map": {},
                "discovered_entities": [],
                "discovered_tenants": [],
                "unmapped_data": [],
                "s1_summary": {},
                "ticket_fp_summary": {},
                "errors": [],
            }

    @staticmethod
    def _unpack_client(item: Any) -> tuple[str, str, Any]:
        if isinstance(item, tuple) and len(item) >= 3:
            return str(item[0] or "default"), str(item[1] or item[0] or "default"), item[2]
        if isinstance(item, tuple) and len(item) == 2:
            return str(item[0] or "default"), str(item[0] or "default"), item[1]
        return "default", str(getattr(item, "host", None) or "default"), item

    def scan(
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
        """Scan enabled Splunk/ES/S1/ticket sources and persist human-readable SOC knowledge."""
        started_at = time.time()
        guard = PromptAndSecretGuard()
        eff_mode = learning_mode or self._lm.get_learning_mode()
        cfg_tenant_fields = [
            str(f).strip()
            for f in (tenant_fields if tenant_fields is not None else _DEFAULT_TENANT_FIELD_HINTS)
            if str(f).strip()
        ]

        def _is_cancelled() -> bool:
            if cancel_check is None:
                return False
            try:
                return bool(cancel_check())
            except Exception:
                return False

        with self._lock:
            self._last_report["status"] = "running"

        index_sourcetype_map: dict[str, dict[str, Any]] = {}
        discovered_entities: list[dict[str, Any]] = []
        discovered_tenants: dict[str, dict[str, Any]] = {}
        unmapped_data: list[dict[str, Any]] = []
        s1_summary: dict[str, Any] = {}
        ticket_fp_summary: dict[str, Any] = {}
        errors: list[str] = []
        saved_entries: list[dict[str, Any]] = []
        seen_entity_keys: set[str] = set()

        def _record_tenant(
            field_name: str,
            val: str,
            source_hint: str,
            *,
            index_name: str = "",
            s1_site: str = "",
            host_name: str = "",
            user_name: str = "",
            role_name: str = "",
            alias_name: str = "",
        ) -> None:
            clean_v = str(guard.redact_text(val)).strip()
            clean_f = str(field_name or "tenant").strip()
            if not clean_v or clean_v in {"-", "*"}:
                return
            key = clean_v.lower()
            rec = discovered_tenants.setdefault(
                key,
                {
                    "field": clean_f,
                    "value": clean_v,
                    "sources": [],
                    "indexes": [],
                    "s1_sites": [],
                    "hosts": [],
                    "users": [],
                    "roles": [],
                    "aliases": [],
                },
            )
            if clean_f and rec["field"] in {"", "tenant", "s1_site"} and clean_f not in {"s1_site"}:
                rec["field"] = clean_f
            for lst_key, item_val in (
                ("sources", source_hint),
                ("indexes", index_name),
                ("s1_sites", s1_site),
                ("hosts", host_name),
                ("users", user_name),
                ("roles", role_name),
                ("aliases", alias_name),
            ):
                s_item = str(guard.redact_text(item_val)).strip() if item_val else ""
                if s_item and s_item not in rec[lst_key] and len(rec[lst_key]) < 40:
                    rec[lst_key].append(s_item)

        def _add_entity(
            role: str,
            role_label: str,
            name: str,
            summary: str,
            confidence: float,
            tags: list[str],
            *,
            tenant_field: str = "",
            tenant_value: str = "",
            schedule_hint: str = "",
            index_name: str = "",
            non_alert_observation: bool = False,
        ) -> None:
            clean_name = str(guard.redact_text(name)).strip()
            if not clean_name:
                return
            t_v = str(guard.redact_text(tenant_value)).strip()
            t_f = str(tenant_field or "").strip()
            if t_f and t_v:
                is_user_role = role in ("admin_account", "service_account")
                _record_tenant(
                    t_f,
                    t_v,
                    f"{role}:{clean_name}",
                    index_name=index_name,
                    host_name="" if is_user_role else clean_name,
                    user_name=clean_name if is_user_role else "",
                    role_name=role,
                )
            ekey = f"{role}:{t_v.lower()}:{clean_name.lower()}"
            if ekey in seen_entity_keys:
                return
            seen_entity_keys.add(ekey)
            extra_tags = [t_f.lower(), t_v.lower(), f"{t_f.lower()}_{t_v.lower()}"] if (t_f and t_v) else []
            discovered_entities.append(
                {
                    "role": role,
                    "role_label": role_label,
                    "name": clean_name,
                    "summary": str(guard.redact_text(summary)).strip(),
                    "confidence": float(confidence),
                    "tenant_field": t_f,
                    "tenant_value": t_v,
                    "schedule_hint": schedule_hint,
                    "index_name": index_name,
                    "non_alert_observation": bool(non_alert_observation),
                    "tags": sanitize_knowledge_tags([role, *extra_tags, *tags]),
                }
            )

        existing_entries = self._lm.list_entries(limit=300)
        documented_blob = "\n".join(f"{e.title} {e.content}" for e in existing_entries)

        stor_obj = storage
        if stor_obj is None:
            try:
                stor_obj = self._lm._resolve_storage()
            except Exception:
                stor_obj = None

        existing_alert_blob = ""
        if stor_obj is not None:
            try:
                alerts_fn = getattr(stor_obj, "list_recent_alerts_history", None)
                recent_alerts = alerts_fn(limit=400) if callable(alerts_fn) else []
                existing_alert_blob = "\n".join(
                    f"{a.get('title') or ''} {a.get('summary') or ''} {a.get('alert_id') or ''}"
                    for a in (recent_alerts or [])
                    if isinstance(a, Mapping)
                ).lower()
            except Exception:
                existing_alert_blob = ""

        # ------------------------------------------------------------------
        # Phase 1: Index-first -> Sourcetypes -> Tenant Fields & FP Probes
        # ------------------------------------------------------------------
        instances_scanned = 0
        if include_splunk and not _is_cancelled():
            for raw_sp in splunk_clients:
                if _is_cancelled():
                    break
                inst_id, inst_label, sp_client = self._unpack_client(raw_sp)
                if sp_client is None:
                    continue
                instances_scanned += 1
                try:
                    discover_fn = getattr(sp_client, "discover_index_sourcetype_map", None)
                    if callable(discover_fn):
                        res = discover_fn(
                            include_internal=False,
                            earliest=earliest,
                            max_indexes=max_indexes,
                            sourcetypes_per_index=30,
                            sample_fields=sample_fields,
                            timeout=25,
                        )
                    else:
                        raw_idxs = sp_client.list_indexes() if hasattr(sp_client, "list_indexes") else []
                        res = {"indexes": raw_idxs, "index_sourcetype_map": {}, "errors": []}

                    for err in res.get("errors") or []:
                        errors.append(f"[{inst_label}] {err}")

                    idx_meta_by_name: dict[str, Mapping[str, Any]] = {}
                    for idx_row in res.get("indexes") or []:
                        if isinstance(idx_row, Mapping):
                            nm = str(idx_row.get("name") or idx_row.get("title") or "").strip()
                            if is_concrete_splunk_index(nm):
                                idx_meta_by_name[nm] = idx_row

                    raw_map = res.get("index_sourcetype_map") or {}
                    idx_detected_tf: dict[str, str] = {}
                    for idx_name, idx_meta in idx_meta_by_name.items():
                        if _is_cancelled():
                            break
                        st_rows = raw_map.get(idx_name) or []
                        all_fields: list[str] = []
                        for st_row in st_rows:
                            if isinstance(st_row, Mapping):
                                for fld in st_row.get("fields") or []:
                                    f_s = str(fld or "").strip()
                                    if f_s and f_s not in all_fields:
                                        all_fields.append(f_s)

                        field_cls = detect_unmapped_fields(
                            all_fields,
                            configured_fields=cfg_tenant_fields,
                            already_documented_text=documented_blob,
                        )
                        if field_cls["matched_tenant_fields"]:
                            idx_detected_tf[idx_name] = field_cls["matched_tenant_fields"][0]
                        if field_cls["unmapped_candidates"] or (st_rows and not field_cls["matched_tenant_fields"] and all_fields):
                            unmapped_data.append(
                                {
                                    "index": idx_name,
                                    "sourcetypes": [str(s.get("sourcetype") or "") for s in st_rows if isinstance(s, Mapping)][:10],
                                    "unmapped_candidate_fields": field_cls["unmapped_candidates"],
                                    "all_sample_fields": all_fields[:20],
                                    "reason": (
                                        "Contains unmapped candidate grouping/tenant fields"
                                        if field_cls["unmapped_candidates"]
                                        else "No configured tenant field detected in sampled events"
                                    ),
                                }
                            )

                        index_sourcetype_map[idx_name] = {
                            "index": idx_name,
                            "instance_id": inst_id,
                            "instance_label": inst_label,
                            "total_event_count": idx_meta.get("total_event_count"),
                            "datatype": idx_meta.get("datatype") or "event",
                            "sourcetypes": list(st_rows),
                            "tenant_fields_detected": field_cls["matched_tenant_fields"],
                            "unmapped_fields": field_cls["unmapped_candidates"],
                        }
                        created = self._lm.record_passive_discovery(
                            tool_name="splunk_list_indexes",
                            tool_args={"index": idx_name, "include_sourcetypes": True},
                            tool_output={
                                "ok": True,
                                "indexes": [dict(idx_meta)],
                                "index_sourcetype_map": {idx_name: list(st_rows)},
                                "confidence": 0.90,
                            },
                            learning_mode=eff_mode,
                            actor=actor,
                        )
                        for e in created:
                            saved_entries.append(e.to_dict())

                    if not _is_cancelled():
                        self._probe_splunk_entities(
                            sp_client=sp_client,
                            index_sourcetype_map=index_sourcetype_map,
                            index_tenant_fields=idx_detected_tf,
                            configured_tenant_fields=cfg_tenant_fields,
                            earliest=earliest,
                            add_entity=_add_entity,
                            record_tenant=_record_tenant,
                            existing_alert_blob=existing_alert_blob,
                            cancel_check=_is_cancelled,
                            errors=errors,
                        )

                    if hasattr(sp_client, "list_users"):
                        try:
                            for usr in (sp_client.list_users(count=100) or [])[:100]:
                                if not isinstance(usr, Mapping):
                                    continue
                                cls_res = _classify_identity_role(usr)
                                if cls_res:
                                    role, r_lbl = cls_res
                                    uname = str(usr.get("username") or usr.get("name") or "").strip()
                                    roles_s = ", ".join(str(r) for r in (usr.get("roles") or []))
                                    tf, tv = extract_tenant_info(usr, cfg_tenant_fields)
                                    _add_entity(
                                        role,
                                        r_lbl,
                                        uname,
                                        f"Splunk user '{uname}' has roles [{roles_s or 'unspecified'}].",
                                        0.78,
                                        ["splunk", uname],
                                        tenant_field=tf,
                                        tenant_value=tv,
                                    )
                        except Exception as exc:
                            errors.append(f"[{inst_label}] list_users: {exc}")

                    if hasattr(sp_client, "list_saved_searches"):
                        try:
                            saved_list = sp_client.list_saved_searches(count=50) or []
                            for ss in saved_list[:20]:
                                if not isinstance(ss, Mapping) or ss.get("disabled") is True:
                                    continue
                                ss_name = str(ss.get("name") or "").strip()
                                ss_spl = str(ss.get("search") or "")
                                if not ss_name:
                                    continue
                                inferred_idx = infer_concrete_index_from_spl(ss_spl)
                                if inferred_idx and inferred_idx in index_sourcetype_map:
                                    index_sourcetype_map[inferred_idx].setdefault("detections", []).append(ss_name)
                        except Exception as exc:
                            errors.append(f"[{inst_label}] list_saved_searches: {exc}")

                except Exception as exc:
                    errors.append(f"[{inst_label}] scan failed: {exc}")

            # ------------------------------------------------------------------
            # Phase 2: Splunk ES Assets & Identities
            # ------------------------------------------------------------------
            for raw_es in splunk_es_clients:
                if _is_cancelled():
                    break
                _es_id, es_label, es_client = self._unpack_client(raw_es)
                if es_client is None:
                    continue
                try:
                    if hasattr(es_client, "lookup_asset"):
                        assets = es_client.lookup_asset(query="", limit=150) or []
                        for asset in assets:
                            if not isinstance(asset, Mapping):
                                continue
                            cls_res = _classify_asset_role(asset)
                            if not cls_res:
                                continue
                            role, r_lbl = cls_res
                            name = str(
                                asset.get("nt_host") or asset.get("dns") or asset.get("ip") or ""
                            ).strip()
                            ip = str(asset.get("ip") or "").strip()
                            bunit = str(asset.get("bunit") or asset.get("owner") or "").strip()
                            cat = str(asset.get("category") or "").strip()
                            tf, tv = extract_tenant_info(asset, cfg_tenant_fields)
                            details = ", ".join(
                                p
                                for p in (
                                    f"ip={ip}" if ip and ip != name else "",
                                    f"category={cat}" if cat else "",
                                    f"owner/bunit={bunit}" if bunit else "",
                                    f"{tf}={tv}" if tf and tv else "",
                                )
                                if p
                            )
                            _add_entity(
                                role,
                                r_lbl,
                                name,
                                f"Splunk ES asset '{name}' classified as {r_lbl}"
                                + (f" ({details})." if details else "."),
                                0.86,
                                ["splunk_es", "asset", name, *(p for p in (ip, bunit) if p)],
                                tenant_field=tf,
                                tenant_value=tv,
                            )
                except Exception as exc:
                    errors.append(f"[{es_label}] lookup_asset: {exc}")

                try:
                    if hasattr(es_client, "lookup_identity"):
                        identities = es_client.lookup_identity(query="", limit=150) or []
                        for ident_row in identities:
                            if not isinstance(ident_row, Mapping):
                                continue
                            cls_res = _classify_identity_role(ident_row)
                            if not cls_res:
                                continue
                            role, r_lbl = cls_res
                            uname = str(
                                ident_row.get("identity")
                                or ident_row.get("email")
                                or ident_row.get("nick")
                                or ""
                            ).strip()
                            bunit = str(ident_row.get("bunit") or ident_row.get("category") or "").strip()
                            tf, tv = extract_tenant_info(ident_row, cfg_tenant_fields)
                            _add_entity(
                                role,
                                r_lbl,
                                uname,
                                f"Splunk ES identity '{uname}' classified as {r_lbl}"
                                + (f" (unit/category={bunit})." if bunit else "."),
                                0.85,
                                ["splunk_es", "identity", uname, *(p for p in (bunit,) if p)],
                                tenant_field=tf,
                                tenant_value=tv,
                            )
                except Exception as exc:
                    errors.append(f"[{es_label}] lookup_identity: {exc}")

        # ------------------------------------------------------------------
        # Phase 3: SentinelOne Deep Review (Agents, Apps, Exclusions, Sites)
        # ------------------------------------------------------------------
        if include_s1 and s1_clients and not _is_cancelled():
            s1_summary = self._scan_sentinelone_fleet(
                s1_clients=s1_clients,
                cfg_tenant_fields=cfg_tenant_fields,
                add_entity=_add_entity,
                record_tenant=_record_tenant,
                eff_mode=eff_mode,
                actor=actor,
                saved_entries=saved_entries,
                cancel_check=_is_cancelled,
                errors=errors,
            )

        # ------------------------------------------------------------------
        # Phase 4: Historical Ticket / Alert Fatigue & Unmapped Ticket Mining
        # ------------------------------------------------------------------
        if include_tickets and stor_obj is not None and not _is_cancelled():
            ticket_fp_summary = self._mine_ticket_history(
                storage=stor_obj,
                cfg_tenant_fields=cfg_tenant_fields,
                documented_blob=documented_blob,
                add_entity=_add_entity,
                record_tenant=_record_tenant,
                unmapped_data=unmapped_data,
                cancel_check=_is_cancelled,
                errors=errors,
            )

        if _is_cancelled():
            total_sourcetypes = sum(
                len(info.get("sourcetypes") or []) for info in index_sourcetype_map.values()
            )
            tenant_list = sorted(
                discovered_tenants.values(),
                key=lambda x: (str(x.get("field") or ""), str(x.get("value") or "")),
            )
            report = {
                "status": "cancelled",
                "cancelled": True,
                "last_scan_at": time.time(),
                "duration_seconds": round(time.time() - started_at, 2),
                "instances_scanned": instances_scanned,
                "indexes_discovered": len(index_sourcetype_map),
                "sourcetypes_mapped": total_sourcetypes,
                "entities_profiled": len(discovered_entities),
                "entries_saved": len(saved_entries),
                "index_sourcetype_map": index_sourcetype_map,
                "discovered_entities": discovered_entities,
                "discovered_tenants": tenant_list,
                "unmapped_data": unmapped_data[:20],
                "s1_summary": s1_summary,
                "ticket_fp_summary": ticket_fp_summary,
                "include_splunk": bool(include_splunk),
                "include_s1": bool(include_s1),
                "errors": errors[:25],
            }
            with self._lock:
                self._last_report = dict(report)
            return report

        # Persist all discovered tenants into discovered_tenants registry before lesson distillation
        if stor_obj is not None and callable(getattr(stor_obj, "upsert_discovered_tenant", None)):
            for t_rec in discovered_tenants.values():
                t_val = str(t_rec.get("value") or "").strip()
                if not t_val:
                    continue
                try:
                    stor_obj.upsert_discovered_tenant(
                        tenant_id=t_val,
                        display_name=t_val,
                        tenant_field=str(t_rec.get("field") or "tenant"),
                        aliases=t_rec.get("aliases") or (),
                        sources=t_rec.get("sources") or (),
                        indexes=t_rec.get("indexes") or (),
                        s1_sites=t_rec.get("s1_sites") or (),
                        hosts=t_rec.get("hosts") or (),
                        users=t_rec.get("users") or (),
                        roles=t_rec.get("roles") or (),
                    )
                except Exception:
                    pass

        # ------------------------------------------------------------------
        # Phase 5: Persist Unmapped Data Notices & AI-Synthesized Lessons
        # ------------------------------------------------------------------
        for u_item in unmapped_data[:6]:
            u_idx = str(u_item.get("index") or u_item.get("source") or "telemetry")
            u_fields = [str(f) for f in (u_item.get("unmapped_candidate_fields") or []) if f]
            if not u_fields:
                continue
            entry = self._lm.upsert_discovery_lesson(
                fingerprint_key=f"unmapped_fields:{u_idx.lower()}",
                category="environment_fact",
                title=f"Unmapped Candidate Fields in {u_idx}: {', '.join(u_fields[:3])}",
                content=(
                    f"Detected unmapped grouping/tenant fields in '{u_idx}': {', '.join(u_fields)}."
                ),
                tags=["splunk", "unmapped_data", u_idx, *u_fields[:4]],
                confidence=0.78,
                learning_mode=eff_mode,
                actor=actor,
            )
            if entry is not None:
                saved_entries.append(entry.to_dict())

        if discovered_entities or index_sourcetype_map:
            distilled = self._distill_entity_entries(
                index_sourcetype_map=index_sourcetype_map,
                discovered_entities=discovered_entities,
                llm_client=llm_client,
                llm_client_factory=llm_client_factory,
                guard=guard,
            )
            for item in distilled:
                if _is_cancelled():
                    break
                is_non_alert = bool(item.get("non_alert_observation"))
                item_tags = list(item.get("tags") or ())
                if is_non_alert:
                    for req_tag in ("non_alert_observation", "needs_review"):
                        if req_tag not in item_tags:
                            item_tags.append(req_tag)
                entry = self._lm.upsert_discovery_lesson(
                    fingerprint_key=item["fingerprint_key"],
                    category=item["category"],
                    title=item["title"],
                    content=item["content"],
                    tags=item_tags,
                    confidence=item["confidence"],
                    learning_mode=eff_mode,
                    actor=actor,
                    tenant_id=str(item.get("tenant_id") or ""),
                    tenant_field=str(item.get("tenant_field") or ""),
                    force_pending=is_non_alert,
                )
                if entry is not None:
                    saved_entries.append(entry.to_dict())

        total_sourcetypes = sum(
            len(info.get("sourcetypes") or []) for info in index_sourcetype_map.values()
        )
        tenant_list = sorted(
            discovered_tenants.values(),
            key=lambda x: (str(x.get("field") or ""), str(x.get("value") or "")),
        )
        report = {
            "status": "completed",
            "last_scan_at": time.time(),
            "duration_seconds": round(time.time() - started_at, 2),
            "instances_scanned": instances_scanned,
            "indexes_discovered": len(index_sourcetype_map),
            "sourcetypes_mapped": total_sourcetypes,
            "entities_profiled": len(discovered_entities),
            "entries_saved": len(saved_entries),
            "index_sourcetype_map": index_sourcetype_map,
            "discovered_entities": discovered_entities,
            "discovered_tenants": tenant_list,
            "unmapped_data": unmapped_data[:20],
            "s1_summary": s1_summary,
            "ticket_fp_summary": ticket_fp_summary,
            "include_splunk": bool(include_splunk),
            "include_s1": bool(include_s1),
            "errors": errors[:25],
        }
        with self._lock:
            self._last_report = dict(report)
        return report

    def _probe_splunk_entities(
        self,
        *,
        sp_client: Any,
        index_sourcetype_map: Mapping[str, Mapping[str, Any]],
        index_tenant_fields: Mapping[str, str],
        configured_tenant_fields: Sequence[str],
        earliest: str,
        add_entity: Callable[..., None],
        record_tenant: Callable[..., None],
        existing_alert_blob: str = "",
        cancel_check: Callable[[], bool] | None = None,
        errors: list[str],
    ) -> None:
        """Probe concrete discovered indexes for tenant values, schedules, FP noise, and accounts."""
        run_search = getattr(sp_client, "run_search", None)
        if not callable(run_search):
            return

        target_indexes: list[str] = []
        for idx_name, info in index_sourcetype_map.items():
            sts = " ".join(
                str(s.get("sourcetype") or "") for s in (info.get("sourcetypes") or [])
            ).lower()
            idx_low = idx_name.lower()
            if idx_name in index_tenant_fields or any(
                kw in sts or kw in idx_low
                for kw in (
                    "winevent",
                    "security",
                    "auth",
                    "sysmon",
                    "pan:",
                    "cisco",
                    "fortinet",
                    "firewall",
                    "net",
                    "edr",
                    "linux",
                    "audit",
                    "azure",
                    "okta",
                    "o365",
                    "nessus",
                    "qualys",
                    "tenable",
                    "rapid7",
                )
            ):
                target_indexes.append(idx_name)
        if not target_indexes:
            target_indexes = list(index_sourcetype_map.keys())[:4]

        for idx_name in target_indexes[:6]:
            if cancel_check and cancel_check():
                return
            esc_idx = idx_name.replace("\\", "\\\\").replace('"', '\\"')
            tf_name = index_tenant_fields.get(idx_name, "")
            esc_tf = tf_name.replace("\\", "\\\\").replace('"', '\\"')
            tf_group_suffix = f', "{esc_tf}"' if tf_name else ""

            if tf_name:
                ten_spl = (
                    f'| tstats count values(sourcetype) as sourcetypes where index="{esc_idx}" '
                    f'by "{esc_tf}" | sort - count | head 40'
                )
                try:
                    tres = run_search(ten_spl, earliest=earliest, latest="now", count=40, timeout=20)
                    if isinstance(tres, Mapping) and tres.get("status") == "success":
                        for row in tres.get("results") or []:
                            if not isinstance(row, Mapping):
                                continue
                            tv = str(row.get(tf_name) or "").strip()
                            if tv:
                                record_tenant(tf_name, tv, f"splunk:{idx_name}", index_name=idx_name)
                except Exception as exc:
                    errors.append(f"{idx_name} tenant breakdown: {exc}")

            acct_spl = (
                f'| tstats count values(sourcetype) as sourcetypes values(date_wday) as days '
                f'values(date_hour) as hours where index="{esc_idx}" '
                f'(user="*svc*" OR user="*admin*" OR user="*adm*" OR user="*scan*" OR '
                f'Account_Name="*svc*" OR Account_Name="*admin*") by user, src{tf_group_suffix} '
                f'| sort - count | head 25'
            )
            try:
                res = run_search(acct_spl, earliest=earliest, latest="now", count=25, timeout=20)
                if isinstance(res, Mapping) and res.get("status") == "success":
                    for row in res.get("results") or []:
                        if not isinstance(row, Mapping):
                            continue
                        uname = str(row.get("user") or row.get("Account_Name") or "").strip()
                        if not uname or uname in {"-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"}:
                            continue
                        src = str(row.get("src") or "").strip()
                        cnt = row.get("count", 0)
                        sched = _format_schedule_window(row.get("days"), row.get("hours"))
                        row_tf, row_tv = (
                            (tf_name, str(row.get(tf_name) or "").strip())
                            if tf_name and str(row.get(tf_name) or "").strip()
                            else extract_tenant_info(row, configured_tenant_fields)
                        )
                        cls_res = _classify_identity_role({"identity": uname})
                        if cls_res:
                            role, r_lbl = cls_res
                            ten_phrase = f" at {row_tf}={row_tv}" if row_tf and row_tv else ""
                            sched_phrase = f" ({sched})" if sched else ""
                            add_entity(
                                role,
                                r_lbl,
                                uname,
                                f"Account '{uname}'{ten_phrase} observed {cnt} times in index={idx_name}{sched_phrase}"
                                + (f" originating from '{src}'." if src else "."),
                                0.82,
                                ["splunk", idx_name, uname, *(p for p in (src,) if p)],
                                tenant_field=row_tf,
                                tenant_value=row_tv,
                                schedule_hint=sched,
                                index_name=idx_name,
                            )
            except Exception as exc:
                errors.append(f"{idx_name} account probe: {exc}")

            scan_spl = (
                f'| tstats dc(dest_port) as dports dc(dest) as dhosts count '
                f'values(date_wday) as days values(date_hour) as hours '
                f'where index="{esc_idx}" by src{tf_group_suffix} '
                f'| where dports >= 15 OR dhosts >= 20 | sort - dports | head 12'
            )
            try:
                sres = run_search(scan_spl, earliest=earliest, latest="now", count=12, timeout=20)
                if isinstance(sres, Mapping) and sres.get("status") == "success":
                    for row in sres.get("results") or []:
                        if not isinstance(row, Mapping):
                            continue
                        src = str(row.get("src") or "").strip()
                        if not src:
                            continue
                        dports = row.get("dports", 0)
                        dhosts = row.get("dhosts", 0)
                        sched = _format_schedule_window(row.get("days"), row.get("hours"))
                        row_tf, row_tv = (
                            (tf_name, str(row.get(tf_name) or "").strip())
                            if tf_name and str(row.get(tf_name) or "").strip()
                            else extract_tenant_info(row, configured_tenant_fields)
                        )
                        ten_phrase = f" for {row_tf}={row_tv}" if row_tf and row_tv else ""
                        sched_phrase = f", observed {sched}" if sched else ""
                        is_non_alert = bool(src and src.lower() not in (existing_alert_blob or ""))
                        add_entity(
                            "scanner",
                            "Observed Port Fanout / Scanner Source",
                            src,
                            f"Source '{src}'{ten_phrase} was observed performing port/host fanout in index={idx_name} "
                            f"(distinct_ports={dports}, distinct_hosts={dhosts}{sched_phrase}).",
                            0.76,
                            ["splunk", idx_name, "scanner", src],
                            tenant_field=row_tf,
                            tenant_value=row_tv,
                            schedule_hint=sched,
                            index_name=idx_name,
                            non_alert_observation=is_non_alert,
                        )
            except Exception as exc:
                errors.append(f"{idx_name} scanner probe: {exc}")

            rmm_spl = (
                f'| tstats count values(sourcetype) as sourcetypes values(date_wday) as days '
                f'values(date_hour) as hours where index="{esc_idx}" '
                f'("*sccm*" OR "*intune*" OR "*connectwise*" OR "*screenconnect*" OR "*bigfix*" '
                f'OR "*rubrik*" OR "*veeam*" OR "*commvault*" OR "*ansible*" OR "*nessus*") '
                f'by host, src{tf_group_suffix} | sort - count | head 15'
            )
            try:
                rres = run_search(rmm_spl, earliest=earliest, latest="now", count=15, timeout=20)
                if isinstance(rres, Mapping) and rres.get("status") == "success":
                    for row in rres.get("results") or []:
                        if not isinstance(row, Mapping):
                            continue
                        target_name = str(row.get("src") or row.get("host") or "").strip()
                        if not target_name:
                            continue
                        sched = _format_schedule_window(row.get("days"), row.get("hours"))
                        row_tf, row_tv = (
                            (tf_name, str(row.get(tf_name) or "").strip())
                            if tf_name and str(row.get(tf_name) or "").strip()
                            else extract_tenant_info(row, configured_tenant_fields)
                        )
                        cls_res = _classify_asset_role(row)
                        role, r_lbl = cls_res or ("rmm_automation", "RMM / IT Management / Backup Baseline")
                        ten_phrase = f" at {row_tf}={row_tv}" if row_tf and row_tv else ""
                        sched_phrase = f" ({sched})" if sched else ""
                        add_entity(
                            role,
                            r_lbl,
                            target_name,
                            f"Recurring RMM/automation or backup telemetry observed on '{target_name}'{ten_phrase} in index={idx_name}{sched_phrase}.",
                            0.77,
                            ["splunk", idx_name, role, target_name],
                            tenant_field=row_tf,
                            tenant_value=row_tv,
                            schedule_hint=sched,
                            index_name=idx_name,
                        )
            except Exception as exc:
                errors.append(f"{idx_name} rmm/backup probe: {exc}")
