"""DB-derived sanitized mock dataset synthesizer for Recorded Future and SentinelOne."""

from __future__ import annotations

import base64
import copy
import hashlib
import re
import secrets
from collections.abc import (
    Mapping,
    Sequence,
)
from datetime import timedelta
from typing import Any

from soclens.alert_cache import (
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
)

from .pseudonymizer import (
    _apply_scrub_batches,
    _collect_max_datetime,
    _EntityPseudonymizer,
    _format_iso_datetime,
    _make_synthetic_card_png,
    _now_iso,
    _shift_timestamps_recursive,
    _utc_now,
    logger,
)


def _safe_dict(val: Any) -> dict[str, Any]:
    return dict(val) if isinstance(val, Mapping) else {}


def _safe_list(val: Any) -> list[Any]:
    return list(val) if isinstance(val, list) else []


class MockDataSynthesizer:
    """Reads DB alerts & site mappings and generates a clean, verified fake RF & S1 dataset."""

    def __init__(self, *, seed: str | None = None) -> None:
        self.seed = seed or secrets.token_hex(16)
        self.pseudo = _EntityPseudonymizer(seed=self.seed)

    @classmethod
    def load_raw_source_from_storage(
        cls,
        storage: Any,
        *,
        limit_per_source: int = 250,
    ) -> dict[str, Any]:
        """Read current RF v3, RF Playbook, S1 Threats, S1 Cloud Alerts, and S1 site mappings (read-only)."""
        rf_items: list[dict[str, Any]] = []
        rf_details: dict[str, dict[str, Any]] = {}
        pb_items: list[dict[str, Any]] = []
        pb_details: dict[str, dict[str, Any]] = {}
        s1_items: list[dict[str, Any]] = []
        s1_site_mappings: list[dict[str, Any]] = []

        if storage is None:
            return {
                "rf_alerts": rf_items,
                "rf_details": rf_details,
                "rf_playbook": pb_items,
                "pb_details": pb_details,
                "s1_threats": s1_items,
                "s1_site_mappings": s1_site_mappings,
            }

        # Helper to deduplicate snapshot + historical alerts per source
        def _merge_source(cache_src: str) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
            seen: dict[str, dict[str, Any]] = {}
            details_map: dict[str, dict[str, Any]] = {}
            try:
                snap = storage.get_alerts_snapshot(cache_src)
            except Exception as exc:
                logger.warning("Failed reading alert snapshot for %s: %s", cache_src, exc)
                snap = None
            if isinstance(snap, Mapping):
                meta = snap.get("meta")
                if isinstance(meta, Mapping) and isinstance(meta.get("details"), Mapping):
                    for k, v in meta["details"].items():
                        if isinstance(v, Mapping):
                            details_map[str(k)] = dict(v)
                for row in snap.get("items") or ():
                    if not isinstance(row, Mapping):
                        continue
                    rid = str(
                        row.get("id")
                        or row.get("playbook_alert_id")
                        or row.get("alert_id")
                        or ""
                    ).strip()
                    if rid:
                        seen[rid] = dict(row)
            try:
                hist = storage.list_recent_alerts_history(
                    source=cache_src,
                    limit=max(10, min(limit_per_source, 500)),
                )
            except Exception as exc:
                logger.warning("Failed reading alerts history for %s: %s", cache_src, exc)
                hist = []
            for row in hist:
                if not isinstance(row, Mapping):
                    continue
                rid = str(
                    row.get("id")
                    or row.get("playbook_alert_id")
                    or row.get("alert_id")
                    or ""
                ).strip()
                if rid and rid not in seen:
                    seen[rid] = dict(row)
            return list(seen.values())[:limit_per_source], details_map

        rf_items, rf_details = _merge_source(CACHE_SOURCE_RF)
        pb_items, pb_details = _merge_source(CACHE_SOURCE_RF_PLAYBOOK)
        s1_items, _ = _merge_source(CACHE_SOURCE_S1)
        try:
            s1_site_mappings = [dict(r) for r in (storage.list_s1_site_mappings() or [])]
        except Exception as exc:
            logger.warning("Failed reading s1_site_mappings: %s", exc)
            s1_site_mappings = []

        return {
            "rf_alerts": rf_items,
            "rf_details": rf_details,
            "rf_playbook": pb_items,
            "pb_details": pb_details,
            "s1_threats": s1_items,
            "s1_site_mappings": s1_site_mappings,
        }

    def synthesize_from_raw(
        self,
        raw_source: Mapping[str, Any],
        *,
        shift_timestamps_to_now: bool = True,
        force_open_statuses: bool = False,
        include_baseline_if_empty: bool = True,
    ) -> dict[str, Any]:
        """Transform raw DB records (or fallback baseline) into a clean RF + S1 mock bundle."""
        raw_rf = _safe_list(raw_source.get("rf_alerts"))
        raw_rf_det = _safe_dict(raw_source.get("rf_details"))
        raw_pb = _safe_list(raw_source.get("rf_playbook"))
        raw_pb_det = _safe_dict(raw_source.get("pb_details"))
        raw_s1 = _safe_list(raw_source.get("s1_threats"))
        raw_sites = _safe_list(raw_source.get("s1_site_mappings"))

        used_baseline = False
        if not raw_rf and not raw_pb and not raw_s1:
            if include_baseline_if_empty:
                used_baseline = True
                raw_rf, raw_pb, raw_s1, raw_sites = self._build_baseline_source_records()

        # Pass 1: Collect ALL real entities globally across all tables before synthesizing any output
        for item in raw_rf:
            self.pseudo.pre_collect_from_record(item)
        for item in raw_rf_det.values():
            self.pseudo.pre_collect_from_record(item)
        for item in raw_pb:
            self.pseudo.pre_collect_from_record(item)
        for item in raw_pb_det.values():
            self.pseudo.pre_collect_from_record(item)
        for item in raw_s1:
            self.pseudo.pre_collect_from_record(item)
        for row in raw_sites:
            self.pseudo.pre_collect_from_record(row)

        # Pass 2: Build sanitized RF & S1 records
        alerts_v3: list[dict[str, Any]] = []
        for idx, rec in enumerate(raw_rf, start=1):
            orig_id = str(rec.get("id") or rec.get("alert_id") or f"rf-{idx}")
            merged = dict(rec)
            det = raw_rf_det.get(orig_id)
            if isinstance(det, Mapping):
                merged["raw"] = dict(det)
            alerts_v3.append(
                self._synthesize_rf_v3_alert(merged, force_open=force_open_statuses)
            )

        playbook_alerts: dict[str, dict[str, Any]] = {}
        for idx, rec in enumerate(raw_pb, start=1):
            orig_id = str(rec.get("playbook_alert_id") or rec.get("id") or rec.get("alert_id") or f"pb-{idx}")
            merged = dict(rec)
            det = raw_pb_det.get(orig_id)
            if isinstance(det, Mapping):
                merged["raw"] = dict(det)
            pb_obj = self._synthesize_rf_playbook_alert(merged, force_open=force_open_statuses)
            playbook_alerts[pb_obj["playbook_alert_id"]] = pb_obj

        s1_sites_map: dict[str, dict[str, Any]] = {}
        s1_accounts_map: dict[str, dict[str, Any]] = {}
        for m in raw_sites:
            self._register_sanitized_site_from_mapping(m, s1_sites_map, s1_accounts_map)

        s1_threats: list[dict[str, Any]] = []
        s1_cloud_alerts: list[dict[str, Any]] = []
        for idx, rec in enumerate(raw_s1, start=1):
            rec_type = str(rec.get("recordType") or "").strip().lower()
            raw_inner = _safe_dict(rec.get("raw"))
            if rec_type == "cloud_alert" or "alertInfo" in raw_inner:
                ca_obj = self._synthesize_s1_cloud_alert(
                    rec, s1_sites_map, s1_accounts_map, force_open=force_open_statuses
                )
                s1_cloud_alerts.append(ca_obj)
            else:
                thr_obj = self._synthesize_s1_threat(
                    rec, s1_sites_map, s1_accounts_map, force_open=force_open_statuses
                )
                s1_threats.append(thr_obj)

        # Ensure baseline cloud alert if S1 threats exist without explicit cloud alerts
        if s1_threats and not s1_cloud_alerts:
            s1_cloud_alerts.append(self._derive_cloud_alert_from_threat(s1_threats[0]))

        # Pass 3: Shift timestamps from actual source alerts BEFORE building derived NOW() records
        now = _utc_now()
        if shift_timestamps_to_now:
            alert_payloads = {
                "alerts_v3": alerts_v3,
                "playbook_alerts": playbook_alerts,
                "threats": s1_threats,
                "cloud_alerts": s1_cloud_alerts,
            }
            max_dt = _collect_max_datetime(alert_payloads)
            if max_dt is not None:
                target_latest = now - timedelta(minutes=5)
                delta = target_latest - max_dt
                shifted_payloads = _shift_timestamps_recursive(
                    alert_payloads, delta=delta, now_cap=now
                )
                alerts_v3 = shifted_payloads["alerts_v3"]
                playbook_alerts = shifted_payloads["playbook_alerts"]
                s1_threats = shifted_payloads["threats"]
                s1_cloud_alerts = shifted_payloads["cloud_alerts"]

        # Pass 4: Cross-build derived entities from the live-shifted alerts
        rf_state = self._synthesize_derived_rf_state(
            alerts_v3=alerts_v3,
            playbook_alerts=playbook_alerts,
            s1_threats=s1_threats,
        )
        s1_state = self._synthesize_derived_s1_state(
            s1_threats=s1_threats,
            s1_cloud_alerts=s1_cloud_alerts,
            s1_sites_map=s1_sites_map,
            s1_accounts_map=s1_accounts_map,
            rf_v2_entities=rf_state["v2_entities"],
        )

        # Combine into full state payload
        bundle_data: dict[str, Any] = {
            "rf": rf_state,
            "s1": s1_state,
        }

        # Pass 4: Final recursive scrub pass over non-image payloads so ZERO real substrings remain
        bundle_data = self._final_scrub_payload(bundle_data)

        # Pass 5: Verify zero leaks against all collected real DB entities!
        audit = self.pseudo.verify_clean_bundle(bundle_data)
        flagged_items = list(audit.pop("_matched_leaks", []) or [])
        if not audit["verified_clean"]:
            logger.warning(
                "Mock API leak check flagged %d residual item(s); running extra strict mask pass: %s",
                audit["leaks_detected"],
                audit["leak_categories"],
            )
            strict_batches: list[tuple[re.Pattern[str], dict[str, str]]] | None = None
            if flagged_items:
                strict_map = {
                    raw_val: f"[SIM-{cat.upper()}]"
                    for cat, raw_val in flagged_items
                    if raw_val
                }
                sorted_strict = sorted(strict_map.items(), key=lambda kv: len(kv[0]), reverse=True)
                strict_batches = self.pseudo._compile_replacement_batches(sorted_strict)
            bundle_data = self._final_scrub_payload(
                bundle_data,
                strict=True,
                strict_batches=strict_batches,
            )
            audit = self.pseudo.verify_clean_bundle(bundle_data)
            audit.pop("_matched_leaks", None)

        meta = {
            "source_mode": "baseline_fallback" if used_baseline else "database",
            "synthesized_at": _now_iso(),
            "shift_timestamps_to_now": bool(shift_timestamps_to_now),
            "force_open_statuses": bool(force_open_statuses),
            "source_counts": {
                "rf_alerts": len(raw_rf),
                "rf_playbook": len(raw_pb),
                "s1_threats": len(raw_s1),
                "s1_site_mappings": len(raw_sites),
            },
            "sanitized_counts": {
                "rf_alerts_v3": len(bundle_data["rf"]["alerts_v3"]),
                "rf_playbook_alerts": len(bundle_data["rf"]["playbook_alerts"]),
                "rf_lists": len(bundle_data["rf"]["lists"]),
                "rf_v2_entities": len(bundle_data["rf"]["v2_entities"]),
                "rf_analyst_notes": len(bundle_data["rf"]["analyst_notes"]),
                "rf_links": len(bundle_data["rf"]["links"]),
                "s1_threats": len(bundle_data["s1"]["threats"]),
                "s1_cloud_alerts": len(bundle_data["s1"]["cloud_alerts"]),
                "s1_sites": len(bundle_data["s1"]["sites"]),
                "s1_agents": len(bundle_data["s1"]["agents"]),
                "s1_dv_events": len(bundle_data["s1"]["dv_events"]),
            },
            "audit": audit,
        }
        return {"meta": meta, "rf": bundle_data["rf"], "s1": bundle_data["s1"]}

    def _final_scrub_payload(
        self,
        node: Any,
        *,
        strict: bool = False,
        strict_batches: list[tuple[re.Pattern[str], dict[str, str]]] | None = None,
        depth: int = 0,
    ) -> Any:
        if depth > 18:
            return node
        if isinstance(node, Mapping):
            return {
                k: (
                    v
                    if k == "images_b64"
                    else self._final_scrub_payload(
                        v,
                        strict=strict,
                        strict_batches=strict_batches,
                        depth=depth + 1,
                    )
                )
                for k, v in node.items()
            }
        if isinstance(node, list):
            return [
                self._final_scrub_payload(
                    item,
                    strict=strict,
                    strict_batches=strict_batches,
                    depth=depth + 1,
                )
                for item in node
            ]
        if isinstance(node, str):
            if strict and strict_batches is not None:
                return _apply_scrub_batches(
                    node, strict_batches, fallback_token="[SIM-REDACTED]"
                )
            out = self.pseudo.scrub_text(node)
            if strict:
                # Extra fallback when called directly without precompiled strict_batches
                out = _apply_scrub_batches(
                    out,
                    self.pseudo._get_strict_batches(),
                    fallback_token="[SIM-REDACTED]",
                )
            return out
        return node

    def _synthesize_rf_v3_alert(self, rec: Mapping[str, Any], *, force_open: bool) -> dict[str, Any]:
        raw = _safe_dict(rec.get("raw"))
        orig_id = str(raw.get("id") or rec.get("id") or rec.get("alert_id") or "")
        sim_id = self.pseudo.map_id("sim-rf", orig_id)

        orig_rule = _safe_dict(raw.get("rule"))
        rule_name = self.pseudo.scrub_text(
            orig_rule.get("name") or rec.get("rule_name") or "Simulated Security Alert Rule"
        )
        orig_rule_id = str(orig_rule.get("id") or rec.get("rule_id") or rule_name)
        sim_rule_id = self.pseudo.map_id("sim-rule", orig_rule_id)

        orig_review = _safe_dict(raw.get("review"))
        raw_status = str(
            orig_review.get("status")
            or orig_review.get("statusInPortal")
            or rec.get("status")
            or "New"
        ).strip()
        status = "New" if force_open else (raw_status or "New")
        priority = str(orig_review.get("priority") or rec.get("priority") or "Medium").strip() or "Medium"

        raw_assignee = orig_review.get("assignee") if "assignee" in orig_review else rec.get("assignee")
        if isinstance(raw_assignee, Mapping):
            assignee_str = self.pseudo.map_user(raw_assignee.get("name") or raw_assignee.get("email") or "")
        else:
            assignee_str = self.pseudo.map_user(raw_assignee or "")

        orig_orgs = _safe_list(_safe_dict(raw.get("owner_organisation_details")).get("organisations"))
        if orig_orgs and isinstance(orig_orgs[0], Mapping):
            o0 = orig_orgs[0]
            org_name = self.pseudo.map_org(o0.get("organisation_name") or rec.get("org_name") or "")
            org_id = self.pseudo.map_id("uhash:simorg", o0.get("organisation_id") or org_name)
            ent_name = self.pseudo.map_org(o0.get("enterprise_name") or org_name)
            ent_id = self.pseudo.map_id("uhash:siment", o0.get("enterprise_id") or ent_name)
        else:
            org_name = self.pseudo.map_org(rec.get("org_name") or "SimOrg-Primary")
            org_id = self.pseudo.map_id("uhash:simorg", org_name)
            ent_name = org_name
            ent_id = org_id

        triggered_at = str(
            _safe_dict(raw.get("log")).get("triggered")
            or rec.get("triggered")
            or _now_iso()
        )
        status_date = str(
            _safe_dict(raw.get("log")).get("status_date")
            or rec.get("status_date")
            or triggered_at
        )

        # Sanitize enriched entities & primary entity
        enriched_entities: list[dict[str, Any]] = []
        primary_entity_name = ""
        for ent in _safe_list(raw.get("enriched_entities")):
            if isinstance(ent, Mapping):
                inner = _safe_dict(ent.get("entity"))
                eid, ename, etype = self.pseudo.map_entity_ref(
                    inner.get("id") or ent.get("id"),
                    inner.get("name") or ent.get("name"),
                    inner.get("type") or ent.get("type"),
                )
                if not primary_entity_name:
                    primary_entity_name = ename
                enriched_entities.append(
                    {
                        "entity": {"id": eid, "name": ename, "type": etype},
                        "risk": copy.deepcopy(ent.get("risk")) if isinstance(ent.get("risk"), Mapping) else {"score": 65, "level": 3},
                    }
                )

        if not enriched_entities:
            raw_primary = str(rec.get("primary_entity") or "").strip()
            if raw_primary:
                eid, ename, etype = self.pseudo.map_entity_ref("", raw_primary, "InternetDomainName" if "." in raw_primary else "Entity")
                primary_entity_name = ename
                enriched_entities.append(
                    {
                        "entity": {"id": eid, "name": ename, "type": etype},
                        "risk": {"score": 68, "level": 3},
                    }
                )
            else:
                dom = self.pseudo.map_domain(f"alert-{sim_id}.example")
                primary_entity_name = dom
                enriched_entities.append(
                    {
                        "entity": {"id": f"idn:{dom}", "name": dom, "type": "InternetDomainName"},
                        "risk": {"score": 65, "level": 3},
                    }
                )

        # Sanitize hits using synthetic prose + mapped entities
        hits: list[dict[str, Any]] = []
        raw_hits = _safe_list(raw.get("hits")) or _safe_list(rec.get("hits"))
        if not raw_hits:
            raw_hits = [{"id": f"hit-{sim_id}-1", "document": {}}]
        for h_idx, h in enumerate(raw_hits[:10], start=1):
            h_map = _safe_dict(h)
            doc = _safe_dict(h_map.get("document"))
            sim_hit_id = self.pseudo.map_id("sim-hit", h_map.get("id") or f"{orig_id}-{h_idx}")
            hit_entities: list[dict[str, Any]] = []
            for he in _safe_list(h_map.get("entities")):
                if isinstance(he, Mapping):
                    eid, ename, etype = self.pseudo.map_entity_ref(he.get("id"), he.get("name"), he.get("type"))
                    hit_entities.append({"id": eid, "name": ename, "type": etype})
            if not hit_entities:
                hit_entities = [copy.deepcopy(enriched_entities[0]["entity"])]
            doc_url = self.pseudo.map_url(doc.get("url") or f"https://src-{sim_hit_id}.example/doc")
            hits.append(
                {
                    "id": sim_hit_id,
                    "document": {
                        "title": f"Simulated Intelligence Hit: {rule_name} ({primary_entity_name})",
                        "url": doc_url,
                        "source": {"id": f"sim-src-{h_idx}", "name": "Simulated Open Threat Feed"},
                        "published": triggered_at,
                        "authors": [],
                        "fragment": (
                            f"Simulated alert evidence matching rule '{rule_name}' for synthetic entity "
                            f"{primary_entity_name} impacting {org_name}."
                        ),
                    },
                    "entities": hit_entities,
                }
            )

        clean_title = self.pseudo.scrub_text(raw.get("title") or rec.get("title") or f"{rule_name} - {primary_entity_name}")
        if not clean_title:
            clean_title = f"{rule_name} - {primary_entity_name}"

        portal_url = f"https://rf-mock.local/live/alerts/{sim_id}"
        ai_summary = (
            f"Synthetic RF Alert summary for '{rule_name}' (priority: {priority}, status: {status}). "
            f"Primary indicator: {primary_entity_name}. Organization: {org_name}."
        )
        return {
            "id": sim_id,
            "type": str(raw.get("type") or rec.get("type") or "alert"),
            "title": clean_title,
            "url": {"portal": portal_url, "api": f"/alert/v3/{sim_id}"},
            "rule": {
                "id": sim_rule_id,
                "name": rule_name,
                "use_case_deprecation": {"is_deprecated": False},
            },
            "review": {
                "status": status,
                "statusInPortal": status,
                "priority": priority,
                "assignee": assignee_str,
                "note": f"Simulated alert {sim_id}" if (orig_review.get("note") or rec.get("note")) else "",
            },
            "log": {
                "triggered": triggered_at,
                "status_date": status_date,
                "note_date": status_date if orig_review.get("note") else "",
                "status_change_by": "sim.system",
            },
            "owner_organisation_details": {
                "organisations": [
                    {
                        "organisation_id": org_id,
                        "organisation_name": org_name,
                        "enterprise_id": ent_id,
                        "enterprise_name": ent_name,
                    }
                ]
            },
            "enriched_entities": enriched_entities,
            "hits": hits,
            "triggered_by": [copy.deepcopy(enriched_entities[0]["entity"])],
            "ai_insights": {"text": ai_summary, "status": "ok"},
        }

    def _synthesize_rf_playbook_alert(self, rec: Mapping[str, Any], *, force_open: bool) -> dict[str, Any]:
        raw = _safe_dict(rec.get("raw"))
        pstatus_in = _safe_dict(raw.get("panel_status"))
        pev_in = _safe_dict(raw.get("panel_evidence_summary"))

        orig_id = str(
            raw.get("playbook_alert_id")
            or rec.get("playbook_alert_id")
            or rec.get("id")
            or rec.get("alert_id")
            or ""
        )
        sim_id = self.pseudo.map_id("sim-pb", orig_id)
        category = str(raw.get("category") or rec.get("category") or pstatus_in.get("category") or "domain_abuse").strip()
        if not category or category == "-":
            category = "domain_abuse"

        status = "New" if force_open else str(raw.get("status") or rec.get("status") or pstatus_in.get("status") or "New")
        priority = str(raw.get("priority") or rec.get("priority") or pstatus_in.get("priority") or "High")

        rule_dict = _safe_dict(raw.get("alert_rule") or pstatus_in.get("alert_rule"))
        rule_label = self.pseudo.scrub_text(
            rule_dict.get("label") or rule_dict.get("name") or rec.get("rule_name") or f"Simulated {category.replace('_', ' ').title()}"
        )
        rule_id = self.pseudo.map_id("sim-pbrule", raw.get("rule_id") or rule_dict.get("id") or rule_label)

        raw_org = raw.get("organisation_name") or pstatus_in.get("organisation_name") or rec.get("org_name") or ""
        org_name = self.pseudo.map_org(raw_org or "SimOrg-Primary")
        org_id = self.pseudo.map_id("sim-org", raw.get("organisation_id") or org_name)

        created_at = str(raw.get("created") or pstatus_in.get("created") or rec.get("created") or _now_iso())
        updated_at = str(raw.get("updated") or pstatus_in.get("updated") or rec.get("updated") or created_at)
        risk_score = int(rec.get("risk_score") or pstatus_in.get("risk_score") or 72)

        raw_entity = str(pstatus_in.get("entity_name") or rec.get("entity_name") or rec.get("title") or "").strip()
        if "." in raw_entity and " " not in raw_entity:
            entity_name = self.pseudo.map_domain(raw_entity)
        elif raw_entity.upper().startswith("CVE-"):
            entity_name = raw_entity.upper()
        else:
            entity_name = self.pseudo.scrub_text(raw_entity) or f"sim-entity-{sim_id}.sim-threat.invalid"

        raw_targets = pstatus_in.get("targets") or pev_in.get("targets") or rec.get("targets") or []
        targets: list[str] = []
        for t in _safe_list(raw_targets):
            ts = str(t or "").strip()
            if not ts:
                continue
            targets.append(self.pseudo.map_domain(ts, is_brand=True) if "." in ts and " " not in ts else self.pseudo.scrub_text(ts))
        if not targets:
            targets = [self.pseudo.map_domain(f"{org_name.lower().replace(' ', '')}.com", is_brand=True)]

        raw_attackers = pstatus_in.get("attackers") or rec.get("attackers") or []
        attackers = [self.pseudo.scrub_text(a) for a in _safe_list(raw_attackers) if str(a or "").strip()]

        # Synthetic screenshots & logos (always safe generated PNG cards, zero real image bytes!)
        sc_meta_out: list[dict[str, Any]] = []
        images_b64: dict[str, str] = {}
        raw_screenshots = _safe_list(pev_in.get("screenshots")) or _safe_list(rec.get("screenshot_ids"))
        if not raw_screenshots:
            raw_screenshots = ["shot-1"]
        for s_idx, _sc in enumerate(raw_screenshots[:2], start=1):
            sc_id = f"sim-img-{sim_id[-6:]}-{s_idx}"
            png_bytes = _make_synthetic_card_png(seed_hex=hashlib.sha256(sc_id.encode()).hexdigest()[:8])
            images_b64[sc_id] = base64.b64encode(png_bytes).decode("ascii")
            sc_meta_out.append(
                {
                    "image_id": sc_id,
                    "description": f"Simulated capture {s_idx} for {entity_name}",
                    "created": updated_at,
                    "availability": "available",
                    "tag": "primary_capture",
                }
            )

        raw_assignee = raw.get("assignee") if "assignee" in raw else rec.get("assignee")
        assignee_str = self.pseudo.map_user(raw_assignee or "")

        logo_hash = f"simlogo-{hashlib.sha256(targets[0].encode()).hexdigest()[:16]}"
        clean_title = self.pseudo.scrub_text(raw.get("title") or rec.get("title") or entity_name) or entity_name

        return {
            "playbook_alert_id": sim_id,
            "category": category,
            "priority": priority,
            "status": status,
            "assignee": assignee_str,
            "title": clean_title,
            "created": created_at,
            "updated": updated_at,
            "rule_id": rule_id,
            "organisation_id": org_id,
            "organisation_name": org_name,
            "owner_id": org_id,
            "owner_name": org_name,
            "actions_taken": [],
            "alert_rule": {"id": rule_id, "label": rule_label},
            "panel_status": {
                "entity_name": entity_name,
                "category": category,
                "status": status,
                "priority": priority,
                "risk_score": risk_score,
                "case_rule_label": rule_label,
                "targets": targets,
                "attackers": attackers,
                "actions_taken": [],
                "created": created_at,
                "updated": updated_at,
                "organisation_name": org_name,
                "assignee_name": assignee_str,
            },
            "panel_evidence_summary": {
                "targets": targets,
                "resolved_ips": [self.pseudo.map_ip(f"198.18.{len(playbook_key) if (playbook_key := sim_id) else 1}.{(hash(entity_name) % 200) + 10}")],
                "assets": [
                    {"type": "image_hash", "hash_id": logo_hash},
                    {"type": "logotype", "logotype_id": f"sim-brand-{logo_hash[-8:]}"},
                ],
                "hashes": [logo_hash],
                "screenshots": sc_meta_out,
                "summary": f"Simulated {category} evidence for {entity_name} targeting {targets[0]}.",
            },
            "panel_evidence_dns": {
                "a_records": [self.pseudo.map_ip(f"198.19.0.{(abs(hash(entity_name)) % 200) + 10}")],
                "ns_records": [f"ns1.{targets[0]}"],
                "mx_records": [],
            },
            "panel_evidence_whois": {
                "registrar": "SIMULATED REGISTRAR LLC",
                "created": created_at,
                "registrant_org": "REDACTED FOR PRIVACY",
            },
            "panel_triage": {
                "ai_recommendation": f"Simulated triage note for {category} finding {entity_name}.",
            },
            "images_b64": images_b64,
        }

    def _register_sanitized_site_from_mapping(
        self,
        row: Mapping[str, Any],
        s1_sites_map: dict[str, dict[str, Any]],
        s1_accounts_map: dict[str, dict[str, Any]],
    ) -> None:
        raw_sid = str(row.get("site_id") or "").strip()
        if not raw_sid:
            return
        sim_sid = self.pseudo.map_id("99", raw_sid, numeric=True)
        raw_acc = str(row.get("account_id") or "").strip() or f"acc-{raw_sid}"
        sim_acc = self.pseudo.map_id("98", raw_acc, numeric=True)
        sim_sname = self.pseudo.map_site(row.get("site_name") or raw_sid)
        sim_aname = self.pseudo.map_org(row.get("account_name") or raw_acc)
        sim_tenant = self.pseudo.map_tenant(row.get("tenant_id") or sim_sname)
        sim_code = self.pseudo.map_site_code(row.get("site_code") or sim_sname)
        s1_accounts_map.setdefault(
            sim_acc,
            {
                "id": sim_acc,
                "name": sim_aname,
                "state": "active",
                "accountType": "Paid",
                "totalLicenses": 250,
                "activeLicenses": 140,
                "createdAt": _now_iso(),
            },
        )
        s1_sites_map.setdefault(
            sim_sid,
            {
                "id": sim_sid,
                "name": sim_sname,
                "accountId": sim_acc,
                "accountName": sim_aname,
                "state": "active",
                "siteType": "Paid",
                "sku": "Complete",
                "totalLicenses": 100,
                "activeLicenses": 45,
                "tenant_id": sim_tenant,
                "tier": str(row.get("tier") or "Tier 2"),
                "siteCode": sim_code,
                "createdAt": _now_iso(),
            },
        )

    def _synthesize_s1_threat(
        self,
        rec: Mapping[str, Any],
        s1_sites_map: dict[str, dict[str, Any]],
        s1_accounts_map: dict[str, dict[str, Any]],
        *,
        force_open: bool,
    ) -> dict[str, Any]:
        raw = _safe_dict(rec.get("raw"))
        adi = _safe_dict(raw.get("agentDetectionInfo"))
        ari = _safe_dict(raw.get("agentRealtimeInfo"))
        ti = _safe_dict(raw.get("threatInfo"))

        orig_id = str(raw.get("id") or rec.get("id") or rec.get("alert_id") or "")
        sim_id = self.pseudo.map_id("sim-s1", orig_id)

        raw_sid = str(adi.get("siteId") or ari.get("siteId") or rec.get("siteId") or "1001")
        sim_sid = self.pseudo.map_id("99", raw_sid, numeric=True)
        raw_acc = str(adi.get("accountId") or ari.get("accountId") or rec.get("accountId") or "2001")
        sim_acc = self.pseudo.map_id("98", raw_acc, numeric=True)

        sim_sname = self.pseudo.map_site(adi.get("siteName") or ari.get("siteName") or rec.get("siteName") or raw_sid)
        sim_aname = self.pseudo.map_org(adi.get("accountName") or ari.get("accountName") or rec.get("accountName") or raw_acc)

        if sim_acc not in s1_accounts_map:
            s1_accounts_map[sim_acc] = {
                "id": sim_acc,
                "name": sim_aname,
                "state": "active",
                "accountType": "Paid",
                "totalLicenses": 250,
                "activeLicenses": 120,
                "createdAt": _now_iso(),
            }
        if sim_sid not in s1_sites_map:
            s1_sites_map[sim_sid] = {
                "id": sim_sid,
                "name": sim_sname,
                "accountId": sim_acc,
                "accountName": sim_aname,
                "state": "active",
                "siteType": "Paid",
                "sku": "Complete",
                "totalLicenses": 100,
                "activeLicenses": 32,
                "createdAt": _now_iso(),
            }

        sim_gid = self.pseudo.map_id("97", adi.get("groupId") or ari.get("groupId") or f"grp-{sim_sid}", numeric=True)
        sim_ag_id = self.pseudo.map_id("sim-ag", ari.get("agentId") or rec.get("agentId") or f"{raw_sid}-{rec.get('computerName') or orig_id}")
        sim_host = self.pseudo.map_host(
            ari.get("agentComputerName")
            or adi.get("agentComputerName")
            or rec.get("computerName")
            or f"wkstn-{orig_id[:6]}"
        )
        sim_user = self.pseudo.map_user(
            ti.get("processUser")
            or adi.get("agentLastLoggedInUserName")
            or rec.get("username")
            or "sim.user"
        )
        sim_ip = self.pseudo.map_ip(adi.get("agentIpV4") or "10.10.10.10")
        sim_sha1 = self.pseudo.map_hash(ti.get("sha1") or rec.get("sha1") or hashlib.sha1(orig_id.encode()).hexdigest())
        sim_sha256 = self.pseudo.map_hash(ti.get("sha256") or rec.get("sha256") or hashlib.sha256(orig_id.encode()).hexdigest())
        sim_md5 = self.pseudo.map_hash(ti.get("md5") or hashlib.md5(orig_id.encode()).hexdigest())

        created_at = str(ti.get("createdAt") or rec.get("createdAt") or _now_iso())
        updated_at = str(ti.get("updatedAt") or created_at)
        inc_status = "unresolved" if force_open else str(ti.get("incidentStatus") or rec.get("incidentStatus") or "unresolved")
        verdict = "undefined" if force_open else str(ti.get("analystVerdict") or rec.get("analystVerdict") or "undefined")
        threat_name = self.pseudo.scrub_text(ti.get("threatName") or rec.get("title") or "Simulated Suspicious Execution")
        file_path = self.pseudo.scrub_text(ti.get("filePath") or rec.get("filePath") or "C:\\ProgramData\\SimApp\\payload.exe")
        cmd_line = self.pseudo.scrub_text(ti.get("commandLine") or rec.get("commandLine") or "powershell.exe -NoProfile -ExecutionPolicy Bypass")

        os_type = str(adi.get("agentOsType") or ari.get("agentOsType") or "windows")
        os_name = str(adi.get("agentOsName") or ari.get("agentOsName") or ("Windows 11 Pro" if os_type == "windows" else "Ubuntu Linux"))

        clean_indicators: list[dict[str, Any]] = []
        for ind in _safe_list(raw.get("indicators")):
            if isinstance(ind, Mapping):
                clean_ind: dict[str, Any] = {
                    "category": str(ind.get("category") or "Behavioral"),
                    "description": self.pseudo.scrub_text(ind.get("description") or "Simulated behavioral detection indicator"),
                    "ids": [],
                    "tactics": copy.deepcopy(ind.get("tactics")) if isinstance(ind.get("tactics"), list) else [],
                }
                clean_indicators.append(clean_ind)
        if not clean_indicators:
            clean_indicators.append(
                {
                    "category": "Execution",
                    "description": f"Simulated suspicious execution observed on {sim_host} ({threat_name})",
                    "ids": [101],
                    "tactics": [{"name": "Execution", "source": "MITRE", "techniques": [{"name": "Command and Scripting Interpreter", "link": ""}]}],
                }
            )

        return {
            "id": sim_id,
            "agentDetectionInfo": {
                "accountId": sim_acc,
                "accountName": sim_aname,
                "agentDetectionState": str(adi.get("agentDetectionState") or "protect"),
                "agentDomain": "ad.sim-corp.test",
                "agentIpV4": sim_ip,
                "agentIpV6": self.pseudo.map_ip("fe80::10"),
                "agentLastLoggedInUserName": sim_user,
                "agentMitigationMode": str(adi.get("agentMitigationMode") or "protect"),
                "agentOsName": os_name,
                "agentOsRevision": str(adi.get("agentOsRevision") or "22631"),
                "agentRegisteredAt": created_at,
                "agentUuid": sim_ag_id,
                "agentVersion": str(adi.get("agentVersion") or "24.2.1.410"),
                "groupId": sim_gid,
                "groupName": "Default Group",
                "siteId": sim_sid,
                "siteName": sim_sname,
            },
            "agentRealtimeInfo": {
                "accountId": sim_acc,
                "accountName": sim_aname,
                "agentComputerName": sim_host,
                "agentDecommissionedAt": None,
                "agentDomain": "ad.sim-corp.test",
                "agentId": sim_ag_id,
                "agentInfected": inc_status != "resolved",
                "agentIsActive": True,
                "agentIsDecommissioned": False,
                "agentMachineType": str(ari.get("agentMachineType") or "laptop"),
                "agentMitigationMode": str(ari.get("agentMitigationMode") or "protect"),
                "agentNetworkStatus": "connected",
                "agentOsName": os_name,
                "agentOsType": os_type,
                "agentUuid": sim_ag_id,
                "agentVersion": str(ari.get("agentVersion") or "24.2.1.410"),
                "groupId": sim_gid,
                "groupName": "Default Group",
                "siteId": sim_sid,
                "siteName": sim_sname,
            },
            "threatInfo": {
                "threatId": sim_id,
                "threatName": threat_name,
                "classification": str(ti.get("classification") or "Trojan"),
                "classificationSource": str(ti.get("classificationSource") or "Cloud"),
                "confidenceLevel": str(ti.get("confidenceLevel") or rec.get("confidenceLevel") or "malicious"),
                "severity": str(ti.get("severity") or rec.get("severity") or "high"),
                "incidentStatus": inc_status,
                "incidentStatusDescription": inc_status.replace("_", " ").title(),
                "analystVerdict": verdict,
                "analystVerdictDescription": verdict.replace("_", " ").title(),
                "mitigationStatus": str(ti.get("mitigationStatus") or raw.get("mitigationStatus") or rec.get("mitigationStatus") or "mitigated"),
                "mitigationStatusDescription": "Mitigated",
                "detectionType": str(ti.get("detectionType") or "dynamic"),
                "engines": _safe_list(ti.get("engines")) or ["Behavioral AI"],
                "filePath": file_path,
                "fileExtensionType": str(ti.get("fileExtensionType") or "PE"),
                "fileSize": int(ti.get("fileSize") or 131072),
                "md5": sim_md5,
                "sha1": sim_sha1,
                "sha256": sim_sha256,
                "processUser": sim_user,
                "originatorProcess": str(ti.get("originatorProcess") or "explorer.exe"),
                "commandLine": cmd_line,
                "storyline": self.pseudo.map_id("sim-story", ti.get("storyline") or orig_id),
                "initiatedBy": str(ti.get("initiatedBy") or "agent_policy"),
                "createdAt": created_at,
                "updatedAt": updated_at,
                "reachedEventsLimit": False,
            },
            "mitigationStatus": _safe_list(raw.get("mitigationStatus"))
            or [{"status": "success", "action": "kill", "actionsCounters": {"total": 1, "success": 1}}],
            "indicators": clean_indicators,
            "containerInfo": {"id": None, "name": None},
            "kubernetesInfo": {"cluster": None, "namespace": None},
            "ecsInfo": {"clusterName": None},
            "whiteningOptions": ["hash"],
        }

    def _synthesize_s1_cloud_alert(
        self,
        rec: Mapping[str, Any],
        s1_sites_map: dict[str, dict[str, Any]],
        s1_accounts_map: dict[str, dict[str, Any]],
        *,
        force_open: bool,
    ) -> dict[str, Any]:
        thr = self._synthesize_s1_threat(rec, s1_sites_map, s1_accounts_map, force_open=force_open)
        ti = thr["threatInfo"]
        ari = thr["agentRealtimeInfo"]
        return {
            "id": thr["id"].replace("sim-s1-", "sim-ca-", 1),
            "alertInfo": {
                "alertId": thr["id"].replace("sim-s1-", "sim-ca-", 1),
                "eventType": "STAR Custom Rule",
                "incidentStatus": ti["incidentStatus"],
                "analystVerdict": ti["analystVerdict"],
                "severity": ti["severity"],
                "createdAt": ti["createdAt"],
                "updatedAt": ti["updatedAt"],
                "hitType": "Events",
                "srcProcName": ti.get("originatorProcess") or "powershell.exe",
                "srcProcCmdLine": ti.get("commandLine") or "",
                "srcProcUser": ti.get("processUser") or "sim.user",
                "tiIndicatorValue": ti.get("sha256") or "",
            },
            "ruleInfo": {
                "name": f"STAR: {ti['threatName']}",
                "id": self.pseudo.map_id("sim-star", ti["threatName"]),
                "scopeLevel": "Site",
                "severity": ti["severity"],
            },
            "agentRealtimeInfo": copy.deepcopy(ari),
            "agentDetectionInfo": copy.deepcopy(thr["agentDetectionInfo"]),
        }

    @staticmethod
    def _derive_cloud_alert_from_threat(thr: Mapping[str, Any]) -> dict[str, Any]:
        ti = _safe_dict(thr.get("threatInfo"))
        ari = _safe_dict(thr.get("agentRealtimeInfo"))
        adi = _safe_dict(thr.get("agentDetectionInfo"))
        ca_id = f"sim-ca-{str(thr.get('id') or '001')[-8:]}"
        return {
            "id": ca_id,
            "alertInfo": {
                "alertId": ca_id,
                "eventType": "STAR Custom Rule",
                "incidentStatus": ti.get("incidentStatus", "unresolved"),
                "analystVerdict": ti.get("analystVerdict", "undefined"),
                "severity": ti.get("severity", "high"),
                "createdAt": ti.get("createdAt", _now_iso()),
                "updatedAt": ti.get("updatedAt", _now_iso()),
                "srcProcName": ti.get("originatorProcess", "powershell.exe"),
                "srcProcCmdLine": ti.get("commandLine", ""),
                "srcProcUser": ti.get("processUser", "sim.user"),
            },
            "ruleInfo": {
                "name": f"STAR Correlation: {ti.get('threatName', 'Suspicious Script')}",
                "id": f"sim-star-{ca_id[-6:]}",
                "scopeLevel": "Site",
                "severity": ti.get("severity", "high"),
            },
            "agentRealtimeInfo": copy.deepcopy(ari),
            "agentDetectionInfo": copy.deepcopy(adi),
        }

    def _synthesize_derived_rf_state(
        self,
        *,
        alerts_v3: list[dict[str, Any]],
        playbook_alerts: dict[str, dict[str, Any]],
        s1_threats: list[dict[str, Any]],
    ) -> dict[str, Any]:
        v2_entities: dict[str, dict[str, Any]] = {}
        entity_matches: list[dict[str, Any]] = []
        seen_match_ids: set[str] = set()
        links: list[dict[str, Any]] = []
        analyst_notes: list[dict[str, Any]] = []
        lists: dict[str, dict[str, Any]] = {}

        def _register_v2_entity(
            *,
            etype: str,
            name: str,
            eid: str | None = None,
            score: int = 72,
            rules: Sequence[str] = (),
        ) -> str:
            clean_name = str(name or "").strip()
            if not clean_name:
                return ""
            norm_type = etype.lower()
            if norm_type in ("ipaddress", "ip"):
                norm_type = "ip"
            elif norm_type in ("internetdomainname", "domain"):
                norm_type = "domain"
            elif norm_type in ("filehash", "hash"):
                norm_type = "hash"
            elif norm_type in ("url",):
                norm_type = "url"
            elif norm_type in ("cybervulnerability", "vulnerability"):
                norm_type = "vulnerability"
            elif norm_type in ("company", "organization", "organisation"):
                norm_type = "company"
            else:
                return ""
            key = f"{norm_type}::{clean_name.lower()}"
            canon_id = eid or f"{norm_type}:{clean_name}"
            if key not in v2_entities:
                lvl = 4 if score >= 80 else 3 if score >= 60 else 2 if score >= 35 else 1
                crit_lbl = "Very Malicious" if score >= 85 else "Malicious" if score >= 65 else "Suspicious"
                rule_list = list(rules) or ["Historical Threat Intelligence Sighting"]
                v2_entities[key] = {
                    "key": key,
                    "entity_type": norm_type,
                    "value": clean_name,
                    "record": {
                        "entity": {"id": canon_id, "name": clean_name, "type": etype},
                        "risk": {
                            "score": score,
                            "level": lvl,
                            "riskString": f"{lvl}/5",
                            "criticalityLabel": crit_lbl,
                            "evidenceDetails": [
                                {
                                    "rule": r,
                                    "criticality": lvl,
                                    "evidenceString": f"Observed in simulated dataset: {r} ({clean_name})",
                                    "timestamp": _now_iso(),
                                }
                                for r in rule_list
                            ],
                        },
                        "timestamps": {
                            "firstSeen": _now_iso(),
                            "lastSeen": _now_iso(),
                        },
                    },
                }
            if canon_id not in seen_match_ids:
                seen_match_ids.add(canon_id)
                entity_matches.append({"id": canon_id, "name": clean_name, "type": etype})
            return canon_id

        watchlist_entities: dict[str, dict[str, dict[str, Any]]] = {
            "domain": {},
            "ip": {},
            "hash": {},
            "company": {},
        }

        for al in alerts_v3:
            rname = _safe_dict(al.get("rule")).get("name") or "Simulated Alert Rule"
            ent_ids_in_alert: list[str] = []
            for ee in _safe_list(al.get("enriched_entities")):
                eobj = _safe_dict(_safe_dict(ee).get("entity"))
                risk_score = int(_safe_dict(_safe_dict(ee).get("risk")).get("score") or 70)
                cid = _register_v2_entity(
                    etype=str(eobj.get("type") or "Entity"),
                    name=str(eobj.get("name") or ""),
                    eid=str(eobj.get("id") or ""),
                    score=risk_score,
                    rules=[str(rname)],
                )
                if cid:
                    ent_ids_in_alert.append(cid)
                    if cid.startswith("idn:"):
                        watchlist_entities["domain"][cid] = {"entity": eobj, "context": {"alert": al["id"]}, "added": _now_iso(), "status": "ready"}
                    elif cid.startswith("ip:"):
                        watchlist_entities["ip"][cid] = {"entity": eobj, "context": {"alert": al["id"]}, "added": _now_iso(), "status": "ready"}
                    elif cid.startswith("hash:"):
                        watchlist_entities["hash"][cid] = {"entity": eobj, "context": {"alert": al["id"]}, "added": _now_iso(), "status": "ready"}
                    elif eobj.get("type", "").lower() == "company":
                        watchlist_entities["company"][cid] = {"entity": eobj, "context": {"alert": al["id"]}, "added": _now_iso(), "status": "ready"}
            for i in range(len(ent_ids_in_alert) - 1):
                links.append(
                    {
                        "source": ent_ids_in_alert[i],
                        "target": ent_ids_in_alert[i + 1],
                        "section": "Technical",
                        "event_type": "SameAlertCooccurrence",
                        "rule": rname,
                    }
                )
            if len(analyst_notes) < 25:
                note_id = f"sim-note-rf-{len(analyst_notes) + 1}"
                primary_name = ""
                if _safe_list(al.get("enriched_entities")):
                    primary_name = str(_safe_dict(_safe_dict(al["enriched_entities"][0]).get("entity")).get("name") or "")
                analyst_notes.append(
                    {
                        "id": note_id,
                        "attributes": {
                            "title": f"Simulated Threat Note: {rname} ({primary_name})",
                            "text": (
                                f"Insikt-style simulated assessment of alert {al['id']}: rule '{rname}' "
                                f"triggered on indicator {primary_name}. Priority={_safe_dict(al.get('review')).get('priority')}."
                            ),
                            "published": _safe_dict(al.get("log")).get("triggered") or _now_iso(),
                            "topic": {"id": "sim-topic-1", "name": "Threat Intelligence"},
                            "note_entities": copy.deepcopy(al.get("triggered_by") or []),
                            "labels": [{"id": "sim-lbl-1", "name": "Simulated-Insikt"}],
                        },
                        "source": {"id": "sim-insikt", "name": "Simulated Insikt Group"},
                    }
                )

        for pb in playbook_alerts.values():
            pstatus = _safe_dict(pb.get("panel_status"))
            pev = _safe_dict(pb.get("panel_evidence_summary"))
            ename = str(pstatus.get("entity_name") or "").strip()
            score = int(pstatus.get("risk_score") or 75)
            pb_rule = str(pstatus.get("case_rule_label") or pb.get("category") or "Playbook Finding")
            cid = ""
            if ename.upper().startswith("CVE-"):
                cid = _register_v2_entity(etype="CyberVulnerability", name=ename.upper(), score=score, rules=[pb_rule])
            elif "." in ename and " " not in ename:
                cid = _register_v2_entity(etype="InternetDomainName", name=ename, score=score, rules=[pb_rule])
                if cid:
                    watchlist_entities["domain"][cid] = {"entity": {"id": cid, "name": ename, "type": "InternetDomainName"}, "context": {"playbook": pb["playbook_alert_id"]}, "added": _now_iso(), "status": "ready"}
            for rip in _safe_list(pev.get("resolved_ips")):
                ip_cid = _register_v2_entity(etype="IpAddress", name=str(rip), score=max(55, score - 10), rules=[pb_rule])
                if cid and ip_cid:
                    links.append({"source": cid, "target": ip_cid, "section": "Technical", "event_type": "DnsResolution", "rule": pb_rule})
            if len(analyst_notes) < 35 and ename:
                analyst_notes.append(
                    {
                        "id": f"sim-note-pb-{len(analyst_notes) + 1}",
                        "attributes": {
                            "title": f"Simulated Playbook Report: {pb['category']} - {ename}",
                            "text": f"Synthetic playbook summary for {ename} (category={pb['category']}, risk={score}).",
                            "published": pb.get("updated") or _now_iso(),
                            "topic": {"id": "sim-topic-2", "name": pb["category"]},
                            "note_entities": [{"id": cid or ename, "name": ename, "type": "Entity"}],
                            "labels": [{"id": "sim-lbl-2", "name": pb["category"]}],
                        },
                        "source": {"id": "sim-insikt", "name": "Simulated Playbook Engine"},
                    }
                )

        for thr in s1_threats:
            ti = _safe_dict(thr.get("threatInfo"))
            adi = _safe_dict(thr.get("agentDetectionInfo"))
            sha256_val = str(ti.get("sha256") or "").strip()
            ip_val = str(adi.get("agentIpV4") or "").strip()
            tname = str(ti.get("threatName") or "S1 Threat")
            if sha256_val:
                h_cid = _register_v2_entity(etype="Hash", name=sha256_val, score=84, rules=[f"Endpoint Detection: {tname}"])
                if ip_val:
                    ip_cid = _register_v2_entity(etype="IpAddress", name=ip_val, score=52, rules=["Endpoint Host IP"])
                    if h_cid and ip_cid:
                        links.append({"source": h_cid, "target": ip_cid, "section": "Technical", "event_type": "EndpointHostConnection", "rule": tname})

        # Build watchlists for core list types
        list_specs: tuple[tuple[str, str, str, Any], ...] = (
            ("sim-list-domain", "Simulated Monitored Domains", "domain", watchlist_entities["domain"]),
            ("sim-list-ip", "Simulated Threat IPs", "ip", watchlist_entities["ip"]),
            ("sim-list-hash", "Simulated Threat Hashes", "hash", watchlist_entities["hash"]),
            ("sim-list-company", "Simulated Organizations", "company", watchlist_entities["company"]),
            ("sim-list-brand", "Simulated Brand Hashes", "brand", {}),
        )
        now_s = _now_iso()
        for lid, lname, ltype, ents in list_specs:
            lists[lid] = {
                "info": {
                    "id": lid,
                    "name": lname,
                    "type": ltype,
                    "created": now_s,
                    "updated": now_s,
                    "owner_organisation_details": {"enterprise_id": "sim-ent-root"},
                },
                "entities": ents,
                "tags_by_entity": {},
                "text_entries": [],
            }

        return {
            "alerts_v3": alerts_v3,
            "playbook_alerts": playbook_alerts,
            "v2_entities": v2_entities,
            "entity_matches": entity_matches,
            "links": links,
            "analyst_notes": analyst_notes,
            "lists": lists,
            "cases": {
                "sim-case-001": {
                    "id": "sim-case-001",
                    "title": "Simulated Triage Investigation Case",
                    "name": "Simulated Triage Investigation Case",
                    "status": "Open",
                    "priority": "Medium",
                    "description": "Synthetic case created alongside fake RF API dataset.",
                    "assignee": "",
                    "created": now_s,
                    "updated": now_s,
                    "log": [],
                }
            },
            "detection_rules": [
                {
                    "id": _safe_dict(a.get("rule")).get("id"),
                    "name": _safe_dict(a.get("rule")).get("name"),
                    "type": "sigma",
                    "enabled": True,
                }
                for a in alerts_v3[:20]
            ],
            "soar_triage_contexts": {
                "phishing": {"name": "phishing", "threshold": 60},
                "malware": {"name": "malware", "threshold": 65},
                "c2": {"name": "c2", "threshold": 70},
            },
            "id_counter": 100,
        }

    def _synthesize_derived_s1_state(
        self,
        *,
        s1_threats: list[dict[str, Any]],
        s1_cloud_alerts: list[dict[str, Any]],
        s1_sites_map: dict[str, dict[str, Any]],
        s1_accounts_map: dict[str, dict[str, Any]],
        rf_v2_entities: Mapping[str, Any],
    ) -> dict[str, Any]:
        groups: list[dict[str, Any]] = []
        agents_by_id: dict[str, dict[str, Any]] = {}
        timelines: dict[str, list[dict[str, Any]]] = {}
        activities: list[dict[str, Any]] = []
        dv_events: list[dict[str, Any]] = []

        for site in s1_sites_map.values():
            groups.append(
                {
                    "id": f"97{site['id'][2:]}",
                    "name": "Default Group",
                    "siteId": site["id"],
                    "isDefault": True,
                    "type": "static",
                }
            )

        rf_external_ips = [
            v["value"] for v in rf_v2_entities.values() if isinstance(v, Mapping) and v.get("entity_type") == "ip"
        ]
        rf_external_domains = [
            v["value"] for v in rf_v2_entities.values() if isinstance(v, Mapping) and v.get("entity_type") == "domain"
        ]

        for idx, thr in enumerate(s1_threats):
            ari = _safe_dict(thr.get("agentRealtimeInfo"))
            adi = _safe_dict(thr.get("agentDetectionInfo"))
            ti = _safe_dict(thr.get("threatInfo"))

            tid = str(thr.get("id") or "")
            ag_id = str(ari.get("agentId") or adi.get("agentUuid") or f"sim-ag-{idx}")
            host = str(ari.get("agentComputerName") or "wkstn-sim-001.ad.sim-corp.test")
            sid = str(ari.get("siteId") or adi.get("siteId") or "990000000000000001")
            sname = str(ari.get("siteName") or adi.get("siteName") or "SIM-SITE-0001")
            acc_id = str(ari.get("accountId") or adi.get("accountId") or "980000000000000001")
            created_at = str(ti.get("createdAt") or _now_iso())

            if ag_id not in agents_by_id:
                agents_by_id[ag_id] = {
                    "id": ag_id,
                    "uuid": ag_id,
                    "computerName": host,
                    "domain": adi.get("agentDomain", "ad.sim-corp.test"),
                    "osType": ari.get("agentOsType", "windows"),
                    "osName": ari.get("agentOsName", "Windows 11 Pro"),
                    "siteId": sid,
                    "siteName": sname,
                    "accountId": acc_id,
                    "accountName": ari.get("accountName", "SimOrg"),
                    "groupId": ari.get("groupId", f"97{sid[2:]}"),
                    "groupName": ari.get("groupName", "Default Group"),
                    "lastIpToMgmt": adi.get("agentIpV4", "10.240.1.10"),
                    "externalIp": self.pseudo.map_ip(f"198.51.100.{(idx % 200) + 10}"),
                    "lastLoggedInUserName": adi.get("agentLastLoggedInUserName", "simuser"),
                    "isActive": True,
                    "infected": bool(ari.get("agentInfected", True)),
                    "networkStatus": "connected",
                    "agentVersion": adi.get("agentVersion", "24.2.1.410"),
                    "lastActiveDate": created_at,
                }

            timelines[tid] = [
                {
                    "id": f"sim-tl-{tid[-6:]}-1",
                    "activityType": 4001,
                    "primaryDescription": (
                        f"Threat detected on {host}: {ti.get('threatName')} "
                        f"(SHA256={ti.get('sha256')}, user={ti.get('processUser')})"
                    ),
                    "createdAt": created_at,
                },
                {
                    "id": f"sim-tl-{tid[-6:]}-2",
                    "activityType": 4003,
                    "primaryDescription": f"Mitigation status recorded: {ti.get('mitigationStatus', 'mitigated')}",
                    "createdAt": ti.get("updatedAt") or created_at,
                },
            ]

            if len(activities) < 100:
                activities.append(
                    {
                        "id": f"sim-act-{idx + 1:04d}",
                        "activityType": 4001,
                        "primaryDescription": f"Threat '{ti.get('threatName')}' detected on {host} in {sname}",
                        "agentId": ag_id,
                        "threatId": tid,
                        "siteId": sid,
                        "accountId": acc_id,
                        "createdAt": created_at,
                    }
                )

            if len(dv_events) < 200:
                proc_name = str(ti.get("filePath") or "powershell.exe").replace("\\", "/").rsplit("/", 1)[-1]
                dv_events.append(
                    {
                        "id": f"sim-dv-proc-{idx + 1:04d}",
                        "eventType": "Process Creation",
                        "processName": proc_name,
                        "processCmd": ti.get("commandLine") or proc_name,
                        "processImageSha256": ti.get("sha256") or "",
                        "processImagePath": ti.get("filePath") or "",
                        "processUserName": ti.get("processUser") or "",
                        "srcProcName": ti.get("originatorProcess") or "explorer.exe",
                        "agentName": host,
                        "agentId": ag_id,
                        "siteId": sid,
                        "siteName": sname,
                        "createdAt": created_at,
                    }
                )
                ext_ip = rf_external_ips[idx % len(rf_external_ips)] if rf_external_ips else self.pseudo.map_ip(f"203.0.113.{(idx % 200) + 10}")
                ext_dom = rf_external_domains[idx % len(rf_external_domains)] if rf_external_domains else "beacon.sim-threat.invalid"
                dv_events.append(
                    {
                        "id": f"sim-dv-net-{idx + 1:04d}",
                        "eventType": "IP Connect",
                        "processName": proc_name,
                        "dstIp": ext_ip,
                        "dstPort": 443,
                        "dnsRequest": ext_dom,
                        "agentName": host,
                        "agentId": ag_id,
                        "siteId": sid,
                        "siteName": sname,
                        "createdAt": created_at,
                    }
                )

        return {
            "accounts": list(s1_accounts_map.values()),
            "sites": list(s1_sites_map.values()),
            "groups": groups,
            "agents": list(agents_by_id.values()),
            "threats": s1_threats,
            "cloud_alerts": s1_cloud_alerts,
            "activities": activities,
            "timelines": timelines,
            "notes": {},
            "dv_queries": {},
            "dv_events": dv_events,
            "id_counter": len(s1_threats) + 100,
        }

    @staticmethod
    def _build_baseline_source_records() -> tuple[
        list[dict[str, Any]],
        list[dict[str, Any]],
        list[dict[str, Any]],
        list[dict[str, Any]],
    ]:
        """Fallback baseline dataset used only when the target DB has zero RF and S1 records."""
        now_s = _now_iso()
        earlier_s = _format_iso_datetime(_utc_now() - timedelta(minutes=25))
        rf_alerts = [
            {
                "id": "baseline-rf-1",
                "title": "Suspicious C2 Domain Activity Detected",
                "type": "alert",
                "rule": {"id": "rule-base-1", "name": "C2 Domain Beaconing"},
                "review": {"status": "New", "statusInPortal": "New", "priority": "High", "assignee": ""},
                "log": {"triggered": now_s, "status_date": now_s},
                "enriched_entities": [
                    {"entity": {"id": "idn:c2-alpha.sim-threat.invalid", "name": "c2-alpha.sim-threat.invalid", "type": "InternetDomainName"}, "risk": {"score": 86}},
                    {"entity": {"id": "ip:198.51.100.44", "name": "198.51.100.44", "type": "IpAddress"}, "risk": {"score": 78}},
                ],
            },
            {
                "id": "baseline-rf-2",
                "title": "High-Risk Vulnerability Exposure CVE-2024-3094",
                "type": "alert",
                "rule": {"id": "rule-base-2", "name": "Critical CVE Mentioned on Infrastructure"},
                "review": {"status": "New", "statusInPortal": "New", "priority": "Medium", "assignee": ""},
                "log": {"triggered": earlier_s, "status_date": earlier_s},
                "enriched_entities": [
                    {"entity": {"id": "cve:CVE-2024-3094", "name": "CVE-2024-3094", "type": "CyberVulnerability"}, "risk": {"score": 74}},
                ],
            },
        ]
        rf_pb = [
            {
                "playbook_alert_id": "baseline-pb-1",
                "category": "domain_abuse",
                "priority": "High",
                "status": "New",
                "title": "lookalike-portal.sim-threat.invalid",
                "created": earlier_s,
                "updated": now_s,
                "panel_status": {
                    "entity_name": "lookalike-portal.sim-threat.invalid",
                    "category": "domain_abuse",
                    "status": "New",
                    "priority": "High",
                    "risk_score": 82,
                    "targets": ["brand-main.sim-corp.test"],
                    "case_rule_label": "Brand Typosquat Lookalike",
                },
                "panel_evidence_summary": {"targets": ["brand-main.sim-corp.test"], "resolved_ips": ["203.0.113.77"]},
            }
        ]
        s1_sites = [
            {
                "site_id": "990001001",
                "site_name": "SIM-SITE-ALPHA",
                "account_id": "980001001",
                "account_name": "Meridian Test Corp",
                "tenant_id": "SIM_ALPHA",
                "tier": "Tier 1",
                "site_code": "SIM101",
            }
        ]
        s1_threats = [
            {
                "id": "baseline-s1-1",
                "agentDetectionInfo": {
                    "accountId": "980001001",
                    "accountName": "Meridian Test Corp",
                    "siteId": "990001001",
                    "siteName": "SIM-SITE-ALPHA",
                    "agentIpV4": "10.240.12.25",
                    "agentOsType": "windows",
                    "agentOsName": "Windows 11 Pro",
                    "agentLastLoggedInUserName": "sim.analyst1",
                },
                "agentRealtimeInfo": {
                    "accountId": "980001001",
                    "accountName": "Meridian Test Corp",
                    "siteId": "990001001",
                    "siteName": "SIM-SITE-ALPHA",
                    "agentId": "sim-ag-base-1",
                    "agentComputerName": "wkstn-sim-alpha01.ad.sim-corp.test",
                    "agentOsType": "windows",
                },
                "threatInfo": {
                    "threatId": "baseline-s1-1",
                    "threatName": "Encoded PowerShell Dropper",
                    "classification": "Trojan",
                    "confidenceLevel": "malicious",
                    "severity": "high",
                    "incidentStatus": "unresolved",
                    "analystVerdict": "undefined",
                    "mitigationStatus": "mitigated",
                    "filePath": "C:\\ProgramData\\SimCorp\\Temp\\dropper.exe",
                    "commandLine": "powershell.exe -NoP -W Hidden -Enc SQBFAFgA",
                    "sha1": "1" * 40,
                    "sha256": "2" * 64,
                    "processUser": "SIMCORP\\simuser_base",
                    "originatorProcess": "explorer.exe",
                    "createdAt": now_s,
                    "updatedAt": now_s,
                },
            }
        ]
        return rf_alerts, rf_pb, s1_threats, s1_sites
