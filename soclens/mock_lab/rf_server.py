"""Mock Recorded Future HTTP server (Alerts v3, Playbook Alerts, Connect v2, SOAR)."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import urllib.parse
from collections.abc import Mapping
from datetime import timedelta
from typing import Any

from soclens.connectors.recorded_future import RF_AVAILABLE_ENTITY_TAGS

from .pseudonymizer import (
    _make_synthetic_card_png,
    _normalize_playbook_category_slug,
    _now_iso,
    _parse_iso_datetime,
    _utc_now,
)
from .servers_base import (
    _ConfigurableMockHTTPServer,
    _header_ci,
    _rf_error,
)
from .synthesizer import (
    _safe_dict,
    _safe_list,
)


class MockRFHTTPServer(_ConfigurableMockHTTPServer):
    """Configurable local Recorded Future REST API mock server."""

    service_name = "rf"

    def _check_auth_locked(self, headers: Mapping[str, str]) -> bool:
        if not self.config.require_auth:
            return True
        expected = self.config.api_token
        rf_tok = _header_ci(headers, "X-RFToken").strip()
        auth = _header_ci(headers, "Authorization").strip()
        apikey = _header_ci(headers, "apikey").strip()
        bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        return expected in (rf_tok, bearer, apikey) and bool(expected)

    def _resolve_playbook_alert(self, cat_path: str, aid: str) -> dict[str, Any] | None:
        pb = (self.state.get("playbook_alerts") or {}).get(aid)
        if pb is None:
            return None
        if _normalize_playbook_category_slug(str(pb.get("category") or "")) != _normalize_playbook_category_slug(cat_path):
            return None
        return pb

    def _handle_request_locked(
        self,
        *,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        json_body: Any,
        form_data: dict[str, list[str]],
    ) -> tuple[int, Any, dict[str, str]]:
        if path == "/_mock/status" and method == "GET":
            return (
                200,
                {
                    "ok": True,
                    "service": "recorded_future",
                    "alerts_v3_count": len(self.state.get("alerts_v3") or []),
                    "playbook_alerts_count": len(self.state.get("playbook_alerts") or {}),
                    "lists_count": len(self.state.get("lists") or {}),
                    "v2_entities_count": len(self.state.get("v2_entities") or {}),
                    "analyst_notes_count": len(self.state.get("analyst_notes") or []),
                    "requests_logged": len(self.requests_log),
                },
                {},
            )

        if not self._check_auth_locked(headers):
            return 401, _rf_error(401, "Invalid or missing Recorded Future mock API token", "Unauthorized"), {}

        # --- Watchlists / Entity Lists ---
        if path == "/list/search" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            filter_type = str(body.get("type") or "").strip().lower()
            filter_name = str(body.get("name") or "").strip().lower()
            limit = max(1, min(int(body.get("limit") or 100), 100))
            if self.config.page_size_cap:
                limit = min(limit, self.config.page_size_cap)
            results: list[dict[str, Any]] = []
            for lobj in (self.state.get("lists") or {}).values():
                info = lobj["info"]
                if filter_type and str(info.get("type") or "").lower() != filter_type:
                    continue
                if filter_name and filter_name not in str(info.get("name") or "").lower():
                    continue
                results.append(copy.deepcopy(info))
            results.sort(key=lambda item: str(item.get("name") or "").lower())
            return 200, results[:limit], {}

        if path == "/list/create" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            name = str(body.get("name") or "").strip()
            ltype = str(body.get("type") or "").strip().lower()
            if not name or not ltype:
                return 400, _rf_error(400, "Missing name or type", "Bad Request"), {}
            self.state["id_counter"] = int(self.state.get("id_counter") or 0) + 1
            lid = f"sim-list-{self.state['id_counter']}"
            now_s = _now_iso()
            info = {"id": lid, "name": name, "type": ltype, "created": now_s, "updated": now_s}
            self.state.setdefault("lists", {})[lid] = {
                "info": info,
                "entities": {},
                "tags_by_entity": {},
                "text_entries": [],
            }
            return 200, copy.deepcopy(info), {}

        if path.startswith("/list/"):
            rest = path[len("/list/") :]
            parts = rest.split("/", 1)
            if len(parts) == 2:
                lid = urllib.parse.unquote(parts[0])
                sub = parts[1]
                list_obj = (self.state.get("lists") or {}).get(lid)
                if list_obj is None:
                    return 404, _rf_error(404, f"List not found: {lid}", "Not Found"), {}
                ltype = list_obj["info"]["type"]
                if sub == "info" and method == "GET":
                    return 200, copy.deepcopy(list_obj["info"]), {}
                if sub == "status" and method == "GET":
                    size = len(list_obj["text_entries"]) if ltype == "text" else len(list_obj["entities"])
                    return 200, {"size": size, "status": "ready"}, {}
                if sub == "entities" and method == "GET":
                    return 200, copy.deepcopy(list(list_obj["entities"].values())), {}
                if sub in ("entitiesWithTags", "entities-with-tags") and method == "GET":
                    out_items: list[dict[str, Any]] = []
                    for eid, entry in list_obj["entities"].items():
                        it = copy.deepcopy(entry)
                        tags = list_obj["tags_by_entity"].get(eid, []) if ltype == "company" else []
                        it["tags"] = [{"id": f"enum:EntityListTag:{t}", "name": t} for t in tags]
                        out_items.append(it)
                    return 200, out_items, {}
                if sub in ("textEntries", "text-entries") and method == "GET":
                    return 200, list(list_obj["text_entries"]), {}
                if sub == "entity/add" and method == "POST":
                    body = json_body if isinstance(json_body, dict) else {}
                    ent = body.get("entity") or {}
                    eid = str(ent.get("id") or ent.get("name") or "").strip()
                    if not eid:
                        return 400, _rf_error(400, "Missing entity id/name", "Bad Request"), {}
                    ctx = body.get("context") if isinstance(body.get("context"), dict) else {}
                    existed = eid in list_obj["entities"]
                    list_obj["entities"][eid] = {
                        "entity": {
                            "id": eid,
                            "name": str(ent.get("name") or eid),
                            "type": str(ent.get("type") or ltype),
                        },
                        "context": copy.deepcopy(ctx),
                        "added": _now_iso(),
                        "status": "ready",
                    }
                    list_obj["info"]["updated"] = _now_iso()
                    return 200, {"result": "updated" if existed else "added"}, {}
                if sub == "entity/remove" and method == "POST":
                    body = json_body if isinstance(json_body, dict) else {}
                    ent = body.get("entity") or {}
                    eid = str(ent.get("id") or ent.get("name") or "").strip()
                    if eid in list_obj["entities"]:
                        del list_obj["entities"][eid]
                        list_obj["info"]["updated"] = _now_iso()
                        return 200, {"result": "removed"}, {}
                    return 200, {"result": "unchanged"}, {}
                if sub == "entity/tags" and method == "POST":
                    body = json_body if isinstance(json_body, dict) else {}
                    ent = body.get("entity") or {}
                    tags = [str(t) for t in (body.get("tags") or []) if str(t) in RF_AVAILABLE_ENTITY_TAGS]
                    eid = str(ent.get("id") or ent.get("name") or "").strip()
                    list_obj["tags_by_entity"][eid] = tags
                    return 200, {"entity_id": eid, "operation": {"status": "tags_updated", "tags_after": tags}}, {}

        # --- Entity Match ---
        if path == "/entity-match/match" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            nq = str(body.get("name") or "").strip().lower()
            types_q = {str(t).lower() for t in (body.get("type") or [])}
            limit = max(1, min(int(body.get("limit") or 10), 100))
            matched = [
                copy.deepcopy(it)
                for it in (self.state.get("entity_matches") or [])
                if (not types_q or str(it.get("type") or "").lower() in types_q)
                and (not nq or nq in str(it.get("name") or "").lower() or nq in str(it.get("id") or "").lower())
            ]
            return 200, matched[:limit], {}

        if path.startswith("/entity-match/entity/") and method == "GET":
            eid = urllib.parse.unquote(path[len("/entity-match/entity/") :].rstrip("/"))
            for it in self.state.get("entity_matches") or []:
                if it.get("id") == eid:
                    return 200, copy.deepcopy(it), {}
            return 404, _rf_error(404, f"Entity {eid} not found", "Not Found"), {}

        # --- Classic Alerts v3 & v2 ---
        if path == "/alert/v3" and method == "GET":
            all_alerts = list(self.state.get("alerts_v3") or [])
            ft = (query.get("freetext") or [""])[0].strip().lower()
            st_filter = {s.strip().lower() for raw_s in query.get("statusInPortal", []) for s in raw_s.split(",") if s.strip()}
            asg_filter = (query.get("assignee") or [""])[0].strip().lower()
            rule_filter = (query.get("alertRule") or [""])[0].strip().lower()
            trig_filter = (query.get("triggered") or [""])[0].strip()

            filtered: list[dict[str, Any]] = []
            for al in all_alerts:
                rev = _safe_dict(al.get("review"))
                rule = _safe_dict(al.get("rule"))
                if st_filter and str(rev.get("statusInPortal") or rev.get("status") or "").lower() not in st_filter:
                    continue
                if asg_filter and asg_filter not in str(rev.get("assignee") or "").lower():
                    continue
                if rule_filter and rule_filter != str(rule.get("id") or "").lower() and rule_filter not in str(rule.get("name") or "").lower():
                    continue
                if ft and ft not in json.dumps(al, ensure_ascii=False).lower():
                    continue
                if trig_filter and not self._matches_triggered_range(_safe_dict(al.get("log")).get("triggered"), trig_filter):
                    continue
                filtered.append(copy.deepcopy(al))

            offset = max(0, int((query.get("from") or ["0"])[0] or 0))
            limit = max(1, min(int((query.get("limit") or ["100"])[0] or 100), 1000))
            if self.config.page_size_cap:
                limit = min(limit, self.config.page_size_cap)
            sliced = filtered[offset : offset + limit]
            return (
                200,
                {
                    "data": {"results": sliced},
                    "counts": {"returned": len(sliced), "total": len(filtered)},
                },
                {},
            )

        if path == "/alert/v3/hits" and method == "GET":
            raw_ids = (query.get("ids") or [""])[0]
            wanted = {x.strip() for x in raw_ids.split(",") if x.strip()}
            hits: list[dict[str, Any]] = []
            for al in self.state.get("alerts_v3") or []:
                for h in _safe_list(al.get("hits")):
                    if isinstance(h, Mapping) and (not wanted or str(h.get("id") or "") in wanted or al["id"] in wanted):
                        h_copy = copy.deepcopy(dict(h))
                        h_copy["alert_id"] = al["id"]
                        hits.append(h_copy)
            return 200, {"data": {"results": hits, "hits": hits}}, {}

        if (path == "/alert/v3/image" or path.startswith("/alert/v3/image/")) and method == "GET":
            if path.startswith("/alert/v3/image/"):
                img_id = urllib.parse.unquote(path[len("/alert/v3/image/") :])
            else:
                img_id = str((query.get("id") or [""])[0]).strip()
            if not img_id:
                return 400, _rf_error(400, "Missing image id", "Bad Request"), {}
            return 200, _make_synthetic_card_png(seed_hex=hashlib.sha256(img_id.encode()).hexdigest()[:8]), {"Content-Type": "image/png"}

        if path.startswith("/alert/v3/") and method == "GET":
            aid = urllib.parse.unquote(path[len("/alert/v3/") :])
            for al in self.state.get("alerts_v3") or []:
                if al["id"] == aid:
                    return 200, {"data": copy.deepcopy(al)}, {}
            return 404, _rf_error(404, f"Alert {aid} not found", "Not Found"), {}

        if path == "/alert/v2/update" and method == "POST":
            if not isinstance(json_body, list):
                return 400, _rf_error(400, "Expected JSON array", "Bad Request"), {}
            success: list[str] = []
            errors: list[dict[str, Any]] = []
            by_id = {a["id"]: a for a in (self.state.get("alerts_v3") or [])}
            for item in json_body:
                if not isinstance(item, dict) or not item.get("id"):
                    errors.append({"error": "Missing alert id"})
                    continue
                aid = str(item["id"])
                target = by_id.get(aid)
                if target is None:
                    errors.append({"id": aid, "error": "Alert not found"})
                    continue
                rev = target.setdefault("review", {})
                if "statusInPortal" in item:
                    rev["statusInPortal"] = item["statusInPortal"]
                    rev["status"] = item["statusInPortal"]
                if "status" in item:
                    rev["status"] = item["status"]
                    rev["statusInPortal"] = item["status"]
                if "assignee" in item:
                    rev["assignee"] = item["assignee"]
                if "note" in item:
                    rev["note"] = item["note"]
                now_upd = _now_iso()
                log_obj = target.setdefault("log", {})
                log_obj["status_date"] = now_upd
                if "note" in item:
                    log_obj["note_date"] = now_upd
                if item.get("assignee") or rev.get("assignee"):
                    log_obj["status_change_by"] = str(item.get("assignee") or rev.get("assignee"))
                success.append(aid)
            return 200, {"success": success, "error": errors}, {}

        # --- Playbook Alerts ---
        if path == "/playbook-alert/search" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            cats = {str(c).strip().lower() for c in (body.get("category") or []) if str(c).strip()}
            statuses = {str(s).strip().lower() for s in (body.get("statuses") or []) if str(s).strip()}
            prios = {str(p).strip().lower() for p in (body.get("priority") or []) if str(p).strip()}
            entity_q = str(body.get("entity") or "").strip().lower()
            upd_range = body.get("updated_range") if isinstance(body.get("updated_range"), Mapping) else None
            cre_range = body.get("created_range") if isinstance(body.get("created_range"), Mapping) else None
            limit = max(1, min(int(body.get("limit") or 100), 1000))
            if self.config.page_size_cap:
                limit = min(limit, self.config.page_size_cap)

            rows: list[dict[str, Any]] = []
            for pb in (self.state.get("playbook_alerts") or {}).values():
                if cats and str(pb.get("category") or "").lower() not in cats:
                    continue
                if statuses and str(pb.get("status") or "").lower() not in statuses:
                    continue
                if prios and str(pb.get("priority") or "").lower() not in prios:
                    continue
                if entity_q and entity_q not in str(pb.get("title") or "").lower() and entity_q not in json.dumps(_safe_dict(pb.get("panel_status"))).lower():
                    continue
                if upd_range and not self._matches_pb_range(pb.get("updated") or pb.get("created"), upd_range):
                    continue
                if cre_range and not self._matches_pb_range(pb.get("created"), cre_range):
                    continue
                rows.append(
                    {
                        "playbook_alert_id": pb["playbook_alert_id"],
                        "category": pb["category"],
                        "priority": pb["priority"],
                        "status": pb["status"],
                        "assignee": pb.get("assignee", ""),
                        "title": pb["title"],
                        "created": pb.get("created"),
                        "updated": pb.get("updated"),
                        "risk_score": _safe_dict(pb.get("panel_status")).get("risk_score", 70),
                        "panel_status": copy.deepcopy(pb.get("panel_status") or {}),
                        "panel_evidence_summary": copy.deepcopy(pb.get("panel_evidence_summary") or {}),
                        "alert_rule": copy.deepcopy(pb.get("alert_rule") or {}),
                        "actions_taken": copy.deepcopy(pb.get("actions_taken") or []),
                        "organisation_id": pb.get("organisation_id", ""),
                        "organisation_name": pb.get("organisation_name", ""),
                    }
                )
            total = len(rows)
            sliced = rows[:limit]
            return (
                200,
                {
                    "data": sliced,
                    "counts": {"returned": len(sliced), "total": total},
                    "status": {"status_code": "Ok", "status_message": "Success"},
                },
                {},
            )

        if path.startswith("/playbook-alert/common/"):
            aid = urllib.parse.unquote(path[len("/playbook-alert/common/") :].rstrip("/"))
            pb = (self.state.get("playbook_alerts") or {}).get(aid)
            if pb is None:
                return 404, _rf_error(404, f"Playbook alert {aid} not found", "Not Found"), {}
            if method == "GET":
                det = {k: v for k, v in pb.items() if k != "images_b64"}
                return 200, {"data": copy.deepcopy(det), "status": {"status_code": "Ok", "status_message": "Success"}}, {}
            if method == "PUT":
                body = json_body if isinstance(json_body, dict) else {}
                if "category" in body:
                    return 400, _rf_error(400, "Unknown field 'category' on common update", "Bad Request"), {}
                for k in ("status", "priority", "assignee", "log_entry", "reopen"):
                    if k in body:
                        pb[k] = body[k]
                if "status" in body:
                    pb.setdefault("panel_status", {})["status"] = body["status"]
                if "priority" in body:
                    pb.setdefault("panel_status", {})["priority"] = body["priority"]
                pb["updated"] = _now_iso()
                pb.setdefault("panel_status", {})["updated"] = pb["updated"]
                if body.get("log_entry"):
                    pb.setdefault("panel_log_v2", []).insert(
                        0,
                        {
                            "id": f"sim-pb-log-{len(pb.get('panel_log_v2') or []) + 1}",
                            "author_name": str(body.get("assignee") or pb.get("assignee") or "Analyst"),
                            "created": pb["updated"],
                            "log_entry": str(body["log_entry"]),
                        },
                    )
                det = {k: v for k, v in pb.items() if k != "images_b64"}
                return 200, {"data": copy.deepcopy(det), "status": {"status_code": "Ok", "status_message": "Success"}}, {}

        if path.startswith("/playbook-alert/"):
            parts = [urllib.parse.unquote(p) for p in path[len("/playbook-alert/") :].strip("/").split("/")]
            if len(parts) == 4 and parts[2] == "image" and method == "GET":
                cat_path, aid, _, img_id = parts
                pb = self._resolve_playbook_alert(cat_path, aid)
                if pb is None:
                    return 404, _rf_error(404, "Playbook alert image not found", "Not Found"), {}
                b64 = _safe_dict(pb.get("images_b64")).get(img_id)
                if b64:
                    return 200, base64.b64decode(b64), {"Content-Type": "image/png"}
                return 200, _make_synthetic_card_png(seed_hex=hashlib.sha256(img_id.encode()).hexdigest()[:8]), {"Content-Type": "image/png"}
            if len(parts) == 2 and method in ("GET", "POST"):
                cat_path, aid = parts
                pb = self._resolve_playbook_alert(cat_path, aid)
                if pb is None:
                    return 404, _rf_error(404, f"Playbook alert {aid} not found", "Not Found"), {}
                det = {k: v for k, v in pb.items() if k != "images_b64"}
                return 200, {"data": copy.deepcopy(det), "status": {"status_code": "Ok", "status_message": "Success"}}, {}

        # --- Connect v2 ---
        if path.startswith("/v2/") and method in ("GET", "HEAD"):
            parts = [urllib.parse.unquote(p) for p in path[len("/v2/") :].rstrip("/").split("/") if p]
            if len(parts) == 2:
                etype, action_or_id = parts
                norm_t = etype.lower()
                if action_or_id == "fields":
                    return 200, {"data": {"fields": ["entity", "risk", "timestamps"]}}, {}
                if action_or_id == "riskrules":
                    return 200, {"data": {"results": [{"name": "simulatedThreatRule", "criticality": 3}]}}, {}
                if action_or_id == "risklist":
                    csv_rows: list[str] = ["Name,Risk,RiskString,EvidenceDetails"]
                    for ent in (self.state.get("v2_entities") or {}).values():
                        if ent.get("entity_type") == norm_t:
                            r = ent["record"]
                            csv_rows.append(f"{ent['value']},{r['risk']['score']},{r['risk']['riskString']},Simulated")
                    return 200, "\n".join(csv_rows).encode("utf-8"), {"Content-Type": "text/csv; charset=utf-8"}
                if action_or_id == "search":
                    q_text = ((query.get("freetext") or [""])[0] or (query.get("name") or [""])[0]).strip().lower()
                    limit = max(1, min(int((query.get("limit") or ["25"])[0] or 25), 100))
                    matches: list[dict[str, Any]] = []
                    for ent in (self.state.get("v2_entities") or {}).values():
                        if ent.get("entity_type") != norm_t:
                            continue
                        if q_text and q_text not in str(ent.get("value") or "").lower() and q_text not in json.dumps(ent.get("record") or {}).lower():
                            continue
                        matches.append(copy.deepcopy(ent["record"]))
                    return 200, {"data": {"results": matches[:limit]}}, {}
                clean_val = action_or_id.split(":", 1)[1] if ":" in action_or_id else action_or_id
                ent_obj = (self.state.get("v2_entities") or {}).get(f"{norm_t}::{clean_val.lower()}")
                if ent_obj is not None:
                    return 200, {"data": copy.deepcopy(ent_obj["record"])}, {}
                return (
                    200,
                    {
                        "data": {
                            "entity": {"id": f"{norm_t}:{clean_val}", "name": clean_val, "type": etype},
                            "risk": {
                                "score": 15,
                                "level": 1,
                                "riskString": "1/5",
                                "criticalityLabel": "Unusual",
                                "evidenceDetails": [],
                            },
                        }
                    },
                    {},
                )
            if len(parts) == 3 and parts[0] == "company" and parts[1] == "by_domain":
                dom = parts[2].lower()
                ent_obj = (self.state.get("v2_entities") or {}).get(f"company::{dom}")
                if ent_obj is not None:
                    return 200, {"data": copy.deepcopy(ent_obj["record"])}, {}
                return 200, {"data": {"entity": {"id": f"sim-comp:{dom}", "name": dom, "type": "Company"}}}, {}

        # --- SOAR v3 ---
        if path == "/soar/v3/enrichment" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            enrichment_results: list[dict[str, Any]] = []
            for ioc_type, values in body.items():
                if not isinstance(values, list):
                    continue
                for val in values:
                    s_val = str(val or "").strip()
                    ent_obj = (self.state.get("v2_entities") or {}).get(f"{ioc_type.lower()}::{s_val.lower()}")
                    if ent_obj:
                        rec_risk = _safe_dict(_safe_dict(ent_obj.get("record")).get("risk"))
                        score = int(rec_risk.get("score") or 65)
                        level = int(rec_risk.get("level") or 3)
                        crit = str(rec_risk.get("criticalityLabel") or "Suspicious")
                        evidence = [e.get("rule", "Simulated Sighting") for e in _safe_list(rec_risk.get("evidenceDetails"))]
                    else:
                        score, level, crit, evidence = 10, 1, "Benign / Unobserved in Mock", []
                    enrichment_results.append(
                        {
                            "entity": {"id": f"{ioc_type}:{s_val}", "name": s_val, "type": ioc_type},
                            "risk": {
                                "score": score,
                                "level": level,
                                "criticalityLabel": crit,
                                "rule": {"evidence": evidence},
                            },
                        }
                    )
            return 200, {"data": {"results": enrichment_results}}, {}

        if path == "/soar/v3/triage/contexts" and method == "GET":
            return 200, {"contexts": copy.deepcopy(list((self.state.get("soar_triage_contexts") or {}).values()))}, {}

        if path.startswith("/soar/v3/triage/contexts/") and method == "POST":
            ctx = urllib.parse.unquote(path[len("/soar/v3/triage/contexts/") :].rstrip("/"))
            ctx_cfg = (self.state.get("soar_triage_contexts") or {}).get(ctx)
            if ctx_cfg is None:
                return 404, _rf_error(404, f"Unknown SOAR triage context: {ctx}", "Not Found"), {}
            body = json_body if isinstance(json_body, dict) else {}
            thresh = int((query.get("threshold") or [str(ctx_cfg.get("threshold", 60))])[0] or 60)
            triage_rows: list[dict[str, Any]] = []
            for ioc_type, values in body.items():
                if not isinstance(values, list):
                    continue
                for val in values:
                    s_val = str(val or "").strip()
                    ent_obj = (self.state.get("v2_entities") or {}).get(f"{ioc_type.lower()}::{s_val.lower()}")
                    score = int(_safe_dict(_safe_dict(_safe_dict(ent_obj).get("record")).get("risk")).get("score") or 10)
                    level = 4 if score >= 80 else 3 if score >= 60 else 1
                    triage_rows.append(
                        {
                            "entity": {"id": f"{ioc_type}:{s_val}", "name": s_val, "type": ioc_type},
                            "verdict": score >= thresh,
                            "score": score,
                            "level": level,
                            "context": ctx,
                        }
                    )
            return 200, {"data": {"context": ctx, "threshold": thresh, "results": triage_rows}}, {}

        # --- Links Graph ---
        if path == "/links/search" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            q_ents = {str(e).strip().lower() for e in (body.get("entities") or []) if str(e).strip()}
            matched_links: list[dict[str, Any]] = []
            for edge in self.state.get("links") or []:
                src = str(edge.get("source") or "").lower()
                tgt = str(edge.get("target") or "").lower()
                if not q_ents or any(q in src or q in tgt for q in q_ents):
                    matched_links.append(copy.deepcopy(edge))
            return 200, {"data": matched_links[:50]}, {}

        if path.startswith("/links/metadata/") and method == "GET":
            return 200, {"data": ["Technical", "Insikt"]}, {}

        # --- Analyst Notes ---
        if path == "/analyst-note/search" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            ent_q = str(body.get("entity") or "").strip().lower()
            title_q = str(body.get("title") or "").strip().lower()
            topic_q = str(body.get("topic") or "").strip().lower()
            limit = max(1, min(int(body.get("limit") or 20), 200))
            matched_notes: list[dict[str, Any]] = []
            for note in self.state.get("analyst_notes") or []:
                attrs = _safe_dict(note.get("attributes"))
                blob = json.dumps(note, ensure_ascii=False).lower()
                if ent_q and ent_q not in blob:
                    continue
                if title_q and title_q not in str(attrs.get("title") or "").lower():
                    continue
                if topic_q and topic_q not in str(_safe_dict(attrs.get("topic")).get("name") or "").lower():
                    continue
                matched_notes.append(copy.deepcopy(note))
            return 200, {"data": matched_notes[:limit]}, {}

        if path.startswith("/analyst-note/") and method == "GET":
            nid = urllib.parse.unquote(path[len("/analyst-note/") :].rstrip("/"))
            for note in self.state.get("analyst_notes") or []:
                if note.get("id") == nid:
                    return 200, {"data": copy.deepcopy(note)}, {}
            return 404, _rf_error(404, f"Analyst note {nid} not found", "Not Found"), {}

        # --- Cases ---
        if path == "/case/search" and method == "POST":
            cases_list = copy.deepcopy(list((self.state.get("cases") or {}).values()))
            return 200, {"data": cases_list, "total_count": len(cases_list), "status": {"status_code": "Ok"}}, {}

        if path == "/case/lookup" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            ids = [str(x) for x in (body.get("ids") or [])]
            found = [copy.deepcopy(self.state["cases"][cid]) for cid in ids if cid in (self.state.get("cases") or {})]
            return 200, {"data": found, "status": {"status_code": "Ok"}}, {}

        if path == "/case/create" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            title = str(body.get("title") or body.get("name") or "").strip() or "Mock Investigation Case"
            self.state["id_counter"] = int(self.state.get("id_counter") or 0) + 1
            cid = f"sim-case-{self.state['id_counter']}"
            cobj = {
                "id": cid,
                "title": title,
                "name": title,
                "status": body.get("status", "Open"),
                "priority": body.get("priority", "Medium"),
                "description": body.get("description", ""),
                "assignee": body.get("assignee", ""),
                "created": _now_iso(),
                "updated": _now_iso(),
            }
            self.state.setdefault("cases", {})[cid] = cobj
            return 200, {"data": copy.deepcopy(cobj), "status": {"status_code": "Ok"}, **copy.deepcopy(cobj)}, {}

        if path == "/case/update" and method in ("PUT", "POST"):
            body = json_body if isinstance(json_body, dict) else {}
            cid = str(body.get("id") or "").strip()
            existing_case = (self.state.get("cases") or {}).get(cid)
            if existing_case is None:
                return 404, _rf_error(404, f"Case {cid} not found", "Not Found"), {}
            for k in ("status", "priority", "title", "name", "description", "assignee"):
                if k in body:
                    existing_case[k] = body[k]
            existing_case["updated"] = _now_iso()
            return 200, {"data": copy.deepcopy(existing_case), "status": {"status_code": "Ok"}, **copy.deepcopy(existing_case)}, {}

        if path == "/detection-rule/search" and method in ("GET", "POST"):
            rules = copy.deepcopy(self.state.get("detection_rules") or [])
            return 200, {"count": len(rules), "total_count": len(rules), "result": rules}, {}

        return 404, _rf_error(404, f"Unknown mock RF endpoint: {method} {path}", "Not Found"), {}

    @staticmethod
    def _matches_triggered_range(ts_val: Any, spec: str) -> bool:
        dt = _parse_iso_datetime(ts_val)
        if dt is None:
            return True
        now = _utc_now()
        clean = spec.strip()
        if clean.startswith("[") and "TO" in clean:
            inner = clean.strip("[]() ")
            lo_s, hi_s = [p.strip() for p in inner.split("TO", 1)]
            lo = _parse_iso_datetime(lo_s) if lo_s not in ("", "*") else None
            hi = _parse_iso_datetime(hi_s) if hi_s not in ("", "*") else None
            if lo and dt < lo:
                return False
            if hi and dt > hi:
                return False
            return True
        m_rel = re.fullmatch(r"-(\d+)([mhd])", clean.lower())
        if m_rel:
            qty = int(m_rel.group(1))
            unit = m_rel.group(2)
            delta = timedelta(minutes=qty) if unit == "m" else timedelta(hours=qty) if unit == "h" else timedelta(days=qty)
            return dt >= (now - delta)
        return True

    @staticmethod
    def _matches_pb_range(ts_val: Any, rng: Mapping[str, Any]) -> bool:
        dt = _parse_iso_datetime(ts_val)
        if dt is None:
            return True
        lo = _parse_iso_datetime(rng.get("from"))
        hi = _parse_iso_datetime(rng.get("until") or rng.get("to"))
        if lo and dt < lo:
            return False
        if hi and dt > hi:
            return False
        return True
