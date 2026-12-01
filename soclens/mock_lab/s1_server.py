"""Mock SentinelOne Singularity HTTP server (Threats, Alerts, Sites, Notes, Deep Visibility)."""

from __future__ import annotations

import base64
import copy
import json
import re
import urllib.parse
from collections.abc import (
    Mapping,
    Sequence,
)
from typing import Any

from .pseudonymizer import (
    _now_iso,
    _parse_iso_datetime,
)
from .servers_base import (
    _ConfigurableMockHTTPServer,
    _header_ci,
)
from .synthesizer import _safe_dict


class MockS1HTTPServer(_ConfigurableMockHTTPServer):
    """Configurable local SentinelOne Management API v2.1 mock server."""

    service_name = "s1"

    def _check_auth_locked(self, headers: Mapping[str, str]) -> bool:
        if not self.config.require_auth:
            return True
        expected = self.config.api_token
        auth = _header_ci(headers, "Authorization").strip()
        tok = ""
        if auth.lower().startswith("apitoken "):
            tok = auth[9:].strip()
        elif auth.lower().startswith("bearer "):
            tok = auth[7:].strip()
        return bool(expected) and tok == expected

    def _paginate_s1_locked(
        self,
        items: Sequence[dict[str, Any]],
        query: Mapping[str, list[str]],
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        raw_cursor = (query.get("cursor") or [""])[0].strip()
        offset = 0
        if raw_cursor:
            decoded = raw_cursor
            if not raw_cursor.isdigit() and not raw_cursor.startswith("offset:"):
                try:
                    decoded = base64.b64decode(raw_cursor, validate=True).decode("utf-8")
                except Exception:
                    decoded = raw_cursor
            if decoded.startswith("offset:"):
                try:
                    offset = max(0, int(decoded.split(":", 1)[1]))
                except ValueError:
                    offset = 0
            elif decoded.isdigit():
                offset = max(0, int(decoded))

        raw_limit = (query.get("limit") or ["1000"])[0].strip()
        try:
            limit = max(1, min(int(raw_limit), 1000))
        except ValueError:
            limit = 1000
        if self.config.page_size_cap:
            limit = min(limit, self.config.page_size_cap)

        total = len(items)
        sliced = copy.deepcopy(list(items[offset : offset + limit]))
        next_offset = offset + len(sliced)
        next_cursor = None
        if sliced and next_offset < total:
            next_cursor = base64.b64encode(f"offset:{next_offset}".encode("ascii")).decode("ascii")
        return sliced, {"nextCursor": next_cursor, "totalItems": total}

    def _filter_scoped_items(
        self,
        items: Sequence[dict[str, Any]],
        query: Mapping[str, list[str]],
        *,
        is_threat: bool = False,
        is_agent: bool = False,
        is_activity: bool = False,
    ) -> list[dict[str, Any]]:
        ids_q = {x.strip() for raw in query.get("ids", []) for x in raw.split(",") if x.strip()}
        acc_q = {x.strip() for raw in query.get("accountIds", []) for x in raw.split(",") if x.strip()}
        site_q = {x.strip() for raw in query.get("siteIds", []) for x in raw.split(",") if x.strip()}
        q_text = (query.get("query") or [""])[0].strip().lower()
        comp_q = ((query.get("computerNameContains") or [""])[0] or (query.get("computerName__contains") or [""])[0]).strip().lower()
        inc_q = {x.strip().lower() for raw in query.get("incidentStatuses", []) for x in raw.split(",") if x.strip()}
        verd_q = {x.strip().lower() for raw in query.get("analystVerdicts", []) for x in raw.split(",") if x.strip()}
        resolved_q = (query.get("resolved") or [""])[0].strip().lower()
        created_gte = _parse_iso_datetime((query.get("createdAt__gte") or [""])[0])
        created_lte = _parse_iso_datetime((query.get("createdAt__lte") or [""])[0])
        desc_q = (query.get("primaryDescription__contains") or [""])[0].strip().lower()
        threat_ids_q = {x.strip() for raw in query.get("threatIds", []) for x in raw.split(",") if x.strip()}
        agent_ids_q = {x.strip() for raw in query.get("agentIds", []) for x in raw.split(",") if x.strip()}
        is_active_q = (query.get("isActive") or [""])[0].strip().lower()
        infected_q = (query.get("infected") or [""])[0].strip().lower()

        out: list[dict[str, Any]] = []
        for it in items:
            if ids_q and str(it.get("id") or "") not in ids_q:
                continue
            ari = _safe_dict(it.get("agentRealtimeInfo"))
            adi = _safe_dict(it.get("agentDetectionInfo"))
            ti = _safe_dict(it.get("threatInfo") or it.get("alertInfo"))

            item_acc = str(it.get("accountId") or ari.get("accountId") or adi.get("accountId") or "")
            item_site = str(it.get("siteId") or ari.get("siteId") or adi.get("siteId") or "")
            if acc_q and item_acc not in acc_q:
                continue
            if site_q and item_site not in site_q:
                continue
            if comp_q:
                comp_name = str(it.get("computerName") or ari.get("agentComputerName") or adi.get("agentComputerName") or "").lower()
                if comp_q not in comp_name:
                    continue
            if is_threat and inc_q and str(ti.get("incidentStatus") or "").lower() not in inc_q:
                continue
            if is_threat and verd_q and str(ti.get("analystVerdict") or "").lower() not in verd_q:
                continue
            if is_threat and resolved_q in ("true", "false"):
                is_res = str(ti.get("incidentStatus") or "").lower() == "resolved"
                if (resolved_q == "true") != is_res:
                    continue
            if is_agent:
                if is_active_q in ("true", "false") and str(bool(it.get("isActive"))).lower() != is_active_q:
                    continue
                if infected_q in ("true", "false") and str(bool(it.get("infected"))).lower() != infected_q:
                    continue
            if is_activity:
                if desc_q and desc_q not in str(it.get("primaryDescription") or "").lower():
                    continue
                if threat_ids_q and str(it.get("threatId") or "") not in threat_ids_q:
                    continue
                if agent_ids_q and str(it.get("agentId") or "") not in agent_ids_q:
                    continue
            item_created = _parse_iso_datetime(ti.get("createdAt") or it.get("createdAt"))
            if created_gte and item_created and item_created < created_gte:
                continue
            if created_lte and item_created and item_created > created_lte:
                continue
            if q_text and q_text not in json.dumps(it, ensure_ascii=False).lower():
                continue
            out.append(it)
        return out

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
                    "service": "sentinelone",
                    "threats_count": len(self.state.get("threats") or []),
                    "cloud_alerts_count": len(self.state.get("cloud_alerts") or []),
                    "sites_count": len(self.state.get("sites") or []),
                    "agents_count": len(self.state.get("agents") or []),
                    "dv_events_count": len(self.state.get("dv_events") or []),
                    "requests_logged": len(self.requests_log),
                },
                {},
            )

        if not self._check_auth_locked(headers):
            return 401, {"errors": [{"code": 401001, "title": "Unauthorized mock S1 token"}]}, {}

        prefix = "/web/api/v2.1/"
        if not path.startswith(prefix):
            return 404, {"errors": [{"code": 404001, "title": f"Unknown path {path}"}]}, {}
        sub = path[len(prefix) :].strip("/")
        body = json_body if isinstance(json_body, dict) else {}

        if sub == "system/info" and method == "GET":
            return 200, {"data": {"release": "24.2-mock", "version": "24.2.1-sim"}, "errors": []}, {}

        if sub == "accounts" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("accounts") or [], query)
            items, pag = self._paginate_s1_locked(filtered, query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        if sub == "sites" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("sites") or [], query)
            items, pag = self._paginate_s1_locked(filtered, query)
            return 200, {"data": {"sites": items}, "pagination": pag, "errors": []}, {}

        m_site = re.fullmatch(r"sites/([^/]+)", sub)
        if m_site and method == "GET":
            sid = urllib.parse.unquote(m_site.group(1))
            for s in self.state.get("sites") or []:
                if s.get("id") == sid:
                    return 200, {"data": copy.deepcopy(s), "errors": []}, {}
            return 404, {"errors": [{"code": 404001, "title": f"Site {sid} not found"}]}, {}

        if sub == "groups" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("groups") or [], query)
            items, pag = self._paginate_s1_locked(filtered, query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        if sub == "threats" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("threats") or [], query, is_threat=True)
            items, pag = self._paginate_s1_locked(filtered, query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        m_tl = re.fullmatch(r"threats/([^/]+)/timeline", sub)
        if m_tl and method == "GET":
            tid = urllib.parse.unquote(m_tl.group(1))
            items, pag = self._paginate_s1_locked(self.state.get("timelines", {}).get(tid, []), query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        m_notes = re.fullmatch(r"threats/([^/]+)/notes", sub)
        if m_notes and method == "GET":
            tid = urllib.parse.unquote(m_notes.group(1))
            raw_list = list(self.state.get("notes", {}).get(tid, []) or [])
            structured_notes: list[dict[str, Any]] = []
            for idx_n, entry_n in enumerate(raw_list, start=1):
                if isinstance(entry_n, Mapping):
                    structured_notes.append(dict(entry_n))
                elif str(entry_n or "").strip():
                    structured_notes.append(
                        {
                            "id": f"sim-s1-note-{idx_n}",
                            "text": str(entry_n).strip(),
                            "creator": "Simulated Analyst",
                            "creatorId": "sim-s1-analyst",
                            "createdAt": _now_iso(),
                        }
                    )
            items, pag = self._paginate_s1_locked(structured_notes, query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        if sub == "threats/notes" and method == "POST":
            flt = _safe_dict(body.get("filter"))
            ids = {str(x) for x in (flt.get("ids") or flt.get("threatIds") or []) if str(x).strip()}
            text = str(_safe_dict(body.get("data")).get("text") or "").strip()
            affected = 0
            now_s1 = _now_iso()
            for t in self.state.get("threats") or []:
                if t["id"] in ids:
                    affected += 1
                    t.setdefault("threatInfo", {})["noteExists"] = True
                    note_bucket = self.state.setdefault("notes", {}).setdefault(t["id"], [])
                    note_bucket.append(
                        {
                            "id": f"sim-s1-note-{len(note_bucket) + 1}",
                            "text": text,
                            "creator": "Simulated Analyst",
                            "creatorId": "sim-s1-analyst",
                            "createdAt": now_s1,
                        }
                    )
                    self.state.setdefault("timelines", {}).setdefault(t["id"], []).append(
                        {
                            "id": f"sim-tl-note-{len(self.state['timelines'][t['id']]) + 1}",
                            "activityType": 4099,
                            "primaryDescription": text,
                            "createdAt": now_s1,
                        }
                    )
            return 200, {"data": {"affected": affected}, "errors": []}, {}

        if sub == "threats/analyst-verdict" and method == "POST":
            ids = {str(x) for x in (_safe_dict(body.get("filter")).get("ids") or []) if str(x).strip()}
            verdict = str(_safe_dict(body.get("data")).get("analystVerdict") or "").strip()
            affected = 0
            for t in self.state.get("threats") or []:
                if t["id"] in ids:
                    t.setdefault("threatInfo", {})["analystVerdict"] = verdict
                    t["threatInfo"]["updatedAt"] = _now_iso()
                    affected += 1
            return 200, {"data": {"affected": affected}, "errors": []}, {}

        if sub == "threats/incident" and method == "POST":
            ids = {str(x) for x in (_safe_dict(body.get("filter")).get("ids") or []) if str(x).strip()}
            status = str(_safe_dict(body.get("data")).get("incidentStatus") or "").strip()
            affected = 0
            for t in self.state.get("threats") or []:
                if t["id"] in ids:
                    t.setdefault("threatInfo", {})["incidentStatus"] = status
                    t["threatInfo"]["updatedAt"] = _now_iso()
                    t.setdefault("agentRealtimeInfo", {})["agentInfected"] = status != "resolved"
                    affected += 1
            return 200, {"data": {"affected": affected}, "errors": []}, {}

        if sub == "cloud-detection/alerts" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("cloud_alerts") or [], query, is_threat=True)
            items, pag = self._paginate_s1_locked(filtered, query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        if sub in ("cloud-detection/alerts/analyst-verdict", "cloud-detection/alerts/incident") and method == "POST":
            ids = {str(x) for x in (_safe_dict(body.get("filter")).get("ids") or []) if str(x).strip()}
            d = _safe_dict(body.get("data"))
            affected = 0
            for a in self.state.get("cloud_alerts") or []:
                if a["id"] in ids:
                    ai = a.setdefault("alertInfo", {})
                    if "analystVerdict" in d:
                        ai["analystVerdict"] = d["analystVerdict"]
                    if "incidentStatus" in d:
                        ai["incidentStatus"] = d["incidentStatus"]
                    ai["updatedAt"] = _now_iso()
                    affected += 1
            return 200, {"data": {"affected": affected}, "errors": []}, {}

        if sub == "agents" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("agents") or [], query, is_agent=True)
            items, pag = self._paginate_s1_locked(filtered, query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        if sub == "agents/count" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("agents") or [], query, is_agent=True)
            return 200, {"data": {"total": len(filtered)}, "errors": []}, {}

        if sub == "activities" and method == "GET":
            filtered = self._filter_scoped_items(self.state.get("activities") or [], query, is_activity=True)
            items, pag = self._paginate_s1_locked(filtered, query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        if sub == "dv/init-query" and method == "POST":
            qtext = str(body.get("query") or "").strip()
            if not qtext:
                return 400, {"errors": [{"code": 400010, "title": "query is required"}]}, {}
            self.state["id_counter"] = int(self.state.get("id_counter") or 0) + 1
            qid = f"sim-dv-{self.state['id_counter']}"
            matched = self._match_dv_events(qtext)
            self.state.setdefault("dv_queries", {})[qid] = {
                "queryId": qid,
                "query": qtext,
                "responseState": "FINISHED",
                "progressStatus": 100,
                "events": matched,
            }
            return 200, {"data": {"queryId": qid}, "errors": []}, {}

        if sub == "dv/query-status" and method == "GET":
            qid = (query.get("queryId") or [""])[0].strip()
            qobj = (self.state.get("dv_queries") or {}).get(qid)
            if qobj is None:
                return 404, {"errors": [{"code": 404001, "title": f"Unknown DV queryId: {qid}"}]}, {}
            return (
                200,
                {"data": {"queryId": qid, "responseState": qobj["responseState"], "progressStatus": qobj["progressStatus"]}, "errors": []},
                {},
            )

        if sub == "dv/events" and method == "GET":
            qid = (query.get("queryId") or [""])[0].strip()
            qobj = (self.state.get("dv_queries") or {}).get(qid)
            if qobj is None:
                return 404, {"errors": [{"code": 404001, "title": f"Unknown DV queryId: {qid}"}]}, {}
            items, pag = self._paginate_s1_locked(qobj["events"], query)
            return 200, {"data": items, "pagination": pag, "errors": []}, {}

        return 404, {"errors": [{"code": 404001, "title": f"Unknown mock S1 endpoint: {method} {path}"}]}, {}

    def _match_dv_events(self, dv_query: str) -> list[dict[str, Any]]:
        events = self.state.get("dv_events") or []
        tokens = [
            t.strip(" \"'()=").lower()
            for t in re.split(r"[\s|]+|(?:contains|in|=|AND|OR)", dv_query, flags=re.IGNORECASE)
            if len(t.strip(" \"'()=")) >= 3
        ]
        # Remove S1 field identifier prefixes so searches like SrcProcName contains "powershell" match cleanly
        noise = {"srcprocname", "tgtprocname", "eventtype", "agentname", "dstip", "srcproccmdline", "endpointname", "sha256", "dnsrequest"}
        terms = [t for t in tokens if t not in noise]
        if not terms:
            return copy.deepcopy(events[:50])
        matched = [
            copy.deepcopy(ev)
            for ev in events
            if any(term in json.dumps(ev, ensure_ascii=False).lower() for term in terms)
        ]
        return matched[:50]
