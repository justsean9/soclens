"""Recorded Future Playbook Alerts, Classic Alerts v3/v2, Cases, and Sandbox lookup mixin."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import quote

from soclens.connectors.recorded_future.constants_errors import (
    PLAYBOOK_CATEGORY_PATH_MAP,
    RecordedFutureAPIError,
    _require_non_empty,
)
from soclens.connectors.recorded_future.watchlists_rules_mixin import (
    RecordedFutureWatchlistsRulesMixin,
)


class RecordedFutureAlertsCasesMixin(RecordedFutureWatchlistsRulesMixin):
    """Mixin for Playbook Alerts, Alerts v3/v2, Cases, Users, and Sandbox."""

    _RF_PLAYBOOK_CLOSED_STATUSES = frozenset({"resolved", "dismissed", "closed"})
    _RF_CLASSIC_CLOSED_STATUSES = frozenset(
        {"resolved", "dismissed", "flag for tuning", "dismiss", "no-action", "tuning"}
    )

    def _check_playbook_status(self, data: Any, endpoint: str) -> None:
        """Raise RecordedFutureAPIError if a Playbook Alert / Case status object signals Error."""
        if not isinstance(data, dict):
            return
        status_obj = data.get("status")
        if isinstance(status_obj, dict) and status_obj.get("status_code") == "Error":
            raise RecordedFutureAPIError(
                status_code=200,
                message=str(status_obj.get("status_message") or "Playbook Alert error"),
                reason="Error",
                payload=data,
                endpoint=endpoint,
            )
        if data.get("status_code") == "Error":
            raise RecordedFutureAPIError(
                status_code=200,
                message=str(data.get("status_message") or "Playbook Alert error"),
                reason="Error",
                payload=data,
                endpoint=endpoint,
            )


    def search_playbook_alerts(
        self,
        categories: list[str] | None = None,
        statuses: list[str] | None = None,
        priorities: list[str] | None = None,
        entities: list[str] | None = None,
        assignees: list[str] | None = None,
        created_range: dict[str, str] | None = None,
        updated_range: dict[str, str] | None = None,
        order_by: str | None = None,
        direction: str | None = None,
        limit: int = 100,
        offset: str | None = None,
        *,
        paginate: bool = False,
    ) -> dict[str, Any]:
        """Search Playbook Alerts (domain_abuse, malicious_sites, dark_web, etc.)."""
        body: dict[str, Any] = {"limit": max(1, limit)}
        if categories is not None:
            body["category"] = list(categories)
        if statuses is not None:
            body["statuses"] = list(statuses)
        if priorities is not None:
            body["priority"] = list(priorities)
        if entities is not None:
            body["entity"] = list(entities)
        if assignees is not None:
            body["assignee"] = list(assignees)
        if created_range is not None:
            body["created_range"] = dict(created_range)
        if updated_range is not None:
            body["updated_range"] = dict(updated_range)
        if order_by is not None:
            body["order_by"] = order_by
        if direction is not None:
            body["direction"] = direction
        if offset is not None:
            body["offset"] = offset

        endpoint = "/playbook-alert/search"
        all_data: list[Any] = []
        seen_offsets: set[str] = set()
        last_payload: dict[str, Any] = {}

        while True:
            response = self._request("POST", endpoint, json_data=body)
            data = self._json_or_raise(response, endpoint)
            self._check_playbook_status(data, endpoint)
            if not isinstance(data, dict):
                return {"data": []}
            last_payload = data
            batch = data.get("data", [])
            if isinstance(batch, list):
                all_data.extend(batch)

            next_offset = data.get("next_offset")
            if (
                not paginate
                or not isinstance(next_offset, str)
                or not next_offset
                or next_offset in seen_offsets
            ):
                break
            seen_offsets.add(next_offset)
            body["offset"] = next_offset

        if paginate:
            result = dict(last_payload)
            result["data"] = all_data
            return result
        return last_payload


    def get_playbook_alert_preview(self, alert_id: str) -> dict[str, Any]:
        """Fetch common preview properties for a Playbook Alert."""
        clean_id = _require_non_empty(alert_id, "alert_id")
        endpoint = f"/playbook-alert/common/{quote(clean_id, safe='')}"
        response = self._request("GET", endpoint)
        data = self._json_or_raise(response, endpoint)
        self._check_playbook_status(data, endpoint)
        return data if isinstance(data, dict) else {}


    def get_playbook_alert(
        self,
        category: str,
        alert_id: str,
        panels: list[str] | None = None,
    ) -> dict[str, Any]:
        """Fetch category-specific Playbook Alert panels (e.g. domain_abuse, malicious_sites)."""
        mapped_cat = PLAYBOOK_CATEGORY_PATH_MAP.get(category.strip().lower())
        if not mapped_cat:
            raise ValueError(f"Unsupported Playbook Alert category: {category!r}")
        clean_id = _require_non_empty(alert_id, "alert_id")

        endpoint = f"/playbook-alert/{mapped_cat}/{quote(clean_id, safe='')}"
        body: dict[str, Any] = {"panels": list(panels)} if panels is not None else {}
        response = self._request("POST", endpoint, json_data=body)
        data = self._json_or_raise(response, endpoint)
        self._check_playbook_status(data, endpoint)
        return data if isinstance(data, dict) else {}


    @classmethod
    def is_rf_closed_status(cls, kind: str, status: str | None) -> bool:
        """Return True if ``status`` targets a closed/terminal Recorded Future state."""
        clean = str(status or "").strip().lower()
        if not clean:
            return False
        k = str(kind or "").strip().lower()
        if k == "classic":
            return clean in cls._RF_CLASSIC_CLOSED_STATUSES
        return clean in cls._RF_PLAYBOOK_CLOSED_STATUSES


    @staticmethod
    def rf_in_progress_status(kind: str) -> str:
        """Return the platform-native Recorded Future intermediate 'in progress' status."""
        return "Pending" if str(kind or "").strip().lower() == "classic" else "InProgress"


    def update_playbook_alert(
        self,
        alert_id: str,
        *,
        priority: str | None = None,
        status: str | None = None,
        assignee: str | None = None,
        log_entry: str | None = None,
        reopen: str | None = None,
        added_actions_taken: list[str] | None = None,
        removed_actions_taken: list[str] | None = None,
        step_through_in_progress: bool = True,
    ) -> dict[str, Any]:
        """Update status, priority, assignee, or audit log on a Playbook Alert."""
        clean_id = _require_non_empty(alert_id, "alert_id")
        if step_through_in_progress and self.is_rf_closed_status("playbook", status):
            self.update_playbook_alert(
                clean_id,
                status=self.rf_in_progress_status("playbook"),
                assignee=assignee,
                step_through_in_progress=False,
            )
        body: dict[str, Any] = {}
        if priority is not None:
            body["priority"] = priority
        if status is not None:
            body["status"] = status
        if assignee is not None:
            body["assignee"] = assignee
        if log_entry is not None:
            body["log_entry"] = log_entry
        if reopen is not None:
            body["reopen"] = reopen
        if added_actions_taken is not None:
            body["added_actions_taken"] = list(added_actions_taken)
        if removed_actions_taken is not None:
            body["removed_actions_taken"] = list(removed_actions_taken)

        endpoint = f"/playbook-alert/common/{quote(clean_id, safe='')}"
        response = self._request("PUT", endpoint, json_data=body)
        data = self._json_or_raise(response, endpoint)
        self._check_playbook_status(data, endpoint)
        return data if isinstance(data, dict) else {}


    def get_playbook_alert_image(
        self,
        category: str,
        alert_id: str,
        image_id: str,
    ) -> bytes:
        """Download binary PNG screenshot bytes attached to a Playbook Alert."""
        mapped_cat = PLAYBOOK_CATEGORY_PATH_MAP.get(category.strip().lower())
        if not mapped_cat:
            raise ValueError(f"Unsupported Playbook Alert category: {category!r}")
        clean_alert_id = _require_non_empty(alert_id, "alert_id")
        clean_image_id = _require_non_empty(image_id, "image_id")
        if mapped_cat == "dark_web_brand":
            return self.get_alert_v3_image(clean_image_id)

        endpoint = (
            f"/playbook-alert/{mapped_cat}/{quote(clean_alert_id, safe='')}"
            f"/image/{quote(clean_image_id, safe='')}"
        )
        response = self._request(
            "GET",
            endpoint,
            headers_extra={"Accept": "image/png, */*"},
        )
        return response.content


    def search_alerts_v3(
        self,
        triggered: str | None = None,
        assignee: str | None = None,
        status_in_portal: str | None = None,
        alert_rule: str | None = None,
        freetext: str | None = None,
        fields: str | list[str] | None = None,
        limit: int = 100,
        offset: int = 0,
        orderby: str | None = None,
        direction: str | None = None,
        tagged_text: bool = False,
    ) -> dict[str, Any]:
        """Search classic Alerts via ``GET /alert/v3``."""
        if limit < 1 or limit > 1000:
            raise ValueError("limit must be between 1 and 1000.")
        if offset < 0:
            raise ValueError("offset cannot be negative.")
        if limit + offset > 1000:
            raise ValueError("limit + offset cannot exceed 1000 for Alerts v3.")

        params: dict[str, Any] = {"limit": limit}
        if offset > 0:
            params["from"] = offset
        if triggered is not None:
            params["triggered"] = triggered
        if assignee is not None:
            params["assignee"] = assignee
        if status_in_portal is not None:
            params["statusInPortal"] = status_in_portal
        if alert_rule is not None:
            params["alertRule"] = alert_rule
        if freetext is not None:
            params["freetext"] = freetext
        if fields:
            params["fields"] = ",".join(fields) if isinstance(fields, list) else fields
        if orderby is not None:
            params["orderby"] = orderby
        if direction is not None:
            params["direction"] = direction
        if tagged_text:
            params["taggedText"] = "true"

        response = self._request("GET", "/alert/v3", params=params)
        data = self._json_or_raise(response, "/alert/v3")
        return data if isinstance(data, dict) else {}


    def get_alert_v3(
        self,
        alert_id: str,
        fields: str | list[str] | None = None,
        tagged_text: bool = False,
    ) -> dict[str, Any]:
        """Fetch full detail for an Alert v3 by ID."""
        clean_id = _require_non_empty(alert_id, "alert_id")
        params: dict[str, Any] = {}
        if fields:
            params["fields"] = ",".join(fields) if isinstance(fields, list) else fields
        if tagged_text:
            params["taggedText"] = "true"
        endpoint = f"/alert/v3/{quote(clean_id, safe='')}"
        response = self._request("GET", endpoint, params=params or None)
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, dict) else {}


    def get_alert_v3_hits(
        self,
        ids: str | list[str],
        tagged_text: bool = False,
    ) -> dict[str, Any]:
        """Fetch triggering alert hits via ``GET /alert/v3/hits``."""
        params: dict[str, Any] = {
            "ids": ",".join(ids) if isinstance(ids, list) else ids,
        }
        if tagged_text:
            params["taggedText"] = "true"
        response = self._request("GET", "/alert/v3/hits", params=params)
        data = self._json_or_raise(response, "/alert/v3/hits")
        return data if isinstance(data, dict) else {}


    def update_alerts_v2(
        self,
        updates: list[dict[str, Any]],
        *,
        step_through_in_progress: bool = True,
    ) -> dict[str, Any]:
        """Bulk-update alert statuses, assignees, or notes via ``POST /alert/v2/update``."""
        if step_through_in_progress and isinstance(updates, list):
            in_prog_updates: list[dict[str, Any]] = []
            for item in updates:
                if not isinstance(item, Mapping):
                    continue
                target_st = item.get("statusInPortal") or item.get("status")
                aid = str(item.get("id") or "").strip()
                if aid and self.is_rf_closed_status("classic", str(target_st or "")):
                    step_item: dict[str, Any] = {
                        "id": aid,
                        "statusInPortal": self.rf_in_progress_status("classic"),
                    }
                    if item.get("assignee") is not None:
                        step_item["assignee"] = item.get("assignee")
                    in_prog_updates.append(step_item)
            if in_prog_updates:
                self.update_alerts_v2(in_prog_updates, step_through_in_progress=False)
        response = self._request("POST", "/alert/v2/update", json_data=updates)
        data = self._json_or_raise(response, "/alert/v2/update")
        return data if isinstance(data, dict) else {}


    def search_cases(
        self,
        statuses: list[str] | None = None,
        priorities: list[str] | None = None,
        assignees: list[str] | None = None,
        owners: list[str] | None = None,
        creators: list[str] | None = None,
        created: dict[str, str] | None = None,
        modified: dict[str, str] | None = None,
        order_by: str | None = None,
        direction: str | None = None,
        limit: int = 100,
        offset: str | None = None,
        *,
        paginate: bool = False,
    ) -> dict[str, Any]:
        """Search investigation Cases via ``POST /case/search``."""
        body: dict[str, Any] = {"limit": max(1, min(limit, 100))}
        if statuses is not None:
            body["statuses"] = list(statuses)
        if priorities is not None:
            body["priorities"] = list(priorities)
        if assignees is not None:
            body["assignees"] = list(assignees)
        if owners is not None:
            body["owners"] = list(owners)
        if creators is not None:
            body["creators"] = list(creators)
        if created is not None:
            body["created"] = dict(created)
        if modified is not None:
            body["modified"] = dict(modified)
        if order_by is not None:
            body["order_by"] = order_by
        if direction is not None:
            body["direction"] = direction
        if offset is not None:
            body["offset"] = offset

        endpoint = "/case/search"
        all_data: list[Any] = []
        seen_offsets: set[str] = set()
        last_payload: dict[str, Any] = {}

        while True:
            response = self._request("POST", endpoint, json_data=body)
            data = self._json_or_raise(response, endpoint)
            self._check_playbook_status(data, endpoint)
            if not isinstance(data, dict):
                return {"data": []}
            last_payload = data
            batch = data.get("data", [])
            if isinstance(batch, list):
                all_data.extend(batch)

            next_offset = data.get("next_offset")
            if (
                not paginate
                or not isinstance(next_offset, str)
                or not next_offset
                or next_offset in seen_offsets
            ):
                break
            seen_offsets.add(next_offset)
            body["offset"] = next_offset

        if paginate:
            result = dict(last_payload)
            result["data"] = all_data
            return result
        return last_payload


    def lookup_cases(
        self,
        ids: list[str],
        panels: list[str] | None = None,
        log_limit: int | None = None,
    ) -> dict[str, Any]:
        """Bulk-lookup case details via ``POST /case/lookup``."""
        if not ids:
            raise ValueError("Case IDs list cannot be empty.")
        body: dict[str, Any] = {
            "ids": list(ids),
            "panels": list(panels) if panels is not None else ["summary", "details", "log"],
        }
        if log_limit is not None:
            body["logLimit"] = log_limit
        response = self._request("POST", "/case/lookup", json_data=body)
        data = self._json_or_raise(response, "/case/lookup")
        self._check_playbook_status(data, "/case/lookup")
        return data if isinstance(data, dict) else {}


    def create_case(
        self,
        title: str | None = None,
        description: str | None = None,
        *,
        status: str | None = None,
        priority: str | None = None,
        assignee: str | None = None,
        organization: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create a new investigation Case via ``POST /case/create``."""
        body: dict[str, Any] = {}
        if title is not None:
            body["title"] = title
        if description is not None:
            body["description"] = description
        if status is not None:
            body["status"] = status
        if priority is not None:
            body["priority"] = priority
        if assignee is not None:
            body["assignee"] = assignee
        if organization is not None:
            body["organization"] = organization
        if context is not None:
            body["context"] = dict(context)
        response = self._request("POST", "/case/create", json_data=body)
        data = self._json_or_raise(response, "/case/create")
        self._check_playbook_status(data, "/case/create")
        return data if isinstance(data, dict) else {}


    def update_case(
        self,
        case_id: str,
        *,
        status: str | None = None,
        priority: str | None = None,
        title: str | None = None,
        description: str | None = None,
        assignee: str | None = None,
        step_through_in_progress: bool = True,
    ) -> dict[str, Any]:
        """Update an investigation Case via ``PUT /case/update``."""
        clean_id = _require_non_empty(case_id, "case_id")
        if step_through_in_progress and self.is_rf_closed_status("case", status):
            self.update_case(
                clean_id,
                status=self.rf_in_progress_status("case"),
                assignee=assignee,
                step_through_in_progress=False,
            )
        body: dict[str, Any] = {"id": clean_id}
        if status is not None:
            body["status"] = status
        if priority is not None:
            body["priority"] = priority
        if title is not None:
            body["title"] = title
        if description is not None:
            body["description"] = description
        if assignee is not None:
            body["assignee"] = assignee
        response = self._request("PUT", "/case/update", json_data=body)
        data = self._json_or_raise(response, "/case/update")
        self._check_playbook_status(data, "/case/update")
        return data if isinstance(data, dict) else {}


    def sandbox_search(
        self,
        query: str,
        limit: int = 50,
        offset: str | None = None,
    ) -> dict[str, Any]:
        """Search Recorded Future Sandbox analyses using ``Bearer`` auth."""
        clean_query = query.strip()
        if not clean_query:
            raise ValueError("Sandbox search query cannot be empty.")

        params: dict[str, Any] = {
            "query": clean_query,
            "limit": max(1, min(limit, 200)),
        }
        if offset is not None:
            params["offset"] = offset

        response = self._request("GET", "/search", params=params, is_sandbox=True)
        data = self._json_or_raise(response, "/search")
        return data if isinstance(data, dict) else {}


    def sandbox_get_sample(self, sample_id: str) -> dict[str, Any]:
        """Retrieve status and task details for a Sandbox sample."""
        clean_id = _require_non_empty(sample_id, "sample_id")
        endpoint = f"/samples/{quote(clean_id, safe='')}"
        response = self._request("GET", endpoint, is_sandbox=True)
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, dict) else {}


    def sandbox_get_overview(self, sample_id: str) -> dict[str, Any]:
        """Retrieve the full overview.json report for a Sandbox sample."""
        clean_id = _require_non_empty(sample_id, "sample_id")
        endpoint = f"/samples/{quote(clean_id, safe='')}/overview.json"
        response = self._request("GET", endpoint, is_sandbox=True)
        data = self._json_or_raise(response, endpoint)
        return data if isinstance(data, dict) else {}


    def search_alert_rules(
        self,
        *,
        freetext: str | None = None,
        limit: int = 50,
        tagged_text: bool = False,
    ) -> dict[str, Any]:
        """Search classic alert rule definitions via ``GET /alert/v2/rule``."""
        params: dict[str, Any] = {"limit": max(1, limit)}
        if freetext:
            params["freetext"] = freetext
        if tagged_text:
            params["taggedText"] = "true"
        return self._get_json_dict("/alert/v2/rule", params=params)


    def get_alert_v3_image(self, image_id: str) -> bytes:
        """Download raw image bytes tied to an Alert v3 hit."""
        clean_id = _require_non_empty(image_id, "image_id")
        response = self._request(
            "GET",
            "/alert/v3/image",
            params={"id": clean_id},
            headers_extra={"Accept": "image/png, */*"},
        )
        return response.content


    def get_playbook_alert_metadata(self) -> dict[str, Any]:
        """Fetch Playbook Alert status, category, priority, and action enumerations."""
        return self._get_json_dict("/playbook-alert/metadata/common")


    @staticmethod
    def _normalize_rf_user_entry(raw: Any) -> dict[str, str] | None:
        if isinstance(raw, str):
            val = raw.strip()
            if not val:
                return None
            return {
                "id": val,
                "name": val,
                "username": val.split("@", 1)[0] if "@" in val else val,
                "email": val if "@" in val else "",
            }
        if not isinstance(raw, Mapping):
            return None
        uid = str(
            raw.get("id") or raw.get("uhash") or raw.get("user_id") or raw.get("userId") or ""
        ).strip()
        email = str(raw.get("email") or raw.get("mail") or "").strip()
        name = str(
            raw.get("name")
            or raw.get("full_name")
            or raw.get("display_name")
            or raw.get("displayName")
            or ""
        ).strip()
        username = str(raw.get("username") or "").strip()
        if not username and email and "@" in email:
            username = email.split("@", 1)[0].strip()
        if not uid and email:
            uid = email
        if not uid and username:
            uid = username
        if not uid and name:
            uid = name
        if not uid:
            return None
        return {
            "id": uid,
            "name": name or email or username or uid,
            "username": username,
            "email": email,
        }


    def get_playbook_alert_assignees(self) -> list[dict[str, str]]:
        """Fetch Recorded Future users eligible as Playbook Alert assignees."""
        endpoint = "/playbook-alert/metadata/assignees"
        response = self._request("GET", endpoint)
        data = self._json_or_raise(response, endpoint)
        self._check_playbook_status(data, endpoint)
        raw_items: Any = data
        if isinstance(data, Mapping):
            for key in ("data", "assignees", "users", "items", "results"):
                candidate = data.get(key)
                if isinstance(candidate, list):
                    raw_items = candidate
                    break
            else:
                nested = data.get("data")
                if isinstance(nested, Mapping):
                    for key in ("assignees", "users", "items", "results"):
                        if isinstance(nested.get(key), list):
                            raw_items = nested.get(key)
                            break
        if not isinstance(raw_items, list):
            return []
        seen: set[str] = set()
        out: list[dict[str, str]] = []
        for row in raw_items:
            norm = self._normalize_rf_user_entry(row)
            if norm is None or norm["id"] in seen:
                continue
            seen.add(norm["id"])
            out.append(norm)
        return out


    def discover_rf_users(
        self,
        *,
        case_id: str | None = None,
        observed_alerts: Sequence[Mapping[str, Any]] | None = None,
    ) -> list[dict[str, str]]:
        """Discover Recorded Future users from Playbook/Case assignees and cached alerts."""
        by_id: dict[str, dict[str, str]] = {}

        def _merge_entry(norm: dict[str, str] | None) -> None:
            if norm is None:
                return
            key = norm["id"]
            cur = by_id.get(key)
            if cur is None:
                by_id[key] = dict(norm)
            else:
                for fld in ("name", "username", "email"):
                    if not cur.get(fld) and norm.get(fld):
                        cur[fld] = norm[fld]

        try:
            for item in self.get_playbook_alert_assignees():
                _merge_entry(item)
        except Exception:
            pass

        if case_id:
            try:
                case_res = self.get_case_eligible_assignees(case_id, limit=100)
                cand_list = (
                    case_res
                    if isinstance(case_res, list)
                    else (
                        case_res.get("data")
                        or case_res.get("assignees")
                        or case_res.get("users")
                        or []
                        if isinstance(case_res, Mapping)
                        else []
                    )
                )
                if isinstance(cand_list, list):
                    for item in cand_list:
                        _merge_entry(self._normalize_rf_user_entry(item))
            except Exception:
                pass

        for al in observed_alerts or ():
            if not isinstance(al, Mapping):
                continue
            raw_val = al.get("raw")
            raw_obj: Mapping[Any, Any] = raw_val if isinstance(raw_val, Mapping) else al
            raw_review = raw_obj.get("review")
            review: Mapping[Any, Any] = raw_review if isinstance(raw_review, Mapping) else {}
            raw_pstatus = raw_obj.get("panel_status")
            pstatus: Mapping[Any, Any] = raw_pstatus if isinstance(raw_pstatus, Mapping) else {}
            for cand in (
                al.get("assignee"),
                review.get("assignee"),
                raw_obj.get("assignee"),
                pstatus.get("assignee_id") or pstatus.get("assignee") or pstatus.get("assignee_name"),
            ):
                if cand is None:
                    continue
                if isinstance(cand, str) and cand.strip().lower() in {"", "-", "unassigned", "none"}:
                    continue
                if isinstance(cand, Mapping) and not any(cand.get(k) for k in ("id", "uhash", "email", "name", "username")):
                    continue
                _merge_entry(self._normalize_rf_user_entry(cand))

        return sorted(by_id.values(), key=lambda x: (x.get("name", "").casefold(), x.get("id", "")))


    def get_case_eligible_assignees(
        self,
        case_id: str,
        *,
        text: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]] | dict[str, Any]:
        """List users eligible to be assigned to a specific Case."""
        clean_id = _require_non_empty(case_id, "case_id")
        body: dict[str, Any] = {"id": clean_id, "limit": max(1, limit)}
        if text:
            body["text"] = text
        response = self._request("POST", "/case/assignees", json_data=body)
        data = self._json_or_raise(response, "/case/assignees")
        self._check_playbook_status(data, "/case/assignees")
        return data if isinstance(data, (list, dict)) else {}
