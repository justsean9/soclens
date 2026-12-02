"""Splunk search job execution, index/sourcetype discovery, and saved searches."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any
from urllib.parse import quote

import requests

from soclens.connectors.splunk.models import (
    _escape_spl_literal,
    _extract_first_entry_content,
    _extract_splunk_message_list,
    _extract_splunk_messages,
    _normalize_result_fields,
    _normalize_spl_query,
    _safe_bool,
    _safe_float,
    _safe_int,
    logger,
)
from soclens.connectors.splunk.transport_mixin import SplunkTransportMixin


class SplunkSearchJobsMixin(SplunkTransportMixin):
    """Mixin for Splunk search jobs, index discovery, users, and saved searches."""

    def _cancel_search_job(self, cancel_url: str) -> bool:
        """Attempt best-effort cancellation of a Splunk search job."""
        try:
            cancel_resp = self.session.request(
                "POST",
                cancel_url,
                headers=self.headers,
                auth=self.auth,
                data={"action": "cancel"},
                verify=self.verify_ssl,
                timeout=min(5.0, self.request_timeout),
            )
            if cancel_resp.status_code >= 400:
                logger.warning(
                    "Failed to cancel Splunk job at %s (HTTP %d).",
                    cancel_url,
                    cancel_resp.status_code,
                )
                return False
            return True
        except requests.exceptions.RequestException as exc:
            logger.warning("Failed to cancel Splunk job at %s: %s", cancel_url, exc)
            return False

    def cancel_job(self, sid: str) -> bool:
        """Cancel a running Splunk search job by its search ID (SID)."""
        clean_sid = str(sid).strip()
        if not clean_sid:
            return False
        safe_sid = quote(clean_sid, safe="")
        cancel_url = f"{self.host}/services/search/jobs/{safe_sid}/control?output_mode=json"
        return self._cancel_search_job(cancel_url)

    def get_job_results(
        self,
        sid: str,
        *,
        count: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Fetch paginated results for a completed Splunk search job."""
        clean_sid = str(sid).strip()
        if not clean_sid:
            raise ValueError("Search ID (sid) is required.")
        safe_sid = quote(clean_sid, safe="")
        safe_count = max(0, int(count))
        safe_offset = max(0, int(offset))
        results_url = (
            f"{self.host}/services/search/jobs/{safe_sid}/results"
            f"?output_mode=json&count={safe_count}&offset={safe_offset}"
        )
        response = self._request("GET", results_url, timeout=self.request_timeout)
        if response.status_code != 200:
            try:
                err_msg = _extract_splunk_messages(response.json()) or response.text
            except ValueError:
                err_msg = response.text
            raise RuntimeError(
                f"Failed to fetch results for job {clean_sid} (HTTP {response.status_code}): {err_msg}"
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise RuntimeError(
                f"Invalid JSON returned when fetching results for job {clean_sid}: {exc}"
            ) from exc

        raw_results = payload.get("results", []) if isinstance(payload, dict) else []
        results: list[dict[str, Any]] = (
            [row for row in raw_results if isinstance(row, dict)]
            if isinstance(raw_results, list)
            else []
        )
        raw_fields = payload.get("fields") if isinstance(payload, dict) else None
        fields = _normalize_result_fields(raw_fields, results)
        return {
            "sid": clean_sid,
            "fields": fields,
            "results": results,
            "count": safe_count,
            "offset": safe_offset,
        }

    def _poll_job_until_done(
        self,
        sid: str,
        *,
        deadline: float,
        timeout: int,
        progress_cb: Callable[[dict[str, Any]], None] | None = None,
    ) -> tuple[dict[str, Any] | None, str | None, list[str]]:
        """Poll a Splunk search job until completion or deadline expiration."""
        safe_sid = quote(str(sid), safe="")
        status_url = f"{self.host}/services/search/jobs/{safe_sid}?output_mode=json"
        cancel_url = f"{self.host}/services/search/jobs/{safe_sid}/control?output_mode=json"
        collected_messages: list[str] = []

        while True:
            if self.stop_event.is_set():
                self._cancel_search_job(cancel_url)
                return None, "Search job cancelled (shutdown requested).", collected_messages
            if time.monotonic() >= deadline:
                self._cancel_search_job(cancel_url)
                return None, f"Search job timed out after {timeout} seconds.", collected_messages

            try:
                status_resp = self._request(
                    "GET",
                    status_url,
                    timeout=min(10.0, self.request_timeout),
                    deadline=deadline,
                )
            except TimeoutError:
                self._cancel_search_job(cancel_url)
                return None, f"Search job timed out after {timeout} seconds.", collected_messages

            if status_resp.status_code != 200:
                return (
                    None,
                    f"Failed to get job status (HTTP {status_resp.status_code})",
                    collected_messages,
                )

            try:
                status_payload = status_resp.json()
            except ValueError as exc:
                return (
                    None,
                    f"Invalid JSON returned during status poll: {exc}",
                    collected_messages,
                )

            job_content = _extract_first_entry_content(status_payload)
            payload_msgs = _extract_splunk_message_list(status_payload)
            content_msgs = _extract_splunk_message_list(job_content)
            for msg in (*payload_msgs, *content_msgs):
                if msg not in collected_messages:
                    collected_messages.append(msg)

            is_done = bool(job_content.get("isDone", False))
            dispatch_state = str(job_content.get("dispatchState", "QUEUED")).upper()

            if progress_cb is not None:
                try:
                    progress_cb(
                        {
                            "sid": sid,
                            "dispatch_state": dispatch_state,
                            "done_progress": _safe_float(job_content.get("doneProgress"), 0.0),
                            "result_count": _safe_int(job_content.get("resultCount"), 0),
                            "event_count": _safe_int(job_content.get("eventCount"), 0),
                            "scan_count": _safe_int(job_content.get("scanCount"), 0),
                            "duration": _safe_float(job_content.get("runDuration"), 0.0),
                            "is_done": is_done,
                        }
                    )
                except Exception as exc:
                    logger.debug("Splunk progress_cb raised an exception: %s", exc)

            if is_done:
                if dispatch_state in ("FAILED", "CANCELLED", "ABORTED"):
                    err_msg = (
                        "Job execution failed in Splunk."
                        if dispatch_state == "FAILED"
                        else f"Job ended with dispatchState={dispatch_state}."
                    )
                    if collected_messages:
                        err_msg += f" Messages: {'; '.join(collected_messages)}"
                    return None, err_msg, collected_messages
                return job_content, None, collected_messages

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._cancel_search_job(cancel_url)
                return None, f"Search job timed out after {timeout} seconds.", collected_messages
            if not self._sleep_or_cancel(min(self.poll_interval, remaining)):
                self._cancel_search_job(cancel_url)
                return None, "Search job cancelled (shutdown requested).", collected_messages

    def run_search(
        self,
        spl: str,
        *,
        earliest: str = "-24h",
        latest: str = "now",
        app: str | None = None,
        count: int = 100,
        offset: int = 0,
        timeout: int = 180,
        progress_cb: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Dispatch an ad-hoc SPL search job, poll to completion, and return results."""
        result_data: dict[str, Any] = {
            "sid": None,
            "query": spl,
            "status": "failed",
            "result_count": 0,
            "event_count": 0,
            "scan_count": 0,
            "duration": 0.0,
            "fields": [],
            "results": [],
            "error_message": None,
            "messages": [],
        }

        query = _normalize_spl_query(spl)
        if not query:
            result_data["error_message"] = "Empty search query."
            return result_data

        safe_app = self._encode_app(app)
        create_url = f"{self.host}/servicesNS/nobody/{safe_app}/search/jobs?output_mode=json"
        payload = {
            "search": query,
            "earliest_time": earliest,
            "latest_time": latest,
            "exec_mode": "normal",
        }

        deadline = time.monotonic() + max(0.0, float(timeout))

        try:
            try:
                response = self._request(
                    "POST",
                    create_url,
                    data=payload,
                    timeout=self.request_timeout,
                    deadline=deadline,
                )
            except TimeoutError:
                result_data["error_message"] = f"Search job timed out after {timeout} seconds."
                return result_data

            if response.status_code not in (200, 201):
                try:
                    err_payload = response.json()
                    result_data["messages"] = _extract_splunk_message_list(err_payload)
                    err_msg = _extract_splunk_messages(err_payload) or response.text
                except ValueError:
                    err_msg = response.text
                result_data["error_message"] = (
                    f"Failed to create job (HTTP {response.status_code}): {err_msg}"
                )
                return result_data

            try:
                create_data = response.json()
            except ValueError as exc:
                result_data["error_message"] = f"Invalid JSON returned during job creation: {exc}"
                return result_data

            sid = create_data.get("sid") if isinstance(create_data, dict) else None
            if not sid:
                result_data["error_message"] = "No search ID (sid) returned by Splunk."
                return result_data
            result_data["sid"] = str(sid)

            job_content, poll_err, messages = self._poll_job_until_done(
                str(sid),
                deadline=deadline,
                timeout=timeout,
                progress_cb=progress_cb,
            )
            result_data["messages"] = messages
            if poll_err is not None or job_content is None:
                result_data["error_message"] = poll_err or "Search job failed."
                return result_data

            result_count = _safe_int(job_content.get("resultCount"), 0)
            event_count = _safe_int(job_content.get("eventCount"), 0)
            scan_count = _safe_int(job_content.get("scanCount"), 0)
            duration = _safe_float(job_content.get("runDuration"), 0.0)

            result_data["result_count"] = result_count
            result_data["event_count"] = event_count
            result_data["scan_count"] = scan_count
            result_data["duration"] = duration
            result_data["status"] = "success"

            if result_count > 0 and count > 0:
                page = self.get_job_results(str(sid), count=count, offset=offset)
                result_data["fields"] = page["fields"]
                result_data["results"] = page["results"]

        except Exception as exc:
            result_data["error_message"] = f"Unexpected exception: {exc}"

        return result_data

    def list_indexes(self) -> list[dict[str, Any]]:
        """List Splunk indexes accessible to the authenticated user."""
        url = f"{self.host}/services/data/indexes?output_mode=json&count=0"
        response = self._request("GET", url, timeout=self.request_timeout)
        if response.status_code != 200:
            try:
                err_msg = _extract_splunk_messages(response.json()) or response.text
            except ValueError:
                err_msg = response.text
            raise RuntimeError(
                f"Failed to list Splunk indexes (HTTP {response.status_code}): {err_msg}"
            )
        payload = response.json()
        entries = payload.get("entry", []) if isinstance(payload, dict) else []
        indexes: list[dict[str, Any]] = []
        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                content = entry.get("content")
                if not isinstance(content, dict):
                    content = {}
                indexes.append(
                    {
                        "name": str(entry.get("name") or ""),
                        "total_event_count": _safe_int(content.get("totalEventCount"), 0),
                        "current_db_size_mb": _safe_float(content.get("currentDBSizeMB"), 0.0),
                        "datatype": str(content.get("datatype") or "event"),
                        "disabled": _safe_bool(content.get("disabled"), False),
                        "min_time": str(content.get("minTime") or ""),
                        "max_time": str(content.get("maxTime") or ""),
                    }
                )
        return indexes

    def discover_accessible_indexes(
        self,
        *,
        include_internal: bool = False,
        timeout: int = 30,
    ) -> list[dict[str, Any]]:
        """Discover Splunk indexes accessible to this client, falling back to ``| eventcount``."""
        indexes: list[dict[str, Any]] = []
        try:
            indexes = self.list_indexes()
        except Exception as exc:
            logger.debug("list_indexes REST fallback to eventcount (%s)", exc)
            spl = "| eventcount summarize=false index=* | dedup index | table index count"
            if include_internal:
                spl = "| eventcount summarize=false index=* index=_* | dedup index | table index count"
            res = self.run_search(spl, earliest="-30d", latest="now", count=200, timeout=timeout)
            if res.get("status") == "success":
                for row in res.get("results") or []:
                    if not isinstance(row, dict):
                        continue
                    idx_name = str(row.get("index") or "").strip()
                    if not idx_name or "*" in idx_name:
                        continue
                    indexes.append(
                        {
                            "name": idx_name,
                            "total_event_count": _safe_int(row.get("count"), 0),
                            "current_db_size_mb": 0.0,
                            "datatype": "event",
                            "disabled": False,
                            "min_time": "",
                            "max_time": "",
                        }
                    )

        filtered: list[dict[str, Any]] = []
        seen_names: set[str] = set()
        for item in indexes:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or item.get("title") or "").strip()
            if not name or "*" in name or name in seen_names:
                continue
            if item.get("disabled") is True:
                continue
            if not include_internal and name.startswith("_"):
                continue
            seen_names.add(name)
            filtered.append(item)
        return filtered

    def list_index_sourcetypes(
        self,
        index: str,
        *,
        earliest: str = "-7d",
        latest: str = "now",
        limit: int = 50,
        timeout: int = 30,
    ) -> list[dict[str, Any]]:
        """Discover sourcetypes under a single concrete Splunk ``index`` (never ``index=*``)."""
        clean_idx = str(index or "").strip()
        if not clean_idx or "*" in clean_idx:
            raise ValueError(
                f"A concrete non-wildcard Splunk index name is required (got {index!r})."
            )
        safe_limit = max(1, min(int(limit), 200))
        esc_idx = _escape_spl_literal(clean_idx)

        tstats_spl = (
            f'| tstats count min(_time) as first_seen max(_time) as last_seen '
            f'where index="{esc_idx}" by sourcetype | sort - count | head {safe_limit}'
        )
        res = self.run_search(
            tstats_spl,
            earliest=earliest,
            latest=latest,
            count=safe_limit,
            timeout=timeout,
        )
        rows = res.get("results") if res.get("status") == "success" else []
        if not rows:
            meta_spl = (
                f'| metadata type=sourcetypes index="{esc_idx}" '
                f'| sort - totalCount | head {safe_limit}'
            )
            meta_res = self.run_search(
                meta_spl,
                earliest=earliest,
                latest=latest,
                count=safe_limit,
                timeout=timeout,
            )
            if meta_res.get("status") == "success":
                rows = meta_res.get("results") or []

        sourcetypes: list[dict[str, Any]] = []
        seen_st: set[str] = set()
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            st_name = str(row.get("sourcetype") or "").strip()
            if not st_name or st_name == "*" or st_name in seen_st:
                continue
            seen_st.add(st_name)
            sourcetypes.append(
                {
                    "index": clean_idx,
                    "sourcetype": st_name,
                    "event_count": _safe_int(row.get("count", row.get("totalCount")), 0),
                    "first_seen": str(row.get("first_seen") or row.get("firstTime") or ""),
                    "last_seen": str(row.get("last_seen") or row.get("lastTime") or ""),
                }
            )
        return sourcetypes

    def sample_index_sourcetype_fields(
        self,
        index: str,
        sourcetype: str,
        *,
        earliest: str = "-24h",
        latest: str = "now",
        count: int = 5,
        timeout: int = 25,
    ) -> list[str]:
        """Sample recent events for ``index`` + ``sourcetype`` and return clean schema field names."""
        clean_idx = str(index or "").strip()
        clean_st = str(sourcetype or "").strip()
        if not clean_idx or "*" in clean_idx or not clean_st or clean_st == "*":
            return []
        safe_count = max(1, min(int(count), 20))
        spl = (
            f'search index="{_escape_spl_literal(clean_idx)}" '
            f'sourcetype="{_escape_spl_literal(clean_st)}" | head {safe_count}'
        )
        res = self.run_search(
            spl,
            earliest=earliest,
            latest=latest,
            count=safe_count,
            timeout=timeout,
        )
        if res.get("status") != "success":
            return []
        ignored_meta = {
            "_raw",
            "_time",
            "_indextime",
            "_serial",
            "_bkt",
            "_cd",
            "_si",
            "_subsecond",
            "_kv",
            "splunk_server",
            "splunk_server_group",
            "linecount",
            "timestartpos",
            "timeendpos",
            "date_hour",
            "date_mday",
            "date_minute",
            "date_month",
            "date_second",
            "date_wday",
            "date_year",
            "date_zone",
            "punct",
            "eventtype",
            "tag",
            "tag::eventtype",
        }
        fields: list[str] = []
        seen: set[str] = set()
        for row in res.get("results") or []:
            if not isinstance(row, dict):
                continue
            for k in row.keys():
                ks = str(k).strip()
                if not ks or ks in seen or ks in ignored_meta:
                    continue
                seen.add(ks)
                fields.append(ks)
                if len(fields) >= 24:
                    return fields
        return fields

    def discover_index_sourcetype_map(
        self,
        *,
        indexes: list[str] | None = None,
        include_internal: bool = False,
        earliest: str = "-7d",
        latest: str = "now",
        max_indexes: int = 30,
        sourcetypes_per_index: int = 30,
        sample_fields: bool = False,
        timeout: int = 30,
    ) -> dict[str, Any]:
        """Discover indexes first, then map each index to the sourcetypes stored under it."""
        if indexes:
            idx_rows = [
                {"name": str(name).strip(), "total_event_count": None, "datatype": "event"}
                for name in indexes
                if str(name).strip() and "*" not in str(name)
            ]
        else:
            idx_rows = self.discover_accessible_indexes(
                include_internal=include_internal,
                timeout=timeout,
            )

        # Prioritize non-empty indexes first while preserving empty configured ones up to cap.
        idx_rows.sort(
            key=lambda item: (
                0 if (_safe_int(item.get("total_event_count"), 1) > 0) else 1,
                -_safe_int(item.get("total_event_count"), 0),
                str(item.get("name") or ""),
            )
        )
        bounded_indexes = idx_rows[: max(1, int(max_indexes))]

        index_sourcetype_map: dict[str, list[dict[str, Any]]] = {}
        errors: list[str] = []
        for idx_meta in bounded_indexes:
            idx_name = str(idx_meta.get("name") or "").strip()
            if not idx_name:
                continue
            raw_cnt = idx_meta.get("total_event_count")
            if raw_cnt is not None and _safe_int(raw_cnt, 0) == 0:
                index_sourcetype_map[idx_name] = []
                continue
            try:
                st_items = self.list_index_sourcetypes(
                    idx_name,
                    earliest=earliest,
                    latest=latest,
                    limit=sourcetypes_per_index,
                    timeout=timeout,
                )
            except Exception as exc:
                errors.append(f"{idx_name}: {exc}")
                st_items = []
            if sample_fields and st_items:
                for st_entry in st_items[:3]:
                    try:
                        st_entry["fields"] = self.sample_index_sourcetype_fields(
                            idx_name,
                            str(st_entry.get("sourcetype") or ""),
                            count=3,
                            timeout=min(20, timeout),
                        )
                    except Exception:
                        st_entry["fields"] = []
            index_sourcetype_map[idx_name] = st_items

        return {
            "ok": True,
            "indexes": bounded_indexes,
            "index_sourcetype_map": index_sourcetype_map,
            "errors": errors,
        }

    def list_users(self, *, count: int = 200) -> list[dict[str, Any]]:
        """List Splunk authentication users via ``/services/authentication/users``."""
        safe_count = max(0, int(count))
        url = f"{self.host}/services/authentication/users?output_mode=json&count={safe_count}"
        response = self._request("GET", url, timeout=self.request_timeout)
        if response.status_code != 200:
            try:
                err_msg = _extract_splunk_messages(response.json()) or response.text
            except ValueError:
                err_msg = response.text
            raise RuntimeError(
                f"Failed to list Splunk users (HTTP {response.status_code}): {err_msg}"
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise RuntimeError(f"Invalid JSON returned when listing Splunk users: {exc}") from exc

        entries = payload.get("entry", []) if isinstance(payload, dict) else []
        users: list[dict[str, Any]] = []
        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                content = entry.get("content")
                if not isinstance(content, dict):
                    content = {}
                roles_raw = content.get("roles")
                roles = (
                    [str(r).strip() for r in roles_raw if str(r).strip()]
                    if isinstance(roles_raw, list)
                    else []
                )
                users.append(
                    {
                        "username": str(entry.get("name") or "").strip(),
                        "realname": str(content.get("realname") or "").strip(),
                        "email": str(content.get("email") or "").strip(),
                        "roles": roles,
                    }
                )
        return [u for u in users if u["username"]]

    def get_current_user(self) -> str:
        """Return the currently authenticated Splunk username, or configured username."""
        url = f"{self.host}/services/authentication/currentcontext?output_mode=json"
        try:
            response = self._request("GET", url, timeout=self.request_timeout)
            if response.status_code == 200:
                content = _extract_first_entry_content(response.json())
                user = str(content.get("username") or "").strip()
                if user:
                    return user
        except (requests.exceptions.RequestException, ValueError, TypeError):
            pass
        return (self.username or "").strip()

    def list_saved_searches(
        self,
        app: str | None = None,
        search_filter: str | None = None,
        count: int = 100,
    ) -> list[dict[str, Any]]:
        """List Splunk saved searches in ``app`` (or ``self.app``)."""
        safe_app = self._encode_app(app)
        safe_count = max(0, int(count))
        url = (
            f"{self.host}/servicesNS/nobody/{safe_app}/saved/searches"
            f"?output_mode=json&count={safe_count}"
        )
        response = self._request("GET", url, timeout=self.request_timeout)
        if response.status_code != 200:
            try:
                err_msg = _extract_splunk_messages(response.json()) or response.text
            except ValueError:
                err_msg = response.text
            raise RuntimeError(
                f"Failed to list saved searches (HTTP {response.status_code}): {err_msg}"
            )
        payload = response.json()
        entries = payload.get("entry", []) if isinstance(payload, dict) else []
        needle = search_filter.strip().lower() if search_filter else ""
        saved: list[dict[str, Any]] = []
        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                content = entry.get("content")
                if not isinstance(content, dict):
                    content = {}
                acl = entry.get("acl")
                entry_app = (
                    str(acl.get("app"))
                    if isinstance(acl, dict) and acl.get("app")
                    else str(app or self.app)
                )
                item: dict[str, Any] = {
                    "name": str(entry.get("name") or ""),
                    "app": entry_app,
                    "search": str(content.get("search") or ""),
                    "description": str(content.get("description") or ""),
                    "cron_schedule": str(content.get("cron_schedule") or ""),
                    "earliest_time": str(content.get("dispatch.earliest_time") or ""),
                    "latest_time": str(content.get("dispatch.latest_time") or ""),
                    "disabled": _safe_bool(content.get("disabled"), False),
                    "is_scheduled": _safe_bool(content.get("is_scheduled"), False),
                }
                if needle:
                    haystack = " ".join(
                        [
                            str(item["name"]),
                            str(item["search"]),
                            str(item["description"]),
                            str(item["app"]),
                        ]
                    ).lower()
                    if needle not in haystack:
                        continue
                saved.append(item)
        return saved

    def dispatch_saved_search(
        self,
        name: str,
        *,
        app: str | None = None,
        earliest: str | None = None,
        latest: str | None = None,
        count: int = 100,
        timeout: int = 180,
    ) -> dict[str, Any]:
        """Dispatch a saved search by name, poll until completion, and return results."""
        clean_name = str(name).strip()
        result_data: dict[str, Any] = {
            "sid": None,
            "name": clean_name,
            "query": "",
            "status": "failed",
            "result_count": 0,
            "event_count": 0,
            "scan_count": 0,
            "duration": 0.0,
            "fields": [],
            "results": [],
            "error_message": None,
            "messages": [],
        }
        if not clean_name:
            result_data["error_message"] = "Saved search name is required."
            return result_data

        safe_app = self._encode_app(app)
        safe_name = quote(clean_name, safe="")
        dispatch_url = (
            f"{self.host}/servicesNS/nobody/{safe_app}/saved/searches/{safe_name}/dispatch"
            f"?output_mode=json"
        )
        payload: dict[str, str] = {}
        if earliest:
            payload["dispatch.earliest_time"] = earliest
        if latest:
            payload["dispatch.latest_time"] = latest

        deadline = time.monotonic() + max(0.0, float(timeout))
        try:
            try:
                response = self._request(
                    "POST",
                    dispatch_url,
                    data=payload,
                    timeout=self.request_timeout,
                    deadline=deadline,
                )
            except TimeoutError:
                result_data["error_message"] = f"Search job timed out after {timeout} seconds."
                return result_data

            if response.status_code not in (200, 201):
                try:
                    err_payload = response.json()
                    result_data["messages"] = _extract_splunk_message_list(err_payload)
                    err_msg = _extract_splunk_messages(err_payload) or response.text
                except ValueError:
                    err_msg = response.text
                result_data["error_message"] = (
                    f"Failed to dispatch saved search '{clean_name}' "
                    f"(HTTP {response.status_code}): {err_msg}"
                )
                return result_data

            try:
                dispatch_data = response.json()
            except ValueError as exc:
                result_data["error_message"] = (
                    f"Invalid JSON returned during saved search dispatch: {exc}"
                )
                return result_data

            sid = dispatch_data.get("sid") if isinstance(dispatch_data, dict) else None
            if not sid:
                result_data["error_message"] = "No search ID (sid) returned by Splunk."
                return result_data
            result_data["sid"] = str(sid)

            job_content, poll_err, messages = self._poll_job_until_done(
                str(sid),
                deadline=deadline,
                timeout=timeout,
            )
            result_data["messages"] = messages
            if poll_err is not None or job_content is None:
                result_data["error_message"] = poll_err or "Saved search job failed."
                return result_data

            result_count = _safe_int(job_content.get("resultCount"), 0)
            event_count = _safe_int(job_content.get("eventCount"), 0)
            scan_count = _safe_int(job_content.get("scanCount"), 0)
            duration = _safe_float(job_content.get("runDuration"), 0.0)
            resolved_query = str(job_content.get("eventSearch") or job_content.get("search") or "")

            result_data["query"] = resolved_query
            result_data["result_count"] = result_count
            result_data["event_count"] = event_count
            result_data["scan_count"] = scan_count
            result_data["duration"] = duration
            result_data["status"] = "success"

            if result_count > 0 and count > 0:
                page = self.get_job_results(str(sid), count=count, offset=0)
                result_data["fields"] = page["fields"]
                result_data["results"] = page["results"]
        except Exception as exc:
            result_data["error_message"] = f"Unexpected exception: {exc}"

        return result_data


