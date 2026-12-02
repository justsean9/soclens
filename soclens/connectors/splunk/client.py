"""Splunk Search Head REST API client and saved-search validator."""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import quote

from soclens.connectors.splunk.models import (
    _extract_first_entry_content,
    _extract_splunk_messages,
    _normalize_spl_query,
    _safe_float,
    _safe_int,
    logger,
)
from soclens.connectors.splunk.search_jobs_mixin import SplunkSearchJobsMixin


class SplunkClient(SplunkSearchJobsMixin):
    """Thread-safe Splunk Search Head REST API client."""


class SplunkValidator(SplunkClient):
    """Validates Splunk savedsearches.conf stanzas against a Splunk Search Head REST API."""

    def run_single_search(
        self,
        search_info: dict[str, Any],
        earliest: str,
        latest: str,
        timeout: int = 180,
    ) -> dict[str, Any]:
        stanza = str(search_info.get("stanza", ""))
        raw_query = str(search_info.get("search", ""))
        source_file = str(search_info.get("file", ""))

        result_data: dict[str, Any] = {
            "stanza": stanza,
            "query": raw_query,
            "file": source_file,
            "status": "failed",
            "trigger_count": 0,
            "scan_count": 0,
            "duration": 0.0,
            "error_message": None,
            "sample_results": [],
        }

        query = _normalize_spl_query(raw_query)
        if not query:
            result_data["error_message"] = "Empty search query."
            return result_data

        safe_app = quote(str(self.app), safe="")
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

            if response.status_code != 201:
                try:
                    err_payload = response.json()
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

            safe_sid = quote(str(sid), safe="")
            status_url = f"{self.host}/services/search/jobs/{safe_sid}?output_mode=json"
            cancel_url = f"{self.host}/services/search/jobs/{safe_sid}/control?output_mode=json"
            results_url = f"{self.host}/services/search/jobs/{safe_sid}/results?output_mode=json&count=5"

            while True:
                if time.monotonic() >= deadline:
                    result_data["error_message"] = f"Search job timed out after {timeout} seconds."
                    self._cancel_search_job(cancel_url)
                    return result_data

                try:
                    status_resp = self._request(
                        "GET",
                        status_url,
                        timeout=min(10.0, self.request_timeout),
                        deadline=deadline,
                    )
                except TimeoutError:
                    result_data["error_message"] = f"Search job timed out after {timeout} seconds."
                    self._cancel_search_job(cancel_url)
                    return result_data

                if status_resp.status_code != 200:
                    result_data["error_message"] = (
                        f"Failed to get job status (HTTP {status_resp.status_code})"
                    )
                    return result_data

                try:
                    status_payload = status_resp.json()
                except ValueError as exc:
                    result_data["error_message"] = f"Invalid JSON returned during status poll: {exc}"
                    return result_data

                job_content = _extract_first_entry_content(status_payload)
                is_done = bool(job_content.get("isDone", False))
                dispatch_state = str(job_content.get("dispatchState", "QUEUED")).upper()

                if is_done:
                    if dispatch_state in ("FAILED", "CANCELLED", "ABORTED"):
                        err_msg = (
                            "Job execution failed in Splunk."
                            if dispatch_state == "FAILED"
                            else f"Job ended with dispatchState={dispatch_state}."
                        )
                        msg_text = _extract_splunk_messages(job_content)
                        if msg_text:
                            err_msg += f" Messages: {msg_text}"
                        result_data["error_message"] = err_msg
                        return result_data

                    result_data["trigger_count"] = _safe_int(job_content.get("resultCount"), 0)
                    result_data["scan_count"] = _safe_int(job_content.get("eventCount"), 0)
                    result_data["duration"] = _safe_float(job_content.get("runDuration"), 0.0)
                    result_data["status"] = "success"
                    break

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    result_data["error_message"] = f"Search job timed out after {timeout} seconds."
                    self._cancel_search_job(cancel_url)
                    return result_data
                time.sleep(min(self.poll_interval, remaining))

            if result_data["trigger_count"] > 0:
                results_resp = self._request(
                    "GET",
                    results_url,
                    timeout=self.request_timeout,
                )
                if results_resp.status_code == 200:
                    try:
                        res_payload = results_resp.json()
                        sample_results = (
                            res_payload.get("results", [])
                            if isinstance(res_payload, dict)
                            else []
                        )
                        if isinstance(sample_results, list):
                            result_data["sample_results"] = sample_results
                    except ValueError as exc:
                        logger.warning(
                            "Failed to decode sample results JSON for %s: %s",
                            stanza,
                            exc,
                        )
                else:
                    logger.warning(
                        "Failed to fetch sample results for %s (HTTP %d)",
                        stanza,
                        results_resp.status_code,
                    )

        except Exception as e:
            result_data["error_message"] = f"Unexpected exception: {e}"

        return result_data


