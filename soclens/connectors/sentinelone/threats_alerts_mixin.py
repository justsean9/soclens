"""SentinelOne Threats, Cloud Funnel Alerts, and Unified Alerts mixin."""

from __future__ import annotations

import concurrent.futures
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import Any
from urllib.parse import quote

from soclens.connectors.sentinelone.errors_guards import (
    _MITIGATION_ACTION_ENDPOINT_MAP,
    ALERT_GROUPING_MODES,
    ANALYST_VERDICTS,
    CLOUD_ALERT_SCOPES,
    CLOUD_ALERT_SEVERITIES,
    INCIDENT_STATUSES,
    MITIGATION_ACTIONS,
    SORT_ORDERS,
    _apply_sort_params,
    _csv_param,
    _normalize_id_list,
    sort_s1_records_newest_first,
)
from soclens.connectors.sentinelone.sites_agents_mixin import SentinelOneSitesAgentsMixin
from soclens.events.note_utils import merge_normalized_notes, summarize_notes


class SentinelOneThreatsAlertsMixin(SentinelOneSitesAgentsMixin):
    """Mixin for Threats, Cloud Alerts, Alert Normalization, and Grouping."""

    def list_threats(
        self,
        *,
        query: str | None = None,
        incident_statuses: Sequence[str] | str | None = None,
        analyst_verdicts: Sequence[str] | str | None = None,
        resolved: bool | None = None,
        computer_name: str | None = None,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        ids: Sequence[str] | str | None = None,
        created_after: str | None = None,
        created_before: str | None = None,
        sort_by: str | None = "createdAt",
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """List SentinelOne threats with optional incident/verdict/query/time filters."""
        params = self._scope_params(account_ids=account_ids, site_ids=site_ids)
        ids_csv = _csv_param(ids)
        if ids_csv:
            params["ids"] = ids_csv
        if query and query.strip():
            params["query"] = query.strip()
        if computer_name and computer_name.strip():
            params["computerNameContains"] = computer_name.strip()
        inc_csv = _csv_param(incident_statuses)
        if inc_csv:
            params["incidentStatuses"] = inc_csv
        verdict_csv = _csv_param(analyst_verdicts)
        if verdict_csv:
            params["analystVerdicts"] = verdict_csv
        if resolved is not None:
            params["resolved"] = str(bool(resolved)).lower()
        if created_after and created_after.strip():
            params["createdAt__gte"] = created_after.strip()
        if created_before and created_before.strip():
            params["createdAt__lte"] = created_before.strip()
        _apply_sort_params(params, sort_by=sort_by, sort_order=sort_order)
        return self._paginate(
            "threats",
            params=params,
            limit=limit,
            max_pages=max_pages,
            on_page=on_page,
        )


    def get_threat_timeline(
        self,
        threat_id: str,
        *,
        sort_by: str | None = "createdAt",
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve timeline events for a specific SentinelOne threat."""
        clean_id = threat_id.strip()
        if not clean_id:
            raise ValueError("threat_id must be non-empty.")
        params: dict[str, Any] = {}
        _apply_sort_params(params, sort_by=sort_by, sort_order=sort_order)
        return self._paginate(
            f"threats/{clean_id}/timeline",
            params=params,
            limit=limit,
            max_pages=max_pages,
            on_page=on_page,
        )


    def update_threat_verdict(
        self,
        threat_ids: Sequence[str] | str,
        analyst_verdict: str,
    ) -> dict[str, Any]:
        """Set analyst verdict (``undefined|true_positive|false_positive|suspicious``)."""
        ids = _normalize_id_list(threat_ids, field_name="threat_ids")
        verdict = analyst_verdict.strip().lower()
        if verdict not in ANALYST_VERDICTS:
            raise ValueError(
                f"Invalid analyst_verdict {analyst_verdict!r}. "
                f"Expected one of: {', '.join(sorted(ANALYST_VERDICTS))}."
            )
        return self._request(
            "POST",
            "threats/analyst-verdict",
            json_body={"filter": {"ids": ids}, "data": {"analystVerdict": verdict}},
        )


    def update_threat_incident_status(
        self,
        threat_ids: Sequence[str] | str,
        incident_status: str,
        *,
        step_through_in_progress: bool = True,
    ) -> dict[str, Any]:
        """Set incident status (``unresolved|in_progress|resolved``) for threats.

        When transitioning to ``resolved`` and ``step_through_in_progress`` is True,
        forces an intermediate ``in_progress`` transition before closing.
        """
        ids = _normalize_id_list(threat_ids, field_name="threat_ids")
        status = incident_status.strip().lower()
        if status not in INCIDENT_STATUSES:
            raise ValueError(
                f"Invalid incident_status {incident_status!r}. "
                f"Expected one of: {', '.join(sorted(INCIDENT_STATUSES))}."
            )
        if step_through_in_progress and status == "resolved":
            self.update_threat_incident_status(
                ids,
                "in_progress",
                step_through_in_progress=False,
            )
        return self._request(
            "POST",
            "threats/incident",
            json_body={"filter": {"ids": ids}, "data": {"incidentStatus": status}},
        )


    def mitigate_threat(
        self,
        threat_ids: Sequence[str] | str,
        action: str,
    ) -> dict[str, Any]:
        """Execute a threat mitigation action (``kill|quarantine|remediate|rollback|un-quarantine``)."""
        ids = _normalize_id_list(threat_ids, field_name="threat_ids")
        clean_action = action.strip().lower()
        if clean_action not in MITIGATION_ACTIONS:
            raise ValueError(
                f"Invalid mitigation action {action!r}. "
                f"Expected one of: {', '.join(sorted(MITIGATION_ACTIONS))}."
            )
        endpoint_action = _MITIGATION_ACTION_ENDPOINT_MAP.get(clean_action, clean_action)
        return self._request(
            "POST",
            f"threats/mitigate/{endpoint_action}",
            json_body={"filter": {"ids": ids}},
        )


    def add_threat_to_exclusions(
        self,
        threat_ids: Sequence[str] | str,
        *,
        target_scope: str = "site",
        mode: str = "suppress",
        path_exclusion_type: str | None = None,
        description: str = "",
    ) -> dict[str, Any]:
        """Add one or more threats to SentinelOne exclusions."""
        ids = _normalize_id_list(threat_ids, field_name="threat_ids")
        data: dict[str, Any] = {
            "targetScope": target_scope.strip() or "site",
            "mode": mode.strip() or "suppress",
        }
        if path_exclusion_type:
            data["pathExclusionType"] = path_exclusion_type.strip()
        if description.strip():
            data["description"] = description.strip()
        return self._request(
            "POST",
            "threats/add-to-exclusions",
            json_body={"filter": {"ids": ids}, "data": data},
        )


    def list_threat_notes(
        self,
        threat_id: str,
        *,
        limit: int = 100,
        max_pages: int | None = 5,
    ) -> list[dict[str, Any]]:
        """List analyst notes attached to a SentinelOne threat."""
        clean_id = threat_id.strip()
        if not clean_id:
            raise ValueError("threat_id must be non-empty.")
        encoded_id = quote(clean_id, safe="")
        return self._paginate(
            f"threats/{encoded_id}/notes",
            limit=limit,
            max_pages=max_pages,
        )


    def add_threat_note(self, threat_id: str, text: str) -> dict[str, Any]:
        """Attach an analyst note to a SentinelOne threat."""
        clean_id = threat_id.strip()
        clean_text = text.strip()
        if not clean_id:
            raise ValueError("threat_id must be non-empty.")
        if not clean_text:
            raise ValueError("Note text must be non-empty.")
        return self._request(
            "POST",
            "threats/notes",
            json_body={"filter": {"ids": [clean_id]}, "data": {"text": clean_text}},
        )


    def list_cloud_alerts(
        self,
        *,
        query: str | None = None,
        incident_statuses: Sequence[str] | str | None = None,
        analyst_verdicts: Sequence[str] | str | None = None,
        severities: Sequence[str] | str | None = None,
        scopes: Sequence[str] | str | None = None,
        os_types: Sequence[str] | str | None = None,
        rule_name: str | None = None,
        computer_name: str | None = None,
        sha1: str | None = None,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        group_ids: Sequence[str] | str | None = None,
        ids: Sequence[str] | str | None = None,
        created_after: str | None = None,
        created_before: str | None = None,
        sort_by: str | None = "alertInfoCreatedAt",
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """List SentinelOne Cloud/STAR detection alerts (``/cloud-detection/alerts``)."""
        params = self._scope_params(
            account_ids=account_ids,
            site_ids=site_ids,
            group_ids=group_ids,
        )
        ids_csv = _csv_param(ids)
        if ids_csv:
            params["ids"] = ids_csv
        if query and query.strip():
            params["query"] = query.strip()
        if rule_name and rule_name.strip():
            params["ruleName__contains"] = rule_name.strip()
        if computer_name and computer_name.strip():
            params["origAgentName__contains"] = computer_name.strip()
        if sha1 and sha1.strip():
            params["sourceProcessFileHashSha1__contains"] = sha1.strip()
        if created_after and created_after.strip():
            params["createdAt__gte"] = created_after.strip()
        if created_before and created_before.strip():
            params["createdAt__lte"] = created_before.strip()

        if incident_statuses is not None:
            raw_statuses = _normalize_id_list(incident_statuses, field_name="incident_statuses")
            normalized_statuses: list[str] = []
            for st in raw_statuses:
                low = st.lower()
                if low not in INCIDENT_STATUSES:
                    raise ValueError(
                        f"Invalid incident_status {st!r}. "
                        f"Expected one of: {', '.join(sorted(INCIDENT_STATUSES))}."
                    )
                normalized_statuses.append(low.upper())
            params["incidentStatus"] = ",".join(normalized_statuses)

        if analyst_verdicts is not None:
            raw_verdicts = _normalize_id_list(analyst_verdicts, field_name="analyst_verdicts")
            normalized_verdicts: list[str] = []
            for v in raw_verdicts:
                low = v.lower()
                if low not in ANALYST_VERDICTS:
                    raise ValueError(
                        f"Invalid analyst_verdict {v!r}. "
                        f"Expected one of: {', '.join(sorted(ANALYST_VERDICTS))}."
                    )
                normalized_verdicts.append(low.upper())
            params["analystVerdict"] = ",".join(normalized_verdicts)

        if severities is not None:
            raw_sevs = _normalize_id_list(severities, field_name="severities")
            normalized_sevs: list[str] = []
            for sev in raw_sevs:
                titled = sev.strip().capitalize()
                if titled not in CLOUD_ALERT_SEVERITIES:
                    raise ValueError(
                        f"Invalid severity {sev!r}. "
                        f"Expected one of: {', '.join(sorted(CLOUD_ALERT_SEVERITIES))}."
                    )
                normalized_sevs.append(titled)
            params["severity"] = ",".join(normalized_sevs)

        if scopes is not None:
            raw_scopes = _normalize_id_list(scopes, field_name="scopes")
            normalized_scopes: list[str] = []
            for sc in raw_scopes:
                low = sc.lower()
                if low not in CLOUD_ALERT_SCOPES:
                    raise ValueError(
                        f"Invalid scope {sc!r}. "
                        f"Expected one of: {', '.join(sorted(CLOUD_ALERT_SCOPES))}."
                    )
                normalized_scopes.append(low)
            params["scopes"] = ",".join(normalized_scopes)

        os_csv = _csv_param(os_types)
        if os_csv:
            params["osType"] = os_csv

        _apply_sort_params(params, sort_by=sort_by, sort_order=sort_order)
        return self._paginate(
            "cloud-detection/alerts",
            params=params,
            limit=limit,
            max_pages=max_pages,
            on_page=on_page,
        )


    def update_cloud_alert_verdict(
        self,
        alert_ids: Sequence[str] | str,
        analyst_verdict: str,
    ) -> dict[str, Any]:
        """Set analyst verdict on one or more Cloud/STAR alerts."""
        ids = _normalize_id_list(alert_ids, field_name="alert_ids")
        verdict = analyst_verdict.strip().lower()
        if verdict not in ANALYST_VERDICTS:
            raise ValueError(
                f"Invalid analyst_verdict {analyst_verdict!r}. "
                f"Expected one of: {', '.join(sorted(ANALYST_VERDICTS))}."
            )
        return self._request(
            "POST",
            "cloud-detection/alerts/analyst-verdict",
            json_body={"filter": {"ids": ids}, "data": {"analystVerdict": verdict.upper()}},
        )


    def update_cloud_alert_incident_status(
        self,
        alert_ids: Sequence[str] | str,
        incident_status: str,
        *,
        step_through_in_progress: bool = True,
    ) -> dict[str, Any]:
        """Set incident status on one or more Cloud/STAR alerts.

        When transitioning to ``resolved`` and ``step_through_in_progress`` is True,
        forces an intermediate ``in_progress`` transition before closing.
        """
        ids = _normalize_id_list(alert_ids, field_name="alert_ids")
        status = incident_status.strip().lower()
        if status not in INCIDENT_STATUSES:
            raise ValueError(
                f"Invalid incident_status {incident_status!r}. "
                f"Expected one of: {', '.join(sorted(INCIDENT_STATUSES))}."
            )
        if step_through_in_progress and status == "resolved":
            self.update_cloud_alert_incident_status(
                ids,
                "in_progress",
                step_through_in_progress=False,
            )
        return self._request(
            "POST",
            "cloud-detection/alerts/incident",
            json_body={"filter": {"ids": ids}, "data": {"incidentStatus": status.upper()}},
        )


    def normalize_alert(
        self,
        record: Mapping[str, Any],
        *,
        source_kind: str | None = None,
        site_lookup: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Normalize an endpoint threat or Cloud/STAR alert with tier & tenant metadata."""
        raw_alert_info = record.get("alertInfo")
        alert_info: Mapping[str, Any] = raw_alert_info if isinstance(raw_alert_info, Mapping) else {}
        raw_rule_info = record.get("ruleInfo")
        rule_info: Mapping[str, Any] = raw_rule_info if isinstance(raw_rule_info, Mapping) else {}
        raw_threat_info = record.get("threatInfo")
        threat_info: Mapping[str, Any] = (
            raw_threat_info if isinstance(raw_threat_info, Mapping) else {}
        )
        raw_agent_rt = record.get("agentRealtimeInfo")
        agent_rt: Mapping[str, Any] = raw_agent_rt if isinstance(raw_agent_rt, Mapping) else {}
        raw_agent_det = record.get("agentDetectionInfo")
        agent_det: Mapping[str, Any] = raw_agent_det if isinstance(raw_agent_det, Mapping) else {}
        raw_proc = record.get("sourceProcessInfo")
        proc_info: Mapping[str, Any] = raw_proc if isinstance(raw_proc, Mapping) else {}

        kind = source_kind or ("cloud_alert" if (alert_info or rule_info) else "threat")
        rec_id = str(
            record.get("id")
            or alert_info.get("alertId")
            or threat_info.get("threatId")
            or ""
        ).strip()

        site_id = str(
            agent_rt.get("siteId")
            or agent_det.get("siteId")
            or record.get("siteId")
            or record.get("site_id")
            or ""
        ).strip()
        raw_site_name = str(
            agent_rt.get("siteName")
            or agent_det.get("siteName")
            or record.get("siteName")
            or record.get("site_name")
            or ""
        ).strip()
        if raw_site_name.casefold() in {
            "",
            "-",
            "—",
            "none",
            "null",
            "n/a",
            "na",
            "unknown",
            "undefined",
        } or (site_id and raw_site_name.casefold() == site_id.casefold()):
            site_name = ""
        else:
            site_name = raw_site_name

        account_id = str(
            agent_rt.get("accountId")
            or agent_det.get("accountId")
            or record.get("accountId")
            or record.get("account_id")
            or ""
        ).strip()
        account_name = str(
            agent_rt.get("accountName")
            or agent_det.get("accountName")
            or record.get("accountName")
            or record.get("account_name")
            or ""
        ).strip()
        agent_id = str(
            agent_rt.get("agentId")
            or agent_det.get("agentId")
            or record.get("agentId")
            or record.get("agent_id")
            or ""
        ).strip()
        external_id = str(record.get("externalId") or "").strip()

        site_entry: Mapping[str, Any] | None = None
        if site_lookup:
            if site_id and site_id in site_lookup:
                site_entry = site_lookup[site_id]
            elif agent_id and f"agent:{agent_id}" in site_lookup:
                site_entry = site_lookup[f"agent:{agent_id}"]
        if isinstance(site_entry, Mapping):
            if not site_id:
                site_id = str(site_entry.get("siteId") or site_entry.get("id") or "").strip()
            if not site_name:
                cand_name = str(
                    site_entry.get("name")
                    or site_entry.get("siteName")
                    or site_entry.get("site_name")
                    or ""
                ).strip()
                if cand_name and (not site_id or cand_name.casefold() != site_id.casefold()):
                    site_name = cand_name
            if not account_id:
                account_id = str(
                    site_entry.get("accountId") or site_entry.get("account_id") or ""
                ).strip()
            if not account_name:
                account_name = str(
                    site_entry.get("accountName") or site_entry.get("account_name") or ""
                ).strip()
            if not external_id:
                external_id = str(site_entry.get("externalId") or "").strip()

        tier, site_code, tenant_id = self.classify_site(site_name, site_id=site_id or None)

        title = str(
            rule_info.get("name")
            or threat_info.get("threatName")
            or record.get("threatName")
            or record.get("title")
            or rec_id
        ).strip()
        severity = str(
            rule_info.get("severity")
            or threat_info.get("confidenceLevel")
            or record.get("severity")
            or "-"
        ).strip()
        confidence = str(
            threat_info.get("confidenceLevel")
            or rule_info.get("severity")
            or record.get("confidenceLevel")
            or ""
        ).strip()
        incident_status = str(
            alert_info.get("incidentStatus")
            or threat_info.get("incidentStatus")
            or record.get("incidentStatus")
            or "unresolved"
        ).strip().lower()
        analyst_verdict = str(
            alert_info.get("analystVerdict")
            or threat_info.get("analystVerdict")
            or record.get("analystVerdict")
            or "undefined"
        ).strip().lower()
        raw_top_mit = record.get("mitigationStatus")
        mitigation_status = str(
            threat_info.get("mitigationStatus")
            or (raw_top_mit if isinstance(raw_top_mit, str) else "")
            or ("cloud_alert" if kind == "cloud_alert" else "-")
        ).strip()
        computer_name = str(
            agent_rt.get("agentComputerName")
            or agent_det.get("agentComputerName")
            or record.get("agentComputerName")
            or record.get("computerName")
            or "-"
        ).strip()
        sha1 = str(
            threat_info.get("sha1")
            or proc_info.get("fileHashSha1")
            or record.get("sha1")
            or ""
        ).strip().lower()
        sha256 = str(
            threat_info.get("sha256")
            or proc_info.get("fileHashSha256")
            or record.get("sha256")
            or ""
        ).strip().lower()
        file_path = str(
            threat_info.get("filePath")
            or proc_info.get("filePath")
            or record.get("filePath")
            or ""
        ).strip()
        command_line = str(
            proc_info.get("commandline")
            or threat_info.get("originatorProcess")
            or record.get("commandLine")
            or ""
        ).strip()
        username = str(
            proc_info.get("user")
            or agent_rt.get("agentLastLoggedInUserName")
            or record.get("username")
            or ""
        ).strip()
        created_at = str(
            alert_info.get("createdAt")
            or threat_info.get("createdAt")
            or record.get("createdAt")
            or ""
        ).strip()
        note_exists = bool(threat_info.get("noteExists") or record.get("noteExists"))
        inline_notes = merge_normalized_notes(
            record.get("notes"),
            threat_info.get("notes"),
            default_source="sentinelone",
        )
        notes_count, latest_note = summarize_notes(inline_notes)
        assigned_to = str(
            record.get("assignedTo")
            or record.get("assignee")
            or threat_info.get("assignedTo")
            or ""
        ).strip()

        return {
            "id": rec_id,
            "recordType": kind,
            "title": title,
            "severity": severity,
            "confidenceLevel": confidence,
            "incidentStatus": incident_status,
            "analystVerdict": analyst_verdict,
            "mitigationStatus": mitigation_status,
            "siteId": site_id,
            "siteName": site_name,
            "accountId": account_id,
            "tier": tier,
            "siteCode": site_code,
            "tenantId": tenant_id,
            "computerName": computer_name,
            "sha1": sha1,
            "sha256": sha256,
            "filePath": file_path,
            "commandLine": command_line,
            "username": username,
            "createdAt": created_at,
            "noteExists": note_exists or notes_count > 0,
            "notes": inline_notes,
            "notes_count": notes_count,
            "latest_note": latest_note,
            "assignedTo": assigned_to,
            "raw": dict(record),
        }


    def list_unified_alerts(
        self,
        *,
        include_threats: bool = True,
        include_cloud_alerts: bool = True,
        query: str | None = None,
        incident_statuses: Sequence[str] | str | None = None,
        analyst_verdicts: Sequence[str] | str | None = None,
        account_ids: Sequence[str] | str | None = None,
        site_ids: Sequence[str] | str | None = None,
        sites: Sequence[Mapping[str, Any]] | None = None,
        created_after: str | None = None,
        created_before: str | None = None,
        sort_order: str = "desc",
        limit: int | None = None,
        max_pages: int | None = None,
        on_page: Callable[[int, int | None], None] | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch and normalize endpoint threats and/or Cloud/STAR alerts together."""
        clean_order = sort_order.strip().lower()
        if clean_order not in SORT_ORDERS:
            raise ValueError(
                f"Invalid sort_order {sort_order!r}. Expected one of: {', '.join(sorted(SORT_ORDERS))}."
            )

        site_lookup: dict[str, Mapping[str, Any]] = {}
        if sites:
            for site in sites:
                sid = str(site.get("id") or "").strip()
                if sid:
                    site_lookup[sid] = site

        loaded_counts = {"threats": 0, "cloud": 0}
        total_counts: dict[str, int | None] = {"threats": None, "cloud": None}
        progress_lock = threading.Lock()

        def _emit_unified_progress(source: str, count: int, total: int | None) -> None:
            with progress_lock:
                loaded_counts[source] = count
                total_counts[source] = total
                if on_page is None:
                    return
                combined_loaded = loaded_counts["threats"] + loaded_counts["cloud"]
                known_totals = [t for t in total_counts.values() if t is not None]
                combined_total = sum(known_totals) if known_totals else None
                on_page(combined_loaded, combined_total)

        def _fetch_threats() -> list[dict[str, Any]]:
            return self.list_threats(
                query=query,
                incident_statuses=incident_statuses,
                analyst_verdicts=analyst_verdicts,
                account_ids=account_ids,
                site_ids=site_ids,
                created_after=created_after,
                created_before=created_before,
                sort_order=clean_order,
                limit=limit,
                max_pages=max_pages,
                on_page=(
                    (lambda cnt, tot: _emit_unified_progress("threats", cnt, tot))
                    if on_page is not None
                    else None
                ),
            )

        def _fetch_cloud() -> list[dict[str, Any]]:
            return self.list_cloud_alerts(
                query=query,
                incident_statuses=incident_statuses,
                analyst_verdicts=analyst_verdicts,
                account_ids=account_ids,
                site_ids=site_ids,
                created_after=created_after,
                created_before=created_before,
                sort_order=clean_order,
                limit=limit,
                max_pages=max_pages,
                on_page=(
                    (lambda cnt, tot: _emit_unified_progress("cloud", cnt, tot))
                    if on_page is not None
                    else None
                ),
            )

        threats_raw: list[dict[str, Any]] = []
        cloud_raw: list[dict[str, Any]] = []
        if include_threats and include_cloud_alerts:
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                threats_fut = pool.submit(_fetch_threats)
                cloud_fut = pool.submit(_fetch_cloud)
                threats_raw = threats_fut.result()
                cloud_raw = cloud_fut.result()
        elif include_threats:
            threats_raw = _fetch_threats()
        elif include_cloud_alerts:
            cloud_raw = _fetch_cloud()

        unified: list[dict[str, Any]] = []
        for item in threats_raw:
            unified.append(
                self.normalize_alert(item, source_kind="threat", site_lookup=site_lookup)
            )
        for item in cloud_raw:
            unified.append(
                self.normalize_alert(item, source_kind="cloud_alert", site_lookup=site_lookup)
            )

        if unified:
            from soclens.connectors.sentinelone.site_mapper import (
                _is_real_site_name,
                build_s1_self_index,
                extract_s1_record_identifiers,
            )

            site_entries: list[Mapping[str, Any]] = []
            if site_lookup:
                for sk, sv in site_lookup.items():
                    if not isinstance(sv, Mapping) or str(sk).startswith("agent:"):
                        continue
                    entry_copy = dict(sv)
                    entry_copy.setdefault("id", str(sk))
                    site_entries.append(entry_copy)

            self_idx = build_s1_self_index(unified, sites=site_entries or None)
            for idx_i, u_item in enumerate(unified):
                cur_sid = str(u_item.get("siteId") or "").strip()
                cur_sname = str(u_item.get("siteName") or "").strip()
                if _is_real_site_name(cur_sname, cur_sid):
                    continue
                ident = extract_s1_record_identifiers(u_item)
                match = (
                    (ident.site_id and self_idx["by_site_id"].get(ident.site_id))
                    or (ident.agent_id and self_idx["by_agent_id"].get(ident.agent_id))
                    or (ident.fqdn and self_idx["by_fqdn"].get(ident.fqdn))
                    or (ident.short_host and self_idx["by_short_host"].get(ident.short_host))
                )
                if not isinstance(match, Mapping):
                    continue
                resolved_sid = str(match.get("site_id") or cur_sid).strip()
                resolved_sname = str(match.get("site_name") or "").strip()
                if not _is_real_site_name(resolved_sname, resolved_sid):
                    continue
                resolved_acc = str(
                    u_item.get("accountId") or match.get("account_id") or ""
                ).strip()
                tier, site_code, tenant_id = self.classify_site(
                    resolved_sname,
                    site_id=resolved_sid or None,
                )
                updated = dict(u_item)
                updated["siteId"] = resolved_sid
                updated["siteName"] = resolved_sname
                if resolved_acc:
                    updated["accountId"] = resolved_acc
                updated["tier"] = tier
                if site_code is not None:
                    updated["siteCode"] = site_code
                if tenant_id:
                    updated["tenantId"] = tenant_id
                elif updated.get("tenantId") is None:
                    updated["tenantId"] = None
                unified[idx_i] = updated

        return sort_s1_records_newest_first(unified, descending=(clean_order == "desc"))


    def group_alerts(
        self,
        alerts: Sequence[Mapping[str, Any]],
        *,
        mode: str = "flat",
    ) -> dict[str, list[dict[str, Any]]]:
        """Group alerts under ``flat``, ``tier``, ``site``, or ``tier_hash``."""
        clean_mode = mode.strip().lower()
        if clean_mode not in ALERT_GROUPING_MODES:
            raise ValueError(
                f"Invalid grouping mode {mode!r}. "
                f"Expected one of: {', '.join(sorted(ALERT_GROUPING_MODES))}."
            )
        normalized = [
            dict(a)
            if ("tier" in a and "recordType" in a and "sha1" in a)
            else self.normalize_alert(a)
            for a in alerts
        ]
        if not normalized:
            return {}
        if clean_mode == "flat":
            return {"All Alerts": normalized}

        grouped: dict[str, list[dict[str, Any]]] = {}
        for item in normalized:
            tier = str(item.get("tier") or self.tier_config.default_tier)
            site_label = str(item.get("siteName") or item.get("siteId") or "Unknown Site")
            sha1 = str(item.get("sha1") or "").strip().lower()
            if clean_mode == "tier":
                key = tier
            elif clean_mode == "site":
                key = site_label
            else:  # tier_hash — strictly partitioned per tier
                key = f"{tier} | {sha1 or 'no-sha1'}"
            grouped.setdefault(key, []).append(item)
        return grouped
