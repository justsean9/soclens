"""Splunk ES notables, correlation searches, and detection management mixin."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, Literal
from urllib.parse import quote

from soclens.connectors.splunk import _safe_bool
from soclens.connectors.splunk_es.detection_validation import (
    _DETECTION_BOOL_FIELDS,
    _DETECTION_FIELD_ALIASES,
    _DETECTION_JSON_FIELDS,
    _encode_ns_segment,
    _parse_json_field,
    _validate_detection_spl,
    validate_backfill_window,
)
from soclens.connectors.splunk_es.mc_schema_findings_mixin import SplunkESMCSchemaFindingsMixin
from soclens.connectors.splunk_es.models_normalizers import (
    NOTABLE_STATUS_LABELS,
    NOTABLE_URGENCIES,
    SPLUNK_ES_APP,
    SplunkESError,
    _escape_spl_string,
    _normalize_notable_row,
    _raise_for_es_response,
    normalize_notable_status,
)


class SplunkESNotablesDetectionsMixin(SplunkESMCSchemaFindingsMixin):
    """Mixin for legacy notables, correlation searches, and ES detections."""

    def list_notables(
        self,
        *,
        earliest: str = "-24h",
        latest: str = "now",
        urgency: str | None = None,
        status: str | None = None,
        owner: str | None = None,
        rule_name: str | None = None,
        search_text: str | None = None,
        limit: int = 100,
        timeout: int = 120,
    ) -> list[dict[str, Any]]:
        """Query Splunk ES Notable Events using the `` `notable` `` SPL macro."""
        safe_limit = max(1, int(limit))
        clauses: list[str] = ["`notable`"]

        if urgency and urgency.strip():
            clean_urgency = urgency.strip().lower()
            if clean_urgency not in NOTABLE_URGENCIES:
                raise ValueError(
                    f"Unsupported urgency '{urgency}'. "
                    f"Valid urgencies: {', '.join(NOTABLE_URGENCIES)}."
                )
            clauses.append(f'| search urgency="{_escape_spl_string(clean_urgency)}"')

        if status is not None and str(status).strip():
            status_code = normalize_notable_status(status)
            status_lbl = NOTABLE_STATUS_LABELS[status_code]
            clauses.append(
                f'| search (status={status_code} OR status_label="{_escape_spl_string(status_lbl)}")'
            )

        if owner and owner.strip():
            clauses.append(f'| search owner="{_escape_spl_string(owner)}"')

        if rule_name and rule_name.strip():
            clauses.append(f'| search rule_name="*{_escape_spl_string(rule_name)}*"')

        if search_text and search_text.strip():
            clauses.append(f'| search "*{_escape_spl_string(search_text)}*"')

        clauses.append(f"| head {safe_limit}")
        spl = " ".join(clauses)

        res = self.client.run_search(
            spl,
            earliest=earliest,
            latest=latest,
            app=self.app,
            count=safe_limit,
            timeout=timeout,
        )
        if res.get("status") != "success":
            raise SplunkESError(
                str(res.get("error_message") or "Failed to query Splunk ES notable events."),
                messages=list(res.get("messages") or []),
            )
        rows = res.get("results") or []
        return [_normalize_notable_row(row) for row in rows if isinstance(row, dict)]


    def update_notable(
        self,
        event_ids: list[str],
        *,
        status: int | str | None = None,
        urgency: str | None = None,
        owner: str | None = None,
        disposition: str | None = None,
        comment: str | None = None,
        step_through_in_progress: bool = True,
    ) -> dict[str, Any]:
        """Update one or more Splunk ES notable events via ``/services/notable_update``."""
        clean_ids = [str(eid).strip() for eid in event_ids if str(eid).strip()]
        if not clean_ids:
            raise ValueError("At least one notable event_id is required.")

        payload: dict[str, Any] = {"ruleUIDs": clean_ids}
        has_mutation = False

        if status is not None and str(status).strip() != "":
            status_raw = str(status).strip()
            if step_through_in_progress and self.is_closed_status(status_raw):
                self.update_notable(
                    clean_ids,
                    status=2,
                    owner=owner,
                    step_through_in_progress=False,
                )
            try:
                payload["status"] = str(normalize_notable_status(status))
            except ValueError:
                _, resolved_code = self._resolve_status_label_and_code(status)
                if resolved_code.isdigit():
                    payload["status"] = resolved_code
                else:
                    raise
            has_mutation = True

        if urgency is not None and urgency.strip():
            clean_urgency = urgency.strip().lower()
            if clean_urgency not in NOTABLE_URGENCIES:
                raise ValueError(
                    f"Unsupported urgency '{urgency}'. "
                    f"Valid urgencies: {', '.join(NOTABLE_URGENCIES)}."
                )
            payload["urgency"] = clean_urgency
            has_mutation = True

        if owner is not None and owner.strip():
            payload["newOwner"] = owner.strip()
            has_mutation = True

        if disposition is not None and disposition.strip():
            payload["disposition"] = disposition.strip()
            has_mutation = True

        if comment is not None and comment.strip():
            payload["comment"] = comment.strip()
            has_mutation = True

        if not has_mutation:
            raise ValueError(
                "At least one update field (status, urgency, owner, disposition, or comment) "
                "must be provided."
            )

        endpoint = "/services/notable_update?output_mode=json"
        response = self.client._request("POST", endpoint, data=payload)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, "update notable event(s)")

        try:
            body = response.json()
        except ValueError:
            body = {"success": True, "ruleUIDs": clean_ids}
        if not isinstance(body, dict):
            return {"success": True, "ruleUIDs": clean_ids, "response": body}
        return body


    def list_correlation_searches(
        self,
        search_filter: str | None = None,
        count: int = 200,
    ) -> list[dict[str, Any]]:
        """List Splunk ES correlation searches from saved searches."""
        safe_count = max(0, int(count))
        endpoint = (
            f"/servicesNS/nobody/{SPLUNK_ES_APP}/saved/searches"
            f"?output_mode=json&count={safe_count}"
        )
        response = self.client._request("GET", endpoint)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, "list correlation searches")

        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned when listing correlation searches: {exc}",
                endpoint=endpoint,
            ) from exc

        entries = payload.get("entry", []) if isinstance(payload, dict) else []
        needle = search_filter.strip().lower() if search_filter else ""
        results: list[dict[str, Any]] = []

        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                content = entry.get("content")
                if not isinstance(content, dict):
                    content = {}
                acl = entry.get("acl")
                if not isinstance(acl, dict):
                    acl = {}

                action_notable = _safe_bool(content.get("action.notable"), False)
                action_risk = _safe_bool(content.get("action.risk"), False)
                corr_enabled = _safe_bool(content.get("action.correlationsearch.enabled"), False)
                if not (action_notable or action_risk or corr_enabled):
                    continue

                name = str(entry.get("name") or "")
                label = str(content.get("action.correlationsearch.label") or name)
                description = str(content.get("description") or "")
                search_spl = str(content.get("search") or "")

                if needle and not (
                    needle in name.lower()
                    or needle in label.lower()
                    or needle in description.lower()
                    or needle in search_spl.lower()
                ):
                    continue

                disabled = _safe_bool(content.get("disabled"), False)
                results.append(
                    {
                        "name": name,
                        "label": label,
                        "app": str(acl.get("app") or SPLUNK_ES_APP),
                        "description": description,
                        "search": search_spl,
                        "cron_schedule": str(content.get("cron_schedule") or ""),
                        "disabled": disabled,
                        "enabled": not disabled,
                        "action_notable": action_notable,
                        "action_risk": action_risk,
                        "security_domain": str(
                            content.get("action.notable.param.security_domain") or ""
                        ),
                        "severity": str(content.get("action.notable.param.severity") or ""),
                        "raw": content,
                    }
                )
        return results


    def set_correlation_search_enabled(self, name: str, enabled: bool) -> dict[str, Any]:
        """Enable or disable a Splunk ES correlation search by name."""
        clean_name = str(name).strip()
        if not clean_name:
            raise ValueError("Correlation search name is required.")
        quoted_name = quote(clean_name, safe="")
        endpoint = (
            f"/servicesNS/nobody/{SPLUNK_ES_APP}/saved/searches/{quoted_name}?output_mode=json"
        )
        disabled_val = "0" if enabled else "1"
        response = self.client._request("POST", endpoint, data={"disabled": disabled_val})
        if response.status_code not in (200, 201):
            _raise_for_es_response(
                response,
                endpoint,
                f"{'enable' if enabled else 'disable'} correlation search '{clean_name}'",
            )
        try:
            body = response.json()
        except ValueError:
            body = {}
        return {
            "name": clean_name,
            "enabled": bool(enabled),
            "disabled": not bool(enabled),
            "response": body,
        }


    @staticmethod
    def _normalize_detection_fields(fields: Mapping[str, Any]) -> dict[str, str]:
        normalized: dict[str, Any] = {}
        for raw_key, raw_val in fields.items():
            key = str(raw_key or "").strip()
            if not key or raw_val is None:
                continue
            target_key = _DETECTION_FIELD_ALIASES.get(key, key)
            normalized[target_key] = raw_val

        if "search" in normalized:
            _validate_detection_spl(str(normalized["search"]), allow_collect=True)

        form_data: dict[str, str] = {}
        for key, val in normalized.items():
            if key in _DETECTION_JSON_FIELDS or isinstance(val, (list, dict)):
                form_data[key] = json.dumps(val, ensure_ascii=False)
            elif key in _DETECTION_BOOL_FIELDS or isinstance(val, bool):
                form_data[key] = "1" if _safe_bool(val, False) else "0"
            else:
                form_data[key] = str(val)
        return form_data


    @staticmethod
    def _detect_action_capabilities(content: Mapping[str, Any]) -> tuple[bool, bool]:
        notable_keys_present = any(
            content.get(k) is not None and str(content.get(k)).strip() != ""
            for k in ("action.notable", "action.test_notable")
        )
        has_notable = _safe_bool(content.get("action.notable"), False) or _safe_bool(
            content.get("action.test_notable"), False
        )
        has_risk = (
            _safe_bool(content.get("action.risk"), False)
            or _safe_bool(content.get("action.test_risk"), False)
            or bool(str(content.get("action.risk.param._risk") or "").strip())
            or bool(str(content.get("action.risk.param._risk_message") or "").strip())
        )
        if not has_notable and not notable_keys_present:
            if str(content.get("action.notable.param.rule_title") or "").strip():
                has_notable = True
        if not has_notable and not has_risk:
            has_notable = True
        return has_notable, has_risk


    def list_es_detections(
        self,
        *,
        app: str = "-",
        owner: str = "-",
        search_filter: str | None = None,
        count: int = 250,
    ) -> list[dict[str, Any]]:
        """List Splunk ES 8.5–8.8 Event-Based and Finding-Based Detections across apps."""
        safe_count = max(0, int(count))
        q_owner = _encode_ns_segment(owner, default="-")
        q_app = _encode_ns_segment(app, default="-")
        endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches?output_mode=json&count={safe_count}"
        response = self.client._request("GET", endpoint)
        if response.status_code != 200:
            _raise_for_es_response(response, endpoint, "list ES detections")

        try:
            payload = response.json()
        except ValueError as exc:
            raise SplunkESError(
                f"Invalid JSON returned when listing ES detections: {exc}",
                endpoint=endpoint,
            ) from exc

        entries = payload.get("entry", []) if isinstance(payload, dict) else []
        needle = search_filter.strip().lower() if search_filter else ""
        results: list[dict[str, Any]] = []

        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                content = entry.get("content")
                if not isinstance(content, dict):
                    content = {}
                acl = entry.get("acl")
                if not isinstance(acl, dict):
                    acl = {}

                corr_enabled = _safe_bool(content.get("action.correlationsearch.enabled"), False)
                corr_label = str(content.get("action.correlationsearch.label") or "").strip()
                action_notable = _safe_bool(content.get("action.notable"), False)
                action_risk = _safe_bool(content.get("action.risk"), False)
                action_test_notable = _safe_bool(content.get("action.test_notable"), False)
                action_test_risk = _safe_bool(content.get("action.test_risk"), False)

                if not (
                    corr_enabled
                    or corr_label
                    or action_notable
                    or action_risk
                    or action_test_notable
                    or action_test_risk
                ):
                    continue

                name = str(entry.get("name") or "")
                label = corr_label or name
                det_app = str(acl.get("app") or (app if app != "-" else SPLUNK_ES_APP))
                det_owner = str(acl.get("owner") or (owner if owner != "-" else "nobody"))
                description = str(content.get("description") or "")
                search_spl = str(content.get("search") or "")

                if needle and not (
                    needle in name.lower()
                    or needle in label.lower()
                    or needle in description.lower()
                    or needle in search_spl.lower()
                    or needle in det_app.lower()
                ):
                    continue

                disabled = _safe_bool(content.get("disabled"), False)
                if disabled:
                    operational_mode = "Off"
                elif (action_test_notable or action_test_risk) and not (action_notable or action_risk):
                    operational_mode = "Testing"
                else:
                    operational_mode = "On"

                search_low = search_spl.lower()
                is_fbd = any(
                    tok in search_low
                    for tok in (
                        "index=risk",
                        "index=\"risk\"",
                        "risk.all_risk",
                        "common_fbd_fields",
                        "is_finding_group",
                    )
                )
                detection_type = "FBD" if is_fbd else "EBD"

                rba_modifiers = _parse_json_field(content.get("action.risk.param._risk"), [])
                annotations = _parse_json_field(
                    content.get("action.correlationsearch.annotations"), {}
                )
                drilldown_searches = _parse_json_field(
                    content.get("action.notable.param.drilldown_searches"), []
                )
                version = str(
                    content.get("action.correlationsearch.version")
                    or (annotations.get("version") if isinstance(annotations, dict) else "")
                    or "1.0"
                ).strip()

                results.append(
                    {
                        "id": f"{det_app}/{name}",
                        "name": name,
                        "label": label,
                        "app": det_app,
                        "owner": det_owner,
                        "detection_type": detection_type,
                        "operational_mode": operational_mode,
                        "disabled": disabled,
                        "enabled": not disabled,
                        "is_scheduled": _safe_bool(content.get("is_scheduled"), False),
                        "search": search_spl,
                        "description": description,
                        "cron_schedule": str(content.get("cron_schedule") or ""),
                        "allow_skew": str(content.get("allow_skew") or ""),
                        "earliest_time": str(content.get("dispatch.earliest_time") or ""),
                        "latest_time": str(content.get("dispatch.latest_time") or ""),
                        "throttle": {
                            "suppress": _safe_bool(content.get("alert.suppress"), False),
                            "fields": str(content.get("alert.suppress.fields") or ""),
                            "period": str(content.get("alert.suppress.period") or ""),
                        },
                        "finding_params": {
                            "rule_title": str(content.get("action.notable.param.rule_title") or ""),
                            "rule_description": str(
                                content.get("action.notable.param.rule_description") or ""
                            ),
                            "severity": str(content.get("action.notable.param.severity") or ""),
                            "security_domain": str(
                                content.get("action.notable.param.security_domain") or ""
                            ),
                            "drilldown_name": str(
                                content.get("action.notable.param.drilldown_name") or ""
                            ),
                            "drilldown_search": str(
                                content.get("action.notable.param.drilldown_search") or ""
                            ),
                            "drilldown_searches": drilldown_searches,
                            "next_steps": str(content.get("action.notable.param.next_steps") or ""),
                        },
                        "rba_modifiers": rba_modifiers,
                        "annotations": annotations,
                        "version": version,
                        "action_notable": action_notable,
                        "action_risk": action_risk,
                        "action_test_notable": action_test_notable,
                        "action_test_risk": action_test_risk,
                        "raw": content,
                    }
                )
        return results


    def set_detection_operational_mode(
        self,
        name: str,
        mode: Literal["On", "Testing", "Off"],
        *,
        app: str = SPLUNK_ES_APP,
        owner: str = "nobody",
    ) -> dict[str, Any]:
        """Set a detection's operational mode (``On`` / ``Testing`` / ``Off``) via ``POST``."""
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("Detection name is required.")
        if mode not in ("On", "Testing", "Off"):
            raise ValueError(f"Unsupported operational mode {mode!r}; expected On, Testing, or Off.")
        clean_app = str(app or "").strip()
        clean_owner = str(owner or "").strip()
        if not clean_app or clean_app == "-":
            raise ValueError("A concrete Splunk app name is required for detection mutations.")
        if not clean_owner or clean_owner == "-":
            raise ValueError("A concrete Splunk owner (e.g. 'nobody') is required for detection mutations.")

        q_owner = quote(clean_owner, safe="")
        q_app = quote(clean_app, safe="")
        q_name = quote(clean_name, safe="")
        endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches/{q_name}?output_mode=json"

        get_resp = self.client._request("GET", endpoint)
        if get_resp.status_code != 200:
            _raise_for_es_response(get_resp, endpoint, f"inspect ES detection '{clean_name}'")
        try:
            get_payload = get_resp.json()
        except ValueError:
            get_payload = {}
        entries = get_payload.get("entry") if isinstance(get_payload, dict) else None
        content: Mapping[str, Any] = {}
        if isinstance(entries, list) and entries and isinstance(entries[0], Mapping):
            raw_content = entries[0].get("content")
            if isinstance(raw_content, Mapping):
                content = raw_content

        has_notable, has_risk = self._detect_action_capabilities(content)

        if mode == "Off":
            form_data: dict[str, str] = {"disabled": "1"}
        elif mode == "Testing":
            form_data = {
                "disabled": "0",
                "is_scheduled": "1",
                "action.notable": "0",
                "action.risk": "0",
                "action.test_notable": "1" if has_notable else "0",
                "action.test_risk": "1" if has_risk else "0",
            }
        else:
            form_data = {
                "disabled": "0",
                "is_scheduled": "1",
                "action.notable": "1" if has_notable else "0",
                "action.risk": "1" if has_risk else "0",
                "action.test_notable": "0",
                "action.test_risk": "0",
            }

        post_resp = self.client._request("POST", endpoint, data=form_data)
        if post_resp.status_code not in (200, 201):
            _raise_for_es_response(
                post_resp, endpoint, f"set operational mode '{mode}' on ES detection '{clean_name}'"
            )
        try:
            post_body = post_resp.json()
        except ValueError:
            post_body = {}

        return {
            "name": clean_name,
            "app": clean_app,
            "owner": clean_owner,
            "mode": mode,
            "operational_mode": mode,
            "has_notable": has_notable,
            "has_risk": has_risk,
            "disabled": mode == "Off",
            "enabled": mode != "Off",
            "payload": form_data,
            "response": post_body,
        }


    def update_es_detection(
        self,
        name: str,
        fields: Mapping[str, Any],
        *,
        app: str = SPLUNK_ES_APP,
        owner: str = "nobody",
    ) -> dict[str, Any]:
        """Update an existing Splunk ES detection stanza via ``POST`` (never ``PUT``)."""
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("Detection name is required.")
        if not isinstance(fields, Mapping) or not fields:
            raise ValueError("At least one field update is required.")
        clean_app = str(app or "").strip()
        clean_owner = str(owner or "").strip()
        if not clean_app or clean_app == "-":
            raise ValueError("A concrete Splunk app name is required for detection updates.")
        if not clean_owner or clean_owner == "-":
            raise ValueError("A concrete Splunk owner is required for detection updates.")

        form_data = self._normalize_detection_fields(fields)
        if not form_data:
            raise ValueError("No valid fields provided to update ES detection.")

        q_owner = quote(clean_owner, safe="")
        q_app = quote(clean_app, safe="")
        q_name = quote(clean_name, safe="")
        endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches/{q_name}?output_mode=json"
        response = self.client._request("POST", endpoint, data=form_data)
        if response.status_code not in (200, 201):
            _raise_for_es_response(response, endpoint, f"update ES detection '{clean_name}'")
        try:
            body = response.json()
        except ValueError:
            body = {}
        return {
            "name": clean_name,
            "app": clean_app,
            "owner": clean_owner,
            "updated_fields": sorted(form_data.keys()),
            "payload": form_data,
            "response": body,
        }


    def clone_es_detection_version(
        self,
        name: str,
        new_version_label: str,
        overrides: Mapping[str, Any] | None = None,
        *,
        app: str = SPLUNK_ES_APP,
        owner: str = "nobody",
    ) -> dict[str, Any]:
        """Clone a detection stanza into a versioned ``Testing`` draft via ``POST``."""
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("Source detection name is required.")
        clean_ver = str(new_version_label or "").strip()
        if not clean_ver:
            raise ValueError("new_version_label is required.")
        clean_app = str(app or "").strip()
        clean_owner = str(owner or "").strip()
        if not clean_app or clean_app == "-":
            raise ValueError("A concrete Splunk app name is required for cloning detections.")
        if not clean_owner or clean_owner == "-":
            raise ValueError("A concrete Splunk owner is required for cloning detections.")

        q_owner = quote(clean_owner, safe="")
        q_app = quote(clean_app, safe="")
        q_name = quote(clean_name, safe="")
        get_endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches/{q_name}?output_mode=json"
        get_resp = self.client._request("GET", get_endpoint)
        if get_resp.status_code != 200:
            _raise_for_es_response(get_resp, get_endpoint, f"read source ES detection '{clean_name}'")
        try:
            get_payload = get_resp.json()
        except ValueError:
            get_payload = {}
        entries = get_payload.get("entry") if isinstance(get_payload, dict) else None
        source_content: Mapping[str, Any] = {}
        if isinstance(entries, list) and entries and isinstance(entries[0], Mapping):
            raw_content = entries[0].get("content")
            if isinstance(raw_content, Mapping):
                source_content = raw_content

        copy_keys = (
            "search",
            "description",
            "cron_schedule",
            "allow_skew",
            "schedule_priority",
            "realtime_schedule",
            "dispatch.earliest_time",
            "dispatch.latest_time",
            "alert_type",
            "alert_comparator",
            "alert_threshold",
            "alert_condition",
            "alert.digest_mode",
            "alert.suppress",
            "alert.suppress.fields",
            "alert.suppress.period",
            "action.correlationsearch.enabled",
            "action.correlationsearch.label",
            "action.correlationsearch.annotations",
            "action.notable.param.rule_title",
            "action.notable.param.rule_description",
            "action.notable.param.security_domain",
            "action.notable.param.severity",
            "action.notable.param.drilldown_name",
            "action.notable.param.drilldown_search",
            "action.notable.param.drilldown_searches",
            "action.notable.param.next_steps",
            "action.notable.param.recommended_actions",
            "action.risk.param._risk_message",
            "action.risk.param._risk",
            "action.risk.param._risk_score",
        )
        base_fields: dict[str, Any] = {}
        for k in copy_keys:
            if k in source_content and source_content[k] is not None and str(source_content[k]) != "":
                base_fields[k] = source_content[k]

        override_dict = dict(overrides) if overrides else {}
        custom_clone_name = str(override_dict.pop("name", "") or "").strip()
        clone_name = custom_clone_name or f"{clean_name} - {clean_ver}"

        merged_raw: dict[str, Any] = dict(base_fields)
        merged_raw.update(override_dict)
        form_data = self._normalize_detection_fields(merged_raw)

        # Determine notable vs risk intent from combined source + overrides
        combined_for_intent: dict[str, Any] = dict(source_content)
        combined_for_intent.update(form_data)
        has_notable, has_risk = self._detect_action_capabilities(combined_for_intent)

        # Force SA-TestModeControl Testing mode on cloned version
        form_data["name"] = clone_name
        form_data["disabled"] = "0"
        form_data["is_scheduled"] = "1"
        form_data["action.correlationsearch.enabled"] = "1"
        form_data["action.correlationsearch.version"] = clean_ver
        form_data["action.notable"] = "0"
        form_data["action.risk"] = "0"
        form_data["action.test_notable"] = "1" if has_notable else "0"
        form_data["action.test_risk"] = "1" if has_risk else "0"

        annotations = _parse_json_field(form_data.get("action.correlationsearch.annotations"), {})
        if not isinstance(annotations, dict):
            annotations = {}
        annotations["version"] = clean_ver
        form_data["action.correlationsearch.annotations"] = json.dumps(
            annotations, ensure_ascii=False
        )

        create_endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches?output_mode=json"
        post_resp = self.client._request("POST", create_endpoint, data=form_data)
        if post_resp.status_code not in (200, 201):
            _raise_for_es_response(
                post_resp, create_endpoint, f"clone ES detection '{clean_name}' as '{clone_name}'"
            )
        try:
            post_body = post_resp.json()
        except ValueError:
            post_body = {}
        return {
            "source_name": clean_name,
            "name": clone_name,
            "version": clean_ver,
            "operational_mode": "Testing",
            "app": clean_app,
            "owner": clean_owner,
            "payload": form_data,
            "response": post_body,
        }


    def dispatch_es_detection_backfill(
        self,
        name: str,
        earliest_time: str,
        latest_time: str,
        *,
        app: str = SPLUNK_ES_APP,
        owner: str = "nobody",
        trigger_actions: bool = True,
    ) -> dict[str, Any]:
        """Dispatch a bounded (<= 7 day) historical backfill run for an ES detection via ``POST``."""
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("Detection name is required.")
        clean_app = str(app or "").strip()
        clean_owner = str(owner or "").strip()
        if not clean_app or clean_app == "-":
            raise ValueError("A concrete Splunk app name is required for backfill dispatch.")
        if not clean_owner or clean_owner == "-":
            raise ValueError("A concrete Splunk owner is required for backfill dispatch.")

        earliest_dt, latest_dt = validate_backfill_window(earliest_time, latest_time)

        q_owner = quote(clean_owner, safe="")
        q_app = quote(clean_app, safe="")
        q_name = quote(clean_name, safe="")
        endpoint = f"/servicesNS/{q_owner}/{q_app}/saved/searches/{q_name}/dispatch?output_mode=json"
        form_data = {
            "dispatch.earliest_time": str(earliest_time).strip(),
            "dispatch.latest_time": str(latest_time).strip(),
            "trigger_actions": "1" if trigger_actions else "0",
            "force_dispatch": "1",
        }
        response = self.client._request("POST", endpoint, data=form_data)
        if response.status_code not in (200, 201):
            _raise_for_es_response(
                response, endpoint, f"dispatch backfill for ES detection '{clean_name}'"
            )
        try:
            body = response.json()
        except ValueError:
            body = {}
        return {
            "name": clean_name,
            "app": clean_app,
            "owner": clean_owner,
            "sid": str(body.get("sid") or "") if isinstance(body, dict) else "",
            "earliest_time": str(earliest_time).strip(),
            "latest_time": str(latest_time).strip(),
            "window_seconds": round((latest_dt - earliest_dt).total_seconds(), 3),
            "trigger_actions": bool(trigger_actions),
            "payload": form_data,
            "response": body,
        }
