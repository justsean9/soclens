"""pySigma Splunk pipeline builder, SPL normalizer, and savedsearch stanza renderer."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml
from sigma.pipelines.splunk import (
    splunk_cim_data_model,
    splunk_windows_pipeline,
    splunk_windows_sysmon_acceleration_keywords,
)
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddConditionTransformation,
    FieldMappingTransformation,
)

from soclens.intel_engines.sigma.config import (
    _DEFAULT_STANZA_PREFIX,
    _SPL_DEFERRED_MULTI_INDEX_RE,
    _SPL_EXISTING_INDEX_RE,
    _SPL_QUOTED_SIMPLE_INDEX_RE,
    _SPL_SEARCH_PREFIX_RE,
    _SPL_TABLE_RE,
    _SPL_TRAILING_TABLE_RE,
    SIGMA_PIPELINES,
    _clean_env_str,
    _dedupe_preserve_order,
    _sanitize_ini_value,
    parse_field_list,
    parse_key_value_mapping,
)
from soclens.intel_engines.sigma.field_mappings import (
    _apply_field_map,
    format_spl_index_clause,
    get_suppress_fields_for_logsource,
    get_table_fields_for_logsource,
    map_logsource_to_index,
    normalize_index_values,
)

logger = logging.getLogger("soclens.intel_engines.sigma")


def _build_logsource_condition(key: str) -> LogsourceCondition | None:
    """Convert a mapping key (e.g. ``windows:security`` or ``default``) into a LogsourceCondition."""
    cleaned = key.strip().lower()
    if not cleaned or cleaned in ("default", "*"):
        return None

    parts = [p.strip() for p in cleaned.split(":") if p.strip()]
    if len(parts) == 3:
        return LogsourceCondition(product=parts[0], service=parts[1], category=parts[2])
    if len(parts) == 2:
        p0, p1 = parts
        known_categories = {
            "process_creation",
            "file_event",
            "file_change",
            "file_delete",
            "file_rename",
            "registry_event",
            "registry_set",
            "registry_add",
            "registry_delete",
            "network_connection",
            "dns_query",
            "dns",
            "proxy",
            "firewall",
            "webserver",
            "create_remote_thread",
            "image_load",
            "pipe_created",
            "driver_load",
            "ps_script",
            "ps_module",
        }
        if p1 in known_categories:
            return LogsourceCondition(product=p0, category=p1)
        return LogsourceCondition(product=p0, service=p1)

    single = parts[0]
    known_products = {"windows", "linux", "unix", "macos", "mac", "aws", "azure", "gcp", "okta", "m365"}
    known_categories_single = {
        "process_creation",
        "file_event",
        "registry_event",
        "network_connection",
        "dns_query",
        "dns",
        "proxy",
        "firewall",
        "webserver",
        "create_remote_thread",
    }
    if single in known_products:
        alias = {"mac": "macos", "unix": "linux"}.get(single, single)
        return LogsourceCondition(product=alias)
    if single in known_categories_single:
        return LogsourceCondition(category=single)
    return LogsourceCondition(service=single)


def build_splunk_pipeline(
    pipeline: str = "splunk_windows",
    *,
    pipeline_path: str | Path | None = None,
    index_spec: str | list[str] | tuple[str, ...] | None = None,
    sourcetype_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    field_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
) -> ProcessingPipeline | None:
    """Build a pySigma ``ProcessingPipeline`` combining built-in Splunk, custom YAML, index, sourcetype, and field rules."""
    pipe_name = (pipeline or "none").strip()
    pipe_lower = pipe_name.lower()

    pipelines: list[ProcessingPipeline] = []

    pre_field_map = parse_key_value_mapping(field_map, lowercase_keys=False)
    is_cim = pipe_lower == "splunk_cim"

    # Apply custom Sigma->Splunk field mappings before splunk_windows_pipeline so
    # overrides such as EventID->event_id win over EventID->EventCode.
    if pre_field_map and not is_cim:
        pre_map: dict[str | None, str | list[str]] = {
            k: v for k, v in pre_field_map.items() if k != "EventCode" or "EventID" in pre_field_map
        }
        if pre_map:
            pipelines.append(
                ProcessingPipeline(
                    name="soclens_pre_field_mappings",
                    priority=10,
                    items=[
                        ProcessingItem(
                            identifier="soclens_custom_field_mapping_pre",
                            transformation=FieldMappingTransformation(pre_map),
                        )
                    ],
                )
            )

    if pipe_lower in ("", "none", "no_pipeline"):
        pass
    elif pipe_lower == "splunk_windows":
        pipelines.append(splunk_windows_pipeline())
    elif pipe_lower == "splunk_windows_sysmon":
        pipelines.append(splunk_windows_pipeline())
        pipelines.append(splunk_windows_sysmon_acceleration_keywords())
    elif pipe_lower == "splunk_cim":
        pipelines.append(splunk_cim_data_model())
    elif pipe_lower.endswith((".yml", ".yaml")) or Path(pipe_name).expanduser().is_file():
        yaml_path = Path(pipe_name).expanduser()
        if not yaml_path.is_file():
            raise FileNotFoundError(f"Sigma pipeline file not found: {yaml_path}")
        pipelines.append(ProcessingPipeline.from_yaml(yaml_path.read_text(encoding="utf-8")))
    else:
        raise ValueError(
            f"Unknown Sigma pipeline '{pipeline}'. "
            f"Expected one of: {', '.join(SIGMA_PIPELINES)} or a YAML file path."
        )

    if pipeline_path is not None:
        ext_path = Path(pipeline_path).expanduser()
        if not ext_path.is_file():
            raise FileNotFoundError(f"Sigma pipeline file not found: {ext_path}")
        pipelines.append(ProcessingPipeline.from_yaml(ext_path.read_text(encoding="utf-8")))

    # Post-pipeline mappings (e.g. CIM field overrides or explicit EventCode remap)
    if pre_field_map:
        if is_cim:
            post_map: dict[str | None, str | list[str]] = {
                k: v for k, v in pre_field_map.items()
            }
        elif "EventCode" in pre_field_map and "EventID" not in pre_field_map:
            post_map = {"EventCode": pre_field_map["EventCode"]}
        else:
            post_map = {}

        if post_map:
            pipelines.append(
                ProcessingPipeline(
                    name="soclens_post_field_mappings",
                    priority=40,
                    items=[
                        ProcessingItem(
                            identifier="soclens_custom_field_mapping_post",
                            transformation=FieldMappingTransformation(post_map),
                        )
                    ],
                )
            )

    resolved_st_map = parse_key_value_mapping(sourcetype_map, lowercase_keys=True)
    if resolved_st_map and not is_cim:
        st_items: list[ProcessingItem] = []
        for idx_num, (ls_key, st_val) in enumerate(resolved_st_map.items()):
            cond = _build_logsource_condition(ls_key)
            st_items.append(
                ProcessingItem(
                    identifier=f"soclens_sourcetype_{idx_num}",
                    transformation=AddConditionTransformation({"sourcetype": st_val}),
                    rule_conditions=[cond] if cond is not None else [],
                )
            )
        pipelines.append(
            ProcessingPipeline(
                name="soclens_sourcetype_mappings",
                priority=45,
                items=st_items,
            )
        )

    if index_spec is not None and not is_cim:
        idx_tokens = normalize_index_values(index_spec)
        if idx_tokens and not (
            len(idx_tokens) == 1 and _SPL_EXISTING_INDEX_RE.search(idx_tokens[0])
        ):
            idx_val: str | list[str] = idx_tokens[0] if len(idx_tokens) == 1 else idx_tokens
            pipelines.append(
                ProcessingPipeline(
                    name="soclens_index_condition",
                    priority=50,
                    items=[
                        ProcessingItem(
                            identifier="soclens_custom_index",
                            transformation=AddConditionTransformation({"index": idx_val}),
                        )
                    ],
                )
            )

    if not pipelines:
        return None

    combined = pipelines[0]
    for extra in pipelines[1:]:
        combined = combined + extra
    return combined


def _normalize_pysigma_spl(query: str, *, strip_rule_table: bool = False) -> str:
    """Normalize pySigma Splunk SPL output into clean single-line Splunk syntax."""
    cleaned = _sanitize_ini_value(query)
    if not cleaned:
        return ""

    # Hoist deferred multi-index (index IN (...)) from `| rex ... | search (index IN (...))`
    # so Splunk filters by index before running regex/eval stages.
    deferred_match = _SPL_DEFERRED_MULTI_INDEX_RE.match(cleaned)
    if deferred_match:
        prefix = deferred_match.group("prefix")
        idx_clause = deferred_match.group("idx")
        remainder = cleaned[deferred_match.end() :].strip()
        cleaned = f"{idx_clause} {prefix}{remainder}".strip()

    # Unquote simple unspaced index tokens emitted by pySigma (e.g. index="*wineventlog")
    cleaned = _SPL_QUOTED_SIMPLE_INDEX_RE.sub(r"index=\1", cleaned)

    # Collapse redundant wildcard immediately before `| regex` when index= is present
    if cleaned.startswith("* |"):
        cleaned = f"index=* {cleaned[2:].lstrip()}"
    else:
        cleaned = re.sub(r"^(\S+)\s+\*\s+(\|\s*regex\b)", r"\1 \2", cleaned, flags=re.IGNORECASE)

    if strip_rule_table:
        cleaned = _SPL_TRAILING_TABLE_RE.sub("", cleaned).strip()

    return cleaned


def convert_to_savedsearch_stanza(
    rule_id: str,
    rule_title: str,
    rule_content: str,
    splunk_query: str,
    suffix: str = "",
    cron_schedule: str = "0 * * * *",
    earliest_time: str = "-70m",
    latest_time: str = "-10m",
    suppress_period: str = "86400s",
    suppress_fields: str | None = None,
    parsed: dict[str, Any] | None = None,
    index_val: str | None = None,
    table_fields: str | None = None,
    *,
    custom_table_fields: str | list[str] | tuple[str, ...] | None = None,
    table_fields_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    custom_suppress_fields: str | list[str] | tuple[str, ...] | None = None,
    suppress_fields_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    index_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    default_index: str | None = None,
    index_override: str | None = None,
    field_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    rule_fields: list[str] | tuple[str, ...] | None = None,
    stanza_prefix: str = _DEFAULT_STANZA_PREFIX,
    security_domain: str = "threat",
    cim: bool = False,
) -> str:
    """Format a Splunk ES ``savedsearches.conf`` stanza with custom index, table, and suppression fields."""
    if parsed is None:
        try:
            parsed = yaml.safe_load(rule_content)
        except Exception as e:
            logger.warning("Failed to parse rule YAML for metadata extraction: %s", e)
            parsed = {}

    if not isinstance(parsed, dict):
        parsed = {}

    raw_title = parsed.get("title")
    title = _sanitize_ini_value(
        raw_title if raw_title is not None else rule_title,
        default="Unnamed Rule",
    )

    raw_description = parsed.get("description")
    if raw_description is None:
        raw_description = raw_title if raw_title is not None else rule_title
    description = _sanitize_ini_value(raw_description, default="No description provided.")

    raw_level = parsed.get("level")
    level = str(raw_level if raw_level is not None else "medium").lower().strip()

    severity_map = {
        "informational": "informational",
        "low": "low",
        "medium": "medium",
        "high": "high",
        "critical": "critical",
    }
    splunk_severity = _sanitize_ini_value(severity_map.get(level, "medium"), default="medium")

    mitre_techniques: list[str] = []
    tags = parsed.get("tags", [])
    if isinstance(tags, list):
        for tag in tags:
            if isinstance(tag, str) and tag.startswith("attack.t"):
                parts = tag.split(".")
                if len(parts) >= 2:
                    tech_str = ".".join(parts[1:]).upper()
                    mitre_techniques.append(tech_str)

    annotations_json = ""
    if mitre_techniques:
        annotations_json = _sanitize_ini_value(json.dumps({"mitre_attack": mitre_techniques}))

    safe_prefix = _sanitize_ini_value(stanza_prefix, default="")
    if stanza_prefix.endswith(" ") and safe_prefix and not safe_prefix.endswith(" "):
        safe_prefix = f"{safe_prefix} "
    stanza_name = _sanitize_ini_value(f"{safe_prefix}{title}{suffix}")

    logsource = parsed.get("logsource", {})
    if not isinstance(logsource, dict):
        logsource = {}

    if index_val is not None:
        splunk_index = _sanitize_ini_value(index_val, default="*")
    else:
        splunk_index = _sanitize_ini_value(
            map_logsource_to_index(
                logsource,
                index_map=index_map,
                default_index=default_index,
                index_override=index_override,
            ),
            default="*",
        )

    resolved_field_map = parse_key_value_mapping(field_map, lowercase_keys=False)
    cleaned_query = _sanitize_ini_value(splunk_query)
    resolved_table_fields = _sanitize_ini_value(
        get_table_fields_for_logsource(
            logsource,
            default_fields=table_fields,
            custom_fields=custom_table_fields,
            table_fields_map=table_fields_map,
            rule_fields=rule_fields,
            field_map=resolved_field_map,
            cim=cim,
        )
    )

    idx_clause = format_spl_index_clause(splunk_index)
    pre_pipe_query = cleaned_query.split("|", 1)[0]

    if cleaned_query.startswith("|"):
        base_query = cleaned_query
    elif _SPL_SEARCH_PREFIX_RE.match(cleaned_query):
        if _SPL_EXISTING_INDEX_RE.search(pre_pipe_query):
            base_query = cleaned_query
        else:
            remainder = _SPL_SEARCH_PREFIX_RE.sub("", cleaned_query, count=1).strip()
            base_query = (
                f"search {idx_clause} {remainder}".strip()
                if remainder
                else f"search {idx_clause}"
            )
    elif _SPL_EXISTING_INDEX_RE.search(pre_pipe_query):
        base_query = cleaned_query
    elif cleaned_query:
        if cleaned_query == "*" or cleaned_query.startswith("* |"):
            remainder = cleaned_query[1:].lstrip()
            base_query = f"{idx_clause} {remainder}".strip()
        else:
            base_query = f"{idx_clause} {cleaned_query}"
    else:
        base_query = idx_clause

    if not _SPL_TABLE_RE.search(base_query):
        if resolved_table_fields:
            final_query = f"{base_query} | table {resolved_table_fields}"
        else:
            final_query = base_query
    else:
        trailing_match = _SPL_TRAILING_TABLE_RE.search(base_query)
        if trailing_match and table_fields is not None:
            prefix_query = base_query[: trailing_match.start()].rstrip()
            final_query = (
                f"{prefix_query} | table {resolved_table_fields}"
                if resolved_table_fields
                else prefix_query
            )
        elif trailing_match:
            extra_fields = _dedupe_preserve_order(
                _apply_field_map(parse_field_list(rule_fields), resolved_field_map)
                + parse_field_list(custom_table_fields)
                + parse_field_list(_clean_env_str("SOCLENS_CUSTOM_TABLE_FIELDS"))
                + (
                    [_sanitize_ini_value(_clean_env_str("SOCLENS_TENANT_FIELD"))]
                    if _clean_env_str("SOCLENS_TENANT_FIELD")
                    else []
                )
            )
            if extra_fields:
                existing_fields = parse_field_list(trailing_match.group(1))
                merged_fields = _dedupe_preserve_order(existing_fields + extra_fields)
                prefix_query = base_query[: trailing_match.start()].rstrip()
                final_query = f"{prefix_query} | table {' '.join(merged_fields)}"
            else:
                final_query = base_query
        else:
            final_query = base_query

    final_suppress_fields = _sanitize_ini_value(
        get_suppress_fields_for_logsource(
            logsource,
            default_fields=suppress_fields,
            custom_fields=custom_suppress_fields,
            suppress_fields_map=suppress_fields_map,
            field_map=resolved_field_map,
        )
    )

    safe_cron = _sanitize_ini_value(cron_schedule, default="0 * * * *")
    safe_earliest = _sanitize_ini_value(earliest_time, default="-70m")
    safe_latest = _sanitize_ini_value(latest_time, default="-10m")
    safe_suppress_period = _sanitize_ini_value(suppress_period, default="86400s")
    safe_domain = _sanitize_ini_value(security_domain, default="threat")

    stanza = [
        f"[{stanza_name}]",
        f"search = {final_query}",
        f"description = {description}",
        "disabled = 0",
        "action.correlationsearch.enabled = 1",
        f"action.correlationsearch.label = {stanza_name}",
    ]
    if annotations_json:
        stanza.append(f"action.correlationsearch.annotations = {annotations_json}")
    stanza.extend(
        [
            "action.notable = 1",
            f"action.notable.param.security_domain = {safe_domain}",
            f"action.notable.param.severity = {splunk_severity}",
            f"action.notable.param.rule_title = {stanza_name}",
            f"action.notable.param.rule_description = {description}",
            "enableSched = 1",
            f"cron_schedule = {safe_cron}",
            f"dispatch.earliest_time = {safe_earliest}",
            f"dispatch.latest_time = {safe_latest}",
            "alert.suppress = 1",
            f"alert.suppress.period = {safe_suppress_period}",
        ]
    )

    if final_suppress_fields:
        stanza.append(f"alert.suppress.fields = {final_suppress_fields}")

    stanza.append("")  # Empty line separator
    return "\n".join(stanza)


def extract_sigma_metadata(parsed: Any) -> dict[str, Any]:
    """Extract standard logsource, indexing, and MITRE metadata from parsed Sigma YAML."""
    if not isinstance(parsed, dict):
        parsed = {}

    logsource = parsed.get("logsource", {})
    if not isinstance(logsource, dict):
        logsource = {}

    product = logsource.get("product")
    category = logsource.get("category")
    service = logsource.get("service")
    index = map_logsource_to_index(logsource)

    mitre_techniques: list[str] = []
    tags = parsed.get("tags", [])
    if isinstance(tags, list):
        for tag in tags:
            if isinstance(tag, str) and tag.startswith("attack.t"):
                parts = tag.split(".")
                if len(parts) >= 2:
                    tech_str = ".".join(parts[1:]).upper()
                    mitre_techniques.append(tech_str)

    return {
        "logsource": logsource,
        "product": product,
        "category": category,
        "service": service,
        "index": index,
        "mitre_techniques": mitre_techniques,
    }
