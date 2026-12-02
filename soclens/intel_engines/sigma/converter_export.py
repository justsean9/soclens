"""Sigma rule conversion to SPL/savedsearches.conf and bulk export."""

from __future__ import annotations

import logging
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml
from sigma.collection import SigmaCollection

from soclens.intel_engines.sigma.config import (
    _SPL_EXISTING_INDEX_RE,
    _SPL_SEARCH_PREFIX_RE,
    SIGMA_OUTPUT_FORMATS,
    NoPipelineSplunkBackend,
    SigmaConversionConfig,
    _sanitize_ini_value,
    parse_field_list,
    parse_key_value_mapping,
)
from soclens.intel_engines.sigma.field_mappings import (
    get_split_output_path,
    get_suppress_fields_for_logsource,
    get_table_fields_for_logsource,
    map_logsource_to_index,
)
from soclens.intel_engines.sigma.pipeline_stanza import (
    _normalize_pysigma_spl,
    build_splunk_pipeline,
    convert_to_savedsearch_stanza,
    extract_sigma_metadata,
)

logger = logging.getLogger("soclens.intel_engines.sigma")


def _facade_attr(name: str, default: Any) -> Any:
    facade = sys.modules.get("soclens.intel_engines.sigma")
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


def _resolve_rule_conversion_config(
    config: SigmaConversionConfig | None = None,
    *,
    index_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    default_index: str | None = None,
    index_override: str | None = None,
    sourcetype_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    field_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    table_fields: str | None = None,
    custom_table_fields: str | list[str] | tuple[str, ...] | None = None,
    table_fields_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    include_rule_fields: bool | None = None,
    suppress_fields: str | None = None,
    custom_suppress_fields: str | list[str] | tuple[str, ...] | None = None,
    suppress_fields_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    pipeline: str | None = None,
    pipeline_path: str | Path | None = None,
    output_format: str | None = None,
    cron_schedule: str | None = None,
    earliest_time: str | None = None,
    latest_time: str | None = None,
    suppress_period: str | None = None,
    stanza_prefix: str | None = None,
    security_domain: str | None = None,
    split_by_index: bool | None = None,
    write_mode: str | None = None,
) -> SigmaConversionConfig:
    """Merge an optional base ``SigmaConversionConfig`` with explicit call overrides."""
    base = (
        SigmaConversionConfig.from_dict(config.to_dict())
        if config is not None
        else SigmaConversionConfig.from_env()
    )

    if index_map is not None:
        base.index_map = parse_key_value_mapping(index_map, lowercase_keys=True)
    if default_index is not None:
        cleaned_def = _sanitize_ini_value(default_index)
        base.default_index = cleaned_def if cleaned_def else None
    if index_override is not None:
        cleaned_ov = _sanitize_ini_value(index_override)
        base.index_override = cleaned_ov if cleaned_ov else None
    if sourcetype_map is not None:
        base.sourcetype_map = parse_key_value_mapping(sourcetype_map, lowercase_keys=True)
    if field_map is not None:
        base.field_map = parse_key_value_mapping(field_map, lowercase_keys=False)
    if table_fields is not None:
        base.table_fields = _sanitize_ini_value(table_fields)
    if custom_table_fields is not None:
        base.custom_table_fields = parse_field_list(custom_table_fields)
    if table_fields_map is not None:
        base.table_fields_map = parse_key_value_mapping(table_fields_map, lowercase_keys=True)
    if include_rule_fields is not None:
        base.include_rule_fields = include_rule_fields
    if suppress_fields is not None:
        base.suppress_fields = _sanitize_ini_value(suppress_fields)
    if custom_suppress_fields is not None:
        base.custom_suppress_fields = parse_field_list(custom_suppress_fields)
    if suppress_fields_map is not None:
        base.suppress_fields_map = parse_key_value_mapping(
            suppress_fields_map, lowercase_keys=True
        )
    if pipeline is not None:
        base.pipeline = pipeline.strip()
        if output_format is None:
            base.output_format = "data_model" if base.pipeline.lower() == "splunk_cim" else "default"
    if pipeline_path is not None:
        base.pipeline_path = str(pipeline_path).strip() or None
    if output_format is not None:
        fmt_lower = output_format.strip().lower()
        if fmt_lower not in SIGMA_OUTPUT_FORMATS:
            raise ValueError(
                f"Unsupported Sigma output_format '{output_format}'. "
                f"Expected one of: {', '.join(SIGMA_OUTPUT_FORMATS)}."
            )
        base.output_format = fmt_lower
    if cron_schedule is not None:
        base.cron_schedule = cron_schedule
    if earliest_time is not None:
        base.earliest_time = earliest_time
    if latest_time is not None:
        base.latest_time = latest_time
    if suppress_period is not None:
        base.suppress_period = suppress_period
    if stanza_prefix is not None:
        base.stanza_prefix = stanza_prefix
    if security_domain is not None:
        base.security_domain = security_domain
    if split_by_index is not None:
        base.split_by_index = split_by_index
    if write_mode is not None:
        base.write_mode = write_mode

    return base


def _coerce_rule_dict(rule: str | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(rule, str):
        return {"rule_id": "local", "file_name": "rule.yml", "content": rule}
    if isinstance(rule, Mapping):
        return dict(rule)
    raise ValueError(f"Expected Sigma rule YAML string or mapping, got {type(rule).__name__}.")


def _convert_single_rule(
    rule: dict[str, Any],
    cfg: SigmaConversionConfig,
    backend_cache: dict[tuple[str, str | None, str], NoPipelineSplunkBackend] | None = None,
) -> dict[str, Any]:
    """Convert one Sigma rule dict using ``cfg`` and return normalized SPL + Splunk ES stanzas."""
    content = rule.get("content")
    if not isinstance(content, str) or not content.strip():
        raise ValueError("Rule has no YAML content.")

    try:
        parsed = yaml.safe_load(content)
    except Exception:
        parsed = {}
    if not isinstance(parsed, dict):
        parsed = {}

    logsource = parsed.get("logsource", {})
    if not isinstance(logsource, dict):
        logsource = {}

    mapped_idx = map_logsource_to_index(
        logsource,
        index_map=cfg.index_map or None,
        default_index=cfg.default_index,
        index_override=cfg.index_override,
    )

    resolved_format = cfg.output_format
    if cfg.pipeline.lower().strip() == "splunk_cim" and resolved_format == "default":
        resolved_format = "data_model"

    cache_key = (cfg.pipeline, cfg.pipeline_path, mapped_idx)
    if backend_cache is not None and cache_key in backend_cache:
        backend = backend_cache[cache_key]
    else:
        proc_pipeline = build_splunk_pipeline(
            pipeline=cfg.pipeline,
            pipeline_path=cfg.pipeline_path,
            index_spec=mapped_idx,
            sourcetype_map=cfg.sourcetype_map or None,
            field_map=cfg.field_map or None,
        )
        backend = _facade_attr("NoPipelineSplunkBackend", NoPipelineSplunkBackend)(processing_pipeline=proc_pipeline)
        if backend_cache is not None:
            backend_cache[cache_key] = backend

    rule_collection = _facade_attr("SigmaCollection", SigmaCollection).from_yaml(content)
    if resolved_format == "default":
        raw_queries = backend.convert(rule_collection)
    else:
        raw_queries = backend.convert(rule_collection, output_format=resolved_format)

    if not raw_queries:
        raise ValueError("No Splunk queries generated for rule.")

    rule_fields_raw = parsed.get("fields")
    rule_fields: list[str] | None = None
    if cfg.include_rule_fields and isinstance(rule_fields_raw, list):
        rule_fields = [str(f) for f in rule_fields_raw if f is not None and str(f).strip()]

    is_cim_format = resolved_format == "data_model"
    effective_table_fields = get_table_fields_for_logsource(
        logsource,
        default_fields=cfg.table_fields,
        custom_fields=cfg.custom_table_fields or None,
        table_fields_map=cfg.table_fields_map or None,
        rule_fields=rule_fields,
        field_map=cfg.field_map or None,
        cim=is_cim_format,
    )
    effective_suppress_fields = get_suppress_fields_for_logsource(
        logsource,
        default_fields=cfg.suppress_fields,
        custom_fields=cfg.custom_suppress_fields or None,
        suppress_fields_map=cfg.suppress_fields_map or None,
        field_map=cfg.field_map or None,
    )

    rule_id = str(rule.get("rule_id") or parsed.get("id") or "N/A")
    rule_title = str(parsed.get("title") or rule.get("title") or "N/A")
    file_name = str(rule.get("file_name") or "Unnamed Rule")
    raw_level = parsed.get("level") or rule.get("level")
    lvl = str(raw_level if raw_level is not None and str(raw_level).strip() else "medium").lower().strip()
    if lvl == "n/a":
        lvl = "medium"

    meta = extract_sigma_metadata(parsed)
    mitre_techniques = list(rule.get("mitre_techniques") or meta["mitre_techniques"] or [])

    normalized_queries: list[str] = []
    stanzas: list[str] = []
    strip_rule_table = resolved_format != "data_model"

    for idx_num, raw_query in enumerate(raw_queries):
        norm_query = _normalize_pysigma_spl(str(raw_query), strip_rule_table=strip_rule_table)
        normalized_queries.append(norm_query)
        suffix = f" - Query {idx_num + 1}" if len(raw_queries) > 1 else ""
        stanza = convert_to_savedsearch_stanza(
            rule_id,
            rule_title,
            content,
            norm_query,
            suffix,
            cron_schedule=cfg.cron_schedule,
            earliest_time=cfg.earliest_time,
            latest_time=cfg.latest_time,
            suppress_period=cfg.suppress_period,
            suppress_fields=cfg.suppress_fields,
            parsed=parsed,
            index_val=mapped_idx,
            table_fields=cfg.table_fields,
            custom_table_fields=cfg.custom_table_fields or None,
            table_fields_map=cfg.table_fields_map or None,
            custom_suppress_fields=cfg.custom_suppress_fields or None,
            suppress_fields_map=cfg.suppress_fields_map or None,
            field_map=cfg.field_map or None,
            rule_fields=rule_fields,
            stanza_prefix=cfg.stanza_prefix,
            security_domain=cfg.security_domain,
            cim=is_cim_format,
        )
        stanzas.append(stanza)

    return {
        "rule_id": rule_id,
        "title": rule_title,
        "file_name": file_name,
        "logsource": logsource,
        "service": logsource.get("service"),
        "level": lvl,
        "index": mapped_idx,
        "table_fields": effective_table_fields,
        "suppress_fields": effective_suppress_fields,
        "pipeline": cfg.pipeline,
        "output_format": resolved_format,
        "mitre_techniques": mitre_techniques,
        "queries": normalized_queries,
        "stanzas": stanzas,
    }


def convert_sigma_rule(
    rule: str | Mapping[str, Any],
    config: SigmaConversionConfig | None = None,
    *,
    index_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    default_index: str | None = None,
    index_override: str | None = None,
    sourcetype_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    field_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    table_fields: str | None = None,
    custom_table_fields: str | list[str] | tuple[str, ...] | None = None,
    table_fields_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    include_rule_fields: bool | None = None,
    suppress_fields: str | None = None,
    custom_suppress_fields: str | list[str] | tuple[str, ...] | None = None,
    suppress_fields_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    pipeline: str | None = None,
    pipeline_path: str | Path | None = None,
    output_format: str | None = None,
    cron_schedule: str | None = None,
    earliest_time: str | None = None,
    latest_time: str | None = None,
    suppress_period: str | None = None,
    stanza_prefix: str | None = None,
    security_domain: str | None = None,
) -> dict[str, Any]:
    """Convert a single Sigma YAML rule (string or dict) into Splunk SPL queries and ES stanzas."""
    cfg = _resolve_rule_conversion_config(
        config,
        index_map=index_map,
        default_index=default_index,
        index_override=index_override,
        sourcetype_map=sourcetype_map,
        field_map=field_map,
        table_fields=table_fields,
        custom_table_fields=custom_table_fields,
        table_fields_map=table_fields_map,
        include_rule_fields=include_rule_fields,
        suppress_fields=suppress_fields,
        custom_suppress_fields=custom_suppress_fields,
        suppress_fields_map=suppress_fields_map,
        pipeline=pipeline,
        pipeline_path=pipeline_path,
        output_format=output_format,
        cron_schedule=cron_schedule,
        earliest_time=earliest_time,
        latest_time=latest_time,
        suppress_period=suppress_period,
        stanza_prefix=stanza_prefix,
        security_domain=security_domain,
    )
    return _convert_single_rule(_coerce_rule_dict(rule), cfg)


def convert_sigma_rules(
    rules: list[str | Mapping[str, Any]],
    *,
    config: SigmaConversionConfig | None = None,
    **overrides: Any,
) -> dict[str, Any]:
    """Convert a batch of Sigma rules in-memory with custom indexes, fields, and pipelines."""
    cfg = _resolve_rule_conversion_config(config, **overrides)
    backend_cache: dict[tuple[str, str | None, str], NoPipelineSplunkBackend] = {}

    results: list[dict[str, Any]] = []
    stanzas_by_index: dict[str, list[str]] = {}
    converted_count = 0
    failed_count = 0
    converted_by_index: dict[str, int] = {}
    converted_by_level: dict[str, int] = {}
    converted_by_service: dict[str, int] = {}
    converted_by_mitre: dict[str, int] = {}
    errors: list[dict[str, str]] = []

    for raw_rule in rules:
        rule_dict = _coerce_rule_dict(raw_rule)
        filename = str(rule_dict.get("file_name") or "Unnamed Rule")
        try:
            converted = _convert_single_rule(rule_dict, cfg, backend_cache=backend_cache)
        except Exception as exc:
            failed_count += 1
            errors.append({"file_name": filename, "error": str(exc)})
            continue

        results.append(converted)
        mapped_idx = converted["index"]
        stanzas_by_index.setdefault(mapped_idx, []).extend(converted["stanzas"])

        query_count = len(converted["queries"])
        converted_count += query_count
        converted_by_index[mapped_idx] = converted_by_index.get(mapped_idx, 0) + query_count
        lvl = converted["level"]
        converted_by_level[lvl] = converted_by_level.get(lvl, 0) + query_count
        srv = converted.get("service")
        srv_name = str(srv).lower().strip() if srv else "unspecified/na"
        converted_by_service[srv_name] = converted_by_service.get(srv_name, 0) + query_count
        for tech in converted.get("mitre_techniques") or []:
            converted_by_mitre[tech] = converted_by_mitre.get(tech, 0) + query_count

    return {
        "results": results,
        "stanzas_by_index": stanzas_by_index,
        "converted_count": converted_count,
        "failed_count": failed_count,
        "converted_by_index": converted_by_index,
        "converted_by_level": converted_by_level,
        "converted_by_service": converted_by_service,
        "converted_by_mitre": converted_by_mitre,
        "errors": errors,
    }


def flatten_rules(api_results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Flatten Recorded Future detection-rule API search results into per-file rule entries."""
    flat_rules: list[dict[str, Any]] = []
    for rule_set in api_results:
        if not isinstance(rule_set, dict):
            continue
        rule_id = rule_set.get("id", "N/A")
        set_title = rule_set.get("title") or "N/A"
        rules_list = rule_set.get("rules") or []

        for r in rules_list:
            if not isinstance(r, dict):
                continue
            filename = r.get("file_name") or "Unnamed Rule"
            content = r.get("content")
            if not content:
                continue

            try:
                parsed = yaml.safe_load(content)
            except Exception:
                parsed = {}

            if not isinstance(parsed, dict):
                parsed = {}

            meta = extract_sigma_metadata(parsed)
            title = parsed.get("title")
            description = parsed.get("description")
            author = parsed.get("author")
            level = parsed.get("level")
            references = parsed.get("references")

            flat_rules.append(
                {
                    "rule_id": rule_id,
                    "rule_set_title": set_title,
                    "file_name": filename,
                    "content": content,
                    "title": title if title is not None else set_title,
                    "description": (
                        description if description is not None else "No description provided."
                    ),
                    "author": author if author is not None else "N/A",
                    "level": level if level is not None else "N/A",
                    "references": references if references is not None else [],
                    "product": meta["product"],
                    "category": meta["category"],
                    "service": meta["service"],
                    "index": meta["index"],
                    "mitre_techniques": meta["mitre_techniques"],
                }
            )
    return flat_rules


def enrich_rules_in_place(rules: list[dict[str, Any]]) -> bool:
    """Populate missing metadata fields on cached Sigma rule dicts in-place."""
    modified = False
    for r in rules:
        if "product" not in r or "index" not in r or "mitre_techniques" not in r:
            content = r.get("content") or ""
            try:
                parsed = yaml.safe_load(content)
            except Exception:
                parsed = {}
            meta = extract_sigma_metadata(parsed)
            r["product"] = meta["product"]
            r["category"] = meta["category"]
            r["service"] = meta["service"]
            r["index"] = meta["index"]
            r["mitre_techniques"] = meta["mitre_techniques"]
            modified = True
    return modified


def print_sourcing_validation(rules: list[dict[str, Any]]) -> None:
    """Print logsource, level, service, and MITRE ATT&CK distribution summary for loaded rules."""
    counts: dict[str, int] = {}
    level_counts: dict[str, int] = {}
    mitre_counts: dict[str, int] = {}
    service_counts: dict[str, int] = {}
    fallback_rules: list[dict[str, Any]] = []

    for r in rules:
        idx = r.get("index") or "*"
        counts[idx] = counts.get(idx, 0) + 1
        if idx == "*":
            fallback_rules.append(r)

        lvl = str(r.get("level") or "N/A").lower().strip()
        level_counts[lvl] = level_counts.get(lvl, 0) + 1

        techs = r.get("mitre_techniques") or []
        for tech in techs:
            mitre_counts[tech] = mitre_counts.get(tech, 0) + 1

        srv = r.get("service")
        srv_name = str(srv).lower().strip() if srv else "unspecified/NA"
        service_counts[srv_name] = service_counts.get(srv_name, 0) + 1

    print("\nRules Sourcing Validation Summary:")
    for idx, count in sorted(counts.items(), key=lambda x: -x[1]):
        print(f"  {idx} got {count} rules.")

    print("\nRules Criticality Validation Summary:")
    for lvl, count in sorted(level_counts.items(), key=lambda x: -x[1]):
        print(f"  {lvl} got {count} rules.")

    print("\nRules Service Validation Summary:")
    for srv_name, count in sorted(service_counts.items(), key=lambda x: -x[1]):
        print(f"  {srv_name} got {count} rules.")

    if mitre_counts:
        print("\nTop 10 MITRE ATT&CK Techniques:")
        for tech, count in sorted(mitre_counts.items(), key=lambda x: -x[1])[:10]:
            print(f"  {tech} got {count} rules.")

    if fallback_rules:
        print("\nRules with missing or unrecognized products (mapped to '*'):")
        for r in fallback_rules:
            product_val = r.get("product")
            category_val = r.get("category")
            logsource_str = (
                f"product: {product_val}, category: {category_val}"
                if product_val or category_val
                else "none"
            )
            print(f"  - {r.get('rule_id')} | {r.get('title')} (Logsource: {logsource_str})")
    print()

def convert_sigma_rule_to_spl(
    rule: dict[str, Any],
    *,
    config: SigmaConversionConfig | None = None,
) -> str:
    """Convert a single Sigma rule dict into an executable Splunk SPL query."""
    if config is not None:
        converted = convert_sigma_rule(rule, config=config)
        stanzas = converted.get("stanzas") or []
        if stanzas:
            for line in str(stanzas[0]).splitlines():
                if line.startswith("search = "):
                    return line[len("search = ") :].strip()
        queries = converted.get("queries") or []
        if queries:
            return str(queries[0]).strip()
        raise ValueError("No Splunk SPL query was generated for this Sigma rule.")

    content = str(rule.get("content") or "").strip()
    if not content:
        raise ValueError("Selected Sigma rule has no YAML content.")

    try:
        parsed = yaml.safe_load(content)
    except Exception:
        parsed = {}
    if not isinstance(parsed, dict):
        parsed = {}

    logsource = parsed.get("logsource", {})
    if not isinstance(logsource, dict):
        logsource = {}
    raw_idx = rule.get("index")
    mapped_idx = (
        _sanitize_ini_value(raw_idx, default="*")
        if raw_idx
        else _sanitize_ini_value(map_logsource_to_index(logsource), default="*")
    )

    backend = _facade_attr("NoPipelineSplunkBackend", NoPipelineSplunkBackend)()
    rule_collection = _facade_attr("SigmaCollection", SigmaCollection).from_yaml(content)
    queries = backend.convert(rule_collection)
    if not queries:
        raise ValueError("No Splunk SPL query was generated for this Sigma rule.")

    cleaned_query = _sanitize_ini_value(queries[0])
    if cleaned_query.startswith("|"):
        return cleaned_query
    if _SPL_EXISTING_INDEX_RE.search(cleaned_query):
        return cleaned_query
    if _SPL_SEARCH_PREFIX_RE.match(cleaned_query):
        remainder = _SPL_SEARCH_PREFIX_RE.sub("", cleaned_query, count=1).strip()
        return f"search index={mapped_idx} {remainder}".strip() if remainder else f"search index={mapped_idx}"
    return f"index={mapped_idx} {cleaned_query}".strip() if cleaned_query else f"index={mapped_idx}"


def export_rules_to_splunk(
    rules: list[dict[str, Any]],
    output_path: str | Path,
    write_mode: str = "overwrite",
    cron_schedule: str = "0 * * * *",
    earliest_time: str = "-70m",
    latest_time: str = "-10m",
    suppress_period: str = "86400s",
    suppress_fields: str | None = None,
    table_fields: str | None = None,
    *,
    index_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    default_index: str | None = None,
    index_override: str | None = None,
    custom_table_fields: str | list[str] | tuple[str, ...] | None = None,
    table_fields_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    custom_suppress_fields: str | list[str] | tuple[str, ...] | None = None,
    suppress_fields_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    field_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    sourcetype_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    pipeline: str | None = None,
    pipeline_path: str | Path | None = None,
    output_format: str | None = None,
    split_by_index: bool | None = None,
    include_rule_fields: bool | None = None,
    stanza_prefix: str | None = None,
    security_domain: str | None = None,
    config: SigmaConversionConfig | None = None,
) -> dict[str, Any]:
    """Convert Sigma rules using pySigma pipelines and export Splunk ES ``savedsearches.conf`` stanzas."""
    cfg = _resolve_rule_conversion_config(
        config,
        index_map=index_map,
        default_index=default_index,
        index_override=index_override,
        sourcetype_map=sourcetype_map,
        field_map=field_map,
        table_fields=table_fields,
        custom_table_fields=custom_table_fields,
        table_fields_map=table_fields_map,
        include_rule_fields=include_rule_fields,
        suppress_fields=suppress_fields,
        custom_suppress_fields=custom_suppress_fields,
        suppress_fields_map=suppress_fields_map,
        pipeline=pipeline,
        pipeline_path=pipeline_path,
        output_format=output_format,
        cron_schedule=cron_schedule if config is None or cron_schedule != "0 * * * *" else None,
        earliest_time=earliest_time if config is None or earliest_time != "-70m" else None,
        latest_time=latest_time if config is None or latest_time != "-10m" else None,
        suppress_period=suppress_period if config is None or suppress_period != "86400s" else None,
        stanza_prefix=stanza_prefix,
        security_domain=security_domain,
        split_by_index=split_by_index,
        write_mode=write_mode if config is None or write_mode != "overwrite" else None,
    )

    print(
        f"\nProcessing and converting {len(rules)} rules to Splunk Saved Searches "
        f"(pipeline={cfg.pipeline}, format={cfg.output_format})..."
    )

    stanzas_by_file: dict[str, list[str]] = {}
    converted_count = 0
    failed_count = 0
    converted_by_index: dict[str, int] = {}
    converted_by_level: dict[str, int] = {}
    converted_by_service: dict[str, int] = {}
    converted_by_mitre: dict[str, int] = {}
    errors: list[dict[str, str]] = []
    backend_cache: dict[tuple[str, str | None, str], NoPipelineSplunkBackend] = {}

    for rule in rules:
        filename = str(rule.get("file_name") or "Unnamed Rule")
        content = rule.get("content")

        if not content:
            print(f"  [WARNING] Rule '{filename}' has no content.")
            continue

        try:
            converted = _convert_single_rule(rule, cfg, backend_cache=backend_cache)
            mapped_idx = converted["index"]
            target_file = (
                get_split_output_path(output_path, mapped_idx)
                if cfg.split_by_index
                else str(output_path)
            )
            stanzas_by_file.setdefault(target_file, []).extend(converted["stanzas"])

            query_count = len(converted["queries"])
            converted_count += query_count
            converted_by_index[mapped_idx] = converted_by_index.get(mapped_idx, 0) + query_count
            lvl = converted["level"]
            converted_by_level[lvl] = converted_by_level.get(lvl, 0) + query_count
            srv = converted.get("service")
            srv_name = str(srv).lower().strip() if srv else "unspecified/na"
            converted_by_service[srv_name] = converted_by_service.get(srv_name, 0) + query_count
            for tech in converted.get("mitre_techniques") or []:
                converted_by_mitre[tech] = converted_by_mitre.get(tech, 0) + query_count

            print(f"  [SUCCESS] Converted '{filename}'")

        except Exception as e:
            print(f"  [ERROR] Failed to convert '{filename}': {e}")
            failed_count += 1
            errors.append({"file_name": filename, "error": str(e)})

    print("\nSplunk Conversion Summary:")
    print(f"  Successfully converted {converted_count} Splunk queries from {len(rules)} rule files.")
    print(f"  Failed conversions: {failed_count}")

    if converted_by_index:
        print("\nSourcing breakdown of successfully converted queries:")
        for index_name, count in sorted(converted_by_index.items(), key=lambda x: -x[1]):
            print(f"  {index_name}: {count} queries")

    if converted_by_level:
        print("\nCriticality breakdown of successfully converted queries:")
        for lvl, count in sorted(converted_by_level.items(), key=lambda x: -x[1]):
            print(f"  {lvl}: {count} queries")

    if converted_by_service:
        print("\nService breakdown of successfully converted queries:")
        for srv, count in sorted(converted_by_service.items(), key=lambda x: -x[1]):
            print(f"  {srv}: {count} queries")

    if converted_by_mitre:
        print("\nTop 10 MITRE ATT&CK Techniques of successfully converted queries:")
        for tech, count in sorted(converted_by_mitre.items(), key=lambda x: -x[1])[:10]:
            print(f"  {tech}: {count} queries")

    files_written: list[str] = []
    if not stanzas_by_file:
        print("No stanzas generated. Output files will not be written.")
        return {
            "converted_count": converted_count,
            "failed_count": failed_count,
            "files_written": files_written,
            "converted_by_index": converted_by_index,
            "converted_by_level": converted_by_level,
            "converted_by_service": converted_by_service,
            "converted_by_mitre": converted_by_mitre,
            "errors": errors,
        }

    mode_char = "a" if cfg.write_mode == "append" else "w"

    for target_file, file_stanzas in stanzas_by_file.items():
        output_abs_path = os.path.abspath(target_file)
        print(
            f"\nWriting {len(file_stanzas)} stanzas to {output_abs_path} "
            f"(mode: {cfg.write_mode})..."
        )
        try:
            Path(output_abs_path).parent.mkdir(parents=True, exist_ok=True)
            file_exists = os.path.exists(output_abs_path)
            with _facade_attr("open", open)(output_abs_path, mode_char, encoding="utf-8") as f:
                if mode_char == "a" and file_exists:
                    f.write("\n")
                f.write("\n".join(file_stanzas))
            files_written.append(output_abs_path)
        except Exception as e:
            print(f"Error writing to output file {output_abs_path}: {e}")

    print("Done!")
    return {
        "converted_count": converted_count,
        "failed_count": failed_count,
        "files_written": files_written,
        "converted_by_index": converted_by_index,
        "converted_by_level": converted_by_level,
        "converted_by_service": converted_by_service,
        "converted_by_mitre": converted_by_mitre,
        "errors": errors,
    }
