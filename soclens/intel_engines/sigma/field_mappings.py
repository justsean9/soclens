"""Sigma logsource index mapping, built-in table/suppress fields, and field mapping."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from soclens.intel_engines.sigma.config import (
    _SIMPLE_INDEX_TOKEN_RE,
    _SPL_EXISTING_INDEX_RE,
    _SPLIT_FILENAME_SANITIZE_RE,
    _clean_env_str,
    _dedupe_preserve_order,
    _sanitize_ini_value,
    parse_field_list,
    parse_key_value_mapping,
)


def _lookup_logsource_mapping(logsource: Any, mapping: Mapping[str, Any] | None) -> Any | None:
    """Resolve the most specific value matching ``logsource`` in ``mapping``."""
    if not mapping:
        return None

    normalized_map = {
        str(k).strip().lower(): v for k, v in mapping.items() if str(k).strip()
    }
    if not normalized_map:
        return None

    product = ""
    service = ""
    category = ""
    if isinstance(logsource, Mapping):
        product = str(logsource.get("product") or "").strip().lower()
        service = str(logsource.get("service") or "").strip().lower()
        category = str(logsource.get("category") or "").strip().lower()

    candidates: list[str] = []
    if product and service and category:
        candidates.append(f"{product}:{service}:{category}")
    if product and service:
        candidates.append(f"{product}:{service}")
    if product and category:
        candidates.append(f"{product}:{category}")
    if service and category:
        candidates.append(f"{service}:{category}")
    if service:
        candidates.append(service)
    if category:
        candidates.append(category)
    if product:
        candidates.append(product)

    # Common cross-platform aliases when canonical product was not explicitly mapped
    if product == "macos":
        candidates.append("mac")
    elif product == "mac":
        candidates.append("macos")
    elif product == "linux":
        candidates.append("unix")
    elif product == "unix":
        candidates.append("linux")
    elif product == "windows":
        candidates.append("wineventlog")

    candidates.extend(("default", "*"))

    for key in candidates:
        if key in normalized_map:
            return normalized_map[key]
    return None


def normalize_index_values(index_spec: str | Iterable[str] | None) -> list[str]:
    """Normalize an index specification (single string, comma-separated, or list) into tokens."""
    if index_spec is None:
        return []

    if isinstance(index_spec, str):
        sanitized = _sanitize_ini_value(index_spec)
        if not sanitized:
            return []
        # Preserve already-qualified SPL expressions as a single clause.
        if _SPL_EXISTING_INDEX_RE.search(sanitized) or " OR " in sanitized.upper():
            return [sanitized]
        return _dedupe_preserve_order(part.strip() for part in sanitized.split(",") if part.strip())

    tokens: list[str] = []
    for item in index_spec:
        if item is None:
            continue
        sanitized = _sanitize_ini_value(str(item))
        if not sanitized:
            continue
        if _SPL_EXISTING_INDEX_RE.search(sanitized) or " OR " in sanitized.upper():
            tokens.append(sanitized)
        else:
            tokens.extend(part.strip() for part in sanitized.split(",") if part.strip())
    return _dedupe_preserve_order(tokens)


def format_spl_index_clause(index_spec: str | Iterable[str] | None) -> str:
    """Format one or more Splunk index values into a valid SPL ``index=...`` clause."""
    tokens = normalize_index_values(index_spec)
    if not tokens:
        return "index=*"

    if len(tokens) == 1 and _SPL_EXISTING_INDEX_RE.search(tokens[0]):
        return tokens[0]

    def _fmt_single(token: str) -> str:
        if _SIMPLE_INDEX_TOKEN_RE.match(token):
            return f"index={token}"
        escaped = token.replace('"', '\\"')
        return f'index="{escaped}"'

    if len(tokens) == 1:
        return _fmt_single(tokens[0])

    joined = " OR ".join(_fmt_single(tok) for tok in tokens)
    return f"({joined})"


def _resolve_index_map(
    index_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None,
) -> dict[str, str | list[str]]:
    if index_map is not None:
        return parse_key_value_mapping(index_map, lowercase_keys=True)
    env_map = _clean_env_str("SOCLENS_INDEX_MAP")
    if env_map is not None:
        return parse_key_value_mapping(env_map, lowercase_keys=True)
    return {}


def map_logsource_to_index(
    logsource: Any,
    *,
    index_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    default_index: str | None = None,
    index_override: str | None = None,
) -> str:
    """Map a Sigma ``logsource`` dict to a Splunk index name or comma-separated index list."""
    resolved_override = (
        _sanitize_ini_value(index_override)
        if index_override is not None
        else _clean_env_str("SOCLENS_INDEX")
    )
    if resolved_override:
        override_tokens = normalize_index_values(resolved_override)
        if override_tokens:
            return ",".join(override_tokens)

    resolved_map = _resolve_index_map(index_map)
    if resolved_map:
        mapped_val = _lookup_logsource_mapping(logsource, resolved_map)
        if mapped_val is not None:
            mapped_tokens = normalize_index_values(mapped_val)
            if mapped_tokens:
                return ",".join(mapped_tokens)

    resolved_default = (
        _sanitize_ini_value(default_index)
        if default_index is not None and _sanitize_ini_value(default_index)
        else (_clean_env_str("SOCLENS_DEFAULT_INDEX") or "*")
    )

    if not isinstance(logsource, Mapping):
        return resolved_default

    product = logsource.get("product")
    service = logsource.get("service")
    category = logsource.get("category")

    if (service and "sysmon" in str(service).lower()) or (
        category and "sysmon" in str(category).lower()
    ):
        return "*sysmon"

    if not product:
        if service:
            service_lower = str(service).lower().strip()
            if "cloudtrail" in service_lower:
                return "*aws"
            if "azure" in service_lower:
                return "*azure"
            if "gcp" in service_lower:
                return "*gcp"
        if category:
            category_lower = str(category).lower().strip()
            if "proxy" in category_lower:
                return "*proxy"
            if "firewall" in category_lower:
                return "*firewall"
            if "web" in category_lower:
                return "*web"
        return resolved_default

    product_lower = str(product).lower().strip()
    if "windows" in product_lower:
        return "*wineventlog"
    if "macos" in product_lower or "mac" in product_lower:
        return "*mac"
    if "linux" in product_lower or "unix" in product_lower:
        return "*unix"
    if "aws" in product_lower:
        return "*aws"
    if "azure" in product_lower:
        return "*azure"
    if "gcp" in product_lower:
        return "*gcp"
    return f"*{product_lower}"


def get_split_output_path(output_path: str | Path, index_name: str) -> str:
    """Compute a filesystem-safe per-index ``savedsearches_<index>.conf`` output path."""
    path = Path(output_path)
    raw = str(index_name).lower().strip()
    raw = re.sub(r"\bindex\s*=\s*", "", raw, flags=re.IGNORECASE)
    raw = raw.replace("*", "").replace('"', "").replace("'", "").strip()
    clean_index = _SPLIT_FILENAME_SANITIZE_RE.sub("_", raw).strip("_")
    if not clean_index:
        clean_index = "other"

    split_path = path.with_name(f"{path.stem}_{clean_index}{path.suffix}")
    return str(split_path)


def _apply_field_map(
    fields: list[str],
    field_map: Mapping[str, Any] | None,
) -> list[str]:
    """Rename fields using ``field_map`` while preserving order and unmapped fields."""
    if not field_map:
        return fields

    lower_map = {str(k).strip().lower(): v for k, v in field_map.items() if str(k).strip()}
    mapped: list[str] = []
    for fld in fields:
        target = field_map.get(fld)
        if target is None:
            target = lower_map.get(fld.lower())
        if target is None and fld.lower() == "eventcode" and "eventcode" not in lower_map:
            target = lower_map.get("eventid")

        if target is None:
            mapped.append(fld)
        elif isinstance(target, (list, tuple)):
            for item in target:
                cleaned = _sanitize_ini_value(item)
                if cleaned:
                    mapped.append(cleaned)
        else:
            cleaned = _sanitize_ini_value(target)
            if cleaned:
                mapped.append(cleaned)

    return _dedupe_preserve_order(mapped)


def _builtin_table_fields_for_logsource(logsource: Any) -> list[str]:
    if not isinstance(logsource, Mapping):
        return ["_time", "host", "User", "CommandLine", "Image", "ParentCommandLine", "ParentImage"]

    product = str(logsource.get("product") or "").lower().strip()
    service = str(logsource.get("service") or "").lower().strip()
    category = str(logsource.get("category") or "").lower().strip()

    if "aws" in product or "cloudtrail" in service:
        return [
            "_time",
            "src_ip",
            "user",
            "eventName",
            "eventSource",
            "userIdentity.arn",
            "sourceIPAddress",
            "userAgent",
            "awsRegion",
        ]
    if "azure" in product or "azureactivity" in service:
        return [
            "_time",
            "src_ip",
            "user",
            "operationName.localizedValue",
            "OperationNameValue",
            "CategoryValue",
            "ActivityStatusValue",
            "ResourceProviderValue",
        ]
    if "gcp" in product or "gcp.audit" in service:
        return [
            "_time",
            "src_ip",
            "user",
            "protoPayload.methodName",
            "protoPayload.serviceName",
            "protoPayload.authenticationInfo.principalEmail",
            "protoPayload.requestMetadata.callerIp",
        ]
    if "dns" in category:
        return ["_time", "host", "User", "Image", "QueryName", "QueryStatus", "QueryResults", "src_ip", "dest_ip"]
    if "registry" in category:
        return ["_time", "host", "User", "Image", "TargetObject", "Details", "EventType"]
    if "file" in category:
        return ["_time", "host", "User", "Image", "TargetFilename", "action", "size"]
    if "create_remote_thread" in category:
        return ["_time", "host", "User", "SourceImage", "TargetImage", "TargetProcessId", "StartAddress"]
    if "powershell" in service:
        return ["_time", "host", "User", "EventCode", "ScriptBlockText"]
    if any(k in category for k in ("proxy", "webserver", "firewall", "network")):
        return [
            "_time",
            "host",
            "src",
            "dest",
            "src_ip",
            "dest_ip",
            "url",
            "uri_path",
            "cs_method",
            "cs_cookie",
            "http_user_agent",
            "status",
            "action",
        ]
    if "sysmon" in service or "sysmon" in category:
        return [
            "_time",
            "host",
            "User",
            "EventCode",
            "Image",
            "CommandLine",
            "TargetFilename",
            "TargetObject",
            "Details",
        ]
    return ["_time", "host", "User", "CommandLine", "Image", "ParentCommandLine", "ParentImage"]


def _builtin_cim_table_fields_for_logsource(logsource: Any) -> list[str]:
    if not isinstance(logsource, Mapping):
        return [
            "firstTime",
            "lastTime",
            "count",
            "dest",
            "user",
            "process",
            "process_path",
            "parent_process",
            "parent_process_path",
        ]

    service = str(logsource.get("service") or "").lower().strip()
    category = str(logsource.get("category") or "").lower().strip()

    if "registry" in category:
        return [
            "firstTime",
            "lastTime",
            "count",
            "dest",
            "user",
            "registry_path",
            "registry_value_name",
            "registry_value_data",
        ]
    if "file" in category:
        return ["firstTime", "lastTime", "count", "dest", "user", "file_name", "file_path"]
    if "proxy" in category or "web" in category:
        return [
            "firstTime",
            "lastTime",
            "count",
            "src",
            "dest",
            "url",
            "http_user_agent",
            "http_method",
            "status",
        ]
    if "dns" in category or service == "dns":
        return ["firstTime", "lastTime", "count", "src", "dest", "query", "record_type", "answer"]
    return [
        "firstTime",
        "lastTime",
        "count",
        "dest",
        "user",
        "process",
        "process_path",
        "parent_process",
        "parent_process_path",
    ]


def _builtin_suppress_fields_for_logsource(logsource: Any) -> list[str]:
    if not isinstance(logsource, Mapping):
        return ["host", "User"]

    product = str(logsource.get("product") or "").lower().strip()
    service = str(logsource.get("service") or "").lower().strip()
    category = str(logsource.get("category") or "").lower().strip()

    if "aws" in product or "cloudtrail" in service:
        return ["userIdentity.arn", "eventName"]
    if "azure" in product or "azureactivity" in service:
        return ["caller", "OperationNameValue"]
    if "gcp" in product or "gcp.audit" in service:
        return ["protoPayload.authenticationInfo.principalEmail", "protoPayload.methodName"]
    if "dns" in category:
        return ["host", "QueryName"]
    if "registry" in category:
        return ["host", "TargetObject"]
    if "file" in category:
        return ["host", "TargetFilename"]
    if "create_remote_thread" in category:
        return ["host", "SourceImage", "TargetImage"]
    if "powershell" in service:
        return ["host", "ScriptBlockText"]
    if any(k in category for k in ("proxy", "webserver", "firewall", "network")):
        return ["src_ip", "dest_ip", "url"]
    if "sysmon" in service or "sysmon" in category:
        return ["host", "CommandLine"]
    return ["host", "User"]


def get_table_fields_for_logsource(
    logsource: Any,
    default_fields: str | None = None,
    *,
    custom_fields: str | list[str] | tuple[str, ...] | None = None,
    table_fields_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    rule_fields: list[str] | tuple[str, ...] | None = None,
    field_map: Mapping[str, Any] | None = None,
    cim: bool = False,
) -> str:
    """Resolve space-separated Splunk ``| table`` fields for ``logsource`` with custom overrides."""
    extra_custom = parse_field_list(custom_fields)
    env_custom = parse_field_list(_clean_env_str("SOCLENS_CUSTOM_TABLE_FIELDS"))
    tenant_field = _clean_env_str("SOCLENS_TENANT_FIELD")
    clean_tenant = _sanitize_ini_value(tenant_field) if tenant_field else ""

    if default_fields is not None:
        base = parse_field_list(default_fields)
        if not base and not extra_custom:
            return ""
        combined = _dedupe_preserve_order(base + extra_custom)
        return " ".join(combined)

    resolved_map = (
        parse_key_value_mapping(table_fields_map, lowercase_keys=True)
        if table_fields_map is not None
        else parse_key_value_mapping(_clean_env_str("SOCLENS_TABLE_FIELDS_MAP"), lowercase_keys=True)
    )
    mapped_table = _lookup_logsource_mapping(logsource, resolved_map) if resolved_map else None

    mapped_rule_fields = _apply_field_map(parse_field_list(rule_fields), field_map)
    all_custom = _dedupe_preserve_order(extra_custom + env_custom)
    if clean_tenant and clean_tenant not in all_custom:
        all_custom.append(clean_tenant)

    if mapped_table is not None:
        base = parse_field_list(mapped_table)
        combined = _dedupe_preserve_order(base + mapped_rule_fields + all_custom)
        return " ".join(combined)

    env_default = _clean_env_str("SOCLENS_DEFAULT_TABLE_FIELDS")
    if env_default is not None:
        base = parse_field_list(env_default)
        # Preserve existing SOCLENS_DEFAULT_TABLE_FIELDS precedence over SOCLENS_TENANT_FIELD
        # when explicit/env custom fields are not specified.
        append_fields = _dedupe_preserve_order(mapped_rule_fields + extra_custom + env_custom)
        combined = _dedupe_preserve_order(base + append_fields)
        return " ".join(combined)

    builtin = (
        _builtin_cim_table_fields_for_logsource(logsource)
        if cim
        else _builtin_table_fields_for_logsource(logsource)
    )
    base = _apply_field_map(builtin, field_map)
    combined = _dedupe_preserve_order(base + mapped_rule_fields + all_custom)
    return " ".join(combined)


def get_suppress_fields_for_logsource(
    logsource: Any,
    default_fields: str | None = None,
    *,
    custom_fields: str | list[str] | tuple[str, ...] | None = None,
    suppress_fields_map: Mapping[str, Any] | str | list[str] | tuple[str, ...] | None = None,
    field_map: Mapping[str, Any] | None = None,
) -> str:
    """Resolve comma-separated ``alert.suppress.fields`` for ``logsource`` with custom overrides."""
    extra_custom = parse_field_list(custom_fields)
    env_custom = parse_field_list(_clean_env_str("SOCLENS_CUSTOM_SUPPRESS_FIELDS"))
    tenant_field = _clean_env_str("SOCLENS_TENANT_FIELD")
    clean_tenant = _sanitize_ini_value(tenant_field) if tenant_field else ""

    if default_fields is not None:
        base = parse_field_list(default_fields)
        if not base and not extra_custom:
            return ""
        combined = _dedupe_preserve_order(extra_custom + base)
        return ",".join(combined)

    resolved_map = (
        parse_key_value_mapping(suppress_fields_map, lowercase_keys=True)
        if suppress_fields_map is not None
        else parse_key_value_mapping(
            _clean_env_str("SOCLENS_SUPPRESS_FIELDS_MAP"), lowercase_keys=True
        )
    )
    mapped_suppress = _lookup_logsource_mapping(logsource, resolved_map) if resolved_map else None

    prepend_custom = _dedupe_preserve_order(
        ([clean_tenant] if clean_tenant else []) + extra_custom + env_custom
    )

    if mapped_suppress is not None:
        base = parse_field_list(mapped_suppress)
        combined = _dedupe_preserve_order(prepend_custom + base)
        return ",".join(combined)

    env_default = _clean_env_str("SOCLENS_DEFAULT_SUPPRESS_FIELDS")
    if env_default is not None:
        base = parse_field_list(env_default)
        explicit_extra = _dedupe_preserve_order(extra_custom + env_custom)
        combined = _dedupe_preserve_order(explicit_extra + base)
        return ",".join(combined)

    base = _apply_field_map(_builtin_suppress_fields_for_logsource(logsource), field_map)
    combined = _dedupe_preserve_order(prepend_custom + base)
    return ",".join(combined)
