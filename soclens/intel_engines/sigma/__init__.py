"""Sigma rule caching, pySigma Splunk conversion, and export subpackage."""

from __future__ import annotations

import os as os

from sigma.collection import SigmaCollection as SigmaCollection

from soclens.intel_engines.sigma.cli_repl import (
    _load_cached_rules as _load_cached_rules,
)
from soclens.intel_engines.sigma.cli_repl import (
    interactive_loop as interactive_loop,
)
from soclens.intel_engines.sigma.cli_repl import (
    load_rules as load_rules,
)
from soclens.intel_engines.sigma.cli_repl import (
    print_rule as print_rule,
)
from soclens.intel_engines.sigma.cli_repl import (
    search_rules as search_rules,
)
from soclens.intel_engines.sigma.config import (
    _CONTROL_CHARS_RE as _CONTROL_CHARS_RE,
)
from soclens.intel_engines.sigma.config import (
    _DEFAULT_STANZA_PREFIX as _DEFAULT_STANZA_PREFIX,
)
from soclens.intel_engines.sigma.config import (
    _FIELD_SPLIT_RE as _FIELD_SPLIT_RE,
)
from soclens.intel_engines.sigma.config import (
    _KV_SPLIT_RE as _KV_SPLIT_RE,
)
from soclens.intel_engines.sigma.config import (
    _SIMPLE_INDEX_TOKEN_RE as _SIMPLE_INDEX_TOKEN_RE,
)
from soclens.intel_engines.sigma.config import (
    _SPL_DEFERRED_MULTI_INDEX_RE as _SPL_DEFERRED_MULTI_INDEX_RE,
)
from soclens.intel_engines.sigma.config import (
    _SPL_EXISTING_INDEX_RE as _SPL_EXISTING_INDEX_RE,
)
from soclens.intel_engines.sigma.config import (
    _SPL_QUOTED_SIMPLE_INDEX_RE as _SPL_QUOTED_SIMPLE_INDEX_RE,
)
from soclens.intel_engines.sigma.config import (
    _SPL_SEARCH_PREFIX_RE as _SPL_SEARCH_PREFIX_RE,
)
from soclens.intel_engines.sigma.config import (
    _SPL_TABLE_RE as _SPL_TABLE_RE,
)
from soclens.intel_engines.sigma.config import (
    _SPL_TRAILING_TABLE_RE as _SPL_TRAILING_TABLE_RE,
)
from soclens.intel_engines.sigma.config import (
    _SPLIT_FILENAME_SANITIZE_RE as _SPLIT_FILENAME_SANITIZE_RE,
)
from soclens.intel_engines.sigma.config import (
    CACHE_FILE_NAME as CACHE_FILE_NAME,
)
from soclens.intel_engines.sigma.config import (
    SIGMA_OUTPUT_FORMATS as SIGMA_OUTPUT_FORMATS,
)
from soclens.intel_engines.sigma.config import (
    SIGMA_PIPELINES as SIGMA_PIPELINES,
)
from soclens.intel_engines.sigma.config import (
    NoPipelineSplunkBackend as NoPipelineSplunkBackend,
)
from soclens.intel_engines.sigma.config import (
    SigmaConfigurationError as SigmaConfigurationError,
)
from soclens.intel_engines.sigma.config import (
    SigmaConversionConfig as SigmaConversionConfig,
)
from soclens.intel_engines.sigma.config import (
    _apply_env_to_sigma_config as _apply_env_to_sigma_config,
)
from soclens.intel_engines.sigma.config import (
    _clean_env_str as _clean_env_str,
)
from soclens.intel_engines.sigma.config import (
    _dedupe_preserve_order as _dedupe_preserve_order,
)
from soclens.intel_engines.sigma.config import (
    _parse_bool_flag as _parse_bool_flag,
)
from soclens.intel_engines.sigma.config import (
    _resolve_client_token as _resolve_client_token,
)
from soclens.intel_engines.sigma.config import (
    _sanitize_ini_value as _sanitize_ini_value,
)
from soclens.intel_engines.sigma.config import (
    load_sigma_config as load_sigma_config,
)
from soclens.intel_engines.sigma.config import (
    parse_field_list as parse_field_list,
)
from soclens.intel_engines.sigma.config import (
    parse_key_value_mapping as parse_key_value_mapping,
)
from soclens.intel_engines.sigma.converter_export import (
    _coerce_rule_dict as _coerce_rule_dict,
)
from soclens.intel_engines.sigma.converter_export import (
    _convert_single_rule as _convert_single_rule,
)
from soclens.intel_engines.sigma.converter_export import (
    _resolve_rule_conversion_config as _resolve_rule_conversion_config,
)
from soclens.intel_engines.sigma.converter_export import (
    convert_sigma_rule as convert_sigma_rule,
)
from soclens.intel_engines.sigma.converter_export import (
    convert_sigma_rule_to_spl as convert_sigma_rule_to_spl,
)
from soclens.intel_engines.sigma.converter_export import (
    convert_sigma_rules as convert_sigma_rules,
)
from soclens.intel_engines.sigma.converter_export import (
    enrich_rules_in_place as enrich_rules_in_place,
)
from soclens.intel_engines.sigma.converter_export import (
    export_rules_to_splunk as export_rules_to_splunk,
)
from soclens.intel_engines.sigma.converter_export import (
    flatten_rules as flatten_rules,
)
from soclens.intel_engines.sigma.converter_export import (
    print_sourcing_validation as print_sourcing_validation,
)
from soclens.intel_engines.sigma.field_mappings import (
    _apply_field_map as _apply_field_map,
)
from soclens.intel_engines.sigma.field_mappings import (
    _builtin_cim_table_fields_for_logsource as _builtin_cim_table_fields_for_logsource,
)
from soclens.intel_engines.sigma.field_mappings import (
    _builtin_suppress_fields_for_logsource as _builtin_suppress_fields_for_logsource,
)
from soclens.intel_engines.sigma.field_mappings import (
    _builtin_table_fields_for_logsource as _builtin_table_fields_for_logsource,
)
from soclens.intel_engines.sigma.field_mappings import (
    _lookup_logsource_mapping as _lookup_logsource_mapping,
)
from soclens.intel_engines.sigma.field_mappings import (
    _resolve_index_map as _resolve_index_map,
)
from soclens.intel_engines.sigma.field_mappings import (
    format_spl_index_clause as format_spl_index_clause,
)
from soclens.intel_engines.sigma.field_mappings import (
    get_split_output_path as get_split_output_path,
)
from soclens.intel_engines.sigma.field_mappings import (
    get_suppress_fields_for_logsource as get_suppress_fields_for_logsource,
)
from soclens.intel_engines.sigma.field_mappings import (
    get_table_fields_for_logsource as get_table_fields_for_logsource,
)
from soclens.intel_engines.sigma.field_mappings import (
    map_logsource_to_index as map_logsource_to_index,
)
from soclens.intel_engines.sigma.field_mappings import (
    normalize_index_values as normalize_index_values,
)
from soclens.intel_engines.sigma.pipeline_stanza import (
    _build_logsource_condition as _build_logsource_condition,
)
from soclens.intel_engines.sigma.pipeline_stanza import (
    _normalize_pysigma_spl as _normalize_pysigma_spl,
)
from soclens.intel_engines.sigma.pipeline_stanza import (
    build_splunk_pipeline as build_splunk_pipeline,
)
from soclens.intel_engines.sigma.pipeline_stanza import (
    convert_to_savedsearch_stanza as convert_to_savedsearch_stanza,
)
from soclens.intel_engines.sigma.pipeline_stanza import (
    extract_sigma_metadata as extract_sigma_metadata,
)
