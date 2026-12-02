"""Strictly read-only tool registry, SPL command lexer, and SOC integration wrappers."""

from __future__ import annotations

from soclens.agent.tools.factory import build_default_readonly_registry
from soclens.agent.tools.registry import (
    _FORBIDDEN_MUTATING_LOWER as _FORBIDDEN_MUTATING_LOWER,
)
from soclens.agent.tools.registry import (
    _TOOL_SEP_RE as _TOOL_SEP_RE,
)
from soclens.agent.tools.registry import (
    _VALID_TOOL_NAME_RE as _VALID_TOOL_NAME_RE,
)
from soclens.agent.tools.registry import (
    ClientOrFactory,
    ReadOnlyToolRegistry,
    ReadOnlyToolSpec,
)
from soclens.agent.tools.registry import (
    _default_osint_factory as _default_osint_factory,
)
from soclens.agent.tools.registry import (
    _default_rf_factory as _default_rf_factory,
)
from soclens.agent.tools.registry import (
    _default_s1_factory as _default_s1_factory,
)
from soclens.agent.tools.registry import (
    _default_splunk_es_factory as _default_splunk_es_factory,
)
from soclens.agent.tools.registry import (
    _default_splunk_factory as _default_splunk_factory,
)
from soclens.agent.tools.registry import (
    _has_invisible_or_combining_unicode as _has_invisible_or_combining_unicode,
)
from soclens.agent.tools.registry import (
    _infer_rf_v2_entity_type as _infer_rf_v2_entity_type,
)
from soclens.agent.tools.registry import (
    _is_forbidden_tool_identifier as _is_forbidden_tool_identifier,
)
from soclens.agent.tools.registry import (
    _is_rf_configured as _is_rf_configured,
)
from soclens.agent.tools.registry import (
    _is_s1_configured as _is_s1_configured,
)
from soclens.agent.tools.registry import (
    _opt_bool as _opt_bool,
)
from soclens.agent.tools.registry import (
    _opt_int as _opt_int,
)
from soclens.agent.tools.registry import (
    _opt_str as _opt_str,
)
from soclens.agent.tools.registry import (
    _opt_str_list as _opt_str_list,
)
from soclens.agent.tools.registry import (
    _opt_str_list_or_str as _opt_str_list_or_str,
)
from soclens.agent.tools.registry import (
    _require_str_arg as _require_str_arg,
)
from soclens.agent.tools.registry import (
    _resolve_client as _resolve_client,
)
from soclens.agent.tools.registry import (
    _to_json_safe as _to_json_safe,
)
from soclens.agent.tools.registry import (
    _truncate_for_audit as _truncate_for_audit,
)
from soclens.agent.tools.spl_validator import (
    _MAX_AUDIT_RESULT_CHARS as _MAX_AUDIT_RESULT_CHARS,
)
from soclens.agent.tools.spl_validator import (
    _SPL_CMD_RE as _SPL_CMD_RE,
)
from soclens.agent.tools.spl_validator import (
    _SPL_CONT_BOOL_RE as _SPL_CONT_BOOL_RE,
)
from soclens.agent.tools.spl_validator import (
    _SPL_CONT_OP_NUM_RE as _SPL_CONT_OP_NUM_RE,
)
from soclens.agent.tools.spl_validator import (
    _SPL_CONT_PREDICATE_RE as _SPL_CONT_PREDICATE_RE,
)
from soclens.agent.tools.spl_validator import (
    FORBIDDEN_MUTATING_METHOD_NAMES,
    FORBIDDEN_SPL_COMMANDS,
    READONLY_TOOL_NAMES,
    validate_readonly_spl,
)
from soclens.agent.tools.spl_validator import (
    _validate_spl_continuation as _validate_spl_continuation,
)

__all__ = [
    "FORBIDDEN_MUTATING_METHOD_NAMES",
    "FORBIDDEN_SPL_COMMANDS",
    "READONLY_TOOL_NAMES",
    "ClientOrFactory",
    "ReadOnlyToolRegistry",
    "ReadOnlyToolSpec",
    "build_default_readonly_registry",
    "validate_readonly_spl",
]
