"""SentinelOne Management API v2.1 client for SOC endpoint & threat operations."""

from __future__ import annotations

from soclens.connectors.sentinelone.rbac_dv_mixin import SentinelOneRBACDVMixin


class SentinelOneClient(SentinelOneRBACDVMixin):
    """Thread-safe client for SentinelOne Management API v2.1."""
