# ruff: noqa: N999
"""SOCLens cross-machine peer build pipeline package."""

try:
    from .contract import SCHEMA_VERSION, ExitCode
except ImportError:
    from contract import SCHEMA_VERSION, ExitCode

__all__ = ["SCHEMA_VERSION", "ExitCode"]
