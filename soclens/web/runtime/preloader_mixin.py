"""WebRuntimeState subsystem mixin: RuntimePreloaderMixin."""

from __future__ import annotations

from typing import Any

from soclens.web.runtime.progressive_refresh_mixin import ProgressiveRefreshMixin


def _state_mod() -> Any:
    import soclens.web.state as _st

    return _st


class RuntimePreloaderMixin(ProgressiveRefreshMixin):
    """Composed alert preloader, snapshot persistence, lease scheduler, and progressive refresh mixin."""
