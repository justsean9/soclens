"""High-throughput C-accelerated JSONResponse backed by orjson via soclens.platform.perf."""

from __future__ import annotations

from typing import Any

from starlette.responses import JSONResponse as _StarletteJSONResponse

from soclens.platform.perf import fast_json_dumps_bytes


class FastJSONResponse(_StarletteJSONResponse):
    """Drop-in Starlette JSONResponse replacement using ``orjson`` (``fast_json_dumps_bytes``)."""

    def render(self, content: Any) -> bytes:
        return fast_json_dumps_bytes(content)


__all__ = ["FastJSONResponse"]
