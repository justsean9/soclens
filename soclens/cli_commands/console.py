"""TTY-gated Rich CLI console, Table/Panel renderers, and Progress helpers."""

from __future__ import annotations

import os
import sys
from collections.abc import Iterable, Sequence
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table


def is_rich_tty(*, use_json: bool = False) -> bool:
    """Return True only when stdout is an interactive TTY and JSON/NO_COLOR are off."""
    if use_json:
        return False
    if os.environ.get("NO_COLOR"):
        return False
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False


def get_console(*, use_json: bool = False) -> Console | None:
    """Return a Rich ``Console`` when interactive TTY output is enabled, else ``None``."""
    if not is_rich_tty(use_json=use_json):
        return None
    return Console()


def render_kv_panel(
    title: str,
    rows: Iterable[tuple[str, Any]],
    *,
    use_json: bool = False,
) -> None:
    """Render key-value pairs as a Rich Panel on TTY or clean plain lines otherwise."""
    items = list(rows)
    console = get_console(use_json=use_json)
    if console is None:
        for k, v in items:
            print(f"{k}: {v}")
        return
    tbl = Table.grid(padding=(0, 2))
    tbl.add_column(style="bold cyan")
    tbl.add_column()
    for k, v in items:
        tbl.add_row(str(k), str(v))
    console.print(Panel(tbl, title=title, border_style="cyan"))


def render_table(
    title: str,
    columns: Sequence[str],
    rows: Iterable[Sequence[Any]],
    *,
    use_json: bool = False,
) -> None:
    """Render a tabular summary as a Rich Table on TTY or plain TSV/lines otherwise."""
    row_list = [list(r) for r in rows]
    console = get_console(use_json=use_json)
    if console is None:
        print(" | ".join(str(c) for c in columns))
        for r in row_list:
            print(" | ".join(str(cell) for cell in r))
        return
    tbl = Table(title=title, show_header=True, header_style="bold magenta")
    for col in columns:
        tbl.add_column(str(col))
    for r in row_list:
        tbl.add_row(*(str(cell) for cell in r))
    console.print(tbl)


def create_progress(*, use_json: bool = False) -> Progress | None:
    """Return a Rich ``Progress`` instance on TTY, or ``None`` when non-TTY / ``--json``."""
    console = get_console(use_json=use_json)
    if console is None:
        return None
    return Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        console=console,
        transient=True,
    )


__all__ = [
    "create_progress",
    "get_console",
    "is_rich_tty",
    "render_kv_panel",
    "render_table",
]
