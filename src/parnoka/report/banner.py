"""banner from assets/banner.txt with the description to its right."""

import re
from importlib.resources import files

from rich.console import Group, RenderableType
from rich.table import Table
from rich.text import Text

ANSI = re.compile(r"\x1b\[[0-9;]*m")
SIDE_BY_SIDE = 110
STACKED = 72


def load_banner(text: str | None = None) -> str:
    """strip ansi codes, trailing spaces and trailing blank lines."""
    if text is None:
        text = files("parnoka.assets").joinpath("banner.txt").read_text(encoding="utf-8")
    lines = [ANSI.sub("", ln).rstrip() for ln in text.splitlines()]
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines)


def description(mood: str, style: str) -> Text:
    t = Text()
    t.append("parnoka\n", style="bold")
    t.append('"parno ka" · makassar for "i\'m scared".\n', style="dim")
    t.append(f"{mood}\n", style=style)
    t.append("\naudit your own privacy exposure:\n")
    t.append("network stack · dns leaks · ip/ipv6\n")
    t.append("browser fingerprint · webrtc")
    return t


def banner(mood: str, style: str, width: int) -> RenderableType:
    if width < STACKED:
        t = Text("parnoka", style="bold")
        t.append(" · ")
        t.append(mood, style=style)
        return t
    art = Text(load_banner(), style=style)
    desc = description(mood, style)
    if width < SIDE_BY_SIDE:
        return Group(art, Text(), desc)
    grid = Table.grid(padding=(0, 8))
    grid.add_row(art, desc)
    return grid
