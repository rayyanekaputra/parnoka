"""netplan renderer(s) from /etc/netplan/*.yaml. regex, no yaml dependency."""

import re
from pathlib import Path

RENDERER = re.compile(r"^\s*renderer:\s*['\"]?([A-Za-z]+)", re.MULTILINE)


def renderers_in(text: str) -> set[str]:
    return set(RENDERER.findall(text))


def renderers(directory: Path) -> dict[str, set[str]]:
    """file name -> renderers declared in it. missing dir = {}."""
    if not directory.is_dir():
        return {}
    out = {}
    for f in sorted(directory.glob("*.yaml")):
        try:
            out[f.name] = renderers_in(f.read_text(encoding="utf-8", errors="replace"))
        except OSError:  # netplan files are often 600 root-only
            out[f.name] = set()
    return out
