"""classify /etc/resolv.conf: who writes it, and which nameservers it lists."""

import os
from dataclasses import dataclass, field
from pathlib import Path

# substring of the symlink target -> mode
TARGETS = (
    ("systemd/resolve/stub-resolv.conf", "resolved-stub"),
    ("systemd/resolve/resolv.conf", "resolved-direct"),
    ("resolvconf/resolv.conf", "resolvconf"),
)


@dataclass
class ResolvConf:
    mode: str  # resolved-stub | resolved-direct | resolvconf | symlink | plain | unknown
    target: str | None = None
    servers: list[str] = field(default_factory=list)


def parse_nameservers(text: str) -> list[str]:
    servers = []
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            servers.append(parts[1])
    return servers


def classify(path: Path) -> ResolvConf:
    target = os.readlink(path) if path.is_symlink() else None
    try:
        servers = parse_nameservers(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:  # missing file or dangling symlink
        servers = []
        if target is None:
            return ResolvConf("unknown")
    if target is None:
        return ResolvConf("plain", None, servers)
    for needle, mode in TARGETS:
        if needle in target:
            return ResolvConf(mode, target, servers)
    return ResolvConf("symlink", target, servers)
