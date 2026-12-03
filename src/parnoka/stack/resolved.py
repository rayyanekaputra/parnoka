"""parse `resolvectl status` output (old and new formats)."""

from dataclasses import dataclass, field

KEYS = {
    "Protocols",
    "Current Scopes",
    "Current DNS Server",
    "DNS Servers",
    "Fallback DNS Servers",
    "DNS Domain",
    "DNSSEC setting",
    "DNSSEC supported",
    "DNSOverTLS setting",
    "resolv.conf mode",
    "Default Route",
    "LLMNR setting",
    "MulticastDNS setting",
    "DNSSEC NTA",
}
LIST_KEYS = {"DNS Servers", "Fallback DNS Servers", "DNS Domain", "DNSSEC NTA"}


@dataclass
class LinkDns:
    name: str  # "global" or interface name
    servers: list[str] = field(default_factory=list)
    current: str | None = None
    default_route: bool = False
    dot: str = "unknown"  # no | yes | opportunistic | unknown
    dnssec: str = "unknown"  # no | yes | allow-downgrade | unknown
    dnssec_supported: bool = False


@dataclass
class ResolvedStatus:
    glob: LinkDns
    links: list[LinkDns]
    resolv_mode: str | None = None


def apply_protocols(link: LinkDns, value: str) -> None:
    for tok in value.split():
        if tok in ("+DefaultRoute", "-DefaultRoute"):
            link.default_route = tok[0] == "+"
        elif tok.lstrip("+-") == "DNSOverTLS":
            link.dot = "yes" if tok[0] == "+" else "no"
        elif tok.startswith("DNSOverTLS="):
            link.dot = tok.split("=", 1)[1]
        elif tok.startswith("DNSSEC="):
            setting, _, supported = tok.split("=", 1)[1].partition("/")
            link.dnssec = setting
            link.dnssec_supported = supported == "supported"


def apply(link: LinkDns, key: str, value: str, status: ResolvedStatus) -> None:
    if key == "Protocols":
        apply_protocols(link, value)
    elif key == "DNS Servers":
        link.servers += value.split()
    elif key == "Current DNS Server":
        link.current = value or None
    elif key == "DNSSEC setting":
        link.dnssec = value
    elif key == "DNSSEC supported":
        link.dnssec_supported = value == "yes"
    elif key == "DNSOverTLS setting":
        link.dot = value
    elif key == "Default Route":
        link.default_route = value == "yes"
    elif key == "resolv.conf mode":
        status.resolv_mode = value


def section_name(line: str) -> str | None:
    if line == "Global":
        return "global"
    if line.startswith("Link ") and "(" in line and line.endswith(")"):
        return line[line.index("(") + 1 : -1]
    return None


def parse_status(text: str) -> ResolvedStatus | None:
    """None when the text has no Global section (resolved not running / empty)."""
    status: ResolvedStatus | None = None
    current: LinkDns | None = None
    last_key: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        name = section_name(line)
        if name is not None:
            current = LinkDns(name)
            if name == "global":
                status = ResolvedStatus(current, [])
            elif status is not None:
                status.links.append(current)
            last_key = None
            continue
        if current is None or status is None:
            continue
        key, sep, value = line.partition(":")
        if sep and key.strip() in KEYS:
            last_key = key.strip()
            apply(current, last_key, value.strip(), status)
        elif last_key in LIST_KEYS:  # continuation line of a multi-value key
            apply(current, last_key, line, status)
    return status
