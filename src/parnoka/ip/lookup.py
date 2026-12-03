"""public ip + asn via ipapi.is (no key, 30 lookups/ip/day) and api6.ipify.org."""

import re
from dataclasses import dataclass

import httpx

IPAPI = "https://api.ipapi.is/"
IPIFY6 = "https://api6.ipify.org"
HOSTS = ["api.ipapi.is", "api6.ipify.org"]


@dataclass
class IpInfo:
    ip: str
    asn: int | None
    org: str
    city: str = ""
    country: str = ""

    @property
    def as_label(self) -> str:
        org = short_org(self.org)
        return f"AS{self.asn} {org}".strip() if self.asn else org or "unknown network"


NOISE = re.compile(
    r"\(pt\)|\bpt\b|\btbk\b|\binc\b\.?|\bllc\b|\bltd\b\.?|\bgmbh\b|"
    r"\bcorp(oration)?\b\.?|\bco\b\.?|\bs\.?a\.?\b|[,.]",
    re.IGNORECASE,
)


def short_org(org: str, words: int = 2) -> str:
    """'PT Telekomunikasi Indonesia (PT)' -> 'Telekomunikasi Indonesia'"""
    cleaned = " ".join(NOISE.sub(" ", org).split())
    return " ".join(cleaned.split()[:words]) or org


def parse_asn(value: str | None) -> tuple[int | None, str]:
    """'AS7713 Telekomunikasi Indonesia (PT)' -> (7713, 'Telekomunikasi Indonesia (PT)')"""
    if not value:
        return None, ""
    head, _, rest = value.strip().partition(" ")
    if head.upper().startswith("AS") and head[2:].isdigit():
        return int(head[2:]), rest.strip()
    return None, value.strip()


def parse_ipapi(data: dict) -> IpInfo | None:
    ip = data.get("ip")
    if not isinstance(ip, str) or not ip:
        return None
    asn, name = parse_asn(data.get("asn"))
    return IpInfo(
        ip,
        asn,
        name or (data.get("company") or ""),
        data.get("city") or "",
        data.get("country") or "",
    )


def lookup(client: httpx.Client, ip: str | None = None) -> IpInfo | None:
    try:
        r = client.get(IPAPI, params={"q": ip} if ip else None)
        r.raise_for_status()
        return parse_ipapi(r.json())
    except (httpx.HTTPError, ValueError):
        return None


def public_v6(client6: httpx.Client) -> str | None:
    """our ipv6 address, fetched over a v6-only socket. None = no v6 connectivity."""
    try:
        r = client6.get(IPIFY6)
        r.raise_for_status()
        text = r.text.strip()
        return text if ":" in text else None
    except (httpx.HTTPError, OSError, ValueError):
        return None
