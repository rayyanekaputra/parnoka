"""guard: no real ip address gets committed. every public ip in the repo must be on this list.

found a new one? if it's a well-known public service (dns resolver etc), add it to KNOWN.
if it's a made-up test value, add it to PLACEHOLDERS. if it came from a real run, replace it.
"""

import ipaddress
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCAN = ["src", "tests", "docs"]
SUFFIXES = {".py", ".json", ".txt", ".md", ".MD", ".toml", ".html", ".tape", ".yaml", ".yml"}

KNOWN = {  # public resolvers parnoka knows about
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
}  # fmt: skip
PLACEHOLDERS = {  # made-up values used in tests
    "1.2.3.4", "5.6.7.8", "5.6.7.9", "185.1.2.3", "185.1.2.9", "172.70.1.1", "125.1.1.1",
    "2a00::1", "abcd::1",
}  # fmt: skip

CANDIDATE = re.compile(r"[0-9A-Fa-f:.]*[.:][0-9A-Fa-f:.]*")


def public_ips(text: str) -> set[str]:
    found = set()
    for token in CANDIDATE.findall(text):
        try:
            ip = ipaddress.ip_address(token.strip(".:"))
        except ValueError:
            continue
        if ip.is_global:
            found.add(str(ip))
    return found


def files() -> list[Path]:
    paths = [p for d in SCAN for p in (ROOT / d).rglob("*") if p.suffix in SUFFIXES]
    return paths + [p for p in ROOT.glob("*") if p.suffix in SUFFIXES]


def test_public_ips_detector():
    assert public_ips("a 1.2.3.4, b 192.168.1.1, c 2001:db8::1, d 10.0.0.1.") == {"1.2.3.4"}
    assert public_ips("") == set()


def test_no_unknown_public_ips_in_repo():
    allowed = KNOWN | PLACEHOLDERS
    leaks = {
        f"{p.relative_to(ROOT)}: {ip}"
        for p in files()
        for ip in public_ips(p.read_text("utf-8", errors="ignore"))
        if ip not in allowed
    }
    assert not leaks, "unlisted public ips (real ones?):\n" + "\n".join(sorted(leaks))
