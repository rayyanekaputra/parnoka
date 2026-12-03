"""--mask: hide ip addresses in everything parnoka prints or saves (for demos/screenshots)."""

import ipaddress
import re
from dataclasses import replace
from typing import TextIO

from parnoka.report.finding import Finding

# candidate tokens: hex digits, dots and colons. ipaddress decides what is really an ip.
_CANDIDATE = re.compile(r"[0-9A-Fa-f:.]*[.:][0-9A-Fa-f:.]*")


def mask_ip(ip: str) -> str:
    """keep the first group, x out the rest. same length, so rich tables stay aligned."""
    sep = ":" if ":" in ip else "."
    head, _, rest = ip.partition(sep)
    return head + sep + re.sub(r"[0-9A-Fa-f]", "x", rest)


def _sub(m: re.Match[str]) -> str:
    token = m.group(0)
    core = token.strip(".:")  # "1.2.3.4." at a sentence end
    try:
        ipaddress.ip_address(core)
    except ValueError:
        return token
    return token.replace(core, mask_ip(core))


def redact(text: str) -> str:
    return _CANDIDATE.sub(_sub, text)


def redact_finding(f: Finding) -> Finding:
    return replace(f, title=redact(f.title), cause=redact(f.cause), fix=redact(f.fix))


class RedactingFile:
    """wraps a stream (stdout) so every write goes through redact(). used as rich's Console file."""

    def __init__(self, inner: TextIO) -> None:
        self._inner = inner

    def write(self, s: str) -> int:
        return self._inner.write(redact(s))

    def __getattr__(self, name: str):  # flush, isatty, fileno, encoding... go to the real stream
        return getattr(self._inner, name)
