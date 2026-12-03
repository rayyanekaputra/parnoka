"""live dnssec probe: dnssec-failed.org has a deliberately broken signature.
a validating resolver refuses to answer it (servfail). no answer at all
(timeout) proves nothing, so the caller falls back to the config check."""

import socket
import threading
import time
from collections.abc import Callable

BROKEN = "dnssec-failed.org"
FAST_FAIL = 2.5  # seconds


def start(name: str) -> Callable[[float], bool | None]:
    """kick off the lookup in a daemon thread; call the returned fn to collect.

    daemon thread, not a ThreadPoolExecutor: the executor joins its workers at
    interpreter exit, so a getaddrinfo stuck for a minute would hang parnoka's exit.
    the returned fn gives True = resolved, False = failed, None = no answer yet.
    """
    box: list[bool | None] = []
    began = time.monotonic()

    def go() -> None:
        try:
            socket.getaddrinfo(name, 443)
            box.append(True)
        except OSError:
            # glibc maps servfail and timeouts to the same errno. a validating resolver
            # fails fast; a slow failure is just a resolver that never answered.
            box.append(False if time.monotonic() - began < FAST_FAIL else None)

    t = threading.Thread(target=go, daemon=True)
    t.start()

    def collect(timeout: float) -> bool | None:
        t.join(max(0.0, timeout - (time.monotonic() - began)))
        return box[0] if box else None

    return collect


def resolves(name: str, timeout: float = 4.0) -> bool | None:
    return start(name)(timeout)
