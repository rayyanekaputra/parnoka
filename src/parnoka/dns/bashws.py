"""bash.ws dns leak test: get a test id, resolve random subdomains, read who asked."""

import socket
import threading
import time
from dataclasses import dataclass

import httpx

from parnoka.ip.lookup import parse_asn, short_org

BASE = "https://bash.ws"
HOST = "bash.ws"
LOOKUPS = 10


@dataclass(frozen=True)
class Resolver:
    ip: str
    asn: int | None
    org: str
    country: str = ""

    @property
    def as_label(self) -> str:
        org = short_org(self.org)
        return f"AS{self.asn} {org}" if self.asn else org or "unknown"


def new_id(client: httpx.Client) -> str | None:
    try:
        r = client.get(f"{BASE}/id")
        r.raise_for_status()
        tid = r.text.strip()
        return tid if tid.isalnum() else None
    except httpx.HTTPError:
        return None


def _resolve(name: str) -> None:
    try:
        socket.getaddrinfo(name, 443)  # goes through libc -> the os resolver
    except OSError:
        pass  # nxdomain is expected; the query already reached bash.ws


def burst(test_id: str, n: int = LOOKUPS, timeout: float = 4.0) -> None:
    """fire n lookups in daemon threads, wait at most `timeout`.

    the queries reach bash.ws within a second; the resolver then keeps retrying
    because bash.ws never answers, so waiting longer buys nothing. daemon threads
    (not an executor) so leftover lookups can't block interpreter exit.
    """
    threads = [
        threading.Thread(target=_resolve, args=(f"{i}.{test_id}.{HOST}",), daemon=True)
        for i in range(1, n + 1)
    ]
    for t in threads:
        t.start()
    deadline = time.monotonic() + timeout
    for t in threads:
        t.join(max(0.0, deadline - time.monotonic()))


def parse_results(data: list) -> list[Resolver]:
    out = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict) or item.get("type") != "dns":
            continue
        asn, org = parse_asn(item.get("asn"))
        r = Resolver(
            str(item.get("ip", "")), asn, item.get("org") or org, item.get("country_name") or ""
        )
        if r.ip and r not in out:
            out.append(r)
    return out


def results(client: httpx.Client, test_id: str) -> list[Resolver] | None:
    try:
        r = client.get(f"{BASE}/dnsleak/test/{test_id}", params={"json": ""})
        r.raise_for_status()
        return parse_results(r.json())
    except (httpx.HTTPError, ValueError):
        return None


def run_test(client: httpx.Client) -> list[Resolver] | None:
    tid = new_id(client)
    if tid is None:
        return None
    burst(tid)
    return results(client, tid)
