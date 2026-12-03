"""shared http clients. https only, enforced by a request hook."""

import httpx

TIMEOUT = httpx.Timeout(10.0, connect=3.0)
HEADERS = {"User-Agent": "parnoka (privacy self-audit cli)"}


def _https_only(request: httpx.Request) -> None:
    if request.url.scheme != "https":
        raise ValueError(f"refusing non-https request: {request.url}")


def client(family: str | None = None) -> httpx.Client:
    """family "4" or "6" binds the socket to that family, so the request can only
    leave over ipv4 / ipv6 (local_address makes httpx open an AF_INET / AF_INET6 socket)."""
    local = {"4": "0.0.0.0", "6": "::"}.get(family or "")
    transport = httpx.HTTPTransport(local_address=local) if local else None
    return httpx.Client(
        timeout=TIMEOUT,
        headers=HEADERS,
        transport=transport,
        event_hooks={"request": [_https_only]},
        follow_redirects=False,
    )
