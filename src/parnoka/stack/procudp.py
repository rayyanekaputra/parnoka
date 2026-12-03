"""who listens on udp :53, from /proc/net/udp."""

import ipaddress

DNS_PORT = 0x35
STUBS = {"127.0.0.53", "127.0.0.54"}  # systemd-resolved's own listeners


def decode_v4(hexaddr: str) -> str:
    # /proc stores the ipv4 address as a little-endian u32 in hex
    return str(ipaddress.IPv4Address(int(hexaddr, 16).to_bytes(4, "little")))


def dns_listeners(text: str) -> list[str]:
    found = []
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 2 or ":" not in cols[1]:
            continue
        addr, port = cols[1].split(":", 1)
        try:
            if int(port, 16) == DNS_PORT:
                ip = decode_v4(addr)
                if ip not in found:
                    found.append(ip)
        except ValueError:
            continue
    return found


def other_dns(listeners: list[str]) -> list[str]:
    """listeners that aren't systemd-resolved (dnsmasq, unbound, ...)."""
    return [ip for ip in listeners if ip not in STUBS]
