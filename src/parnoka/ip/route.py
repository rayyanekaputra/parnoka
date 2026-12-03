"""default route interfaces from /proc/net/route and /proc/net/ipv6_route."""

TUNNEL_PREFIXES = ("tun", "tap", "wg", "ppp", "ipsec", "vpn", "nordlynx", "proton", "mullvad")
RTF_REJECT = 0x0200


def default_v4(text: str) -> str | None:
    best: tuple[int, str] | None = None
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 8:
            continue
        iface, dest, mask = cols[0], cols[1], cols[7]
        if dest == "00000000" and mask == "00000000":
            try:
                metric = int(cols[6])
            except ValueError:
                continue
            if best is None or metric < best[0]:
                best = (metric, iface)
    return best[1] if best else None


def default_v6(text: str) -> str | None:
    best: tuple[int, str] | None = None
    for line in text.splitlines():
        cols = line.split()
        if len(cols) != 10:
            continue
        dest, plen, metric, flags, iface = cols[0], cols[1], cols[5], cols[8], cols[9]
        try:
            if dest != "0" * 32 or plen != "00" or iface == "lo" or int(flags, 16) & RTF_REJECT:
                continue
            m = int(metric, 16)
        except ValueError:
            continue
        if best is None or m < best[0]:
            best = (m, iface)
    return best[1] if best else None


def is_tunnel(iface: str | None, tunnel_ifaces: set[str] = frozenset()) -> bool:
    """tunnel_ifaces: extra names nmcli reports as tun/wireguard/vpn devices."""
    if not iface:
        return False
    return iface in tunnel_ifaces or iface.startswith(TUNNEL_PREFIXES)
