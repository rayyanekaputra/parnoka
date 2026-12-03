"""who are these resolvers: vpn, isp, public dns."""

import ipaddress

# asn -> provider name, for well-known public / doh resolvers
PUBLIC_DNS = {
    13335: "cloudflare",
    15169: "google",
    19281: "quad9",
    42: "quad9",
    36692: "opendns",
    34939: "nextdns",
    39588: "mullvad",
    51453: "controld",
    209242: "adguard",
    212772: "adguard",
}
# configured server ip -> asn of the provider that should answer
KNOWN_SERVERS = {
    "1.1.1.1": 13335,
    "1.0.0.1": 13335,
    "2606:4700:4700::1111": 13335,
    "2606:4700:4700::1001": 13335,
    "8.8.8.8": 15169,
    "8.8.4.4": 15169,
    "2001:4860:4860::8888": 15169,
    "2001:4860:4860::8844": 15169,
    "9.9.9.9": 19281,
    "149.112.112.112": 19281,
    "208.67.222.222": 36692,
    "208.67.220.220": 36692,
    "94.140.14.14": 212772,
    "94.140.15.15": 212772,
}


def is_private(ip: str) -> bool:
    try:
        return not ipaddress.ip_address(ip.split("%")[0]).is_global
    except ValueError:
        return False


def provider(asn: int | None) -> str | None:
    return PUBLIC_DNS.get(asn) if asn else None


def expected_asns(configured: list[str]) -> set[int]:
    return {KNOWN_SERVERS[s] for s in configured if s in KNOWN_SERVERS}
