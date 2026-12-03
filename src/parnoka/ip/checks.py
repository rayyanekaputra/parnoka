"""ip v4 / ip v6 rows."""

from dataclasses import dataclass

from parnoka.ip.lookup import IpInfo
from parnoka.report.finding import Finding, Severity


@dataclass
class Network:
    v4: IpInfo | None
    v6: IpInfo | None
    v6_addr: str | None
    v4_iface: str | None
    v6_iface: str | None
    vpn: bool
    v6_tunneled: bool
    connection: str | None = None  # nmcli connection behind the v6 default route


def mask(ip: str) -> str:
    if ":" in ip:
        return ip.split(":")[0] + ":x:x::x"
    return ip.split(".")[0] + ".x.x.x"


def v4_finding(net: Network) -> Finding:
    if net.v4 is None:
        return Finding("ip v4", "lookup failed (offline or rate limited)", Severity.SKIPPED)
    title = f"{mask(net.v4.ip)} via {net.v4.as_label}"
    if net.vpn:
        return Finding("ip v4", f"{title} (vpn {net.v4_iface})", Severity.SAFE)
    where = f" ({net.v4.city})" if net.v4.city else ""
    return Finding(
        "ip v4",
        f"{title}, no vpn",
        Severity.TIP,
        cause=f"every site sees your isp address and rough location{where}. "
        "fine at home, but it ties your browsing to your connection.",
        fix="use a vpn if you want sites to stop seeing your isp ip",
    )


def v6_finding(net: Network) -> Finding:
    if net.v6_addr is None:
        return Finding("ip v6", "no ipv6 connectivity", Severity.SAFE)
    label = net.v6.as_label if net.v6 else "unknown network"
    title = f"{mask(net.v6_addr)} via {label}"
    same_as_v4 = net.v4 and net.v6 and net.v4.asn and net.v4.asn == net.v6.asn
    if net.vpn and not (net.v6_tunneled or same_as_v4):
        conn = net.connection or "<connection>"
        return Finding(
            "ip v6",
            f"{title}, bypasses vpn",
            Severity.LEAK,
            cause="your vpn only tunnels ipv4. ipv6 traffic goes straight out "
            "through your isp, so sites that support ipv6 see your real address.",
            fix=f"$ nmcli c mod '{conn}' ipv6.method disabled\n"
            "or turn on your vpn client's ipv6 leak protection",
        )
    return Finding("ip v6", title + (" (vpn)" if net.vpn else ""), Severity.SAFE)


def ip_findings(net: Network) -> list[Finding]:
    return [v4_finding(net), v6_finding(net)]
