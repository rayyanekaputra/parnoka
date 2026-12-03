"""stack-derived findings: stack row, dnssec, dot."""

from parnoka.report.finding import Finding, Severity
from parnoka.stack.detect import StackInfo
from parnoka.stack.resolved import LinkDns

RESOLVED_CONF = "/etc/systemd/resolved.conf"
RESTART = "$ sudo systemctl restart systemd-resolved"


def relevant_links(info: StackInfo) -> list[LinkDns]:
    """links that carry the default dns route; fall back to the global section."""
    assert info.resolved is not None
    links = [lk for lk in info.resolved.links if lk.default_route and lk.servers]
    return links or [info.resolved.glob]


def stack_finding(info: StackInfo) -> Finding:
    title = f"{info.manager} · {info.resolver}"
    if info.managers:
        return Finding("stack", title, Severity.SAFE)
    return Finding(
        "stack",
        title,
        Severity.TIP,
        cause="neither NetworkManager nor networkd is running, so it's unclear "
        "who configures your network. tutorials for either may not apply.",
        fix="$ parnoka stack",
    )


def dnssec_finding(info: StackInfo) -> Finding:
    if not info.uses_resolved:
        return Finding("dnssec", "not using systemd-resolved, can't read", Severity.SKIPPED)
    links = relevant_links(info)
    if all(lk.dnssec == "yes" or lk.dnssec_supported for lk in links):
        return Finding("dnssec", "resolver validating", Severity.SAFE)
    return Finding(
        "dnssec",
        "resolver not validating",
        Severity.WEAK,
        cause="dns answers aren't checked for tampering, so a spoofed "
        "reply (bad wifi, hostile network) would be accepted.",
        fix=f"set DNSSEC=allow-downgrade in {RESOLVED_CONF}\n{RESTART}",
    )


def dot_finding(info: StackInfo) -> Finding:
    if not info.uses_resolved:
        return Finding("dot", "not using systemd-resolved, can't read", Severity.SKIPPED)
    modes = {lk.dot for lk in relevant_links(info)}
    if modes <= {"yes", "opportunistic"}:
        return Finding("dot", f"dns over tls on ({', '.join(sorted(modes))})", Severity.SAFE)
    return Finding(
        "dot",
        "dns over tls off",
        Severity.TIP,
        cause="dns queries leave in plain text. anyone on the path "
        "(isp, wifi owner) can read which domains you look up.",
        fix=f"set DNSOverTLS=opportunistic in {RESOLVED_CONF}\n{RESTART}",
    )


def stack_findings(info: StackInfo) -> list[Finding]:
    return [stack_finding(info), dnssec_finding(info), dot_finding(info)]
