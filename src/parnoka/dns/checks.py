"""os dns row + live dnssec override."""

from parnoka.dns.bashws import Resolver
from parnoka.dns.classify import expected_asns, provider
from parnoka.ip.checks import mask
from parnoka.ip.lookup import IpInfo
from parnoka.report.finding import Finding, Severity

STRICT_DOT = (
    "set DNSOverTLS=yes and DNS=1.1.1.1#cloudflare-dns.com in /etc/systemd/resolved.conf\n"
    "$ sudo systemctl restart systemd-resolved"
)


def summarize(resolvers: list[Resolver]) -> str:
    first = resolvers[0]
    extra = f" (+{len(resolvers) - 1} more)" if len(resolvers) > 1 else ""
    return f"{mask(first.ip)} · {first.as_label}{extra}"


def os_dns_finding(
    resolvers: list[Resolver] | None, v4: IpInfo | None, vpn: bool, configured: list[str]
) -> Finding:
    if resolvers is None:
        return Finding("os dns", "bash.ws test failed (offline?)", Severity.SKIPPED)
    if not resolvers:
        return Finding("os dns", "no resolver reached bash.ws", Severity.SKIPPED)
    title = summarize(resolvers)
    asns = {r.asn for r in resolvers}
    public_asn = v4.asn if v4 else None

    if vpn:
        if public_asn and asns <= {public_asn}:
            return Finding("os dns", f"{title} (vpn)", Severity.SAFE)
        return Finding(
            "os dns",
            f"{title}, bypasses vpn",
            Severity.LEAK,
            cause="your traffic goes through the vpn but dns lookups don't. "
            "whoever runs these resolvers (often your isp) sees every domain you visit.",
            fix="turn on your vpn client's dns leak protection, or set the vpn's dns "
            "on the tunnel link:\n$ resolvectl status   (check which link has DefaultRoute)",
        )

    expected = expected_asns(configured)
    if expected and public_asn and not (asns & expected) and public_asn in asns:
        names = ", ".join(sorted(s for s in configured if s))
        return Finding(
            "os dns",
            f"{title}, isp intercepts dns",
            Severity.WEAK,
            cause=f"you set {names}, but your isp's resolvers answer instead. "
            "plain dns on port 53 is being redirected, so your isp sees (and could "
            "change) every lookup, whatever server you configure.",
            fix="encrypt dns so it can't be redirected (strict dot):\n" + STRICT_DOT,
        )
    if public_asn and public_asn in asns:
        return Finding(
            "os dns",
            f"{title} (your isp)",
            Severity.TIP,
            cause="your isp's resolvers see every domain you look up.",
            fix="use an encrypted resolver (strict dot):\n" + STRICT_DOT,
        )
    names = sorted({provider(a) or "third party" for a in asns})
    return Finding("os dns", f"{title} ({', '.join(names)})", Severity.SAFE)


def dnssec_live(config: Finding, resolved_broken: bool | None) -> Finding:
    """dnssec-failed.org resolving proves nobody validates, whatever the config says."""
    if resolved_broken is True:
        return Finding(
            "dnssec",
            "resolver not validating (dnssec-failed.org resolved)",
            Severity.WEAK,
            cause=config.cause
            or "dns answers aren't checked for tampering, so a spoofed "
            "reply (bad wifi, hostile network) would be accepted.",
            fix=config.fix or "use a validating resolver (systemd-resolved DNSSEC=yes or 9.9.9.9)",
        )
    if resolved_broken is False:
        return Finding("dnssec", "validating (dnssec-failed.org blocked)", Severity.SAFE)
    return config


def strict_dot(dot: Finding) -> Finding:
    """opportunistic dot silently falls back to plain dns when port 853 is
    blocked, which an intercepting isp may do. point the dot fix at strict mode."""
    if dot.severity is not Severity.TIP:
        return dot
    return Finding(
        dot.service,
        dot.title,
        dot.severity,
        dot.cause,
        "use strict mode (opportunistic falls back to plain dns):\n" + STRICT_DOT,
    )
