"""browser dns, webrtc, fingerprint rows."""

from dataclasses import replace

from parnoka.browser import fingerprint as fpmod
from parnoka.browser.prefs import DohPref
from parnoka.dns.bashws import Resolver
from parnoka.dns.checks import summarize
from parnoka.dns.classify import is_private, provider
from parnoka.ip.checks import mask
from parnoka.ip.lookup import IpInfo
from parnoka.report.finding import Finding, Severity

SKIP = "browser not checked (skipped or timed out)"


def kind(ua: str) -> str:
    """fix wording family: firefox about:config vs chrome settings."""
    return "firefox" if "Firefox/" in ua else "chrome"


def name(ua: str) -> str:
    """the browser shown in the row tag."""
    for needle, label in (
        ("Firefox/", "firefox"),
        ("Edg/", "edge"),
        ("OPR/", "opera"),
        ("Brave", "brave"),
        ("Chromium/", "chromium"),
        ("Chrome/", "chrome"),
    ):
        if needle in ua:
            return label
    return "browser"


def skipped() -> list[Finding]:
    return [Finding(s, SKIP, Severity.SKIPPED) for s in ("browser dns", "webrtc", "fingerprint")]


def doh_fix(browser: str) -> str:
    if browser == "firefox":
        return "firefox: about:config -> network.trr.mode = 5 (off) to use os/vpn dns"
    return "chrome: settings -> privacy and security -> security -> use secure dns: off"


def pref_note(prefs: list[DohPref], browser: str) -> str:
    mine = [p for p in prefs if p.browser == browser]
    if not mine:
        return ""
    p = mine[0]
    return f" configured in {browser}: {p.mode}{' (' + p.uri + ')' if p.uri else ''}."


def browser_dns_finding(
    browser_res: list[Resolver] | None,
    os_res: list[Resolver] | None,
    vpn: bool,
    v4: IpInfo | None,
    browser: str,
    prefs: list[DohPref],
) -> Finding:
    if not browser_res:
        return Finding("browser dns", "no browser lookups reached bash.ws", Severity.SKIPPED)
    title = summarize(browser_res)
    b_asns = {r.asn for r in browser_res}
    o_asns = {r.asn for r in os_res or []}
    if os_res and b_asns == o_asns:
        return Finding("browser dns", "same as os", Severity.SAFE)
    doh = sorted({provider(a) for a in b_asns if provider(a)})
    note = pref_note(prefs, browser)
    if doh:
        bypass = "bypasses vpn" if vpn else "bypasses os dns"
        return Finding(
            "browser dns",
            f"{title}, {doh[0]} doh, {bypass}",
            Severity.TIP,
            cause=f"{browser} resolves domains through {doh[0]} over https instead of "
            f"your {'vpn' if vpn else 'system'} dns. encrypted, but {doh[0]} sees your "
            f"lookups. fine if you chose this on purpose.{note}",
            fix=doh_fix(browser),
        )
    if vpn and not (v4 and v4.asn and b_asns <= {v4.asn}):
        return Finding(
            "browser dns",
            f"{title}, bypasses vpn",
            Severity.LEAK,
            cause=f"{browser}'s lookups don't go through the vpn, so these resolvers "
            f"see every site you open.{note}",
            fix="check the browser's secure dns setting and your vpn's dns leak protection",
        )
    return Finding("browser dns", title, Severity.SAFE)


def webrtc_finding(rtc: dict, v4: IpInfo | None, vpn: bool, browser: str) -> Finding:
    if not rtc.get("supported"):
        return Finding("webrtc", "webrtc disabled, nothing exposed", Severity.SAFE)
    cands = rtc.get("candidates") or []
    public = {c["ip"] for c in cands if not is_private(c["ip"])}
    local = {c["ip"] for c in cands if c.get("type") == "host" and is_private(c["ip"])}
    real = {ip for ip in public if v4 and ":" not in ip and ip != v4.ip}
    if vpn and real:
        ip = sorted(real)[0]
        return Finding(
            "webrtc",
            f"{mask(ip)} visible, not your vpn ip",
            Severity.LEAK,
            cause="sites can ask webrtc for your addresses. it reports an ip that "
            "isn't your vpn exit, so your real address leaks past the vpn.",
            fix="firefox: about:config -> media.peerconnection.enabled = false"
            if browser == "firefox"
            else "chrome: install the 'webrtc network limiter' extension (disable non-proxied udp)",
        )
    if local:
        return Finding(
            "webrtc",
            f"local ip visible ({mask(sorted(local)[0])})",
            Severity.TIP,
            cause="webrtc hands your lan address to any site that asks. not a leak "
            "of your identity, but one more fingerprinting signal.",
            fix="firefox: about:config -> media.peerconnection.ice.default_address_only = true"
            if browser == "firefox"
            else "chrome: chrome://flags -> anonymize local ips exposed by webrtc: enabled",
        )
    if not public:
        return Finding("webrtc", "no ip exposed, local ip hidden", Severity.SAFE)
    what = "only vpn ip visible" if vpn else "only public ip visible"
    return Finding("webrtc", f"{what}, local ip hidden", Severity.SAFE)


def fingerprint_finding(fp: dict, browser: str) -> Finding:
    if fpmod.resists(fp):
        return Finding("fingerprint", "resisting (utc clock, canvas blocked)", Severity.SAFE)
    bits = fpmod.estimate_bits(fp)
    title = f"≈ 1 in {fpmod.one_in(bits):,} ({fpmod.factors(fp)})"
    if bits < 14:
        return Finding("fingerprint", title, Severity.SAFE)
    return Finding(
        "fingerprint",
        title,
        Severity.TIP,
        cause="your browser setup is rare enough to track you across sites without "
        "cookies. canvas, webgl and installed fonts give away the most. "
        "(rough estimate, not a measurement.)",
        fix="firefox: about:config -> privacy.resistFingerprinting = true"
        if browser == "firefox"
        else "chrome has no built-in protection. brave or firefox with resistFingerprinting do.",
    )


def browser_findings(
    result: dict | None,
    browser_res: list[Resolver] | None,
    os_res: list[Resolver] | None,
    vpn: bool,
    v4: IpInfo | None,
    prefs: list[DohPref],
) -> list[Finding]:
    if not result:
        return skipped()
    fp = result.get("fingerprint") or {}
    browser = kind(fp.get("ua", ""))
    found = [
        browser_dns_finding(browser_res, os_res, vpn, v4, browser, prefs),
        webrtc_finding(result.get("webrtc") or {}, v4, vpn, browser),
        fingerprint_finding(fp, browser),
    ]
    via = name(fp.get("ua", ""))
    return [replace(f, via=via) for f in found]
