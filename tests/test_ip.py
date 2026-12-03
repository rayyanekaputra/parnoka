import httpx

from parnoka.ip import lookup, route
from parnoka.ip.checks import Network, ip_findings, mask
from parnoka.ip.lookup import IpInfo, parse_asn, parse_ipapi, short_org
from parnoka.report.finding import Severity

ISP = IpInfo("1.2.3.4", 7713, "Telekomunikasi Indonesia", "Makassar")
VPN = IpInfo("185.1.2.3", 9009, "M247")
ISP6 = IpInfo("2001:db8::1", 7713, "Telekomunikasi Indonesia")


def test_default_routes(fixture_text):
    assert route.default_v4(fixture_text("proc_net_route.txt")) == "tun0"  # lowest metric
    assert route.default_v6(fixture_text("proc_ipv6_route.txt")) == "wlan0"  # lo reject skipped
    assert route.default_v4("") is None and route.default_v6("junk") is None


def test_is_tunnel():
    assert route.is_tunnel("wg0") and route.is_tunnel("myvpn", {"myvpn"})
    assert not route.is_tunnel("wlan0") and not route.is_tunnel(None)


def test_parse_asn_and_org():
    assert parse_asn("AS7713 Telekomunikasi Indonesia (PT)") == (
        7713,
        "Telekomunikasi Indonesia (PT)",
    )
    assert parse_asn(None) == (None, "") and parse_asn("weird") == (None, "weird")
    assert short_org("PT Telekomunikasi Indonesia (PT)") == "Telekomunikasi Indonesia"
    assert short_org("Cloudflare, Inc.") == "Cloudflare"


def test_parse_ipapi():
    info = parse_ipapi({"ip": "8.8.8.8", "asn": "AS15169 Google LLC", "city": "Mountain View"})
    assert (info.asn, info.as_label) == (15169, "AS15169 Google")
    assert parse_ipapi({}) is None and parse_ipapi({"ip": None}) is None


def mock_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_lookup_mocked():
    c = mock_client(lambda r: httpx.Response(200, json={"ip": "1.2.3.4", "asn": "AS1 X"}))
    assert lookup.lookup(c).ip == "1.2.3.4"
    assert lookup.lookup(mock_client(lambda r: httpx.Response(429))) is None
    assert lookup.lookup(mock_client(lambda r: httpx.Response(200, text="nope"))) is None


def test_public_v6_mocked():
    assert (
        lookup.public_v6(mock_client(lambda r: httpx.Response(200, text="2001:db8::1\n")))
        == "2001:db8::1"
    )

    def boom(r):
        raise httpx.ConnectError("no v6")

    assert lookup.public_v6(mock_client(boom)) is None


def net(**kw):
    base = dict(
        v4=ISP,
        v6=None,
        v6_addr=None,
        v4_iface="wlan0",
        v6_iface=None,
        vpn=False,
        v6_tunneled=False,
        connection="cafe",
    )
    return Network(**{**base, **kw})


def test_mask():
    assert mask("1.2.3.4") == "125.x.x.x" and mask("2001:db8::1") == "2001:x:x::x"


def test_no_vpn_no_v6():
    v4, v6 = ip_findings(net())
    assert v4.severity is Severity.TIP and "Makassar" in v4.cause
    assert v6.severity is Severity.SAFE and v6.title == "no ipv6 connectivity"


def test_v6_leak_past_vpn():
    v4, v6 = ip_findings(
        net(v4=VPN, vpn=True, v4_iface="tun0", v6=ISP6, v6_addr=ISP6.ip, v6_iface="wlan0")
    )
    assert v4.severity is Severity.SAFE and "vpn tun0" in v4.title
    assert v6.severity is Severity.LEAK and "'cafe'" in v6.fix


def test_v6_tunneled_is_safe():
    _, v6 = ip_findings(net(v4=VPN, vpn=True, v6=VPN, v6_addr="2a00::1", v6_tunneled=True))
    assert v6.severity is Severity.SAFE


def test_lookup_failed_skipped():
    v4, _ = ip_findings(net(v4=None))
    assert v4.severity is Severity.SKIPPED
