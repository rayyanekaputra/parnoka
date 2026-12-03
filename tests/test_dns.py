import json
import socket

import httpx

from parnoka.dns import bashws, probe
from parnoka.dns.bashws import Resolver
from parnoka.dns.checks import dnssec_live, os_dns_finding, strict_dot
from parnoka.dns.classify import expected_asns, is_private
from parnoka.ip.lookup import IpInfo
from parnoka.report.finding import Finding, Severity

ISP = IpInfo("1.2.3.4", 7713, "Telkom")
VPN = IpInfo("185.1.2.3", 9009, "M247")
TELKOM = [Resolver("5.6.7.8", 7713, "Telkom")]
CF = [Resolver("172.70.1.1", 13335, "Cloudflare")]
M247 = [Resolver("185.1.2.9", 9009, "M247")]


def test_parse_results(fixture_text):
    res = bashws.parse_results(json.loads(fixture_text("bashws_result.json")))
    assert [r.ip for r in res] == ["5.6.7.8", "5.6.7.9"]  # dns only, deduped
    assert res[0].asn == 7713 and res[0].as_label == "AS7713 Telekomunikasi Indonesia"
    assert bashws.parse_results({"not": "a list"}) == []


def test_run_test_mocked(monkeypatch, fixture_text):
    asked = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda name, port: asked.append(name) or [])

    def handler(req):
        if req.url.path == "/id":
            return httpx.Response(200, text="b3adcafa53f8952e")
        return httpx.Response(200, text=fixture_text("bashws_result.json"))

    res = bashws.run_test(httpx.Client(transport=httpx.MockTransport(handler)))
    assert len(res) == 2 and len(asked) == bashws.LOOKUPS
    assert all(n.endswith(".b3adcafa53f8952e.bash.ws") for n in asked)


def test_bad_id_is_none():
    c = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, text="<html>")))
    assert bashws.run_test(c) is None


def test_classify_helpers():
    assert is_private("10.8.0.1") and is_private("fe80::1%wlan0") and not is_private("1.1.1.1")
    assert expected_asns(["1.1.1.1", "192.168.1.1"]) == {13335}


def test_isp_intercepts():
    f = os_dns_finding(TELKOM, ISP, vpn=False, configured=["1.1.1.1"])
    assert f.severity is Severity.WEAK and "intercepts" in f.title and "1.1.1.1" in f.cause


def test_isp_resolver_tip():
    assert os_dns_finding(TELKOM, ISP, False, []).severity is Severity.TIP


def test_public_resolver_safe():
    f = os_dns_finding(CF, ISP, False, ["1.1.1.1"])
    assert f.severity is Severity.SAFE and "cloudflare" in f.title


def test_vpn_matrix():
    assert os_dns_finding(M247, VPN, True, []).severity is Severity.SAFE
    assert os_dns_finding(TELKOM, VPN, True, []).severity is Severity.LEAK


def test_dns_skipped():
    assert os_dns_finding(None, ISP, False, []).severity is Severity.SKIPPED
    assert os_dns_finding([], ISP, False, []).severity is Severity.SKIPPED


def test_dnssec_live():
    cfg = Finding("dnssec", "resolver not validating", Severity.WEAK, "c", "f")
    assert dnssec_live(cfg, True).severity is Severity.WEAK
    assert dnssec_live(cfg, False).severity is Severity.SAFE
    assert dnssec_live(cfg, None) is cfg


def test_probe(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a: [])
    assert probe.resolves("x") is True

    def fail(*a):
        raise socket.gaierror(socket.EAI_AGAIN, "servfail")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    assert probe.resolves("x") is False  # fast failure = validating resolver


def test_strict_dot():
    dot = Finding("dot", "dns over tls off", Severity.TIP, "c", "opportunistic")
    assert "DNSOverTLS=yes" in strict_dot(dot).fix
    safe = Finding("dot", "on", Severity.SAFE)
    assert strict_dot(safe) is safe
