import json
import urllib.request

import pytest

from parnoka.browser import fingerprint as fp
from parnoka.browser.checks import browser_findings, webrtc_finding
from parnoka.browser.prefs import parse_chrome, parse_firefox, read_prefs
from parnoka.browser.server import CheckServer, page
from parnoka.dns.bashws import Resolver
from parnoka.ip.lookup import IpInfo
from parnoka.report.finding import Severity

FF = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
VPN = IpInfo("185.1.2.3", 9009, "M247")
TELKOM = [Resolver("5.6.7.8", 7713, "Telkom")]
CF = [Resolver("172.70.1.1", 13335, "Cloudflare")]
M247 = [Resolver("185.1.2.9", 9009, "M247")]
FP = {
    "ua": FF,
    "canvas": "abc",
    "webgl": "Mesa",
    "fonts": ["x"] * 80,
    "screen": "1920x1080",
    "timezone": "Asia/Makassar",
    "languages": ["en", "id"],
    "cores": 8,
}


def test_firefox_prefs():
    p = parse_firefox(
        'user_pref("network.trr.mode", 3);\nuser_pref("network.trr.uri", "https://dns.quad9.net/dns-query");'
    )
    assert (p.mode, p.uri) == ("doh only", "https://dns.quad9.net/dns-query")
    assert parse_firefox("").mode.startswith("default")


def test_chrome_prefs():
    assert parse_chrome('{"dns_over_https": {"mode": "secure"}}').mode == "secure"
    assert parse_chrome("{}").mode.startswith("automatic")
    assert parse_chrome("not json") is None


def test_read_prefs(tmp_path):
    prof = tmp_path / ".mozilla/firefox/abc.default"
    prof.mkdir(parents=True)
    (prof / "prefs.js").write_text('user_pref("network.trr.mode", 5);')
    chrome = tmp_path / ".config/google-chrome"
    chrome.mkdir(parents=True)
    (chrome / "Local State").write_text('{"dns_over_https": {"mode": "off"}}')
    assert [(p.browser, p.mode) for p in read_prefs(tmp_path)] == [
        ("firefox", "off"),
        ("chrome", "off"),
    ]
    assert read_prefs(tmp_path / "empty") == []


def test_fingerprint_estimate():
    assert fp.estimate_bits(FP) > 14
    assert fp.resists({"timezone": "UTC", "canvas": None})
    assert fp.one_in(16.5) == 93000 and fp.one_in(3) == 8


def test_browser_dns_doh_bypasses_vpn():
    f = browser_findings({"fingerprint": FP, "webrtc": {}}, CF, M247, True, VPN, [])[0]
    assert f.severity is Severity.TIP and "cloudflare doh, bypasses vpn" in f.title
    assert f.via == "firefox"
    assert "network.trr.mode" in f.fix


def test_browser_dns_leak_and_same():
    leak = browser_findings({"fingerprint": FP}, TELKOM, M247, True, VPN, [])[0]
    assert leak.severity is Severity.LEAK
    same = browser_findings({"fingerprint": FP}, M247, M247, True, VPN, [])[0]
    assert same.title == "same as os"


def test_skipped_when_no_result():
    assert {f.severity for f in browser_findings(None, None, None, False, None, [])} == {
        Severity.SKIPPED
    }


def test_webrtc():
    real = {"supported": True, "candidates": [{"ip": "125.1.1.1", "type": "srflx"}]}
    assert webrtc_finding(real, VPN, True, "firefox").severity is Severity.LEAK
    local = {"supported": True, "candidates": [{"ip": "192.168.1.5", "type": "host"}]}
    assert webrtc_finding(local, VPN, True, "chrome").severity is Severity.TIP
    assert webrtc_finding({"supported": False}, VPN, True, "chrome").severity is Severity.SAFE
    vpn_only = {"supported": True, "candidates": [{"ip": VPN.ip, "type": "srflx"}]}
    assert webrtc_finding(vpn_only, VPN, True, "chrome").title.startswith("only vpn ip")


def test_page_injects_config_safely():
    html = page({"dns_id": "</script><x>"}).decode()
    assert "</script><x>" not in html and "\\u003c/script>" in html


def test_server_roundtrip():
    # loopback only, never leaves the machine
    with CheckServer({"dns_id": "abc"}) as srv:
        body = urllib.request.urlopen(srv.url, timeout=5).read().decode()
        assert '"dns_id": "abc"' in body
        req = urllib.request.Request(
            srv.url.replace("/?", "/result?"), data=json.dumps({"ok": 1}).encode(), method="POST"
        )
        urllib.request.urlopen(req, timeout=5)
        assert srv.done.wait(5) and srv.result == {"ok": 1}


def test_server_rejects_bad_token():
    with CheckServer({}) as srv:
        bad = srv.url.split("?")[0] + "result?t=wrong"
        req = urllib.request.Request(bad, data=b"{}", method="POST")
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(req, timeout=5)
        assert srv.result is None
