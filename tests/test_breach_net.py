import httpx
import pytest

from parnoka import net
from parnoka.breach import hibp


def test_split_hash():
    # sha1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    assert hibp.split_hash("password") == ("5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8")


def test_count_in():
    text = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\nAAAA:0\r\n"
    assert hibp.count_in(text, "1E4C9B93F3F0682250B6CF8331B7EE68FD8") == 9545824
    assert hibp.count_in(text, "AAAA") == 0 and hibp.count_in("", "X") == 0


def test_times_seen_only_sends_prefix():
    seen = []

    def handler(req):
        seen.append(str(req.url))
        assert req.headers["Add-Padding"] == "true"
        return httpx.Response(200, text="1E4C9B93F3F0682250B6CF8331B7EE68FD8:3\n")

    c = httpx.Client(transport=httpx.MockTransport(handler))
    assert hibp.times_seen(c, "password") == 3
    assert seen == ["https://api.pwnedpasswords.com/range/5BAA6"]


def test_https_only():
    with pytest.raises(ValueError):
        net._https_only(httpx.Request("GET", "http://example.com"))
    net._https_only(httpx.Request("GET", "https://example.com"))
