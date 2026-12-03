from parnoka.stack.resolved import parse_status


def test_ubuntu(fixture_text):
    s = parse_status(fixture_text("resolvectl_ubuntu.txt"))
    assert s.resolv_mode == "stub"
    (lk,) = s.links
    assert (lk.name, lk.servers, lk.current) == ("enp3s0", ["1.1.1.1"], "1.1.1.1")
    assert lk.default_route and lk.dot == "no" and lk.dnssec == "no"
    assert not lk.dnssec_supported


def test_vpn_multiline_servers(fixture_text):
    s = parse_status(fixture_text("resolvectl_vpn.txt"))
    wlan, tun = s.links
    assert wlan.servers == ["192.168.1.1", "abcd::1"]  # letter-only v6 isn't taken for a key
    assert tun.servers == ["10.8.0.1", "fd00::53"]
    assert tun.default_route and not wlan.default_route
    assert s.glob.dot == "opportunistic" and tun.dot == "yes"
    assert tun.dnssec == "allow-downgrade" and tun.dnssec_supported


def test_old_format(fixture_text):
    s = parse_status(fixture_text("resolvectl_old.txt"))
    (lk,) = s.links
    assert lk.default_route and lk.dot == "opportunistic" and lk.dnssec_supported


def test_not_running():
    assert parse_status("") is None
    assert (
        parse_status(
            "Failed to get global data: Unit dbus-org.freedesktop.resolve1.service not found."
        )
        is None
    )
