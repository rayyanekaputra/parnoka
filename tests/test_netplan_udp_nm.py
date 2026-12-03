from parnoka.stack.netplan import renderers, renderers_in
from parnoka.stack.nm import parse_devices
from parnoka.stack.procudp import dns_listeners, other_dns


def test_renderers(tmp_path):
    (tmp_path / "01-nm.yaml").write_text("network:\n  version: 2\n  renderer: NetworkManager\n")
    (tmp_path / "50-cloud.yaml").write_text("network:\n  renderer: 'networkd'\n")
    (tmp_path / "90-x.yaml").write_text("network:\n  ethernets: {}\n")
    (tmp_path / "notes.txt").write_text("renderer: networkd\n")
    assert renderers(tmp_path) == {
        "01-nm.yaml": {"NetworkManager"},
        "50-cloud.yaml": {"networkd"},
        "90-x.yaml": set(),
    }


def test_renderers_missing_dir(tmp_path):
    assert renderers(tmp_path / "nope") == {}


def test_renderer_ignores_comment():
    assert renderers_in("# renderer: networkd\n") == set()


def test_dns_listeners(fixture_text):
    found = dns_listeners(fixture_text("proc_net_udp.txt"))
    assert found == ["127.0.0.54", "127.0.0.53", "127.0.1.1"]
    assert other_dns(found) == ["127.0.1.1"]


def test_dns_listeners_empty():
    assert dns_listeners("") == []


def test_nmcli_devices(fixture_text):
    devs = parse_devices(fixture_text("nmcli_devices.txt"))
    assert [d.name for d in devs] == ["enp3s0", "wlan0", "docker0", "lo"]
    assert devs[1].connection == "cafe:wifi"
    assert not devs[2].managed and devs[0].managed


def test_nmcli_garbage():
    assert parse_devices("Error: NetworkManager is not running.\n") == []
