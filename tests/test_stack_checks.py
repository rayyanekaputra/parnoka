from parnoka.report.finding import Severity
from parnoka.stack.checks import stack_findings
from parnoka.stack.detect import Paths, gather
from parnoka.stack.view import verdict


def fake_runner(fixture_text, resolved=None, nm=True, networkd=False):
    def run(*args):
        if args[0] == "resolvectl":
            return fixture_text(resolved) if resolved else None
        if args[0] == "nmcli":
            return fixture_text("nmcli_devices.txt") if nm else None
        unit = args[-1]
        on = {
            "NetworkManager": nm,
            "systemd-networkd": networkd,
            "systemd-resolved": bool(resolved),
        }
        return "active\n" if on[unit] else "inactive\n"

    return run


def paths(tmp_path):
    rc = tmp_path / "resolv.conf"
    rc.write_text("nameserver 192.168.1.1\n")
    return Paths(rc, tmp_path / "netplan", tmp_path / "udp")


def sev(findings):
    return [f.severity for f in findings]


def test_ubuntu_weak_dnssec_tip_dot(tmp_path, fixture_text):
    info = gather(paths(tmp_path), fake_runner(fixture_text, "resolvectl_ubuntu.txt"))
    f = stack_findings(info)
    assert f[0].title == "NetworkManager · resolved"
    assert sev(f) == [Severity.SAFE, Severity.WEAK, Severity.TIP]
    assert info.owner("enp3s0") == "NetworkManager"


def test_vpn_clean(tmp_path, fixture_text):
    info = gather(paths(tmp_path), fake_runner(fixture_text, "resolvectl_vpn.txt"))
    assert sev(stack_findings(info)) == [Severity.SAFE] * 3


def test_debian_plain_no_tools(tmp_path, fixture_text):
    info = gather(paths(tmp_path), fake_runner(fixture_text, None, nm=False))
    f = stack_findings(info)
    assert f[0].title == "unknown · plain resolv.conf"
    assert sev(f) == [Severity.TIP, Severity.SKIPPED, Severity.SKIPPED]
    assert "no network manager" in verdict(info)


def test_networkd_verdict(tmp_path, fixture_text):
    info = gather(
        paths(tmp_path), fake_runner(fixture_text, "resolvectl_ubuntu.txt", nm=False, networkd=True)
    )
    assert info.owner("enp3s0") == "networkd"
    assert verdict(info).startswith("keep in mind: this machine uses networkd.")


def test_all_tools_missing(tmp_path):
    info = gather(Paths(tmp_path / "x", tmp_path / "y", tmp_path / "z"), lambda *a: None)
    assert info.resolv.mode == "unknown" and info.resolved is None and info.devices == []
