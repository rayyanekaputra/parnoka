from parnoka.stack.resolvconf import classify, parse_nameservers


def link(tmp_path, target):
    p = tmp_path / "resolv.conf"
    p.symlink_to(target)
    return p


def test_resolved_stub(tmp_path):
    assert (
        classify(link(tmp_path, "../run/systemd/resolve/stub-resolv.conf")).mode == "resolved-stub"
    )


def test_resolved_direct(tmp_path):
    assert classify(link(tmp_path, "/run/systemd/resolve/resolv.conf")).mode == "resolved-direct"


def test_resolvconf(tmp_path):
    assert classify(link(tmp_path, "/run/resolvconf/resolv.conf")).mode == "resolvconf"


def test_unknown_symlink_keeps_target(tmp_path):
    rc = classify(link(tmp_path, "/somewhere/else"))
    assert (rc.mode, rc.target) == ("symlink", "/somewhere/else")


def test_symlink_with_servers(tmp_path):
    real = tmp_path / "real"
    real.write_text("nameserver 127.0.0.53\n")
    d = tmp_path / "run" / "systemd" / "resolve"
    d.mkdir(parents=True)
    (d / "stub-resolv.conf").symlink_to(real)
    rc = classify(link(tmp_path, "run/systemd/resolve/stub-resolv.conf"))
    assert rc.servers == ["127.0.0.53"]


def test_plain(tmp_path):
    p = tmp_path / "resolv.conf"
    p.write_text("# comment\nsearch lan\nnameserver 192.168.1.1\n")
    rc = classify(p)
    assert (rc.mode, rc.servers) == ("plain", ["192.168.1.1"])


def test_missing_file(tmp_path):
    rc = classify(tmp_path / "nope")
    assert (rc.mode, rc.servers) == ("unknown", [])


def test_parse_nameservers_edge_cases():
    text = "nameserver\nnameserver 1.1.1.1 # cf\n  nameserver ::1\n#nameserver 8.8.8.8\n"
    assert parse_nameservers(text) == ["1.1.1.1", "::1"]
