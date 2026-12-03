import io
import json

from typer.testing import CliRunner

from parnoka import cli
from parnoka.report.finding import Finding, Severity
from parnoka.report.redact import RedactingFile, mask_ip, redact, redact_finding
from parnoka.run import Audit
from parnoka.stack.detect import StackInfo
from parnoka.stack.resolvconf import ResolvConf


def test_mask_ip():
    assert mask_ip("1.2.3.4") == "1.x.x.x"
    assert mask_ip("2001:db8::1") == "2001:xxx::x"


def test_redact_ips_in_text():
    out = redact("1.2.3.4 via Telkom, v6 2001:db8::1. dns 1.1.1.1.")
    assert out == "1.x.x.x via Telkom, v6 2001:xxx::x. dns 1.x.x.x."


def test_redact_leaves_non_ips():
    text = "python 3.11, 12:30:45, ratio 1.5, AS7713, version 1.2.3, a::b::c, ok."
    assert redact(text) == text


def test_redact_empty():
    assert redact("") == ""


def test_redact_finding_all_fields():
    f = Finding("ip v6", "2001:db8::1 via x", Severity.LEAK, "sees 2001:db8::1", "drop 10.0.0.1")
    r = redact_finding(f)
    assert "db8" not in r.title + r.cause and "10.x.x.x" in r.fix and r.service == "ip v6"
    assert len(r.title) == len(f.title)


def test_redacting_file_wraps_stream():
    buf = io.StringIO()
    w = RedactingFile(buf)
    w.write("ip 8.8.8.8\n")
    assert buf.getvalue() == "ip 8.x.x.x\n" and w.isatty() is False


def fake(monkeypatch):
    def fake_audit(console, opts, live):
        info = StackInfo(ResolvConf("plain"), None, False, True, False)
        f = [Finding("ip v4", "1.2.3.4 via Telkom", Severity.TIP, "1.2.3.4")]
        return Audit(f, [], "full", info)

    monkeypatch.setattr(cli, "audit", fake_audit)


def test_cli_mask_json_and_report(monkeypatch, tmp_path):
    fake(monkeypatch)
    monkeypatch.setattr(cli, "REPORTS_DIR", tmp_path)
    r = CliRunner().invoke(cli.app, ["--json", "--mask"])
    assert r.exit_code == 0, r.output
    assert "2.3.4" not in r.output
    assert json.loads(r.output)["findings"][0]["title"] == "1.x.x.x via Telkom"
    saved = "".join(p.read_text() for p in tmp_path.iterdir())
    assert saved and "2.3.4" not in saved


def test_cli_mask_terminal(monkeypatch):
    fake(monkeypatch)
    r = CliRunner().invoke(cli.app, ["--mask", "--no-save"])
    assert r.exit_code == 0, r.output
    assert "2.3.4" not in r.output and "1.x.x.x" in r.output


def test_cli_unmasked_by_default(monkeypatch):
    fake(monkeypatch)
    r = CliRunner().invoke(cli.app, ["--json", "--no-save"])
    assert "1.2.3.4" in r.output
