import json

import pytest
from typer.testing import CliRunner

from parnoka import cli
from parnoka.report.finding import Finding, Severity
from parnoka.run import Audit
from parnoka.stack.detect import StackInfo
from parnoka.stack.resolvconf import ResolvConf


@pytest.fixture
def captured(monkeypatch):
    seen = {}

    def fake_audit(console, opts, live):
        seen["opts"] = opts
        info = StackInfo(ResolvConf("plain"), None, False, True, False)
        f = [Finding("stack", "NetworkManager · plain resolv.conf", Severity.SAFE)]
        return Audit(f, [], "stack", info)

    monkeypatch.setattr(cli, "audit", fake_audit)
    return seen


@pytest.mark.parametrize(
    "args,browser",
    [
        ([], None),
        (["--browser"], "default"),
        (["--browser=firefox"], "firefox"),
        (["--browser="], "default"),
    ],
)
def test_browser_flag(captured, args, browser):
    r = CliRunner().invoke(cli.app, cli.normalize_argv([*args, "--no-save", "--json"]))
    assert r.exit_code == 0, r.output
    assert captured["opts"].browser == browser
    assert json.loads(r.output)["verdict"] == "relax."


def test_saves_reports(captured, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    r = CliRunner().invoke(cli.app, ["--offline"])
    assert r.exit_code == 0 and "saved to reports/" in r.output
    assert (tmp_path / "reports/your_report.parnoka").exists()
    assert captured["opts"].offline


def test_default_run_reminds_browser(captured, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    r = CliRunner().invoke(cli.app, ["--no-save"])
    assert "[i] run parnoka --browser" in r.output
    assert "keep in mind:" in r.output and "your current linux configuration" in r.output
