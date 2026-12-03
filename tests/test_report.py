import json
from datetime import datetime

from parnoka.report import render
from parnoka.report import text as rt
from parnoka.report.banner import load_banner
from parnoka.report.finding import Finding, Severity, mood
from parnoka.stack.system import is_active, run

NOW = datetime(2026, 12, 3, 14, 2)
LEAK = Finding(
    "ip v6",
    "2001:x::x via AS7713",
    Severity.LEAK,
    "your vpn only tunnels ipv4.",
    "$ nmcli c mod <wifi> ipv6.method disabled",
)
WEAK = Finding(
    "dnssec", "resolver not validating", Severity.WEAK, "not checked.", "set DNSSEC=allow-downgrade"
)
SAFE = Finding("stack", "NetworkManager · resolved", Severity.SAFE)
SKIP = Finding("webrtc", "browser not checked", Severity.SKIPPED)


def test_row_format():
    assert rt.row(SAFE, 30).plain == "[+][stack]       NetworkManager · resolved       -> safe"
    assert rt.row(SKIP, 0).plain.endswith("-> skipped")


def test_settings_groups_and_order():
    lines = [t.plain for t in rt.settings([SAFE, WEAK, LEAK])]
    assert lines[0] == "[high]" and "[medium]" in lines
    assert "stack" not in "\n".join(lines)
    assert "  $ nmcli c mod <wifi> ipv6.method disabled" in lines
    assert "  what happened: your vpn only tunnels ipv4." in lines


def test_settings_empty_when_clean():
    assert rt.settings([SAFE]) == []


def test_summary_and_mood():
    assert rt.summary([LEAK, WEAK, SAFE, SAFE]).plain == "1 leak · 1 weak · 2 safe"
    assert mood([SAFE, SKIP]) == "relax."
    assert mood([SAFE, Finding("dot", "off", Severity.TIP)]) == "relax."
    assert mood([WEAK]) == "you should be."


def test_json():
    data = json.loads(render.to_json([LEAK, SAFE], ["bash.ws"]))
    assert data["verdict"] == "you should be."
    assert data["findings"][0]["severity"] == "leak" and data["findings"][0]["level"] == "high"
    assert data["summary"]["leak"] == 1 and data["contacts"] == ["bash.ws"]


def test_save_plain_text(tmp_path):
    out = render.save([LEAK, WEAK, SAFE], [], "stack", tmp_path / "reports", NOW)
    report = (out / render.REPORT_FILE).read_text()
    settings = (out / render.SETTINGS_FILE).read_text()
    assert "\x1b" not in report + settings
    assert report.startswith("parnoka report · 2026-12-03 14:02\nmode: stack\n")
    assert "what happened" not in report and "[high]" not in report  # rows only
    assert report.rstrip().splitlines()[-1].startswith("[+][stack]")  # ends at the last row
    assert settings.splitlines()[1] == "# 1 high · 1 medium · 0 low"


def test_save_clean(tmp_path):
    out = render.save([SAFE], [], "stack", tmp_path, NOW)
    assert "nothing to fix." in (out / render.SETTINGS_FILE).read_text()
    assert "[+][stack]" in (out / render.REPORT_FILE).read_text()
    assert render.fixes_hint([SAFE], saved=True) is None


def test_banner_strips_ansi():
    assert load_banner("\x1b[0;37m ##  \x1b[0m\n\x1b[0;37m   \x1b[0m\n") == " ##"
    assert load_banner().splitlines()[0].startswith(" ######")


def test_run_refuses_non_allowlisted():
    import pytest

    with pytest.raises(ValueError):
        run("rm", "-rf", "/")


def test_is_active():
    assert is_active("active\n") and not is_active("inactive\n") and not is_active(None)


def test_browser_tag_and_colors():
    f = Finding("webrtc", "local ip visible", Severity.TIP, via="firefox")
    t = rt.rows([f, SAFE])[0]
    assert t.plain.startswith("[i][webrtc][firefox] ")
    styles = {span.style for span in t.spans if span.end <= len("[i][webrtc][firefox]")}
    assert styles == {"bold blue"}  # mark and both tags in the level color


def test_fixes_hint():
    assert "your_system_settings.parnoka" in render.fixes_hint([WEAK], saved=True).plain
    assert "--no-save" in render.fixes_hint([WEAK], saved=False).plain
