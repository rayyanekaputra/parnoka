"""terminal (rich), json and saved-file renderers."""

import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.text import Text

from parnoka.report import text as rt
from parnoka.report.banner import banner
from parnoka.report.finding import ACTIONABLE, Finding, mood, worst

REPORT_FILE = "your_report.parnoka"
SETTINGS_FILE = "your_system_settings.parnoka"


def to_json(findings: list[Finding], contacts: list[str]) -> str:
    data = {
        "contacts": contacts,
        "findings": [
            {**asdict(f), "severity": f.severity.verdict, "level": f.severity.group or None}
            for f in findings
        ],
        "summary": {s.verdict: n for s, n in rt.counts(findings).items()},
        "verdict": mood(findings),
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


def show_banner(console: Console, findings: list[Finding]) -> None:
    console.print(banner(mood(findings), worst(findings).style, console.width))
    console.print()


def print_rows(console: Console, findings: list[Finding]) -> None:
    for line in rt.rows(findings):
        console.print(line, soft_wrap=True)


def print_summary(console: Console, findings: list[Finding]) -> None:
    console.print()
    console.print(rt.summary(findings), soft_wrap=True)


def fixes_hint(findings: list[Finding], saved: bool) -> Text | None:
    """the fixes live in the settings file, the terminal only points at it."""
    if not any(f.severity in ACTIONABLE for f in findings):
        return None
    if saved:
        return Text(f"see fixes for each finding in reports/{SETTINGS_FILE}", style="bold")
    return Text("run without --no-save to get the fixes in reports/", style="bold")


def report_file(findings: list[Finding], contacts: list[str], mode: str, now: datetime) -> str:
    """header, contacts and the check rows. fixes go to the settings file."""
    lines = [f"parnoka report · {now:%Y-%m-%d %H:%M}", f"mode: {mode}", ""]
    lines.append(rt.contacts(contacts).plain)
    lines.append("")
    lines += [t.plain for t in rt.rows(findings)]
    return "\n".join(lines) + "\n"


def settings_file(findings: list[Finding], now: datetime) -> str:
    c = rt.counts(findings)
    head = " · ".join(f"{c[s]} {s.group}" for s in c if s.group)
    lines = [f"# parnoka settings review {now:%Y-%m-%d %H:%M}", f"# {head}", ""]
    section = rt.settings(findings)
    lines += [t.plain for t in section] if section else ["nothing to fix."]
    return "\n".join(lines) + "\n"


def save(
    findings: list[Finding], contacts: list[str], mode: str, outdir: Path, now: datetime
) -> Path:
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / REPORT_FILE).write_text(report_file(findings, contacts, mode, now), "utf-8")
    (outdir / SETTINGS_FILE).write_text(settings_file(findings, now), "utf-8")
    return outdir
