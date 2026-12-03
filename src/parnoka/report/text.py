"""builds the report as rich Text objects.

one source for both outputs: the terminal prints the Text (with styles),
the saved files use Text.plain (same characters, no ansi).
"""

import textwrap

from rich.text import Text

from parnoka.report.finding import ACTIONABLE, Finding, Severity

MIN_TAG_WIDTH = 17  # len("[i][browser dns] ")
COUNT_ORDER = (Severity.LEAK, Severity.WEAK, Severity.TIP, Severity.SAFE, Severity.SKIPPED)


def tag_width(tags: list[str]) -> int:
    return max([MIN_TAG_WIDTH, *(len(t) + 1 for t in tags)])


def tag(mark: str, service: str, via: str, style: str) -> Text:
    """[mark][service][via], all in the level color."""
    t = Text(f"[{mark}][{service}]", style=style)
    if via:
        t.append(f"[{via}]", style=style)
    return t


def row(finding: Finding, detail_width: int, width: int = MIN_TAG_WIDTH) -> Text:
    sev = finding.severity
    t = tag(sev.mark, finding.service, finding.via, sev.style)
    t.pad_right(width - len(t))
    dim = sev is Severity.SKIPPED
    t.append(finding.title.ljust(detail_width), style="dim" if dim else "white")
    t.append("  -> ", style="dim" if dim else "")
    t.append(sev.verdict, style=sev.style)
    return t


def rows(findings: list[Finding]) -> list[Text]:
    detail = max((len(f.title) for f in findings), default=0)
    width = tag_width([f.tag for f in findings])
    return [row(f, detail, width) for f in findings]


def contacts(hosts: list[str]) -> Text:
    t = Text("contacts: ", style="dim")
    t.append(" · ".join(hosts) if hosts else "none (offline checks only)", style="dim")
    return t


def fix_line(fix: str) -> Text:
    t = Text("  ")
    if fix.startswith("$ "):
        t.append("$ ", style="dim")
        t.append(fix[2:], style="bold")
    else:
        t.append(fix, style="bold")
    return t


def settings_item(f: Finding) -> list[Text]:
    out = [Text(f"{f.service}: {f.title}")]
    if f.cause:
        wrapped = textwrap.wrap("what happened: " + f.cause, width=70)
        first = Text("  ")
        first.append("what happened:", style="bold")
        first.append(wrapped[0][len("what happened:") :])
        out.append(first)
        out.extend(Text("  " + ln) for ln in wrapped[1:])
    if f.fix:
        out.extend(fix_line(fix) for fix in f.fix.splitlines())
    return out


def settings(findings: list[Finding]) -> list[Text]:
    """grouped [high]/[medium]/[low]. empty groups and safe rows are left out."""
    out: list[Text] = []
    for sev in ACTIONABLE:
        group = [f for f in findings if f.severity is sev]
        if not group:
            continue
        if out:
            out.append(Text())
        out.append(Text(f"[{sev.group}]", style=sev.style))
        for i, f in enumerate(group):
            if i:
                out.append(Text())
            out.extend(settings_item(f))
    return out


def counts(findings: list[Finding]) -> dict[Severity, int]:
    return {s: sum(f.severity is s for f in findings) for s in COUNT_ORDER}


def summary(findings: list[Finding]) -> Text:
    parts = [(n, s) for s, n in counts(findings).items() if n]
    t = Text()
    for i, (n, sev) in enumerate(parts):
        if i:
            t.append(" · ", style="dim")
        t.append(f"{n} {sev.verdict}", style=sev.style)
    return t


def browser_reminder() -> Text:
    # a Text, not markup: "[i]" in a markup string would be read as an italic tag
    return Text(
        "[i] run parnoka --browser to also check browser dns, webrtc and fingerprint",
        style="bold blue",
    )
