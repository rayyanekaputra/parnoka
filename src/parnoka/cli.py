"""typer app. collects findings via run.audit, hands them to report/."""

import getpass
import sys
from datetime import datetime
from pathlib import Path

import httpx
import typer
from rich.console import Console

from parnoka import net
from parnoka.breach import hibp
from parnoka.report import render
from parnoka.report import text as rt
from parnoka.report.redact import RedactingFile, redact, redact_finding
from parnoka.run import Options, audit, contacts_for
from parnoka.stack import view
from parnoka.stack.detect import gather

app = typer.Typer(
    help='parnoka ("parno ka", makassar: "i\'m scared"). audits your own privacy exposure. '
    "read-only: never changes your settings.",
    add_completion=False,
)

REPORTS_DIR = Path("reports")


def verbose_details(console: Console, a) -> None:
    console.print()
    for label, res in (
        ("os resolvers", a.os_resolvers),
        ("browser resolvers", a.browser_resolvers),
    ):
        if res:
            console.print(f"[bold]{label}[/]")
            for r in res:
                console.print(f"  {r.ip}  {r.as_label}  {r.country}")


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    json_out: bool = typer.Option(False, "--json", help="print findings as json"),
    no_save: bool = typer.Option(False, "--no-save", help="don't write reports/"),
    offline: bool = typer.Option(False, "--offline", help="stack checks only, zero requests"),
    browser: bool = typer.Option(
        False, "--browser", help="also check the browser (os default, or --browser=firefox)"
    ),
    browser_name: str = typer.Option("default", "--browser-name", hidden=True),
    verbose: bool = typer.Option(False, "-v", "--verbose", help="show resolvers and stack detail"),
    mask: bool = typer.Option(False, "--mask", help="hide ip addresses (demos, screenshots)"),
) -> None:
    if ctx.invoked_subcommand is not None:
        return
    console = Console(highlight=False, file=RedactingFile(sys.stdout) if mask else None)
    interactive = console.is_terminal and not json_out
    opts = Options(offline=offline, browser=browser_name if browser else None, banner=True)
    if not interactive and not json_out:
        console.print(rt.contacts(contacts_for(opts)))  # before any request
        console.print()
    a = audit(console, opts, live=interactive)
    findings = [redact_finding(f) for f in a.findings] if mask else a.findings
    if json_out:
        out = render.to_json(findings, a.contacts)
        print(redact(out) if mask else out)
    else:
        if not interactive:
            render.print_rows(console, a.findings)
        console.print()
        view.show(console, a.info, verbose)
        if verbose:
            verbose_details(console, a)
        if a.browser_note:
            console.print()
            console.print(a.browser_note, style="dim")
        render.print_summary(console, a.findings)
        if not browser and not offline:
            console.print(rt.browser_reminder())
        hint = render.fixes_hint(a.findings, saved=not no_save)
        if hint:
            console.print(hint)
    if not no_save:
        render.save(findings, a.contacts, a.mode, REPORTS_DIR, datetime.now())
        if not json_out:
            console.print("saved to reports/", style="dim")


@app.command()
def stack(
    verbose: bool = typer.Option(False, "-v", "--verbose", help="also show netplan config"),
) -> None:
    """who owns the network: manager, resolver, per-link dns, dot/dnssec."""
    view.show(Console(highlight=False), gather(), verbose)


@app.command()
def breach() -> None:
    """check a password against hibp pwned passwords (only 5 hash chars are sent)."""
    console = Console(highlight=False)
    console.print(rt.contacts([hibp.HOST]))
    password = getpass.getpass("password (not shown, not saved): ")
    if not password:
        raise typer.Exit(1)
    try:
        with net.client() as c:
            n = hibp.times_seen(c, password)
    except httpx.HTTPError as e:
        console.print(f"[dim][·][password] lookup failed: {e}[/]")
        raise typer.Exit(1) from None
    if n:
        console.print(
            f"[bold red][x][/][bold][password][/] seen {n:,} times in breaches -> [bold red]leak[/]"
        )
        console.print("  [bold]stop using it anywhere. attackers try these first.[/]")
    else:
        console.print(
            "[bold green][+][/][bold][password][/] not in any known breach -> [bold green]safe[/]"
        )


def normalize_argv(argv: list[str]) -> list[str]:
    """`--browser=firefox` -> `--browser --browser-name firefox`.

    click options with an optional value swallow the next token (`--browser --json`
    would make "--json" the browser), so --browser stays a plain flag and the
    name only rides along in the `=` form.
    """
    out: list[str] = []
    for arg in argv:
        if arg.startswith("--browser="):
            out += ["--browser", "--browser-name", arg.split("=", 1)[1] or "default"]
        else:
            out.append(arg)
    return out


def run() -> None:
    """console entry point."""
    import sys

    app(args=normalize_argv(sys.argv[1:]), prog_name="parnoka")
