# AGENTS.md - parnoka

instructions for any coding agent working in this repo. full project context and plan: `CLAUDE.MD`. keep both files in sync.

## status
**GO given 2026-12-03.** phases 0-6 built (see CLAUDE.MD progress). new work: only what the user approves. entry point is `parnoka.cli:run`.

## project
parnoka ("parno ka", makassar: "i'm scared") is a python cli that audits your own privacy/security exposure: network stack, dns leaks (os vs browser), public ip / ipv6 leaks, browser fingerprint, optional breach checks. targets ubuntu, debian, mint.

## setup and commands (once code exists)
```
uv sync                      # install deps from uv.lock
uv run parnoka               # run the cli
uv run parnoka stack
uv run pytest                # tests
uv run ruff check . && uv run ruff format .
```
- python 3.11+ (pinned in `.python-version`).
- deps: typer, httpx, rich. dev: pytest, ruff. name any new dependency to the user before adding it.

## layout
- code in `src/parnoka/`, one package per module: `stack/ dns/ ip/ browser/ breach/ report/`, cli in `cli.py`, orchestration + live view in `run.py`, http clients in `net.py`. (`config/` not built: no keys yet.)
- tests in `tests/`, fixtures in `tests/fixtures/`.

## conventions
- detect the network **stack**, never branch on the distro (`/etc/os-release`).
- every check returns a list of `Finding` objects (severity, title, cause, fix). only `report/` renders (rich tables or json).
- parsers take a path or text argument, never hardcode `/etc/...` or `/proc/...`, so they are testable.
- system info via `resolvectl` / `nmcli` subprocess calls; a missing command is a signal (service not present), not a crash.
- no api keys: only free, public, https services (ipapi.is, team cymru, bash.ws, hibp range). keyed apis are out for now.
- network checks are sync (one shared `httpx.Client`). threads only for the bash.ws lookup burst. no asyncio.
- type hints everywhere. keep functions small.

## output (summary, full spec + mockup in CLAUDE.MD)
- banner from `ascii_art.txt` (later `src/parnoka/assets/banner.txt`) on every interactive run, description to its right, mood line `you should be.` / `relax.`. no version. no banner for `--json`, pipes, narrow terminals.
- `contacts:` line before any network request.
- rows: `[mark][service] detail -> verdict`, fixed order. ascii marks: `[x]` leak bold red, `[!]` weak bold yellow, `[i]` tip bold blue, `[+]` safe bold green, `[·]` skipped dim.
- name the running manager (NetworkManager / networkd), not netplan.
- separate `[os dns]` and `[browser dns]` rows.
- (superseded, see CLAUDE.MD 'output changes') `your system settings (run these yourself)` replaces suggested fixes: same content as the saved settings file, `[high]`/`[medium]`/`[low]`, each item with a bold `what happened:` label and a bold fix line (dim `$`, bold command). summary line with colored counts.
- no prompts on first run: checks start immediately. `--browser` is opt-in, opens the os default browser (`webbrowser`), `--browser=firefox` optional.
- saved by default (`--no-save` to skip): writes `reports/your_report.parnoka` (full run, plain text) and `reports/your_system_settings.parnoka` (high/medium/low, each with a brief "what happened" explanation + fix). `reports/` is gitignored. run ends with dim `saved to reports/`.
- `[low]` items print in full on every run, not only with `-v`.
- `--json`: same findings as json, built in phase 0 alongside the rich renderer.

- current output: rows, `your current linux configuration` box, bold red `keep in mind:` line, summary, pointer to `reports/your_system_settings.parnoka`. no settings section in the terminal. report file = rows only. browser rows tagged `[mark][service][browser]`, whole tag in the level color.

## read-only rule (hard)
- parnoka never changes network, dns, browser or system settings. it only reads, runs read-only commands, and does lookups.
- fixes are printed suggestions. never add an auto-fix feature.

## privacy rules (hard)
- never phone home or upload results. the only thing stored is the local `reports/` output (on by default, `--no-save` skips), nowhere else.
- every external service contacted must be listed in the output header.
- https only (no ip-api.com free tier).

## ip masking rule (STRICT, non-negotiable)
- **default output shows full, real ip addresses.** the user runs parnoka on their own machine to see their own exposure. masking by default hides the exact thing they need to check.
- masking happens ONLY behind the `--mask` flag, and ONLY in `src/parnoka/report/redact.py`. never mask inside a check, a parser, a `Finding` builder, or a renderer.
- NEVER reintroduce a `mask()` call in `ip/`, `dns/`, `browser/` or any check. NEVER make masking the default. NEVER add masking as a "privacy improvement" without the user explicitly asking.
- `--mask` must cover EVERYTHING the run outputs: terminal (live view, rows, info box, `-v`), `--json`, and the saved `reports/` files. a new output path must go through redact too, with a test proving no raw ip gets out.
- anything recorded for public use (demo gif, screenshots, readme, issues, test fixtures from a real run) MUST use `--mask`. `docs/demo.tape` runs `parnoka --mask`; never remove it. never commit a real ip of the user's anywhere. tests use fake or documentation ips (`1.2.3.4`, `2001:db8::/32`, `192.0.2.0/24`).
- if you are unsure whether something should be masked: ask the user. do not guess.
- `tests/test_no_real_ips.py` fails on any public ip in `src/ tests/ docs/` or top-level docs that isn't allowlisted. NEVER silence it by allowlisting an ip from a real run: replace the ip with a placeholder instead.

## testing
- tests must not touch the network, need root, or call real system tools. use `tmp_path`, saved fixtures, and mocked http.
- each new parser/check ships with tests covering normal cases, edge cases, and missing input.

## working style
- implement only the approved scope. minimal, isolated changes, no drive-by refactors.
- explain the python mechanism behind non-obvious choices, plus risks and how to test.
- user prefers casual, lowercase, direct communication. no em dashes, no fluff.
