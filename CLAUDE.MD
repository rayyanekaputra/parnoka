# parnoka - project context

> carried over from a planning chat. **this is still the PLANNING phase.**
> agent rules and conventions also live in `AGENTS.md`. keep both in sync.

## ⚠️ rules for this session (read first)
- **do NOT write, scaffold, or modify any code until the user says "GO".**
- until then: discuss, plan, refine architecture, answer questions, propose module layouts.
- "sounds good", "ok", "yeah" are NOT "GO". only an explicit "GO" starts implementation.
- editing planning docs (CLAUDE.MD, AGENTS.md) is fine when asked. tests count as code.
- even after GO: implement only the scope the user approved, minimal isolated changes, no extra refactors.
- dependencies are ok, but name new ones before adding them.
- explain risks + how to test each piece.

## user
- rayyan, works in a NOC, ~5 yrs linux, Security+ / CySA+.
- explain the python mechanisms behind choices, don't just dump code.
- style: casual, lowercase, direct, no em dashes, no fluff.

## name
**parnoka**, from "parno ka" in bahasa makassar dialect = "i'm scared".
- command `parnoka`, package `src/parnoka/`, config `~/.config/parnoka/config.toml`, env vars `PARNOKA_*`.
- idea (optional): `--help` tagline explaining the name; header mood line (`you should be` / `relax`) based on findings.

## what we're building
a **python cli tool** that audits your own privacy/security exposure: dns, ip, browser fingerprint, local network stack.
(switched from go to python during planning.)

## stack / tooling
| need | pick |
|---|---|
| project + deps + venv | **uv** (`uv init --package`, `uv add`, `uv run`, `uv.lock`) |
| python | **3.11 minimum** (debian 12 ships 3.11; `tomllib` in stdlib). pinned via `uv python pin 3.11` |
| cli | **typer** |
| http | **httpx** |
| output | **rich** |
| dbus | shell out to `resolvectl` / `nmcli` first; `dbus-next` later if parsing gets fragile |
| config | stdlib `tomllib` |
| dev | pytest, ruff |
| install | `uv tool install .` |

- network checks run **sync** (one shared `httpx.Client`, checks called in order). only the bash.ws lookup burst uses a small `ThreadPoolExecutor`. if it ever gets slow, the same sync check functions can run in a thread pool, no rewrite.

## layout (planned)
```
parnoka/
  pyproject.toml          # [project.scripts] parnoka = "parnoka.cli:app"
  uv.lock
  .python-version
  src/parnoka/
    __main__.py
    cli.py                # typer app: default run, stack, --browser, --json
    stack/                # resolv.conf, resolved, NM, netplan, /proc/net/udp
    dns/                  # bash.ws client, os-level test, A vs B verdict matrix
    ip/                   # public ip, asn, ipv6 leak; provider interface
    browser/              # local http server + bundled html/js (importlib.resources)
      web/
    breach/               # hibp k-anonymity (optional)
    config/               # toml + env, missing key = skip
    report/               # Finding type, severity, rich table + json renderers
  tests/
    fixtures/             # sample resolv.conf, netplan yaml, /proc/net/udp, command outputs
```
- every check returns a list of `Finding`s. only `report/` knows about rendering, so `--json` is cheap.

## platform scope
- officially: **ubuntu, debian, mint** (laptop runs ubuntu for testing; debian path tested in a vm/lxc).
- **detect the network STACK, not the distro.** don't branch on /etc/os-release.
- two worlds inside scope:
  - ubuntu/mint: netplan → networkd or NetworkManager → systemd-resolved (stub 127.0.0.53)
  - debian: usually NetworkManager/ifupdown + plain /etc/resolv.conf, often no resolved, sometimes `resolvconf`
- stack detection probes:
  1. /etc/resolv.conf: symlink? target? (stub-resolv.conf / resolve/resolv.conf / resolvconf / plain file)
  2. systemd-resolved active? (`resolvectl` / systemctl)
  3. NetworkManager running? (`nmcli`)
  4. netplan renderer (grep renderer /etc/netplan/*.yaml)
  5. anything else on :53 (dnsmasq, unbound) via /proc/net/udp

## commands (draft)
```
parnoka              # network + dns + local checks
parnoka --browser    # also opens localhost page in the os default browser (webbrowser / xdg-open); optional override --browser=firefox
parnoka stack        # who owns the network: netplan renderer, NM/networkd per interface, resolver, per-link dns, DoT/DNSSEC
parnoka --json       # same findings as plain json (no banner, no colors). for jq, saving runs, cron alerts. built early (phase 0)
```

## output design (agreed)
reference mockup (`parnoka --browser`, box with problems):
```
 ######   ######  ######    ######   ######  ##  ##    ######        parnoka
 ##  ##   ##  ##  ##  ##    ##  ##   ##  ##  ##  ##    ##  ##        "parno ka" · makassar for "i'm scared".
 ##  ##   ##  ##  ##  ##    ##  ##   ##  ##  ##  ##    ##  ##        you should be.
#######  #######  #######  ###  ##  ###  ##  #######  #######
###      ###  ##  ###  ##  ###  ##  ###  ##  ###  ##  ###  ##        audit your own privacy exposure:
###      ###  ##  ###  ##  ###  ##  ###  ##  ###  ##  ###  ##   ##   network stack · dns leaks · ip/ipv6
###      ###  ##  ###  ##  ###  ##  #######  ###  ##  ###  ##   ##   browser fingerprint · webrtc

contacts: bash.ws (dns test) · api.iplocate.io (ip lookup)

[+][stack]       NetworkManager · resolved                    -> safe
[+][ip v4]       185.x.x.x via AS9009 M247 (vpn)              -> safe
[x][ip v6]       2001:x:x::x via AS7713 Telkom, bypasses vpn  -> leak
[+][os dns]      10.8.0.1 · AS9009 M247 (vpn)                 -> safe
[!][dnssec]      resolver not validating                      -> weak
[i][dot]         dns over tls off                             -> tip

opening firefox at http://127.0.0.1:47213 (ctrl+c to skip)

[i][browser dns] 1.1.1.1 · cloudflare doh, bypasses vpn       -> tip
[+][webrtc]      only vpn ip visible, local ip hidden         -> safe
[i][fingerprint] ≈ 1 in 40,000 (canvas · webgl · 214 fonts)   -> tip

your system settings (run these yourself)

[high]
ipv6: 2001:x:x::x via AS7713 Telkom, bypasses vpn
  what happened: your vpn only tunnels ipv4. ipv6 traffic goes straight
  out through your isp, so sites that support ipv6 see your real address.
  $ nmcli c mod <wifi> ipv6.method disabled

[medium]
dnssec: resolver not validating
  what happened: dns answers aren't checked for tampering, so a spoofed
  reply (bad wifi, hostile network) would be accepted.
  set DNSSEC=allow-downgrade in /etc/systemd/resolved.conf

[low]
dot: dns over tls off
  what happened: dns queries leave in plain text. anyone on the path
  (isp, wifi owner) can read which domains you look up.
  set DNSOverTLS=opportunistic in /etc/systemd/resolved.conf

browser dns: 1.1.1.1 · cloudflare doh, bypasses vpn
  what happened: firefox resolves domains through cloudflare over https
  instead of your vpn's dns. encrypted, but cloudflare sees your lookups,
  not your vpn. fine if you chose this on purpose.
  firefox: about:config -> network.trr.mode = 5 (off) to use vpn dns

fingerprint: ≈ 1 in 40,000 (canvas · webgl · 214 fonts)
  what happened: your browser setup is rare enough to track you across
  sites without cookies. the large font list is the biggest factor.
  firefox: about:config -> privacy.resistFingerprinting = true

1 leak · 1 weak · 3 tip · 4 safe
saved to reports/
```

### header / banner
- banner = user's `ascii_art.txt` (PARNOKA block letters). ships later as `src/parnoka/assets/banner.txt`, loaded via `importlib.resources`. strip the embedded ansi codes / trailing blank line; let rich color it.
- shown on **every interactive run**. description sits to the **right** of the banner (rich grid):
  - `parnoka` (bold), meaning line (dim), mood line (bold, colored by worst level), blank, description.
  - no version number.
- mood line: `checking...` while running → `you should be.` (any leak/weak) or `relax.` (clean). banner/mood color follows worst level.
- width fallback: ≥~110 cols side by side; 72-109 description below banner; <72 one-line `parnoka · you should be.`; `--json` / piped: no banner.

### check rows
- format: `[mark][service] detail -> verdict`, one row per check, **fixed order**: stack, ip v4, ip v6, os dns, dnssec, dot, then browser rows (browser dns, webrtc, fingerprint).
- **ascii marks** (work in any terminal/log):

| mark | verdict | level | style |
|---|---|---|---|
| `[x]` | `-> leak` | HIGH | bold red |
| `[!]` | `-> weak` | MED | bold yellow |
| `[i]` | `-> tip` | LOW | bold blue |
| `[+]` | `-> safe` | OK | bold green |
| `[·]` | `skipped` | - | dim |

- service names bold; `contacts:` line, meaning line, `$` dim.
- live progress: rows start as `[⠋][dns] checking...` and are replaced in place by the result (rich live). no separate progress section.
- stack row names the **running manager only** (`NetworkManager` / `networkd`), never netplan. netplan config path only in `parnoka stack -v`.
- `parnoka stack` verdict: `→ this machine uses NetworkManager. follow nmcli tutorials, not networkd ones.`

### dns rows
- two rows: `[os dns]` and `[browser dns]` (browser row only with `--browser`; without it, footer tip `parnoka --browser to check browser dns`).
- browser row says `same as os` when they match.
- browser doh bypassing vpn dns = **tip** (often a deliberate choice), not weak.

### browser
- opt-in only (`--browser`). dim line `opening firefox at http://127.0.0.1:PORT (ctrl+c to skip)`.
- page just says "parnoka is checking… you can close this tab".
- ctrl+c or ~30s timeout → browser rows `[·] skipped`, rest of report still prints.
- fixes are browser-specific (firefox about:config vs chrome settings).

### fixes + summary
- `suggested fixes` is replaced by `your system settings (run these yourself)`: the same content as `reports/your_system_settings.parnoka`, rendered in the terminal.
- grouped `[high]` (leak, bold red) / `[medium]` (weak, bold yellow) / `[low]` (tip, bold blue). safe rows left out. empty groups not shown.
- each item: `service: detail`, then **`what happened:`** (bold label, plain explanation), then the fix in **bold** (the whole fix line: command or setting). commands keep a dim `$` prefix, the command itself bold. bold is terminal only, the saved files stay plain text.
- clean run: no settings section at all.
- summary line: `1 leak · 1 weak · 3 tip · 4 safe`, each count in its level color.
- clean run: all `[+]` rows, mood `relax.`, summary `6 safe`.

### saved reports (default)
- every run writes two plain text files (no ansi) into `reports/` under the current dir (the project folder when run from the repo). `--no-save` skips it. stays local, never uploaded.
- last output line: dim `saved to reports/` so you always know a file was written.
- `reports/` goes in `.gitignore`: it holds your public ip, asn, maybe fingerprint.
- `reports/your_report.parnoka`: full run as text. header `parnoka report · <timestamp>` + `mode:` line (which checks ran), contacts, every row, the system settings section, summary, then `verdict: you should be.` / `relax.` (stands in for the banner mood line).
- `reports/your_system_settings.parnoka`: only things worth fixing, grouped `[high]` (leak) / `[medium]` (weak) / `[low]` (tip), safe rows left out. opens with a count line `# 1 high · 1 medium · 3 low`. browser items give manual steps (about:config). each item: what was found, a brief plain explanation of what happened and why it matters, then the fix.
  ```
  # parnoka settings review 2026-12-03 14:02

  [high]
  ipv6: 2001:x::x via AS7713 Telkom bypasses vpn
    what happened: your vpn only tunnels ipv4. ipv6 traffic goes straight
    out through your isp, so sites that support ipv6 see your real address.
    $ nmcli c mod <wifi> ipv6.method disabled

  [medium]
  dnssec: resolver not validating
    what happened: dns answers aren't checked for tampering, so a spoofed
    reply (bad wifi, hostile network) would be accepted.
    set DNSSEC=allow-downgrade in /etc/systemd/resolved.conf

  [low]
  dot: dns over tls off
    what happened: dns queries leave in plain text. anyone on the path
    (isp, wifi owner) can read which domains you look up.
    set DNSOverTLS=opportunistic in /etc/systemd/resolved.conf
  ```
- files are overwritten each run. a new renderer in `report/`, like json.

### first run
- no wizard, no prompts: checks start immediately.
- `contacts:` line prints **before** the first network request.
- missing api keys: one dim tip at the bottom, never a prompt.
- idea: `--offline` = stack only, zero requests.

## modules
### 1. stack (`parnoka stack`), in MVP
- per interface: owner (NM / networkd / unmanaged), dns servers, DoT, DNSSEC
- config source (netplan + renderer), resolver (resolved stub / plain)
- motivation: user once followed a NetworkManager tutorial on a netplan+networkd box and nothing worked. this command answers "which tutorial applies to my machine".

### 2. dns: OS level vs browser level (core feature)
- browsers can bypass the OS resolver with their own DoH (firefox TRR, chrome secure dns).
- **OS level:** cli resolves random subdomains via bash.ws with test id A, then fetches results.
  - python's `socket.getaddrinfo` goes through libc, so it follows the os resolver normally.
- **browser level:** localhost page loads img/fetch to bash.ws subdomains with test id B.
- compare A vs B, classify each resolver by ASN (isp / vpn / public doh / router).
- result matrix: same/same = browser uses os path; isp vs doh = browser protected, apps leak; vpn vs cloudflare-doh = browser bypasses vpn dns (flag); isp/isp = full leak; vpn/vpn = clean.
- extras: read firefox prefs.js `network.trr.mode` and chrome `Local State` `dns_over_https.mode` (configured vs actual, a mismatch is a finding); canary domain `use-application-dns.net`; dnssec validation via `dnssec-failed.org` (should fail); resolved DNSOverTLS setting.
- surface resolved per-link dns (tun0 vs wlan0): a common vpn leak source.

### 3. ip
- public ip, asn, geo, vpn/tor/datacenter flag
- ipv6 leak (v6 connectivity bypassing the vpn)

### 4. browser (`--browser`)
- cli starts a local http server, opens the default browser to localhost, the page runs js and POSTs results back, the server shuts down (same pattern as `gh auth login`).
- python: `http.server` (or similar) + html/js shipped as package data via `importlib.resources`; `webbrowser` module to open.
- checks: webrtc ip leak (like diafygi/webrtc-ips), basic fingerprint (canvas, webgl, fonts, ua) + rough uniqueness estimate, browser dns test (module 2).

### 5. breach (optional)
- hibp pwned passwords: free, k-anonymity (first 5 chars of the sha1).
- hibp email search: paid key, optional module.

### later / maybe
- local: open/listening ports, firewall status
- own authoritative dns server on a vps (udp/53) to replace bash.ws

### backlog (very future release, NOT in the current plan)
- `sudo parnoka fix`: applies leak + weak fixes. "requires sudo" in help, exits if not root. sudo = consent, no extra prompts/guards.
  - before changing anything, writes current values to `~/.config/parnoka/backup.system.parno` (key=value, one line per touched setting, e.g. `resolved.DNSSEC=no`), verifies it, chowns it back to the user via `SUDO_UID`.
  - rolls back from the backup if any fix fails. never overwrites an existing backup.
  - browser fixes stay print-only.
- `sudo parnoka restore`: puts back the values from the backup.
- until this is explicitly un-backlogged, the read-only rule stands.

## APIs (MVP = zero cost)
| purpose | api | key |
|---|---|---|
| dns leak | bash.ws (test id → resolve subdomains → json results) | no |
| ip/asn/vpn | ipapi.is, no-key tier (asn + vpn/datacenter/tor flags) | no |
| asn fallback | team cymru ip→asn (dns/whois) | no |
| ipv6 leak | same lookup forced over v6 (e.g. api6.ipify.org or ipapi.is v6); isp asn on v6 while v4 is vpn = leak | no |
| passwords | hibp pwned passwords range api | no |
- **no api keys.** only free, public, https services. verify ipapi.is no-key terms before phase 2.
- avoid ip-api.com (no https on free tier).
- keyed apis (ipinfo, spur, hibp email, iplocate) dropped for now. maybe later.

## config
- not needed for now (no keys). if it comes back later: `~/.config/parnoka/config.toml` or `PARNOKA_*` env vars, missing key = skip with a hint, never crash.

## privacy stance
- the tool must not phone home or upload anything. results are saved locally to `reports/` by default (see saved reports), nowhere else. say clearly which third parties each check contacts (bash.ws, ip api).

## ip masking rule (STRICT, non-negotiable)
- **default output shows full, real ip addresses.** the user runs parnoka on their own machine to see their own exposure. masking by default hides the exact thing they need to check.
- masking happens ONLY behind the `--mask` flag, and ONLY in `src/parnoka/report/redact.py`. never mask inside a check, a parser, a `Finding` builder, or a renderer.
- NEVER reintroduce a `mask()` call in `ip/`, `dns/`, `browser/` or any check. NEVER make masking the default. NEVER add masking as a "privacy improvement" without the user explicitly asking.
- `--mask` must cover EVERYTHING the run outputs: terminal (live view, rows, info box, `-v`), `--json`, and the saved `reports/` files. a new output path must go through redact too, with a test proving no raw ip gets out.
- anything recorded for public use (demo gif, screenshots, readme, issues, test fixtures from a real run) MUST use `--mask`. `docs/demo.tape` runs `parnoka --mask`; never remove it. never commit a real ip of the user's anywhere. tests use fake or documentation ips (`1.2.3.4`, `2001:db8::/32`, `192.0.2.0/24`).
- if you are unsure whether something should be masked: ask the user. do not guess.
- `tests/test_no_real_ips.py` fails on any public ip in `src/ tests/ docs/` or top-level docs that isn't allowlisted. NEVER silence it by allowlisting an ip from a real run: replace the ip with a placeholder instead.

## read-only rule (hard)
- parnoka **never changes** network, dns, browser or system settings. it reads files, runs read-only commands (`resolvectl status`, `nmcli dev show`), and makes outbound lookups.
- fixes are printed suggestions for the user to run. no auto-fix in the current plan (see backlog).

## testing plan
- pytest, run with `uv run pytest`.
- parsers are pure functions that take a path / text argument (never hardcode `/etc/...`), so tests use `tmp_path` and fixtures: no network, no root.
- first test case, resolv.conf classification:

| setup | expected |
|---|---|
| symlink → `../run/systemd/resolve/stub-resolv.conf` | `resolved-stub` |
| symlink → `/run/systemd/resolve/resolv.conf` | `resolved-direct` |
| symlink → `/run/resolvconf/resolv.conf` | `resolvconf` |
| plain file `nameserver 192.168.1.1` | `plain`, servers `[192.168.1.1]` |
| missing file | `unknown`, no crash |

- same pattern for: netplan renderer (fake yaml), /proc/net/udp (saved sample), resolvectl/nmcli (saved output, never call real tools in tests), http apis (mocked responses).

## implementation plan
personal script, not an mvp/poc. phases are just a build order: go top to bottom, stop or skip whenever. each phase leaves something that runs.
- phase 0: skeleton (uv, typer, Finding type, rich renderer + json renderer, banner)
- phase 1: stack (offline parsers + `parnoka stack`)
- phase 2: ip (v4/v6, asn, ipv6 leak)
- phase 3: os dns (bash.ws, resolver classification, dnssec, dot, canary)
- phase 4: browser (server, page, browser dns, webrtc, fingerprint, doh prefs)
- phase 5: polish (`-v`, `--offline`, `--no-save`). saving + system settings section ship with the renderer in phase 0.
- phase 6 (optional): breach

## decisions (2026-12-03)
- mood line on its own line.
- sync network checks (threads only for the bash.ws burst).
- phases = build order, no mvp line.
- `--json` early (phase 0).
- `--browser` = os default browser, `--browser=firefox` optional override.
- every run writes `reports/your_report.parnoka` + `reports/your_system_settings.parnoka` (high/medium/low + what happened) by default, `--no-save` to skip, gitignored.
- cli `suggested fixes` replaced by `your system settings (run these yourself)`: same content as the settings file, bold `what happened:` label, fix line bold.
- `[low]` items print in full on every run (no longer `-v` only).
- `sudo parnoka fix` / `restore` with `backup.system.parno`: backlog only, read-only rule stands.
- no api keys: ipapi.is primary, team cymru asn fallback, forced-v6 lookup for ipv6 leak.

## open questions
- none right now.

## progress
- 2026-12-03: GO given. phases 0-6 built in one pass (77 offline tests).
  - `system.run` only runs an allowlist of read-only commands (read-only rule enforced in code). http client rejects non-https.
  - ipapi.is no-key tier dropped vpn/datacenter/tor flags (2026-09-01) and allows 30 lookups/ip/day. vpn is detected locally instead: default route via tun/wg/ppp (`/proc/net/route`) or an nmcli tun/wireguard device. a run uses at most 2 ipapi lookups; resolver asn comes from bash.ws.
  - team cymru fallback NOT built: its free interfaces are dns txt / whois:43, not https. ipapi failure = `[·] skipped`.
  - new finding: `os dns ... isp intercepts dns` (weak) when the configured public resolver (1.1.1.1 etc.) never shows up at bash.ws but the isp asn does. fix = strict dot; the dot fix switches to strict too.
  - dnssec: live `dnssec-failed.org` probe overrides the config check. fast failure = validating, resolved = not validating, timeout = inconclusive (falls back to config).
  - browser: webrtc uses stun.cloudflare.com (listed in contacts). fingerprint "1 in N" is a coarse heuristic, labeled rough.
  - `--browser=NAME` is rewritten to a hidden `--browser-name` in `cli.run` (click optional-value options swallow the next flag). entry point is `parnoka.cli:run`.
  - `-v` prints resolver ips + stack detail. `parnoka breach` = hibp range api with Add-Padding, password via getpass, never saved.
  - not built: canary domain check, udp6 listeners, `--offline` skips network but keeps dnssec/dot from config.

## output changes (2026-12-03, after first build)
- terminal no longer prints the `your system settings` section. after the rows: a box `your current linux configuration` (manager, resolver, resolv.conf, other :53, per-link table; netplan lines with `-v`), then bold red `keep in mind: this machine uses NetworkManager. follow nmcli tutorials, not networkd ones.`, then the summary, then `see fixes for each finding in reports/your_system_settings.parnoka` (or a `--no-save` hint), then dim `saved to reports/`.
- default run without `--browser` ends with bold blue `[i] run parnoka --browser to also check browser dns, webrtc and fingerprint`.
- `reports/your_report.parnoka` = header, mode, contacts, rows only. fixes live only in `your_system_settings.parnoka`.
- browser rows carry the browser: `[i][webrtc][firefox]`.
- the whole tag (`[mark][service][browser]`) uses the level color, not just the mark.

## next step
user review. manual check: `parnoka --browser` with a real (non-headless) firefox and chrome, and the debian vm.
