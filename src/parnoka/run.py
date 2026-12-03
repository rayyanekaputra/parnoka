"""runs every check in fixed order and drives the live terminal view."""

import time
import webbrowser
from contextlib import ExitStack, nullcontext
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from rich.console import Console, Group
from rich.live import Live
from rich.text import Text

from parnoka import net
from parnoka.browser import prefs as bprefs
from parnoka.browser.checks import browser_findings
from parnoka.browser.server import CheckServer
from parnoka.dns import bashws, probe
from parnoka.dns.checks import dnssec_live, os_dns_finding, strict_dot
from parnoka.dns.classify import is_private
from parnoka.ip import lookup, route
from parnoka.ip.checks import Network, ip_findings
from parnoka.report import text as rt
from parnoka.report.banner import banner
from parnoka.report.finding import Finding, mood, worst
from parnoka.stack.checks import dnssec_finding, dot_finding, relevant_links, stack_finding
from parnoka.stack.detect import StackInfo, gather

STUN_HOST = "stun.cloudflare.com"
BROWSER_TIMEOUT = 30.0
SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
PROC_ROUTE = Path("/proc/net/route")
PROC_ROUTE6 = Path("/proc/net/ipv6_route")


@dataclass
class Options:
    offline: bool = False
    browser: str | None = None  # None = off, "default" = os default, else a name
    banner: bool = True


@dataclass
class Screen:
    """what the terminal shows while checks run. rich calls __rich__ on every refresh."""

    order: list[str]
    contacts: list[str]
    show_banner: bool
    results: dict[str, Finding] = field(default_factory=dict)
    notes: dict[str, Text] = field(default_factory=dict)  # printed above a row
    finished: bool = False
    width: int = 120

    def set(self, f: Finding) -> None:
        self.results[f.service] = f

    @property
    def findings(self) -> list[Finding]:
        return [self.results[s] for s in self.order if s in self.results]

    def pending(self, service: str, width: int) -> Text:
        t = rt.tag(SPIN[int(time.monotonic() * 10) % len(SPIN)], service, "", "dim")
        t.pad_right(width - len(t))
        t.append("checking...", style="dim")
        return t

    def __rich__(self) -> Group:
        parts = []
        if self.show_banner:
            m, style = (
                (mood(self.findings), worst(self.findings).style)
                if self.finished
                else ("checking...", "dim")
            )
            parts += [banner(m, style, self.width), Text()]
        parts += [rt.contacts(self.contacts), Text()]
        width = max((len(f.title) for f in self.findings), default=0)
        tw = rt.tag_width(
            [self.results[s].tag if s in self.results else f"[x][{s}]" for s in self.order]
        )
        for s in self.order:
            if s in self.notes:
                parts += [Text(), self.notes[s], Text()]
            f = self.results.get(s)
            parts.append(rt.row(f, width, tw) if f else self.pending(s, tw))
        return Group(*parts)


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def configured_servers(info: StackInfo) -> list[str]:
    if info.resolved:
        servers = [s for lk in relevant_links(info) for s in lk.servers]
    else:
        servers = info.resolv.servers
    return [s for s in servers if not is_private(s)]


def network(info: StackInfo, c: httpx.Client) -> Network:
    with net.client("4") as c4, net.client("6") as c6:
        v4 = lookup.lookup(c4)
        v6_addr = lookup.public_v6(c6)
    v6 = lookup.lookup(c, v6_addr) if v6_addr else None
    tunnels = {d.name for d in info.devices if d.type in ("tun", "wireguard", "vpn")}
    v4_iface = route.default_v4(read(PROC_ROUTE))
    v6_iface = route.default_v6(read(PROC_ROUTE6))
    conn = next((d.connection for d in info.devices if d.name == v6_iface), None)
    return Network(
        v4,
        v6,
        v6_addr,
        v4_iface,
        v6_iface,
        route.is_tunnel(v4_iface, tunnels),
        route.is_tunnel(v6_iface, tunnels),
        conn or None,
    )


def open_browser(name: str, url: str) -> bool:
    try:
        if name == "default":
            return webbrowser.open(url, new=2)
        return webbrowser.get(name).open(url, new=2)
    except webbrowser.Error:
        return False


def contacts_for(opts: Options) -> list[str]:
    if opts.offline:
        return []
    hosts = [*lookup.HOSTS, bashws.HOST]
    return hosts + [STUN_HOST] if opts.browser else hosts


def order_for(opts: Options) -> list[str]:
    order = ["stack"] if opts.offline else ["stack", "ip v4", "ip v6", "os dns"]
    order += ["dnssec", "dot"]
    return order + (["browser dns", "webrtc", "fingerprint"] if opts.browser else [])


@dataclass
class Audit:
    findings: list[Finding]
    contacts: list[str]
    mode: str
    info: StackInfo
    os_resolvers: list = field(default_factory=list)
    browser_resolvers: list = field(default_factory=list)
    browser_note: str | None = None  # printed near the bottom, above the summary


def audit(console: Console, opts: Options, live: bool) -> Audit:
    contacts = contacts_for(opts)
    screen = Screen(order_for(opts), contacts, opts.banner and live, width=console.width)
    os_res: list | None = None
    b_res: list | None = None
    with ExitStack() as stack:
        lv = stack.enter_context(
            Live(screen, console=console, refresh_per_second=12) if live else nullcontext()
        )
        info = gather()
        screen.set(stack_finding(info))
        screen.set(dot_finding(info))
        dnssec_cfg = dnssec_finding(info)
        if opts.offline:
            screen.set(dnssec_cfg)
        else:
            c = stack.enter_context(net.client())
            net_info = network(info, c)
            for f in ip_findings(net_info):
                screen.set(f)
            dnssec_probe = probe.start(probe.BROKEN)  # runs alongside the bash.ws test
            os_res = bashws.run_test(c)
            os_dns = os_dns_finding(os_res, net_info.v4, net_info.vpn, configured_servers(info))
            screen.set(os_dns)
            if "intercepts" in os_dns.title:
                screen.set(strict_dot(screen.results["dot"]))
            broken = dnssec_probe(4.0) if os_res is not None else None
            screen.set(dnssec_live(dnssec_cfg, broken))
            if opts.browser:
                result, b_res = browser_check(c, opts.browser, screen)
                for f in browser_findings(
                    result, b_res, os_res, net_info.vpn, net_info.v4, bprefs.read_prefs(Path.home())
                ):
                    screen.set(f)
        browser_note = screen.notes.pop("browser dns", None)  # live-only, moves to the bottom
        screen.finished = True
        if lv is not None:
            lv.refresh()
    mode = "stack (offline)" if opts.offline else "stack, ip, dns"
    if opts.browser:
        mode += ", browser"
    note = browser_note.plain.removesuffix(" (ctrl+c to skip)") if browser_note else None
    return Audit(screen.findings, contacts, mode, info, os_res or [], b_res or [], note)


def browser_check(c, name: str, screen: Screen) -> tuple[dict | None, list | None]:
    tid = bashws.new_id(c)
    cfg = {"dns_id": tid, "stun": f"stun:{STUN_HOST}:3478"}
    label = "your default browser" if name == "default" else name
    with CheckServer(cfg) as srv:
        screen.notes["browser dns"] = Text(
            f"checking dns leaks via local web resolves: {srv.url.split('?')[0]} (ctrl+c to skip)",
            style="dim",
        )
        if not open_browser(name, srv.url):
            screen.notes["browser dns"] = Text(
                f"couldn't open {label}, browser checks skipped", style="dim"
            )
            return None, None
        try:
            srv.done.wait(BROWSER_TIMEOUT)
        except KeyboardInterrupt:
            return None, None
        result = srv.result
    if result is None or tid is None:
        return result, None
    time.sleep(1.5)  # let bash.ws record the browser's lookups
    return result, bashws.results(c, tid)
