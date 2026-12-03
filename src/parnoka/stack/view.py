"""'your current linux configuration' box + the tutorial reminder (rich only)."""

from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from parnoka.stack.detect import StackInfo
from parnoka.stack.procudp import other_dns

TUTORIALS = {
    "NetworkManager": "follow nmcli tutorials, not networkd ones.",
    "networkd": "follow systemd-networkd / networkctl tutorials, not nmcli ones.",
}


def verdict(info: StackInfo) -> str:
    if len(info.managers) == 1:
        m = info.managers[0]
        return f"keep in mind: this machine uses {m}. {TUTORIALS[m]}"
    if info.managers:
        return (
            "keep in mind: both NetworkManager and networkd are running. "
            "check the owner column per interface."
        )
    return (
        "keep in mind: no network manager detected. config is probably static (ifupdown / manual)."
    )


def facts(info: StackInfo, verbose: bool) -> Table:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold")
    grid.add_column()
    grid.add_row("manager", info.manager)
    grid.add_row("resolver", info.resolver)
    target = f" -> {info.resolv.target}" if info.resolv.target else ""
    grid.add_row("resolv.conf", f"{info.resolv.mode}{target}")
    if verbose:
        for name, rend in info.netplan.items():
            grid.add_row(
                "netplan",
                f"/etc/netplan/{name}: {', '.join(sorted(rend)) or '(no renderer / unreadable)'}",
            )
    others = other_dns(info.dns_listeners)
    if others:
        grid.add_row("other dns :53", ", ".join(others))
    if not info.resolved and info.resolv.servers:
        grid.add_row("nameservers", " ".join(info.resolv.servers))
    return grid


def links(info: StackInfo) -> Table | None:
    if not info.resolved or not info.resolved.links:
        return None
    table = Table(box=None, header_style="bold", pad_edge=False)
    for col in ("interface", "owner", "dns", "default", "dot", "dnssec"):
        table.add_column(col)
    for lk in info.resolved.links:
        table.add_row(
            lk.name,
            info.owner(lk.name),
            " ".join(lk.servers) or "-",
            "yes" if lk.default_route else "no",
            lk.dot,
            f"{lk.dnssec}{'' if lk.dnssec_supported else '/unsupported'}",
        )
    return table


def box(info: StackInfo, verbose: bool = False) -> Panel:
    parts = [facts(info, verbose)]
    table = links(info)
    if table is not None:
        parts += [Text(), table]
    parts += [Text(), Text(verdict(info), style="bold red")]
    return Panel(
        Group(*parts),
        title="your current linux configuration",
        title_align="left",
        expand=False,
        padding=(0, 1),
    )


def show(console: Console, info: StackInfo, verbose: bool = False) -> None:
    console.print(box(info, verbose), highlight=False)
