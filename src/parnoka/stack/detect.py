"""gather the network stack from files + read-only commands. no distro checks."""

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from parnoka.stack import netplan, nm, procudp, resolvconf, resolved, system

Runner = Callable[..., str | None]


@dataclass
class Paths:
    resolv_conf: Path = Path("/etc/resolv.conf")
    netplan_dir: Path = Path("/etc/netplan")
    proc_udp: Path = Path("/proc/net/udp")


@dataclass
class StackInfo:
    resolv: resolvconf.ResolvConf
    resolved: resolved.ResolvedStatus | None
    resolved_active: bool
    nm_active: bool
    networkd_active: bool
    devices: list[nm.Device] = field(default_factory=list)
    netplan: dict[str, set[str]] = field(default_factory=dict)
    dns_listeners: list[str] = field(default_factory=list)

    @property
    def managers(self) -> list[str]:
        out = []
        if self.nm_active:
            out.append("NetworkManager")
        if self.networkd_active:
            out.append("networkd")
        return out

    @property
    def manager(self) -> str:
        return " + ".join(self.managers) or "unknown"

    @property
    def uses_resolved(self) -> bool:
        return self.resolved is not None

    @property
    def resolver(self) -> str:
        if self.uses_resolved:
            return "resolved"
        return {
            "resolvconf": "resolvconf",
            "plain": "plain resolv.conf",
        }.get(self.resolv.mode, self.resolv.mode)

    def owner(self, iface: str) -> str:
        dev = next((d for d in self.devices if d.name == iface), None)
        if dev is not None and dev.managed and self.nm_active:
            return "NetworkManager"
        if self.networkd_active:
            return "networkd"
        return "unmanaged"


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def gather(paths: Paths | None = None, run: Runner = system.run) -> StackInfo:
    paths = paths or Paths()
    status_out = run("resolvectl", "status")
    nmcli_out = run("nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device")
    return StackInfo(
        resolv=resolvconf.classify(paths.resolv_conf),
        resolved=resolved.parse_status(status_out or ""),
        resolved_active=system.is_active(run("systemctl", "is-active", "systemd-resolved")),
        nm_active=system.is_active(run("systemctl", "is-active", "NetworkManager")),
        networkd_active=system.is_active(run("systemctl", "is-active", "systemd-networkd")),
        devices=nm.parse_devices(nmcli_out or ""),
        netplan=netplan.renderers(paths.netplan_dir),
        dns_listeners=procudp.dns_listeners(read(paths.proc_udp)),
    )
