"""read-only subprocess calls. a missing command is a signal, not a crash."""

import os
import subprocess

READ_ONLY = {
    ("resolvectl", "status"),
    ("nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device"),
    ("systemctl", "is-active", "NetworkManager"),
    ("systemctl", "is-active", "systemd-networkd"),
    ("systemctl", "is-active", "systemd-resolved"),
}


def run(*args: str, timeout: float = 5.0) -> str | None:
    """stdout of an allowlisted read-only command, or None if it can't run.

    the allowlist enforces the read-only rule in code: nothing outside it runs.
    LC_ALL=C keeps the output in english so the parsers keep working.
    """
    if args not in READ_ONLY:
        raise ValueError(f"not an allowed read-only command: {args}")
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={**os.environ, "LC_ALL": "C"},
            check=False,  # `systemctl is-active` exits 3 for inactive, still useful
        )
    except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired):
        return None
    return proc.stdout


def is_active(output: str | None) -> bool:
    return output is not None and output.strip() == "active"
