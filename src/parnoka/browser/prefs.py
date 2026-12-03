"""configured doh in firefox prefs.js and chrome Local State. read-only."""

import json
import re
from dataclasses import dataclass
from pathlib import Path

TRR_MODE = re.compile(r'user_pref\("network\.trr\.mode",\s*(\d+)\);')
TRR_URI = re.compile(r'user_pref\("network\.trr\.uri",\s*"([^"]*)"\);')
TRR_NAMES = {
    0: "default (off unless rollout)",
    2: "doh first, os fallback",
    3: "doh only",
    5: "off",
}


@dataclass
class DohPref:
    browser: str
    mode: str
    uri: str = ""


def parse_firefox(text: str) -> DohPref:
    m = TRR_MODE.search(text)
    mode = int(m.group(1)) if m else 0
    u = TRR_URI.search(text)
    return DohPref("firefox", TRR_NAMES.get(mode, f"mode {mode}"), u.group(1) if u else "")


def parse_chrome(text: str) -> DohPref | None:
    try:
        data = json.loads(text)
    except ValueError:
        return None
    doh = data.get("dns_over_https", {}) if isinstance(data, dict) else {}
    return DohPref("chrome", doh.get("mode") or "automatic (default)", doh.get("templates") or "")


def firefox_profiles(home: Path) -> list[Path]:
    roots = [home / ".mozilla/firefox", home / "snap/firefox/common/.mozilla/firefox"]
    return [p for r in roots if r.is_dir() for p in sorted(r.glob("*/prefs.js"))]


def read_prefs(home: Path) -> list[DohPref]:
    out = []
    for p in firefox_profiles(home):
        try:
            out.append(parse_firefox(p.read_text(encoding="utf-8", errors="replace")))
        except OSError:
            continue
    for name in ("google-chrome", "chromium", "BraveSoftware/Brave-Browser"):
        p = home / ".config" / name / "Local State"
        try:
            pref = parse_chrome(p.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if pref:
            out.append(pref)
    return out
