"""parse `nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device`."""

import re
from dataclasses import dataclass

# terse mode escapes literal ':' as '\:'. split only on unescaped colons.
FIELD_SPLIT = re.compile(r"(?<!\\):")


@dataclass
class Device:
    name: str
    type: str
    state: str
    connection: str

    @property
    def managed(self) -> bool:
        return self.state != "unmanaged"


def parse_devices(text: str) -> list[Device]:
    out = []
    for line in text.splitlines():
        cols = [c.replace("\\:", ":") for c in FIELD_SPLIT.split(line.strip())]
        if len(cols) == 4 and cols[0]:
            out.append(Device(*cols))
    return out
