"""the Finding type every check returns. only report/ knows how to render it."""

from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    # value = (mark, verdict, settings group, rich style, rank). higher rank = worse.
    LEAK = ("x", "leak", "high", "bold red", 3)
    WEAK = ("!", "weak", "medium", "bold yellow", 2)
    TIP = ("i", "tip", "low", "bold blue", 1)
    SAFE = ("+", "safe", "", "bold green", 0)
    SKIPPED = ("·", "skipped", "", "dim", -1)

    @property
    def mark(self) -> str:
        return self.value[0]

    @property
    def verdict(self) -> str:
        return self.value[1]

    @property
    def group(self) -> str:
        return self.value[2]

    @property
    def style(self) -> str:
        return self.value[3]

    @property
    def rank(self) -> int:
        return self.value[4]


@dataclass(frozen=True)
class Finding:
    service: str
    title: str
    severity: Severity
    cause: str = ""
    fix: str = ""
    via: str = ""  # which browser produced it, shown as an extra [tag]

    @property
    def tag(self) -> str:
        return f"[{self.severity.mark}][{self.service}]" + (f"[{self.via}]" if self.via else "")


ACTIONABLE = (Severity.LEAK, Severity.WEAK, Severity.TIP)


def worst(findings: list[Finding]) -> Severity:
    ranked = [f.severity for f in findings if f.severity is not Severity.SKIPPED]
    return max(ranked, key=lambda s: s.rank, default=Severity.SAFE)


def mood(findings: list[Finding]) -> str:
    return "you should be." if worst(findings).rank >= Severity.WEAK.rank else "relax."
