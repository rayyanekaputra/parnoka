"""rough uniqueness estimate from what the page reported.

the bit values are coarse guesses in the spirit of panopticlick / amiunique
studies, discounted because attributes correlate. it's a hint, not a measurement.
"""

import math

COMMON_FONTS = 25  # a stock install exposes roughly this many of our probe list


def estimate_bits(fp: dict) -> float:
    bits = 0.0
    if fp.get("canvas"):
        bits += 5.0
    if fp.get("webgl"):
        bits += 4.0
    fonts = len(fp.get("fonts") or [])
    bits += min(8.0, max(0, fonts - COMMON_FONTS) / 6)
    bits += 3.0 if fp.get("screen") else 0
    bits += 2.0 if fp.get("timezone") not in (None, "UTC") else 0
    bits += 1.5 if len(fp.get("languages") or []) > 1 else 0.5
    bits += 1.0 if fp.get("cores") else 0
    return bits


def resists(fp: dict) -> bool:
    """firefox resistFingerprinting / tor style: utc clock, blocked canvas."""
    return fp.get("timezone") == "UTC" and not fp.get("canvas")


def one_in(bits: float) -> int:
    n = int(2**bits)
    if n < 1000:
        return n
    digits = 10 ** (int(math.log10(n)) - 1)
    return round(n / digits) * digits


def factors(fp: dict) -> str:
    parts = []
    if fp.get("canvas"):
        parts.append("canvas")
    if fp.get("webgl"):
        parts.append("webgl")
    parts.append(f"{len(fp.get('fonts') or [])} fonts")
    return " · ".join(parts)
