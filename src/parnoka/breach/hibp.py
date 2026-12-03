"""hibp pwned passwords, k-anonymity: only the first 5 hex chars of the sha1 leave."""

import hashlib

import httpx

HOST = "api.pwnedpasswords.com"
URL = f"https://{HOST}/range/"


def split_hash(password: str) -> tuple[str, str]:
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # noqa: S324 (hibp's format)
    return digest[:5], digest[5:]


def count_in(text: str, suffix: str) -> int:
    for line in text.splitlines():
        sfx, _, count = line.strip().partition(":")
        if sfx.upper() == suffix:
            try:
                return int(count)  # padding rows have count 0
            except ValueError:
                return 0
    return 0


def times_seen(client: httpx.Client, password: str) -> int:
    prefix, suffix = split_hash(password)
    r = client.get(URL + prefix, headers={"Add-Padding": "true"})
    r.raise_for_status()
    return count_in(r.text, suffix)
