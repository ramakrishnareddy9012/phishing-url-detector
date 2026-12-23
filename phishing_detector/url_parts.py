"""Small, dependency-free URL parsing helpers.

Splitting a URL correctly matters for security: an attacker controls what the
URL says, so a checker has to parse it the same way a browser would, not the
way a human reads it left to right.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

# Second-level labels that are part of the public suffix, so the registrable
# domain is three labels, not two. Not a full public suffix list: a deliberate
# tradeoff, documented in the README.
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "co.in", "net.in", "org.in", "ac.in", "gov.in", "firm.in", "gen.in", "ind.in",
    "co.jp", "co.kr", "co.nz", "co.za", "com.au", "net.au", "org.au",
    "com.br", "com.cn", "com.sg", "com.mx", "com.tr", "com.ar", "com.co",
    "co.id", "co.th", "com.my", "com.pk", "com.bd", "com.np", "com.lk",
}

DEFANGED = (
    ("hxxps://", "https://"),
    ("hxxp://", "http://"),
    ("[.]", "."),
    ("(.)", "."),
    ("[:]", ":"),
    ("[at]", "@"),
    ("[@]", "@"),
)


@dataclass(frozen=True)
class UrlParts:
    raw: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    username: str | None

    @property
    def labels(self) -> list[str]:
        return [label for label in self.host.split(".") if label]

    @property
    def registrable_domain(self) -> str:
        labels = self.labels
        if len(labels) <= 2:
            return self.host
        last_two = ".".join(labels[-2:])
        if last_two in MULTI_PART_SUFFIXES and len(labels) >= 3:
            return ".".join(labels[-3:])
        return last_two

    @property
    def tld(self) -> str:
        return self.labels[-1] if self.labels else ""


def refang(text: str) -> str:
    """Undo the usual defanging (hxxp, [.] ) used in reports and email."""
    result = text.strip()
    for bad, good in DEFANGED:
        result = result.replace(bad, good)
    return result


def parse(raw: str) -> UrlParts:
    """Parse a URL, tolerating input without a scheme."""
    text = refang(raw)
    # Non-web schemes such as javascript: or data: must not be rewritten,
    # otherwise the real scheme disappears behind a fake http:// prefix.
    if re.match(r"^(javascript|data|vbscript|file):", text, re.IGNORECASE):
        return UrlParts(raw=raw, scheme=text.split(":", 1)[0].lower(), host="",
                        port=None, path="", query="", username=None)
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text):
        text = "http://" + text
    parts = urlsplit(text)

    host = (parts.hostname or "").lower().rstrip(".")
    try:
        port = parts.port
    except ValueError:
        port = None
    username = parts.username

    return UrlParts(
        raw=raw,
        scheme=parts.scheme.lower(),
        host=host,
        port=port,
        path=parts.path or "",
        query=parts.query or "",
        username=username,
    )
