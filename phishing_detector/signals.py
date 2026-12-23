"""Individual phishing signals.

Each signal is one observable property of the URL plus the reason it matters.
Signals are cheap and explainable on purpose: an analyst can read the output
and disagree with a specific point instead of trusting a black box.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .url_parts import UrlParts, parse

BRANDS = (
    "paypal", "apple", "microsoft", "google", "amazon", "netflix", "facebook",
    "instagram", "whatsapp", "linkedin", "dropbox", "github", "adobe", "steam",
    "binance", "coinbase", "sbi", "hdfc", "icici", "axis", "kotak", "paytm",
    "phonepe", "flipkart", "irctc", "dhl", "fedex", "usps", "outlook",
)

# TLDs with a high share of abuse, and free registries that make takedown slow.
SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "work", "click",
    "link", "live", "rest", "cam", "buzz", "monster", "sbs", "cfd", "icu",
    "cyou", "quest", "fit", "beauty", "makeup", "mom", "lol", "shop",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "t.ly", "rebrand.ly", "tiny.cc",
}

CREDENTIAL_WORDS = (
    "login", "signin", "sign-in", "verify", "verification", "account",
    "secure", "security", "update", "password", "wallet", "billing",
    "invoice", "confirm", "unlock", "support", "recovery", "reset",
    "authorize", "payment",
)

HOMOGLYPHS = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "rn": "m", "vv": "w"}


@dataclass(frozen=True)
class Signal:
    name: str
    weight: int
    detail: str

    def as_dict(self) -> dict:
        return {"name": self.name, "weight": self.weight, "detail": self.detail}


def _dehomoglyph(text: str) -> str:
    result = text
    for fake, real in HOMOGLYPHS.items():
        result = result.replace(fake, real)
    return result


def edit_distance(a: str, b: str) -> int:
    """Levenshtein distance, used to catch typosquats."""
    if a == b:
        return 0
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        current = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost))
        previous = current
    return previous[-1]


def ip_literal(parts: UrlParts) -> Signal | None:
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", parts.host):
        return Signal(
            "ip_literal_host", 30,
            f"The host is the raw IP {parts.host}, so there is no domain name to check, "
            "no certificate tied to a brand, and no registrar to complain to.",
        )
    return None


def punycode(parts: UrlParts) -> Signal | None:
    if any(label.startswith("xn--") for label in parts.labels):
        return Signal(
            "punycode_host", 25,
            "The host contains punycode (xn--). Non-Latin characters can render as "
            "letters that look identical to a real brand.",
        )
    return None


def userinfo_trick(parts: UrlParts) -> Signal | None:
    if parts.username or "@" in parts.raw.split("://", 1)[-1].split("/", 1)[0]:
        return Signal(
            "userinfo_trick", 35,
            "There is a username before the host. Browsers ignore it, so "
            "http://paypal.com@evil.tld actually goes to evil.tld.",
        )
    return None


def brand_misuse(parts: UrlParts) -> list[Signal]:
    """Brand in the wrong place, or a near-miss spelling of a brand."""
    found: list[Signal] = []
    host = parts.host
    base = parts.registrable_domain.split(".")[0]
    labels = parts.labels

    if base in BRANDS:
        return found

    for label in labels:
        if label in BRANDS:
            found.append(Signal(
                "brand_in_subdomain", 30,
                f"'{label}' appears in the hostname, but the domain actually "
                f"registered is '{parts.registrable_domain}'. Subdomains are free to choose.",
            ))
            break

    normalised = _dehomoglyph(base)
    for brand in BRANDS:
        if base == brand:
            break
        if normalised == brand or (abs(len(normalised) - len(brand)) <= 1 and edit_distance(normalised, brand) == 1):
            found.append(Signal(
                "typosquat_domain", 35,
                f"The domain '{base}' is one character away from '{brand}' "
                "(substituted or missing letter). Classic typosquatting.",
            ))
            break
        first_token = base.split("-")[0]
        if base.startswith(brand) and len(base) - len(brand) <= 4 or first_token == brand:
            found.append(Signal(
                "brand_prefix_domain", 20,
                f"The domain '{base}' starts with the brand '{brand}' but is not it.",
            ))
            break
    return found


def subdomain_depth(parts: UrlParts) -> Signal | None:
    depth = max(0, len(parts.labels) - len(parts.registrable_domain.split(".")))
    if depth >= 3:
        return Signal(
            "excessive_subdomains", 12,
            f"{depth} subdomain levels before '{parts.registrable_domain}'. "
            "Deep nesting pushes the real domain out of sight in a small address bar.",
        )
    return None


def suspicious_tld(parts: UrlParts) -> Signal | None:
    if parts.tld in SUSPICIOUS_TLDS:
        return Signal(
            "suspicious_tld", 15,
            f"'.{parts.tld}' has a high abuse rate and cheap or free registration, "
            "which makes it popular for short-lived phishing sites.",
        )
    return None


def credential_keywords(parts: UrlParts) -> Signal | None:
    # Query strings are excluded: a search for "login page" would otherwise
    # look like a credential-harvesting URL.
    haystack = f"{parts.host}{parts.path}".lower()
    hits = sorted({word for word in CREDENTIAL_WORDS if word in haystack})
    if not hits:
        return None
    weight = min(25, 8 * len(hits))
    return Signal(
        "credential_keywords", weight,
        "The URL asks for account action (" + ", ".join(hits) + "). "
        "Legitimate brands rarely put these words in the hostname.",
    )


def shortener(parts: UrlParts) -> Signal | None:
    if parts.registrable_domain in SHORTENERS:
        return Signal(
            "url_shortener", 15,
            "A link shortener hides the final destination. Expand it before you trust it.",
        )
    return None


def odd_port(parts: UrlParts) -> Signal | None:
    if parts.port and parts.port not in (80, 443):
        return Signal(
            "nonstandard_port", 12,
            f"Port {parts.port} instead of 80 or 443. Real login pages are served on "
            "standard ports with a valid certificate.",
        )
    return None


def encoded_payload(parts: UrlParts) -> Signal | None:
    target = parts.path + parts.query
    if re.search(r"%[0-9a-fA-F]{2}", target) and re.search(r"%(2f|00|3c|3e|27|22)", target.lower()):
        return Signal(
            "encoded_characters", 15,
            "The path contains percent-encoded control or separator characters, "
            "which is how filters get bypassed.",
        )
    return None


def plain_http(parts: UrlParts) -> Signal | None:
    if parts.scheme == "http":
        return Signal(
            "no_tls", 8,
            "The URL uses http, so the connection is unencrypted. Any password typed "
            "here travels in clear text.",
        )
    return None


def long_or_hyphenated(parts: UrlParts) -> list[Signal]:
    found: list[Signal] = []
    if len(parts.raw) > 100:
        found.append(Signal(
            "long_url", 5,
            f"{len(parts.raw)} characters long. Long URLs are used to bury the real host.",
        ))
    if parts.host.count("-") >= 3:
        found.append(Signal(
            "hyphenated_host", 10,
            "Three or more hyphens in the hostname, a common pattern in "
            "'paypal-secure-login' style domains.",
        ))
    return found


def dangerous_scheme(parts: UrlParts) -> Signal | None:
    if parts.scheme in ("javascript", "data", "vbscript", "file"):
        return Signal(
            "dangerous_scheme", 40,
            f"'{parts.scheme}:' does not open a website at all. It runs content or "
            "reads local files.",
        )
    return None


CHECKS = (
    dangerous_scheme,
    ip_literal,
    userinfo_trick,
    punycode,
    brand_misuse,
    subdomain_depth,
    suspicious_tld,
    credential_keywords,
    shortener,
    odd_port,
    encoded_payload,
    plain_http,
    long_or_hyphenated,
)


def analyse(url: str) -> list[Signal]:
    """Run every check and return the signals that fired."""
    parts = parse(url)
    found: list[Signal] = []
    for check in CHECKS:
        result = check(parts)
        if result is None:
            continue
        if isinstance(result, list):
            found.extend(result)
        else:
            found.append(result)
    return found
