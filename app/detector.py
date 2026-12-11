"""Rule-based URL phishing detector.

Pure Python: no network calls, no URL fetching. The URL text is inspected
with urllib.parse, re and tldextract (bundled suffix snapshot).
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

import tldextract

MAX_URL_LENGTH = 2048
LONG_URL_LIMIT = 75
MAX_POINTS = 100

SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]+)$")

# Offline extractor: use the public-suffix snapshot bundled with the package.
_extractor = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Points are internal (capped at 100). They are exposed as flags so the UI can
# explain every contribution to the score.
WEIGHTS = {
    "ip_host": 60,
    "at_symbol": 15,
    "no_https": 10,
    "long_url": 10,
    "many_subdomains": 10,
    "many_hyphens": 15,
    "keyword": 5,
    "keyword_max": 20,
    "shortener": 20,
    "risky_tld": 15,
    "punycode": 15,
    "brand_impersonation": 20,
}

SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "bank",
    "signin",
    "password",
    "confirm",
    "paypal",
]

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "bit.do",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "lnkd.in",
    "db.tt",
    "qr.ae",
}

RISKY_TLDS = {
    ".xyz",
    ".top",
    ".tk",
    ".click",
    ".gq",
    ".ml",
    ".cf",
    ".ga",
    ".work",
    ".zip",
    ".mov",
    ".country",
    ".stream",
    ".download",
    ".loan",
}

TRUSTED_DOMAINS = {
    "google.com",
    "github.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "wikipedia.org",
    "paypal.com",
    "netflix.com",
    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "chase.com",
    "wellsfargo.com",
}

# Brands commonly imitated in phishing links. If the token appears in a host
# that is not the brand's official domain, that is a strong signal.
BRANDS = {
    "google": "google.com",
    "github": "github.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "wikipedia": "wikipedia.org",
    "paypal": "paypal.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "whatsapp": "whatsapp.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "icici": "icicibank.com",
    "hdfc": "hdfcbank.com",
    "sbi": "sbi.co.in",
}

VERDICT_META = {
    "safe": (
        "Safe",
        "No strong phishing signals were found in this URL.",
    ),
    "caution": (
        "Caution",
        "A few weak signals were found. Double-check before you click.",
    ),
    "suspicious": (
        "Suspicious",
        "Several warning signs were found. Handle this link with care.",
    ),
    "likely_phishing": (
        "Likely Phishing",
        "This URL shows strong phishing patterns. Do not enter personal details.",
    ),
}


def normalize_url(raw: str) -> str:
    """Trim spaces and add http:// when no scheme is present."""
    url = (raw or "").strip()
    if not url:
        return ""
    if not SCHEME_RE.match(url):
        url = "http://" + url
    return url


def _is_ip_host(host: str) -> bool:
    candidate = (host or "").strip().lower()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    candidate = candidate.split("%", 1)[0]
    if not candidate:
        return False
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _host_labels(host: str) -> list[str]:
    return [label for label in host.lower().strip(".").split(".") if label]


def _host_is_trusted(host: str) -> bool:
    host = host.lower().strip(".")
    return any(host == domain or host.endswith("." + domain) for domain in TRUSTED_DOMAINS)


def _brand_impersonation(host: str) -> str | None:
    tokens = set(re.split(r"[^a-z0-9]+", host.lower()))
    for brand in BRANDS:
        if brand in tokens:
            return brand
    return None


def _keyword_hits(host: str, path: str, query: str) -> list[str]:
    haystack = f"{host} {path} {query}".lower()
    hits: list[str] = []
    for keyword in SUSPICIOUS_KEYWORDS:
        pattern = r"(?<![a-z0-9])" + re.escape(keyword) + r"(?![a-z0-9])"
        if re.search(pattern, haystack):
            hits.append(keyword)
    return hits


def validate_url(url: str) -> tuple[bool, str]:
    """Validate a normalized URL. Returns (ok, error_message)."""
    if not url:
        return False, "Please enter a URL to scan."
    if len(url) > MAX_URL_LENGTH:
        return (
            False,
            f"URL is too long ({len(url):,} characters). The limit is {MAX_URL_LENGTH:,}.",
        )
    if any(ch.isspace() for ch in url):
        return False, "Invalid URL: spaces are not allowed inside a URL."

    try:
        parts = urlsplit(url)
        _ = parts.port  # raises ValueError for malformed ports
    except ValueError:
        return False, "That does not look like a valid URL."

    scheme = (parts.scheme or "").lower()
    if scheme not in {"http", "https"}:
        return False, "Only http:// and https:// links can be scanned."

    host = (parts.hostname or "").lower().strip(".")
    if not host:
        return False, "The URL is missing a domain name."
    if len(host) > 253:
        return False, "The domain name is too long."

    if _is_ip_host(host):
        return True, ""

    labels = _host_labels(host)
    if len(labels) < 2:
        if host == "localhost":
            return True, ""
        return False, "Enter a full URL including a domain, such as example.com."

    for label in labels:
        if len(label) > 63:
            return False, "One part of the domain name is too long."
        if not LABEL_RE.match(label):
            return False, "The domain name contains characters that are not allowed."

    if not TLD_RE.match(labels[-1]):
        return False, "The domain ending (TLD) is not valid."

    return True, ""


def _flag(name: str, label: str, detail: str, points: int) -> dict:
    return {"name": name, "label": label, "detail": detail, "points": points}


def _build_result(url: str, flags: list[dict], trusted: bool = False) -> dict:
    flags = sorted(flags, key=lambda item: item["points"], reverse=True)
    total = min(sum(flag["points"] for flag in flags), MAX_POINTS)
    score = round(total / 100, 2)

    if trusted or total == 0 or score < 0.15:
        verdict = "safe"
    elif score < 0.40:
        verdict = "caution"
    elif score < 0.70:
        verdict = "suspicious"
    else:
        verdict = "likely_phishing"

    label, description = VERDICT_META[verdict]

    return {
        "ok": True,
        "url": url,
        "verdict": verdict,
        "verdict_label": label,
        "description": description,
        "score": score,
        "score_percent": total,
        "max_points": MAX_POINTS,
        "flags": flags,
    }


def analyze_url(raw_url: str) -> dict:
    """Score a URL using explainable, rule-based signals. Never fetches it."""
    url = normalize_url(raw_url)
    ok, error = validate_url(url)
    if not ok:
        return {"ok": False, "error": error, "input": (raw_url or "").strip()}

    parts = urlsplit(url)
    host = (parts.hostname or "").lower().strip(".")
    path = parts.path or ""
    query = parts.query or ""
    flags: list[dict] = []

    if _host_is_trusted(host):
        flags.append(
            _flag(
                "trusted_domain",
                "Trusted domain",
                f"{host} is on the trusted-domain list.",
                0,
            )
        )
        return _build_result(url, flags, trusted=True)

    is_ip = _is_ip_host(host)
    extraction = None

    if is_ip:
        flags.append(
            _flag(
                "ip_host",
                "IP address instead of a domain",
                "The host is a raw IP address, which legitimate services rarely use in links.",
                WEIGHTS["ip_host"],
            )
        )
    else:
        extraction = _extractor(host)

        if "xn--" in host:
            flags.append(
                _flag(
                    "punycode",
                    "Punycode domain",
                    "The host contains punycode (xn--), which can imitate non-Latin brand names.",
                    WEIGHTS["punycode"],
                )
            )

    if "@" in url:
        flags.append(
            _flag(
                "at_symbol",
                "'@' symbol in URL",
                "An '@' in a URL can hide the real destination from a quick look.",
                WEIGHTS["at_symbol"],
            )
        )

    if (parts.scheme or "").lower() != "https":
        flags.append(
            _flag(
                "no_https",
                "No HTTPS",
                "The link does not use HTTPS, so traffic is not encrypted.",
                WEIGHTS["no_https"],
            )
        )

    if len(url) > LONG_URL_LIMIT:
        flags.append(
            _flag(
                "long_url",
                "Unusually long URL",
                f"The URL is {len(url):,} characters long, which can hide the real destination.",
                WEIGHTS["long_url"],
            )
        )

    if extraction is not None and extraction.subdomain:
        subdomain_count = len([part for part in extraction.subdomain.split(".") if part])
        if subdomain_count >= 3:
            flags.append(
                _flag(
                    "many_subdomains",
                    "Excessive subdomains",
                    f"The URL uses {subdomain_count} subdomains, often used to bury the real domain.",
                    WEIGHTS["many_subdomains"],
                )
            )

    hyphen_count = host.count("-")
    if hyphen_count >= 2:
        flags.append(
            _flag(
                "many_hyphens",
                "Multiple hyphens in the host",
                f"The host contains {hyphen_count} hyphens, a common look-alike domain trick.",
                WEIGHTS["many_hyphens"],
            )
        )

    keyword_hits = _keyword_hits(host, path, query)
    if keyword_hits:
        points = min(len(keyword_hits) * WEIGHTS["keyword"], WEIGHTS["keyword_max"])
        flags.append(
            _flag(
                "suspicious_keywords",
                "Login or urgency keywords",
                "The URL contains: " + ", ".join(keyword_hits) + ".",
                points,
            )
        )

    if extraction is not None:
        base_domain = f"{extraction.domain}.{extraction.suffix}".strip(".").lower()
        if base_domain in SHORTENER_DOMAINS or host in SHORTENER_DOMAINS:
            flags.append(
                _flag(
                    "shortener",
                    "URL shortener",
                    "The link uses a shortener service, hiding the final destination.",
                    WEIGHTS["shortener"],
                )
            )

        tld = ("." + extraction.suffix.lower()) if extraction.suffix else ""
        if tld in RISKY_TLDS:
            flags.append(
                _flag(
                    "risky_tld",
                    "High-risk top-level domain",
                    f"The URL ends in {tld}, which is frequently used for phishing.",
                    WEIGHTS["risky_tld"],
                )
            )

        brand = _brand_impersonation(host)
        if brand:
            official = BRANDS[brand]
            flags.append(
                _flag(
                    "brand_impersonation",
                    "Brand impersonation",
                    f"Mentions '{brand}' but is not the official {official} domain.",
                    WEIGHTS["brand_impersonation"],
                )
            )

    if not flags:
        flags.append(
            _flag(
                "no_signals",
                "No risky signals",
                "None of the rule-based checks matched this URL.",
                0,
            )
        )

    return _build_result(url, flags)
