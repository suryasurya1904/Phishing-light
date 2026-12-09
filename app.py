"""Phishing URL Detector - lightweight prototype.
Single-file Flask app: URL normalization, rule-based scoring, web UI + JSON API.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import os
import re
from urllib.parse import urlsplit

from flask import Flask, abort, jsonify, render_template, request, send_file

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
MAX_BULK_URLS = 500
MAX_REQUEST_LENGTH = 4096


@app.before_request
def limit_non_bulk_request_size():
    if (
        request.endpoint != "bulk_check"
        and request.content_length is not None
        and request.content_length > MAX_REQUEST_LENGTH
    ):
        abort(413)

# --- Tunable config (thresholds and weights) ---
CONFIG = {
    "MAX_URL_LENGTH": 2000,
    "THRESHOLDS": {"SAFE_MAX": 29, "SUSPICIOUS_MAX": 59},
    "WEIGHTS": {
        "IP_HOST": 45,
        "AT_SYMBOL": 15,
        "NO_HTTPS": 10,
        "LONG_URL": 10,          # URL length > LONG_URL_CHARS
        "MANY_SUBDOMAINS": 10,   # 3 or more subdomains
        "MANY_HYPHENS": 15,      # 2 or more hyphens in host
        "SUSPICIOUS_KEYWORD": 5, # per keyword hit
        "SUSPICIOUS_KEYWORD_MAX": 20,
        "SHORTENER": 20,
        "RISKY_TLD": 15,
        "PUNYCODE": 15,
    },
    "LONG_URL_CHARS": 75,
    "SUSPICIOUS_KEYWORDS": [
        "login", "verify", "secure", "account", "update", "bank",
        "signin", "password", "confirm", "paypal",
    ],
    "SHORTENER_DOMAINS": {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
        "buff.ly", "adf.ly", "bit.do", "cutt.ly", "rb.gy", "shorturl.at",
        "tiny.cc", "lnkd.in", "db.tt", "qr.ae",
    },
    "RISKY_TLDS": {
        ".xyz", ".top", ".tk", ".click", ".gq", ".ml", ".cf", ".ga",
        ".work", ".zip", ".mov", ".country", ".stream", ".download", ".loan",
    },
    "TRUSTED_DOMAINS": {
        "google.com", "www.google.com", "github.com", "www.github.com",
        "microsoft.com", "www.microsoft.com", "apple.com", "www.apple.com",
        "wikipedia.org", "www.wikipedia.org", "amazon.com", "www.amazon.com",
        "paypal.com", "www.paypal.com",
    },
}


def normalize_url(raw: str) -> str:
    """Trim spaces and add http:// if no scheme is present."""
    url = (raw or "").strip()
    if not url:
        return ""
    # Add scheme if missing (e.g. "example.com/path" or "192.168.0.1/login")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def _is_ip_host(host: str) -> bool:
    """Return True if host is an IPv4 or IPv6 address."""
    if not host:
        return False
    # urlsplit keeps IPv6 brackets in netloc but hostname strips them
    candidate = host.strip().lower()
    # handle bracketed IPv6 like [::1]
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    # strip zone id if present
    candidate = candidate.split("%", 1)[0]
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _host_labels(host: str) -> list[str]:
    host = host.lower().strip(".")
    if not host:
        return []
    return [p for p in host.split(".") if p]


def _is_trusted(host: str) -> bool:
    host = host.lower().strip(".")
    if host in CONFIG["TRUSTED_DOMAINS"]:
        return True
    # trust subdomains of trusted base domains
    for trusted in CONFIG["TRUSTED_DOMAINS"]:
        if host == trusted or host.endswith("." + trusted):
            return True
    return False


def _has_risky_tld(host: str) -> bool:
    host = host.lower().strip(".")
    for tld in CONFIG["RISKY_TLDS"]:
        if host.endswith(tld):
            return True
    return False


def _is_shortener(host: str) -> bool:
    host = host.lower().strip(".")
    return host in CONFIG["SHORTENER_DOMAINS"] or (
        host.startswith("www.") and host[4:] in CONFIG["SHORTENER_DOMAINS"]
    )


def validate_url(url: str) -> tuple[bool, str]:
    """Basic validation. Returns (ok, error_message). Analyzes text only."""
    if not url:
        return False, "Please enter a URL."
    if len(url) > CONFIG["MAX_URL_LENGTH"]:
        return False, f"URL is too long (max {CONFIG['MAX_URL_LENGTH']} characters)."
    if any(ch.isspace() for ch in url):
        return False, "Invalid URL: spaces are not allowed inside a URL."
    try:
        parts = urlsplit(url)
    except ValueError:
        return False, "Invalid URL format."

    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False, "Invalid URL: only http and https URLs are supported."

    host = parts.hostname
    if not host:
        return False, "Invalid URL: missing host."

    host = host.lower().strip(".")
    if not host:
        return False, "Invalid URL: missing host."

    if _is_ip_host(host):
        return True, ""

    # Domain-like host: must contain a dot and labels must look sane
    if "." not in host:
        # allow localhost as a convenience
        if host == "localhost":
            return True, ""
        return False, "Invalid URL: host must be a domain name or IP address."

    labels = _host_labels(host)
    if len(labels) < 2:
        return False, "Invalid URL: host must be a domain name or IP address."
    label_re = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
    for label in labels:
        # allow punycode/IDN-like labels and single-char labels like 'x.co'
        if len(label) > 63:
            return False, "Invalid URL: host label is too long."
        if not re.match(r"^[a-z0-9-]+$", label):
            return False, "Invalid URL: host contains invalid characters."
        if label.startswith("-") or label.endswith("-"):
            return False, "Invalid URL: host labels cannot start or end with '-'."

    tld = labels[-1]
    if not re.match(r"^[a-z]{2,63}$", tld) and not tld.startswith("xn--"):
        # allow numeric-free TLDs; punycode TLDs allowed
        return False, "Invalid URL: unsupported or malformed top-level domain."

    return True, ""


def score_url(raw_url: str) -> dict:
    """Score a URL using rule-based checks. Never fetches the URL."""
    url = normalize_url(raw_url)
    ok, err = validate_url(url)
    if not ok:
        return {"ok": False, "error": err, "input": (raw_url or "").strip(), "normalized": url}

    parts = urlsplit(url)
    host = (parts.hostname or "").lower().strip(".")
    path = parts.path or ""
    query = parts.query or ""
    full = url

    reasons: list[str] = []
    score = 0
    weights = CONFIG["WEIGHTS"]

    # Trusted whitelist: force safe
    if _is_trusted(host):
        return {
            "ok": True,
            "input": (raw_url or "").strip(),
            "normalized": url,
            "label": "Safe",
            "score": 0,
            "reasons": ["Trusted domain"],
        }

    # 1. Host is an IP address
    if _is_ip_host(host):
        score += weights["IP_HOST"]
        reasons.append("IP address used as host")

    # 2. '@' in URL
    if "@" in full:
        score += weights["AT_SYMBOL"]
        reasons.append("'@' symbol in URL")

    # 3. No HTTPS
    if (parts.scheme or "").lower() != "https":
        score += weights["NO_HTTPS"]
        reasons.append("No HTTPS")

    # 4. URL longer than 75 characters
    if len(full) > CONFIG["LONG_URL_CHARS"]:
        score += weights["LONG_URL"]
        reasons.append(f"Long URL ({len(full)} characters)")

    # 5. 3 or more subdomains
    labels = _host_labels(host)
    # subdomain count approximated as labels minus 2 (domain + tld)
    subdomain_count = max(0, len(labels) - 2)
    if subdomain_count >= 3:
        score += weights["MANY_SUBDOMAINS"]
        reasons.append(f"Many subdomains ({subdomain_count})")

    # 6. Hyphens in host (2 or more)
    hyphen_count = host.count("-")
    if hyphen_count >= 2:
        score += weights["MANY_HYPHENS"]
        reasons.append(f"Multiple hyphens in host ({hyphen_count})")

    # 7. Suspicious keywords in host or path (5 each, max configured)
    haystack = f"{host} {path} {query}".lower()
    matched = []
    for kw in CONFIG["SUSPICIOUS_KEYWORDS"]:
        if kw in haystack:
            matched.append(kw)
    if matched:
        kw_score = min(len(matched) * weights["SUSPICIOUS_KEYWORD"], weights["SUSPICIOUS_KEYWORD_MAX"])
        score += kw_score
        reasons.append("Suspicious keywords: " + ", ".join(matched[:6]))

    # 8. URL shortener domain
    if _is_shortener(host):
        score += weights["SHORTENER"]
        reasons.append("URL shortener domain")

    # 9. Risky TLD
    if _has_risky_tld(host):
        score += weights["RISKY_TLD"]
        # show the TLD
        for tld in CONFIG["RISKY_TLDS"]:
            if host.endswith(tld):
                reasons.append(f"Risky TLD ({tld})")
                break

    # 10. Punycode (xn--) in host
    if "xn--" in host:
        score += weights["PUNYCODE"]
        reasons.append("Punycode (xn--) in host")

    score = min(score, 100)

    if score <= CONFIG["THRESHOLDS"]["SAFE_MAX"]:
        label = "Safe"
    elif score <= CONFIG["THRESHOLDS"]["SUSPICIOUS_MAX"]:
        label = "Suspicious"
    else:
        label = "Phishing"

    # Ensure reasons are shown for every non-Safe result
    if label != "Safe" and not reasons:
        reasons.append("Score exceeded safe threshold")

    return {
        "ok": True,
        "input": (raw_url or "").strip(),
        "normalized": url,
        "label": label,
        "score": score,
        "reasons": reasons,
    }


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    error = None
    url_value = ""
    if request.method == "POST":
        url_value = request.form.get("url", "")
        result = score_url(url_value)
        if not result.get("ok"):
            error = result.get("error", "Invalid input.")
    return render_template("index.html", result=result, error=error, url_value=url_value)


@app.post("/bulk-check")
def bulk_check():
    upload = request.files.get("file")
    if not upload or not upload.filename:
        return render_template("index.html", bulk_error="Choose a CSV file to upload.")

    try:
        contents = upload.read().decode("utf-8-sig")
    except UnicodeDecodeError:
        return render_template("index.html", bulk_error="The CSV file must use UTF-8 encoding.")

    try:
        reader = csv.DictReader(io.StringIO(contents, newline=""), strict=True)
        if not reader.fieldnames or not any(name and name.strip().lower() == "url" for name in reader.fieldnames):
            return render_template("index.html", bulk_error="CSV must include a column named 'url'.")

        url_column = next(name for name in reader.fieldnames if name and name.strip().lower() == "url")
        results = []
        for row in reader:
            if not any(value and value.strip() for value in row.values() if isinstance(value, str)):
                continue
            if len(results) >= MAX_BULK_URLS:
                return render_template(
                    "index.html",
                    bulk_error=f"CSV can contain at most {MAX_BULK_URLS} URLs.",
                )

            raw_url = row.get(url_column) or ""
            result = score_url(raw_url)
            results.append({
                "url": result.get("input", raw_url.strip()),
                "normalized_url": result.get("normalized", ""),
                "label": result.get("label", "Error"),
                "score": result.get("score", ""),
                "reasons": "; ".join(result.get("reasons", [])) if result.get("ok") else result.get("error", "Invalid URL."),
            })
    except csv.Error:
        return render_template("index.html", bulk_error="The CSV file could not be parsed.")

    if not results:
        return render_template("index.html", bulk_error="CSV must contain at least one URL.")

    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["URL", "Normalized URL", "Verdict", "Score", "Reasons"])
    for result in results:
        row = [
            result["url"],
            result["normalized_url"],
            result["label"],
            result["score"],
            result["reasons"],
        ]
        writer.writerow([
            "'" + value if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")) else value
            for value in row
        ])

    return send_file(
        io.BytesIO(output.getvalue().encode("utf-8-sig")),
        mimetype="text/csv; charset=utf-8",
        as_attachment=True,
        download_name="phish-lite-results.csv",
    )


@app.post("/api/check")
def api_check():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON body. Expected an object like {\"url\": \"...\"}."}), 400

    url = data.get("url", "")
    if not isinstance(url, str):
        return jsonify({"error": "Field 'url' must be a string."}), 400

    result = score_url(url)
    if not result.get("ok"):
        return jsonify({"error": result.get("error", "Invalid URL."), "label": "Error", "score": 0, "reasons": []}), 400

    return jsonify({
        "label": result["label"],
        "score": result["score"],
        "reasons": result["reasons"],
    })


@app.get("/healthz")
def healthz():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "").lower() in {"1", "true", "yes"}
    app.run(host="0.0.0.0", port=port, debug=debug)
