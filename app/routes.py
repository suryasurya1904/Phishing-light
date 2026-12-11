"""Web routes and JSON API for Phishing Light."""

from __future__ import annotations

import csv
import io
import json
import os
import tempfile
import time
from datetime import datetime, timezone

from flask import (
    Blueprint,
    Response,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    stream_with_context,
    url_for,
)
from flask_wtf import FlaskForm
from wtforms import BooleanField, StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Length, Optional

from . import limiter
from .detector import analyze_url, normalize_url, validate_url

main_bp = Blueprint("main", __name__)
api_bp = Blueprint("api", __name__)

BULK_RESULT_COLUMNS = ["url", "label", "score", "reasons", "status"]
BULK_TEMP_PREFIX = "phish-light-bulk-"
BULK_TEMP_MAX_AGE = 15 * 60  # seconds; mirrors the PRD's 15-minute cleanup window
ALLOWED_CSV_MIMETYPES = {
    "text/csv",
    "application/csv",
    "application/vnd.ms-excel",
    "text/plain",
    "application/octet-stream",
}

COMPAT_LABELS = {
    "safe": "Safe",
    "caution": "Suspicious",
    "suspicious": "Suspicious",
    "likely_phishing": "Phishing",
}


class ReportForm(FlaskForm):
    url = StringField(
        "Suspicious URL",
        validators=[
            DataRequired(message="Enter the URL you want to report."),
            Length(max=2048, message="URLs must be 2,048 characters or fewer."),
        ],
    )
    reason = TextAreaField(
        "What made it look suspicious? (optional)",
        validators=[Optional(), Length(max=1000)],
    )
    consent = BooleanField(
        "I agree that this URL may be stored on the server for review.",
        validators=[DataRequired(message="Please confirm that we may store this URL.")],
    )
    submit = SubmitField("Submit report")


def _store_report(normalized_url: str, reason: str | None) -> None:
    path = current_app.config["REPORT_STORE"]
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    entry = {
        "url": normalized_url,
        "reason": (reason or "").strip()[:1000],
        "reported_at": datetime.now(timezone.utc).isoformat(),
    }
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


@main_bp.route("/", methods=["GET", "POST"])
def index():
    result = None
    error = None
    url_value = ""

    if request.method == "POST":
        url_value = request.form.get("url", "")
        result = analyze_url(url_value)
        if not result.get("ok"):
            error = result.get("error", "That URL could not be scanned.")
            result = None
    else:
        url_value = request.args.get("url", "")

    return render_template("index.html", result=result, error=error, url_value=url_value)


@main_bp.get("/history")
def history():
    return render_template("history.html")


@main_bp.get("/robots.txt")
def robots():
    return Response("User-agent: *\nAllow: /\n", mimetype="text/plain")


@main_bp.get("/how-it-works")
def how_it_works():
    return render_template("how_it_works.html")


@main_bp.get("/about")
def about():
    return render_template("about.html")


@main_bp.route("/report", methods=["GET", "POST"])
def report():
    form = ReportForm()
    if form.validate_on_submit():
        normalized = normalize_url(form.url.data or "")
        ok, message = validate_url(normalized)
        if not ok:
            form.url.errors = list(form.url.errors or []) + [message]
        else:
            try:
                _store_report(normalized, form.reason.data)
            except OSError:
                current_app.logger.exception("Could not store report")
                flash("Sorry — that report could not be saved. Please try again.", "error")
            else:
                flash("Thanks — your report was received for review.", "success")
                return redirect(url_for("main.report"))
    return render_template("report.html", form=form)


def _bulk_wants_json() -> bool:
    if request.path.startswith("/api/"):
        return True
    if request.headers.get("X-Requested-With") == "fetch":
        return True
    best = request.accept_mimetypes.best
    return (
        best == "application/json"
        and request.accept_mimetypes[best]
        >= request.accept_mimetypes["text/html"]
    )


def _bulk_error(message: str, status: int = 200):
    if _bulk_wants_json():
        return jsonify(ok=False, error=message), status
    return (
        render_template(
            "index.html",
            result=None,
            error=None,
            url_value="",
            bulk_error=message,
        ),
        status,
    )


def _is_blank_row(row: list[str]) -> bool:
    return not any((cell or "").strip() for cell in row)


def _safe_cell(value):
    """Neutralize spreadsheet formula injection in exported cells."""
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def _score_bulk_url(raw_url: str, max_url_len: int) -> dict[str, str]:
    if len(raw_url) > max_url_len:
        return {
            "label": "Error",
            "score": "",
            "reasons": f"URL exceeds the {max_url_len:,}-character limit.",
            "status": "invalid",
        }

    analysis = analyze_url(raw_url)
    if analysis.get("ok"):
        return {
            "label": analysis["verdict_label"],
            "score": str(analysis["score_percent"]),
            "reasons": "; ".join(flag["detail"] for flag in analysis["flags"]),
            "status": "ok",
        }

    return {
        "label": "Error",
        "score": "",
        "reasons": analysis.get("error", "Invalid URL."),
        "status": "invalid",
    }


def _discard_bulk_temp(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def _cleanup_stale_bulk_temp() -> None:
    """Best-effort removal of uploads left behind by crashed workers."""
    directory = tempfile.gettempdir()
    cutoff = time.time() - BULK_TEMP_MAX_AGE
    try:
        names = os.listdir(directory)
    except OSError:
        return
    for name in names:
        if not name.startswith(BULK_TEMP_PREFIX) or not name.endswith(".csv"):
            continue
        path = os.path.join(directory, name)
        try:
            if os.path.getmtime(path) < cutoff:
                os.unlink(path)
        except OSError:
            continue


@main_bp.get("/bulk-sample.csv")
def bulk_sample():
    body = (
        "\ufeffurl\n"
        "https://www.google.com\n"
        "https://example.org/login\n"
        "http://bit.ly/3xYz\n"
        "http://secure-login.paypal-verify.xyz/account\n"
        "http://192.168.0.1/login\n"
    )
    response = Response(body, mimetype="text/csv")
    response.headers["Content-Disposition"] = (
        'attachment; filename="phish-light-sample.csv"'
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@main_bp.post("/bulk-check")
@limiter.limit("5 per minute")
def bulk_check():
    config = current_app.config
    max_rows = int(config["MAX_BULK_ROWS"])
    max_url_len = int(config["MAX_URL_LENGTH"])
    upload_mb = int(config["MAX_UPLOAD_MB"])

    _cleanup_stale_bulk_temp()

    upload = request.files.get("file")
    if not upload or not upload.filename:
        return _bulk_error("Choose a CSV file to upload.")

    filename = os.path.basename(upload.filename.strip())
    lowered = filename.lower()
    has_extension = "." in lowered
    if has_extension and not lowered.endswith(".csv"):
        return _bulk_error("Upload a CSV file (.csv) with a 'url' column.")
    if upload.mimetype and upload.mimetype not in ALLOWED_CSV_MIMETYPES:
        return _bulk_error("Upload a CSV file (.csv) with a 'url' column.")

    try:
        handle_fd, temp_path = tempfile.mkstemp(
            prefix=BULK_TEMP_PREFIX, suffix=".csv"
        )
        os.close(handle_fd)
        upload.save(temp_path)
    except OSError:
        current_app.logger.exception("Could not spool bulk upload")
        return _bulk_error(
            f"Could not process that upload. Try a file smaller than {upload_mb} MB."
        )

    keep_temp = False
    try:
        with open(temp_path, "rb") as handle:
            stream = io.TextIOWrapper(handle, encoding="utf-8-sig", newline="")
            reader = csv.reader(stream, strict=True)

            try:
                header = next(reader)
            except StopIteration:
                return _bulk_error(
                    "The CSV file is empty. Add a header row with a 'url' column."
                )

            url_index = next(
                (
                    index
                    for index, name in enumerate(header)
                    if name and name.strip().lower() == "url"
                ),
                None,
            )
            if url_index is None:
                return _bulk_error("CSV must include a column named 'url'.")

            data_rows = 0
            for row in reader:
                if _is_blank_row(row):
                    continue
                data_rows += 1
                if data_rows > max_rows:
                    return _bulk_error(
                        f"CSV has more than {max_rows:,} URLs "
                        f"(found at least {data_rows:,}). "
                        "Split the file into smaller batches and try again."
                    )
        keep_temp = True
    except UnicodeDecodeError:
        return _bulk_error("The CSV file must use UTF-8 encoding.")
    except csv.Error:
        return _bulk_error(
            "The CSV file could not be parsed. Check for malformed quotes and try again."
        )
    finally:
        # Early returns leave the spooled file behind; the streaming response
        # takes ownership of it only on the success path.
        if not keep_temp:
            _discard_bulk_temp(temp_path)

    if data_rows == 0:
        _discard_bulk_temp(temp_path)
        return _bulk_error("CSV must contain at least one URL.")

    def generate():
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\r\n")
        cache: dict[str, dict[str, str]] = {}
        try:
            with open(temp_path, "rb") as handle:
                stream = io.TextIOWrapper(handle, encoding="utf-8-sig", newline="")
                reader = csv.reader(stream, strict=True)
                next(reader, None)  # validated header

                yield "\ufeff"
                buffer.seek(0)
                buffer.truncate(0)
                writer.writerow(BULK_RESULT_COLUMNS)
                yield buffer.getvalue()

                for row in reader:
                    if _is_blank_row(row):
                        continue

                    raw_url = (
                        row[url_index] if url_index < len(row) else ""
                    ).strip()
                    scored = cache.get(raw_url)
                    if scored is None:
                        scored = _score_bulk_url(raw_url, max_url_len)
                        cache[raw_url] = scored

                    buffer.seek(0)
                    buffer.truncate(0)
                    writer.writerow(
                        [
                            _safe_cell(raw_url),
                            _safe_cell(scored["label"]),
                            _safe_cell(scored["score"]),
                            _safe_cell(scored["reasons"]),
                            _safe_cell(scored["status"]),
                        ]
                    )
                    yield buffer.getvalue()
        finally:
            _discard_bulk_temp(temp_path)

    response = Response(
        stream_with_context(generate()), mimetype="text/csv"
    )
    response.headers["Content-Disposition"] = (
        'attachment; filename="phish-lite-results.csv"'
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Bulk-Rows"] = str(data_rows)
    return response


def _read_scan_payload() -> tuple[str | None, tuple | None]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return None, (
            jsonify(
                ok=False,
                error='Send a JSON object like {"url": "https://example.com"}.',
            ),
            400,
        )

    raw = payload.get("url", "")
    if not isinstance(raw, str):
        return None, (jsonify(ok=False, error="The 'url' field must be a string."), 400)
    if not raw.strip():
        return None, (jsonify(ok=False, error="Please enter a URL to scan."), 400)
    return raw, None


@api_bp.get("/health")
def health():
    return jsonify(
        status="ok",
        service="phishing-light",
        time=datetime.now(timezone.utc).isoformat(),
    )


@main_bp.get("/healthz")
def healthz():
    """Lightweight alias kept for older Render health checks."""
    return jsonify(status="ok")


@api_bp.post("/scan")
@limiter.limit("30 per minute")
def scan():
    raw, error = _read_scan_payload()
    if error:
        return error

    result = analyze_url(raw or "")
    if not result.get("ok"):
        return jsonify(result), 400
    return jsonify(result)


@api_bp.post("/check")
@limiter.limit("30 per minute")
def check():
    """Backward-compatible endpoint for the v1 API shape."""
    raw, error = _read_scan_payload()
    if error:
        body = error[0].get_json() or {}
        return (
            jsonify(
                error=body.get("error", "Invalid request."),
                label="Error",
                score=0,
                reasons=[],
            ),
            error[1],
        )

    result = analyze_url(raw or "")
    if not result.get("ok"):
        return (
            jsonify(
                error=result.get("error", "Invalid URL."),
                label="Error",
                score=0,
                reasons=[],
            ),
            400,
        )

    return jsonify(
        label=COMPAT_LABELS[result["verdict"]],
        score=result["score_percent"],
        reasons=[flag["detail"] for flag in result["flags"]],
    )
