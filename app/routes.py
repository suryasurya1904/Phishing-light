"""Web routes and JSON API for Phishing Light."""

from __future__ import annotations

import csv
import io
import json
import os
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
    send_file,
    url_for,
)
from flask_wtf import FlaskForm
from wtforms import BooleanField, StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Length, Optional

from . import limiter
from .detector import analyze_url, normalize_url, validate_url

main_bp = Blueprint("main", __name__)
api_bp = Blueprint("api", __name__)

MAX_BULK_URLS = 500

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


def _render_bulk_error(message: str):
    return render_template(
        "index.html",
        result=None,
        error=None,
        url_value="",
        bulk_error=message,
    )


@main_bp.post("/bulk-check")
def bulk_check():
    upload = request.files.get("file")
    if not upload or not upload.filename:
        return _render_bulk_error("Choose a CSV file to upload.")

    try:
        contents = upload.read().decode("utf-8-sig")
    except UnicodeDecodeError:
        return _render_bulk_error("The CSV file must use UTF-8 encoding.")

    try:
        reader = csv.DictReader(io.StringIO(contents, newline=""), strict=True)
        if not reader.fieldnames or not any(
            name and name.strip().lower() == "url" for name in reader.fieldnames
        ):
            return _render_bulk_error("CSV must include a column named 'url'.")

        url_column = next(
            name for name in reader.fieldnames if name and name.strip().lower() == "url"
        )
        results = []
        for row in reader:
            if not any(
                value and value.strip()
                for value in row.values()
                if isinstance(value, str)
            ):
                continue
            if len(results) >= MAX_BULK_URLS:
                return _render_bulk_error(
                    f"CSV can contain at most {MAX_BULK_URLS} URLs."
                )

            raw_url = row.get(url_column) or ""
            analysis = analyze_url(raw_url)
            if analysis.get("ok"):
                label = analysis["verdict_label"]
                score = analysis["score_percent"]
                reasons = "; ".join(flag["detail"] for flag in analysis["flags"])
                normalized = analysis["url"]
            else:
                label = "Error"
                score = ""
                reasons = analysis.get("error", "Invalid URL.")
                normalized = normalize_url(raw_url)

            results.append(
                {
                    "url": raw_url.strip(),
                    "normalized_url": normalized,
                    "label": label,
                    "score": score,
                    "reasons": reasons,
                }
            )
    except csv.Error:
        return _render_bulk_error("The CSV file could not be parsed.")

    if not results:
        return _render_bulk_error("CSV must contain at least one URL.")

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
        writer.writerow(
            [
                "'" + value
                if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@"))
                else value
                for value in row
            ]
        )

    return send_file(
        io.BytesIO(output.getvalue().encode("utf-8-sig")),
        mimetype="text/csv; charset=utf-8",
        as_attachment=True,
        download_name="phish-lite-results.csv",
    )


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
