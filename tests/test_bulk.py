"""Bulk CSV upload tests: streaming limits, parsing, dedupe, and safety."""

from __future__ import annotations

import csv
import io

from app import create_app
from app import routes


def parse_results(response):
    text = response.data.decode("utf-8-sig")
    return list(csv.DictReader(io.StringIO(text)))


def upload(client, contents: bytes, filename: str = "urls.csv"):
    return client.post(
        "/bulk-check",
        data={"file": (io.BytesIO(contents), filename)},
        content_type="multipart/form-data",
    )


def make_app(**overrides):
    config = {
        "TESTING": True,
        "WTF_CSRF_ENABLED": False,
        "RATELIMIT_ENABLED": False,
        "SECRET_KEY": "test-secret",
    }
    config.update(overrides)
    return create_app(config)


def test_valid_file_downloads_results(client):
    response = upload(
        client,
        b"url,notes\nhttps://www.google.com,known\nnot a url,bad\n",
    )

    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert response.headers["Content-Type"] == "text/csv; charset=utf-8"
    assert "attachment" in response.headers["Content-Disposition"]
    assert response.headers["X-Bulk-Rows"] == "2"

    rows = parse_results(response)
    assert list(rows[0].keys()) == ["url", "label", "score", "reasons", "status"]
    assert [row["label"] for row in rows] == ["Safe", "Error"]
    assert [row["status"] for row in rows] == ["ok", "invalid"]
    assert rows[1]["score"] == ""
    assert "spaces are not allowed" in rows[1]["reasons"]


def test_header_is_case_insensitive_and_bom_is_handled(client):
    response = upload(
        client,
        b"\xef\xbb\xbfURL\nhttps://example.org/about\n",
    )

    assert response.status_code == 200
    rows = parse_results(response)
    assert len(rows) == 1
    assert rows[0]["url"] == "https://example.org/about"


def test_rejects_csv_without_url_column(client):
    response = upload(client, b"website\nhttps://example.com\n")

    assert response.status_code == 200
    assert b"CSV must include a column named &#39;url&#39;." in response.data


def test_rejects_non_csv_extension(client):
    response = upload(client, b"url\nhttps://example.com\n", filename="urls.txt")

    assert response.status_code == 200
    assert b"Upload a CSV file (.csv)" in response.data


def test_rejects_non_csv_content_type(client):
    response = client.post(
        "/bulk-check",
        data={"file": (io.BytesIO(b"url\nhttps://example.com\n"), "urls.csv", "image/png")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    assert b"Upload a CSV file (.csv)" in response.data


def test_blank_rows_are_skipped(client):
    response = upload(
        client,
        b"url\n\nhttps://example.org\n   \n\nhttp://bit.ly/3xYz\n\n",
    )

    rows = parse_results(response)
    assert len(rows) == 2
    assert response.headers["X-Bulk-Rows"] == "2"


def test_duplicate_urls_are_scored_once_and_mapped_back(client, monkeypatch):
    calls = []
    original = routes.analyze_url

    def counting_analyze(value):
        calls.append(value)
        return original(value)

    monkeypatch.setattr("app.routes.analyze_url", counting_analyze)

    response = upload(
        client,
        b"url\nhttps://example.org\nhttps://example.org/about\nhttps://example.org\n",
    )

    rows = parse_results(response)
    assert len(rows) == 3
    assert calls == ["https://example.org", "https://example.org/about"]
    assert rows[0]["label"] == rows[2]["label"]


def test_rejects_more_rows_than_configured_limit():
    app = make_app(MAX_BULK_ROWS=3)
    client = app.test_client()
    contents = "url\n" + "".join(
        f"https://example{i}.com\n" for i in range(4)
    )

    response = upload(client, contents.encode())

    assert response.status_code == 200
    assert b"more than 3 URLs" in response.data
    assert b"found at least 4" in response.data


def test_oversize_upload_returns_friendly_413():
    app = make_app(MAX_UPLOAD_MB=1, MAX_CONTENT_LENGTH=1024)
    client = app.test_client()
    contents = b"url\n" + b"https://example.com/" + b"a" * 1500 + b"\n"

    response = client.post(
        "/bulk-check",
        data={"file": (io.BytesIO(contents), "big.csv")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 413
    assert b"File is larger than 1 MB" in response.data


def test_oversize_upload_returns_json_for_fetch_clients():
    app = make_app(MAX_UPLOAD_MB=1, MAX_CONTENT_LENGTH=1024)
    client = app.test_client()
    contents = b"url\nhttps://example.com/\n" + b"x" * 1500

    response = client.post(
        "/bulk-check",
        data={"file": (io.BytesIO(contents), "big.csv")},
        content_type="multipart/form-data",
        headers={"X-Requested-With": "fetch"},
    )

    assert response.status_code == 413
    data = response.get_json()
    assert data["ok"] is False
    assert "1 MB" in data["error"]


def test_formula_injection_cells_are_neutralized(client):
    response = upload(
        client,
        b"url\n=cmd|' /C calc'!A0\n",
    )

    rows = parse_results(response)
    assert rows[0]["url"].startswith("'=")
    assert rows[0]["status"] == "invalid"


def test_utf8_encoding_is_required(client):
    response = upload(client, b"url\n\xff\xfe\n")

    assert response.status_code == 200
    assert b"UTF-8" in response.data


def test_empty_csv_is_rejected(client):
    response = upload(client, b"url\n\n")

    assert response.status_code == 200
    assert b"at least one URL" in response.data


def test_sample_template_download(client):
    response = client.get("/bulk-sample.csv")

    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    assert "attachment" in response.headers["Content-Disposition"]
    assert response.data.decode("utf-8-sig").splitlines()[0] == "url"


def test_json_error_shape_for_api_style_requests(client):
    response = client.post(
        "/bulk-check",
        data={"file": (io.BytesIO(b"website\nhttps://example.com\n"), "urls.csv")},
        content_type="multipart/form-data",
        headers={"Accept": "application/json"},
    )

    assert response.status_code == 200
    data = response.get_json()
    assert data["ok"] is False
    assert "url" in data["error"]
