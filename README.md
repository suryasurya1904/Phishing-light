# Phishing Light

A lightweight, explainable URL phishing detector built with **Python + Flask**. Paste a link and get an instant verdict — **Safe**, **Caution**, **Suspicious**, or **Likely Phishing** — with a 0–100 risk score and the exact signals that produced it.

The app performs **text-only analysis**. It never opens, fetches, or screenshots submitted URLs, and it does not store scans on the server.

## Features

- **URL scanner** with validation, normalization, loading state, and inline errors (no page reload)
- **Four-level verdicts** plus a percentage score and a readable signal breakdown
- **Scan history** stored in `localStorage` — view, re-run, delete, clear all, and see verdict counts
- **Light / dark theme** that remembers your choice
- **How it works**, **About**, and **Report a URL** pages
- **Copy / share** a summary of any result
- **Bulk CSV checking** — streamed uploads of up to 20,000 URLs / 10 MB with a summary and downloadable results
- **Private by design** — no database, no accounts, no URL fetching
- **Security** — Flask-WTF CSRF, Flask-Limiter rate limiting, 2,048-character URL cap
- **Tests** — pytest coverage for the detector and routes

## Project structure

```
phish-lite/
  app/
    __init__.py          # create_app() factory, CSRF, rate limiting, error handlers
    routes.py            # main pages, report form, bulk CSV, JSON API
    detector.py          # rule engine (pure Python + tldextract)
    templates/
      base.html          # navbar, footer, theme bootstrap
      index.html         # scanner + result + tips
      _result.html       # server-rendered result card
      history.html
      how_it_works.html
      about.html
      report.html
      error.html
    static/
      css/styles.css
      js/app.js
  tests/
    conftest.py
    test_detector.py
    test_routes.py
  test_bulk_csv.py       # bulk CSV feature tests
  run.py                 # development server / gunicorn target
  requirements.txt
  requirements-dev.txt
  render.yaml
  Procfile
  runtime.txt
  README.md
```

## Quick start

Requires Python 3.11+.

```powershell
cd phish-lite
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python run.py
```

Open <http://127.0.0.1:5000>.

On macOS/Linux:

```bash
cd phish-lite
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python run.py
```

## Routes

| Route | Method | Purpose |
|---|---|---|
| `/` | GET/POST | Scanner page (POST is a no-JS fallback) |
| `/history` | GET | Local scan history and statistics |
| `/how-it-works` | GET | Signals, weights, thresholds, limitations |
| `/about` | GET | Project and privacy notes |
| `/report` | GET/POST | Report a suspicious URL (consent required) |
| `/bulk-check` | POST | Upload CSV, download results CSV |
| `/api/scan` | POST | JSON scanner API |
| `/api/check` | POST | Backward-compatible v1 API |
| `/api/health` | GET | Health check (used by Render) |

## API

### `POST /api/scan`

```json
{"url": "http://secure-login.paypal-verify.xyz/account"}
```

Response:

```json
{
  "ok": true,
  "url": "http://secure-login.paypal-verify.xyz/account",
  "verdict": "likely_phishing",
  "verdict_label": "Likely Phishing",
  "description": "This URL shows strong phishing patterns. Do not enter personal details.",
  "score": 0.8,
  "score_percent": 80,
  "max_points": 100,
  "flags": [
    {
      "name": "brand_impersonation",
      "label": "Brand impersonation",
      "detail": "Mentions 'paypal' but is not the official paypal.com domain.",
      "points": 20
    }
  ]
}
```

Invalid input returns `400` with `{"ok": false, "error": "..."}`.

Example:

```bash
curl -X POST http://127.0.0.1:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"url":"http://192.168.0.1/login"}'
```

### Backward compatibility

`POST /api/check` keeps the v1 response shape:

```json
{"label": "Phishing", "score": 75, "reasons": ["IP address instead of a domain", "..."]}
```

## Detection rules

Weights live in `WEIGHTS` in `app/detector.py`; verdict thresholds are in `_build_result()`.

| Signal | Points |
|---|---:|
| Host is an IP address | +60 |
| Brand name in a non-official host | +20 |
| URL shortener domain | +20 |
| `@` in URL | +15 |
| 2+ hyphens in host | +15 |
| Risky TLD (`.xyz`, `.top`, `.tk`, …) | +15 |
| Punycode (`xn--`) in host | +15 |
| No HTTPS | +10 |
| URL longer than 75 characters | +10 |
| 3+ subdomains | +10 |
| Login/urgency keywords (5 each, max 20) | +5–20 |
| Trusted-domain allow-list (e.g. `google.com`) | score set to 0 |

Total is capped at 100 and mapped to:

| Score | Verdict |
|---:|---|
| 0–14 | Safe |
| 15–39 | Caution |
| 40–69 | Suspicious |
| 70–100 | Likely Phishing |

## Bulk CSV

Use **Bulk check with CSV** on the home page (or `POST /bulk-check` with a `file` field). A sample template is available at `/bulk-sample.csv`.

```csv
url
https://www.google.com
http://bit.ly/3xYz
not a url
```

- UTF-8 CSV (BOM optional) with a header column named `url` — case-insensitive
- Defaults: **20,000 rows**, **10 MB**, **2,048-char URL cap**, **5 uploads per minute per IP**
- The upload is parsed and scored as a stream; the response is a streamed `text/csv` attachment
- Blank rows are skipped and identical URLs are scored once, then mapped back to every input row
- Downloads `phish-lite-results.csv` with `url,label,score,reasons,status`
- Invalid rows stay in the file with `label=Error` and an explanation in `status=invalid`
- Cells beginning with `=`, `+`, `-`, or `@` are prefixed with `'` to stop spreadsheet formula injection
- Temporary upload spools are deleted when the download stream finishes (or within 15 minutes if a worker crashes)
- The browser pre-checks file size/extension, shows name/size/row estimate, upload progress, and a verdict summary after processing

| Setting | Default | Environment variable |
|---|---:|---|
| Max upload size | 10 MB | `MAX_UPLOAD_MB` |
| Max rows per file | 20,000 | `MAX_BULK_ROWS` |
| Max URL length | 2,048 chars | `MAX_URL_LEN` |
| Sync processing budget | 60 s | `BULK_SYNC_SECONDS` |

> Limits are proposals meant to be tuned after load testing. Processing 20,000 text-only URLs takes a few seconds, so this build handles the default limits synchronously; a background job queue is only needed if much larger limits are configured.

## Configuration

All settings have safe defaults and can be overridden with environment variables:

| Variable | Default | Purpose |
|---|---:|---|
| `SECRET_KEY` | dev value | Session/CSRF signing; set this in production |
| `MAX_UPLOAD_MB` | `10` | Bulk CSV upload cap, also drives Flask's `MAX_CONTENT_LENGTH` |
| `MAX_BULK_ROWS` | `20000` | Maximum non-blank rows per bulk file |
| `MAX_URL_LEN` | `2048` | Bulk row URL length cap |
| `BULK_SYNC_SECONDS` | `60` | Documented sync processing budget |
| `RATELIMIT_ENABLED` | `1` | Set to `0`/`false` to disable rate limits |
| `REPORT_STORE` | `instance/reports.jsonl` | Where consented reports are appended |

## Tests

```powershell
python -m pytest -q
```

The suite covers normalization and validation, every major rule, verdict thresholds, the scan API, the compatibility endpoint, the report form, and bulk CSV handling (streaming output, BOM, blank rows, duplicates, row and size limits, formula injection, and the sample template).

## Security & privacy

- Jinja2 autoescaping stays enabled; user input is never rendered unescaped.
- The server never fetches submitted URLs.
- URLs are limited to 2,048 characters; JSON requests are size-capped.
- CSRF protection is enabled for HTML forms; JSON API routes are exempt and rate-limited.
- Scan history lives only in the browser. Reports are stored server-side only when the consent checkbox is selected.
- Uploaded CSV cells are prefixed when they start with `=`, `+`, `-`, or `@` to prevent spreadsheet formula injection.

## Deploy on Render

This repo includes `render.yaml`, `Procfile`, and `runtime.txt`.

1. Push the repo to GitHub (repo root = this folder).
2. Render → **New +** → **Blueprint** (uses `render.yaml`) or **Web Service**.
3. Settings:
   - **Runtime:** Python
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn run:app --bind 0.0.0.0:$PORT --timeout 120 --workers 2 --threads 4`
   - **Health Check Path:** `/api/health`
4. Set `SECRET_KEY` (the blueprint generates one automatically) and deploy. Tune `MAX_UPLOAD_MB` / `MAX_BULK_ROWS` only after checking memory on your instance.

> Upgrading an existing v1 service? The old start command `gunicorn app:app --bind 0.0.0.0:$PORT` still works — the package exposes a WSGI `app`, and `/api/check`, `/healthz`, and `/bulk-check` remain available. Updating to `gunicorn run:app` is recommended.

Render free-tier cold starts are handled with a friendly “Waking up the server…” message in the scanner.

## Limitations

Rules are intentionally simple and transparent. They can miss novel phishing and flag legitimate links. A **Safe** result is not a guarantee. The tool does not inspect page content, redirects, certificates, WHOIS, or reputation feeds.

## Next ideas

- Blend the rules with a trained scikit-learn model
- Add scan history in SQLite (opt-in)
- Add Safe Browsing or PhishTank reputation lookups
- Add downloadable reports and team dashboards
