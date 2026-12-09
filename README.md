# Phishing URL Detector (Lightweight Prototype)

A minimal, working prototype that checks a URL and returns a **Safe / Suspicious / Phishing** verdict with a risk score (0-100) and plain-language reasons.

It uses a **rule-based scoring engine** (no dataset, no training, no heavy libraries) and analyzes the URL text only — it never opens or fetches the URL.

## Features

- Web form + result page (single page)
- Bulk URL checking from CSV with downloadable results
- Rule-based scoring with transparent reasons
- JSON API: `POST /api/check`
- Fast response (< 100 ms typical), works offline
- No database, no external calls

## Project structure

```
phish-lite/
  app.py              # Flask app + score_url() rules
  templates/
    index.html        # Form and result page
  requirements.txt    # Flask + gunicorn (for deploy)
  Procfile            # Render/Heroku-style process command
  runtime.txt         # Python runtime hint
  README.md
```

## Requirements

- Python 3.9+ (standard library + Flask)

## Setup & run (Windows / PowerShell)

```powershell
cd "C:\Users\ELCOT\Documents\Default Project\phish-lite"
python -m pip install -r requirements.txt
python app.py
```

Then open: http://127.0.0.1:5000

## Setup & run (macOS / Linux)

```bash
cd phish-lite
python3 -m pip install -r requirements.txt
python3 app.py
```

## Deploy on Render (recommended for this prototype)

This repo is ready to deploy as a **Render Web Service**.

1. Push this folder to GitHub (the repo root should contain `app.py`, `requirements.txt`, `Procfile`).
2. In Render: **New +** → **Web Service** → connect the GitHub repo.
3. Use these settings:
   - **Runtime:** Python
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app --bind 0.0.0.0:$PORT`
   - **Health Check Path (optional):** `/healthz`
4. Deploy. Render will provide a public HTTPS URL.

Notes:
- The app binds to `0.0.0.0` and reads the `PORT` environment variable automatically (Render sets this).
- No database or external services are required.

## API

### `POST /api/check`

Request:

```json
{"url": "http://192.168.1.5/secure-login@bank.xyz"}
```

Response:

```json
{
  "label": "Phishing",
  "score": 85,
  "reasons": ["IP address used as host", "'@' symbol in URL", "No HTTPS", "Risky TLD (.xyz)"]
}
```

Example (PowerShell):

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:5000/api/check -ContentType "application/json" -Body '{"url":"http://192.168.1.5/secure-login@bank.xyz"}'
```

Example (curl):

```bash
curl -X POST http://127.0.0.1:5000/api/check \
  -H "Content-Type: application/json" \
  -d '{"url":"http://192.168.1.5/secure-login@bank.xyz"}'
```

## Bulk CSV checking

Use the **Bulk URL check** section on the home page to upload a UTF-8 CSV with a `url` column. The app checks up to 500 URLs per upload and downloads `phish-lite-results.csv`, containing each input URL, normalized URL, verdict, score, and reasons. Invalid URLs are included with an `Error` verdict and explanation. Uploads are limited to 1 MB.

```csv
url
https://www.google.com
http://bit.ly/3xYz
```

The app only analyzes URL text; it does not visit or fetch any submitted URLs.

### `GET /healthz`
Simple health check endpoint for deployment platforms. Returns `{"status":"ok"}`.

## Scoring rules (tunable)

Rules and weights are defined in the `CONFIG` dictionary at the top of `app.py` so they are easy to tune.

| Rule | Points |
|---|---:|
| Host is an IP address | +45 |
| `@` in URL | +15 |
| No HTTPS | +10 |
| URL longer than 75 characters | +10 |
| 3 or more subdomains | +10 |
| 2 or more hyphens in host | +15 |
| Suspicious keyword in host/path (login, verify, secure, account, update, bank, etc.), 5 each (capped) | +5 to +20 |
| URL shortener domain (bit.ly, tinyurl, etc.) | +20 |
| Risky TLD (.xyz, .top, .tk, .click, etc.) | +15 |
| Punycode (`xn--`) in host | +15 |
| Trusted-domain whitelist match (e.g. google.com, github.com) | Score set to 0 |

Score is capped at 100.

**Verdict mapping:**
- `0-29` = Safe
- `30-59` = Suspicious
- `60+` = Phishing

## Test cases

| URL | Expected |
|---|---|
| `https://www.google.com` | Safe |
| `http://bit.ly/3xYz` | Suspicious |
| `http://secure-login.paypal-verify.xyz/account` | Phishing |
| `http://192.168.0.1/login` | Phishing |
| `not a url !!` | Error message |

## Security notes

- The app **never opens or fetches** the submitted URL; it analyzes text only.
- Output is escaped (Jinja2 autoescape is enabled).
- Input length is limited to 2000 characters.
- Only `http`/`https` URLs are accepted.

## Next version (ideas)

- Blend rules with a trained scikit-learn model
- Add scan history in SQLite
- Add Safe Browsing / PhishTank lookup
