# Phishing URL Detector (Lightweight Prototype)

A minimal, working prototype that checks a URL and returns a **Safe / Suspicious / Phishing** verdict with a risk score (0-100) and plain-language reasons.

It uses a **rule-based scoring engine** (no dataset, no training, no heavy libraries) and analyzes the URL text only — it never opens or fetches the URL.

## Features

- Web form + result page (single page)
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
  requirements.txt    # Flask only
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

## Scoring rules (tunable)

Rules and weights are defined in the `CONFIG` dictionary at the top of `app.py` so they are easy to tune.

| Rule | Points |
|---|---:|
| Host is an IP address | +25 (configured as 45 in this build for stronger detection) |
| `@` in URL | +15 |
| No HTTPS | +10 |
| URL longer than 75 characters | +10 |
| 3 or more subdomains | +10 |
| 2 or more hyphens in host | +10 (configured as 15) |
| Suspicious keyword in host/path (login, verify, secure, account, update, bank, etc.), 5 each (capped) | +5 to +20 |
| URL shortener domain (bit.ly, tinyurl, etc.) | +15 (configured as 20) |
| Risky TLD (.xyz, .top, .tk, .click, etc.) | +10 (configured as 15) |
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
