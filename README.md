# WebSec Guardian

A passive website security scanner. Enter a URL and get a security score, a risk level, and plain-language fixes (with copy-paste examples) for every problem found.

> **Responsible use:** only scan websites you own or have permission to test. The scanner is passive (it sends normal HTTP requests and reads the response), but you are still responsible for what you scan.

## Screenshots

**Scan page**

![Scan page](docs/screenshots/scan-page.png)

**Scan result with findings and fixes**

![Scan result](docs/screenshots/scan-result.png)

**Scan history**

![Scan history](docs/screenshots/history.png)

**Admin dashboard** (emails blurred)

![Admin dashboard](docs/screenshots/admin-dashboard.png)

**Login and register**

| Login | Register |
|---|---|
| ![Login page](docs/screenshots/login.png) | ![Register page](docs/screenshots/register.png) |

## Features

- **Security checks**
  - HTTPS (judged on the final URL after redirects)
  - Security headers: Content-Security-Policy, HSTS, clickjacking protection (X-Frame-Options / `frame-ancestors`)
  - Cookie flags: `Secure`, `HttpOnly`, `SameSite`
  - CORS wildcard (`Access-Control-Allow-Origin: *`)
  - Server version leakage (`Server`, `X-Powered-By`)
- **Fix advice** for each finding: what is wrong, how to fix it, and an example config line
- **Accounts:** registration, login, password reset (Supabase Auth)
- **Scan history** per user, saved in Supabase Postgres
- **Admin dashboard** to view users and scans
- **Rate limiting:** 10 scans per minute per user, plus a cap on concurrent scans

## SSRF protection

A scanner that fetches user-supplied URLs can be tricked into hitting internal services. `netguard.py` blocks this:

- Only ports 80 and 443 are allowed
- Targets that resolve to private, loopback, link-local (for example the cloud metadata address `169.254.169.254`), or multicast addresses are refused
- IPv6 tricks are handled: IPv4-mapped addresses and NAT64 (`64:ff9b::/96`) are judged by the IPv4 address inside them
- The IP is checked again at connection time and on every redirect, not only at the start

## Tech stack

| Part | Tech |
|---|---|
| Backend | Python, FastAPI, Requests, HTTPX |
| Database and auth | Supabase (Postgres + Auth) |
| Frontend | HTML, CSS, JavaScript |
| Deployment | Vercel (`vercel.json`) |
| Tests | pytest |

## Project structure

```
main.py          FastAPI app and API routes (/scan, /history, /me, /admin/*)
scanner.py       Security checks and findings
netguard.py      SSRF protection
ratelimit.py     Simple rate limiter
db.py            Database helpers
public/          Frontend pages, CSS and JS
tests/           test_core.py, test_api.py
```

## Run locally

```bash
git clone https://github.com/mohishaikh17/WebSec-Guardian.git
cd WebSec-Guardian

python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env            # then fill in your Supabase values

uvicorn main:app --reload
```

Open http://127.0.0.1:8000.

## Run tests

```bash
pip install -r requirements-dev.txt
pytest
```

## Configuration

Copy `.env.example` to `.env` and set:

| Variable | What it is |
|---|---|
| `SUPABASE_URL` | Your Supabase project URL |
| `SUPABASE_ANON_KEY` | Public (anon) key |
| `SUPABASE_SERVICE_KEY` | Service role key (keep secret, server only) |
| `SUPABASE_JWT_SECRET` | JWT secret for verifying logins |
| `DATABASE_URL` | Postgres connection string |
| `ALLOWED_ORIGIN_REGEX` | Allowed CORS origins |

`.env` is in `.gitignore`. Never commit it.

## Author

Built by Mohi Shaikh as a final-year B.Sc. Computer Science project.
