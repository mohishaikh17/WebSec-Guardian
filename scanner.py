import re
import time
from urllib.parse import urlparse, urljoin

import requests

from netguard import TargetError, make_safe_session, validate_target

MAX_REDIRECTS = 5
TIMEOUT = (5, 10)  # (connect, read) seconds, per request
TOTAL_DEADLINE = 25  # seconds for the whole scan, all redirects included
HEADERS = {"User-Agent": "WebSecGuardian/1.0 (passive security header scan)"}


class ScanError(Exception):
    """Safe-to-show error message (no internal details)."""


# What we tell the user: the problem, how to fix it, and a copy-paste example.
FINDINGS = {
    "no_https": {
        "issue": "The website is not using HTTPS — data can be intercepted by attackers.",
        "advice": "Install a TLS certificate (free from Let's Encrypt), redirect all HTTP traffic to HTTPS, then enable HSTS.",
        "example": "nginx:  return 301 https://$host$request_uri;",
    },
    "csp": {
        "issue": "Content-Security-Policy is missing — this may allow cross-site scripting (XSS) attacks.",
        "advice": "Add a CSP that only allows content from your own site. Test it with Content-Security-Policy-Report-Only first, then loosen it only where something breaks.",
        "example": "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'",
    },
    "hsts": {
        "issue": "Strict-Transport-Security (HSTS) is missing — attackers could force users onto insecure HTTP.",
        "advice": "Once HTTPS works everywhere, tell browsers to always use it. Start with a short max-age (like 300) to test, then raise it to one year.",
        "example": "Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "frame": {
        "issue": "Clickjacking protection is missing — set X-Frame-Options or a CSP frame-ancestors rule.",
        "advice": "Stop other sites from embedding yours in a hidden frame. Use 'self' instead of 'none' / DENY only if you embed your own pages.",
        "example": "X-Frame-Options: DENY",
    },
    "cors": {
        "issue": "CORS allows any origin (Access-Control-Allow-Origin: *) — other websites can read responses.",
        "advice": "Replace * with the exact origins that need access, and never combine a wildcard with credentials. A wildcard is fine only for a truly public API with no private data.",
        "example": "Access-Control-Allow-Origin: https://app.example.com",
    },
    "server": {
        "issue": "Server version details are exposed — attackers can use this to look up known vulnerabilities.",
        "advice": "Hide version numbers and the X-Powered-By header. This is a small gain, so keep your software patched as well.",
        "example": "nginx: server_tokens off;   Apache: ServerTokens Prod   Express: app.disable('x-powered-by')",
    },
}

# Plain issue text per key (used by tests and the legacy "issues" list)
ISSUE_TEXT = {key: f["issue"] for key, f in FINDINGS.items()}

# A version looks like "nginx/1.18.0", "Apache/2" or "IIS/10.0". Plain names that
# merely contain a digit (AmazonS3, "ECS (nyd/D12F)") are not version leaks.
VERSION_RE = re.compile(r"/\s*\d|\d+\.\d+")

COOKIE_FLAG_ADVICE = {
    "Secure": "Secure: the cookie is only sent over HTTPS, so it can't leak on plain HTTP.",
    "HttpOnly": "HttpOnly: JavaScript can't read the cookie, so an XSS bug can't steal it (skip only if your own JS must read it).",
    "SameSite": "SameSite: stops the cookie being sent on cross-site requests, which reduces CSRF. Lax is a good default.",
}


def _add(result, issue, advice="", example=""):
    result["issues"].append(issue)  # plain strings, kept for older clients
    result.setdefault("findings", []).append(
        {"issue": issue, "advice": advice, "example": example}
    )


def _add_key(result, key):
    f = FINDINGS[key]
    _add(result, f["issue"], f["advice"], f["example"])


# ---------------------------------------------------------------- fetching
def _fetch(url):
    """GET the page, following redirects manually so EVERY hop is validated."""
    session = make_safe_session()
    deadline = time.monotonic() + TOTAL_DEADLINE
    try:
        for _ in range(MAX_REDIRECTS + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ScanError("The scan took too long and was stopped.")

            resp = session.get(
                url,
                timeout=(min(TIMEOUT[0], remaining), min(TIMEOUT[1], remaining)),
                allow_redirects=False,
                stream=True,  # don't download the body, we only need headers
                headers=HEADERS,
            )
            if resp.is_redirect:
                nxt = urljoin(url, resp.headers["Location"])
                resp.close()
                try:
                    url = validate_target(nxt)
                except TargetError as e:
                    if e.status_code == 403:
                        raise ScanError(
                            "The site redirected to a disallowed address, so the scan was stopped."
                        )
                    # e.message is one of our own fixed sentences, safe to show
                    raise ScanError(f"The site redirected to an address that cannot be scanned ({e.message}).")
                continue
            return session, resp, url
        raise ScanError("Too many redirects.")
    except ScanError:
        session.close()
        raise
    except requests.exceptions.SSLError:
        session.close()
        raise ScanError("SSL/TLS error: the site's certificate is invalid, expired or untrusted.")
    except requests.exceptions.Timeout:
        session.close()
        raise ScanError("The website took too long to respond.")
    except requests.exceptions.RequestException:
        session.close()
        raise ScanError("Could not connect to the website.")


# ---------------------------------------------------------------- analysis
def _cookie_problems(set_cookie_headers, is_https):
    """Returns a list of (cookie_name, [missing_flags])."""
    problems = []
    for raw in set_cookie_headers:
        name = raw.split("=", 1)[0].strip()[:40] or "(unnamed)"
        flags = raw.lower()
        missing = []
        if is_https and not re.search(r";\s*secure(\s*;|\s*$)", flags):
            missing.append("Secure")
        if not re.search(r";\s*httponly(\s*;|\s*$)", flags):
            missing.append("HttpOnly")
        if not re.search(r";\s*samesite\s*=", flags):
            missing.append("SameSite")
        if missing:
            problems.append((name, missing))
    return problems


def _set_cookie_headers(resp):
    """All Set-Cookie header lines (a normal dict would only keep one)."""
    raw_headers = resp.raw.headers
    getter = getattr(raw_headers, "getlist", None) or getattr(raw_headers, "get_all", None)
    return list(getter("Set-Cookie")) if getter else []


def _add_cookie_finding(result, name, missing):
    issue = f"Cookie '{name}' is missing: {', '.join(missing)}."
    advice = (
        "Add the missing flag(s) when the cookie is set. "
        + " ".join(COOKIE_FLAG_ADVICE[m] for m in missing)
        + " If this cookie comes from a third-party service (ads, analytics), you may not be able to change it."
    )
    flags = [("SameSite=Lax" if m == "SameSite" else m) for m in missing]
    example = f"Set-Cookie: {name}=<value>; " + "; ".join(flags)
    _add(result, issue, advice, example)


def _analyze(resp, final_url, result):
    headers = resp.headers
    is_https = urlparse(final_url).scheme == "https"
    passed = 0

    # 1. HTTPS (judged on the FINAL url, after redirects)
    if is_https:
        passed += 1
        result["checks"].append("HTTPS: Passed")
    else:
        _add_key(result, "no_https")

    # 2. Security headers
    csp = headers.get("Content-Security-Policy", "")
    header_keys = []
    if not csp:
        header_keys.append("csp")
    if is_https and "Strict-Transport-Security" not in headers:
        header_keys.append("hsts")  # HSTS only matters over HTTPS
    if "X-Frame-Options" not in headers and "frame-ancestors" not in csp.lower():
        header_keys.append("frame")

    if header_keys:
        for key in header_keys:
            _add_key(result, key)
    else:
        passed += 1
        result["checks"].append("Security Headers: Passed")

    # 3. Cookie flags (no cookies = nothing to get wrong)
    cookies = _set_cookie_headers(resp)
    if not cookies:
        passed += 1
        result["checks"].append("Cookies: None set")
    else:
        problems = _cookie_problems(cookies, is_https)
        if problems:
            for name, missing in problems:
                _add_cookie_finding(result, name, missing)
        else:
            passed += 1
            result["checks"].append("Cookies: Secure flags set")

    # 4. CORS (missing header is the safe default; wildcard is the problem)
    if headers.get("Access-Control-Allow-Origin", "").strip() == "*":
        _add_key(result, "cors")
    else:
        passed += 1
        result["checks"].append("CORS: No wildcard")

    # 5. Information leakage (version numbers / X-Powered-By)
    server = headers.get("Server", "")
    if VERSION_RE.search(server) or "X-Powered-By" in headers:
        _add_key(result, "server")
    else:
        passed += 1
        result["checks"].append("No version leakage")

    return passed


def scan_website(url):
    """`url` must already be validated with netguard.validate_target()."""
    result = {
        "url": url,
        "score": 0,
        "risk_level": "",
        "checks": [],
        "issues": [],
        "findings": [],
    }
    total_checks = 5

    session, resp, final_url = _fetch(url)
    try:
        passed = _analyze(resp, final_url, result)
    finally:
        resp.close()
        session.close()

    result["final_url"] = final_url
    result["status_code"] = resp.status_code
    if resp.status_code >= 400:
        result["warning"] = (
            f"The site answered with HTTP {resp.status_code} (it may be blocking scanners "
            "or showing an error page), so this score may not reflect the real site."
        )
    result["score"] = int((passed / total_checks) * 100)

    if result["score"] >= 80:
        result["risk_level"] = "Low"
    elif result["score"] >= 50:
        result["risk_level"] = "Moderate"
    else:
        result["risk_level"] = "High"

    return result
