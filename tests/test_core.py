import http.server
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests
from requests.structures import CaseInsensitiveDict

import db
import netguard
import scanner
from ratelimit import RateLimiter


# ------------------------------------------------------------------ netguard
class NetguardTests(unittest.TestCase):
    def test_blocked_addresses(self):
        for ip in ["127.0.0.1", "10.1.1.1", "192.168.0.1", "172.16.0.1", "100.64.0.1",
                   "169.254.169.254", "0.0.0.0", "::1", "::ffff:127.0.0.1", "fe80::1%eth0",
                   "fc00::1", "64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe",
                   "::10.0.0.1", "ff02::1"]:
            self.assertFalse(netguard.is_public_ip(ip), ip)

    def test_public_addresses(self):
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700::1111",
                   "64:ff9b::a335:4c56", "64:ff9b::6252:a1b9"]:  # NAT64 wrapping public IPv4 (flipkart, amazon)
            self.assertTrue(netguard.is_public_ip(ip), ip)

    def test_rejected_urls(self):
        cases = {
            "http://127.0.0.1": 403,
            "localhost": 403,
            "[::1]": 403,
            "http://2130706433": 403,       # decimal form of 127.0.0.1
            "http://0x7f.1": 403,
            "http://user:pw@8.8.8.8": 400,
            "ftp://8.8.8.8": 400,
            "file:///etc/passwd": 400,
            "http://8.8.8.8:8080": 400,
            "": 400,
            "http://a..b": 400,             # used to crash with UnicodeError (HTTP 500)
            "http://" + "a" * 70 + ".com": 400,
        }
        for url, status in cases.items():
            with self.assertRaises(netguard.TargetError, msg=url) as ctx:
                netguard.validate_target(url)
            self.assertEqual(ctx.exception.status_code, status, url)

    def test_public_ip_literal_is_accepted(self):
        self.assertEqual(netguard.validate_target("http://8.8.8.8"), "http://8.8.8.8")


# ------------------------------------------------------------------ rate limiter
class RateLimiterTests(unittest.TestCase):
    def test_blocks_after_limit_and_recovers(self):
        rl = RateLimiter(max_calls=3, per_seconds=10)
        for _ in range(3):
            self.assertEqual(rl.hit("a", now=100), 0)
        self.assertGreater(rl.hit("a", now=101), 0)       # 4th call refused
        self.assertEqual(rl.hit("b", now=101), 0)         # other keys unaffected
        self.assertEqual(rl.hit("a", now=111), 0)         # window passed

    def test_wait_time_is_reasonable(self):
        rl = RateLimiter(max_calls=1, per_seconds=60)
        rl.hit("a", now=0)
        wait = rl.hit("a", now=10)
        self.assertTrue(40 <= wait <= 61, wait)


# ------------------------------------------------------------------ database
class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        db.DB_PATH = os.path.join(self.tmp.name, "test.db")
        db.MAX_SCANS_PER_USER = 200
        db.init_db()

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, i, when="2026-01-01T00:00:00+00:00"):
        return {"id": f"id{i}", "url": f"https://x{i}.com", "score": 80,
                "risk_level": "Low", "scanned_at": when}

    def test_duplicate_username_refused(self):
        self.assertTrue(db.create_user("mohi", b"hash"))
        self.assertFalse(db.create_user("mohi", b"hash2"))

    def test_login_lookup_and_username_lookup(self):
        db.create_user("mohi", b"hash")
        uid, pw = db.get_login("mohi")
        self.assertEqual(pw, b"hash")
        self.assertEqual(db.get_username(uid), "mohi")
        self.assertIsNone(db.get_login("nobody"))
        self.assertIsNone(db.get_username(9999))

    def test_sql_injection_strings_are_just_text(self):
        db.create_user("mohi", b"hash")
        self.assertIsNone(db.get_login("' OR '1'='1"))
        self.assertIsNone(db.get_login("'; DROP TABLE users;--"))
        self.assertIsNotNone(db.get_login("mohi"))

    def test_history_is_per_user_and_newest_first(self):
        db.create_user("a", b"h")
        db.create_user("b", b"h")
        ua, _ = db.get_login("a")
        ub, _ = db.get_login("b")
        db.save_scan(ua, self.scan(1, "2026-01-01T00:00:00+00:00"))
        db.save_scan(ua, self.scan(2, "2026-01-03T00:00:00+00:00"))
        db.save_scan(ua, self.scan(3, "2026-01-02T00:00:00+00:00"))
        db.save_scan(ub, self.scan(4))
        self.assertEqual([s["id"] for s in db.get_history(ua)], ["id2", "id3", "id1"])
        self.assertEqual([s["id"] for s in db.get_history(ub)], ["id4"])

    def test_equal_timestamps_keep_insert_order(self):
        db.create_user("a", b"h")
        uid, _ = db.get_login("a")
        for i in range(3):
            db.save_scan(uid, self.scan(i))
        self.assertEqual([s["id"] for s in db.get_history(uid)], ["id2", "id1", "id0"])

    def test_history_limit_trims_oldest(self):
        db.MAX_SCANS_PER_USER = 3
        db.create_user("a", b"h")
        uid, _ = db.get_login("a")
        for i in range(6):
            db.save_scan(uid, self.scan(i))
        self.assertEqual([s["id"] for s in db.get_history(uid, limit=50)], ["id5", "id4", "id3"])

    def test_user_ids_are_never_reused(self):
        db.create_user("a", b"h")
        first, _ = db.get_login("a")
        import sqlite3
        conn = sqlite3.connect(db.DB_PATH)
        conn.execute("DELETE FROM users WHERE username = 'a'")
        conn.commit()
        conn.close()
        db.create_user("a", b"h")
        second, _ = db.get_login("a")
        self.assertNotEqual(first, second)  # an old token (old id) can't match the new account
        self.assertIsNone(db.get_username(first))


# ------------------------------------------------------------------ scanner analysis
class FakeRaw:
    def __init__(self, cookies):
        self._cookies = cookies

    class _H:
        def __init__(self, cookies):
            self.c = cookies

        def getlist(self, name):
            return list(self.c)

    @property
    def headers(self):
        return self._H(self._cookies)


class FakeResp:
    def __init__(self, headers=None, cookies=(), status=200):
        self.headers = CaseInsensitiveDict(headers or {})
        self.raw = FakeRaw(list(cookies))
        self.status_code = status


GOOD = {
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=31536000",
    "X-Frame-Options": "DENY",
    "Server": "cloudflare",
}


def analyze(resp, url="https://example.com"):
    result = {"checks": [], "issues": [], "findings": []}
    passed = scanner._analyze(resp, url, result)
    return passed, result


class AnalyzeTests(unittest.TestCase):
    def test_perfect_site(self):
        passed, r = analyze(FakeResp(GOOD))
        self.assertEqual(passed, 5)
        self.assertEqual(r["issues"], [])

    def test_empty_https_site(self):
        passed, r = analyze(FakeResp({}))
        # HTTPS, cookies (none), CORS and leakage pass; only the security-headers
        # check fails (CSP + HSTS + clickjacking = 3 issues, all inside that one check)
        self.assertEqual(passed, 4)
        self.assertEqual(len(r["issues"]), 3)

    def test_http_site_is_not_asked_for_hsts_or_secure_flag(self):
        passed, r = analyze(
            FakeResp({"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"},
                     cookies=["a=b; HttpOnly; SameSite=Lax"]),
            url="http://example.com",
        )
        text = " ".join(r["issues"])
        self.assertIn("not using HTTPS", text)
        self.assertNotIn("HSTS", text)
        self.assertNotIn("Secure", text.replace("Secure flags", ""))

    def test_csp_frame_ancestors_counts_as_clickjacking_protection(self):
        h = dict(GOOD)
        del h["X-Frame-Options"]
        h["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        passed, _ = analyze(FakeResp(h))
        self.assertEqual(passed, 5)

    def test_server_header_version_detection(self):
        leaks = ["nginx/1.18.0", "Apache/2", "Microsoft-IIS/10.0", "Apache-Coyote/1.1",
                 "gunicorn/20.1.0", "nginx / 1.2"]
        fine = ["cloudflare", "nginx", "AmazonS3", "ECS (nyd/D12F)", "gws", "Apache (Ubuntu)",
                "openresty", "GitHub.com", ""]
        for s in leaks:
            h = dict(GOOD, Server=s)
            _, r = analyze(FakeResp(h))
            self.assertEqual(len(r["issues"]), 1, f"should flag {s!r}")
        for s in fine:
            h = dict(GOOD, Server=s)
            _, r = analyze(FakeResp(h))
            self.assertEqual(r["issues"], [], f"should NOT flag {s!r}")

    def test_x_powered_by_is_flagged(self):
        _, r = analyze(FakeResp(dict(GOOD, **{"X-Powered-By": "Express"})))
        self.assertEqual(len(r["issues"]), 1)

    def test_cors_wildcard_only(self):
        _, bad = analyze(FakeResp(dict(GOOD, **{"Access-Control-Allow-Origin": "*"})))
        _, ok = analyze(FakeResp(dict(GOOD, **{"Access-Control-Allow-Origin": "https://a.com"})))
        self.assertEqual(len(bad["issues"]), 1)
        self.assertEqual(ok["issues"], [])

    def test_cookie_flags(self):
        problems = scanner._cookie_problems(
            ["a=b; Secure; HttpOnly; SameSite=Lax",
             "c=d; HttpOnly; SameSite=None",
             "e=f; Path=/; Secure; SameSite=Strict"], True)
        self.assertEqual(problems, [("c", ["Secure"]), ("e", ["HttpOnly"])])

    def test_cookie_value_containing_flag_words_is_not_trusted(self):
        problems = scanner._cookie_problems(["a=secure; httponly; x=1"], True)
        # "httponly" here is a real attribute, "secure" as the VALUE must not count
        self.assertEqual(problems, [("a", ["Secure", "SameSite"])])

    def test_every_issue_has_advice_and_example(self):
        _, r = analyze(FakeResp({"Server": "nginx/1.0", "Access-Control-Allow-Origin": "*"},
                                cookies=["a=b"]))
        self.assertGreaterEqual(len(r["findings"]), 5)
        for f in r["findings"]:
            self.assertTrue(f["issue"] and f["advice"] and f["example"])


# ------------------------------------------------------------------ scanner with a real local server
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/ok":
            self.send_response(200)
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("Server", "tiny")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
        elif self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "/ok")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/badredir":
            self.send_response(302)
            self.send_header("Location", "http://blocked.example/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/forbidden":
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()


class LocalScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        # The real guard (correctly) refuses 127.0.0.1, so for these loop tests we use a
        # plain session and a validator that only rejects the fake "blocked.example" host.
        self._orig = (scanner.make_safe_session, scanner.validate_target)

        def plain():
            s = requests.Session()
            s.trust_env = False
            return s

        def fake_validate(url):
            if "blocked.example" in url:
                raise netguard.TargetError("Scanning private or internal addresses is not allowed", 403)
            if "unresolvable.example" in url:
                raise netguard.TargetError("Could not resolve host", 400)
            return url

        scanner.make_safe_session = plain
        scanner.validate_target = fake_validate

    def tearDown(self):
        scanner.make_safe_session, scanner.validate_target = self._orig

    def test_basic_scan_and_score(self):
        r = scanner.scan_website(self.base + "/ok")
        self.assertEqual(r["status_code"], 200)
        self.assertNotIn("warning", r)
        self.assertIn(r["score"], (20, 40, 60, 80, 100))
        self.assertEqual(len(r["issues"]), len(r["findings"]))

    def test_redirect_is_followed(self):
        r = scanner.scan_website(self.base + "/redir")
        self.assertEqual(r["final_url"], self.base + "/ok")

    def test_redirect_loop(self):
        with self.assertRaises(scanner.ScanError) as ctx:
            scanner.scan_website(self.base + "/loop")
        self.assertIn("Too many redirects", str(ctx.exception))

    def test_redirect_to_blocked_address(self):
        with self.assertRaises(scanner.ScanError) as ctx:
            scanner.scan_website(self.base + "/badredir")
        self.assertIn("disallowed address", str(ctx.exception))

    def test_redirect_to_unresolvable_host_gives_correct_message(self):
        orig = Handler.do_GET

        def patched(self_):
            if self_.path == "/nxredir":
                self_.send_response(302)
                self_.send_header("Location", "http://unresolvable.example/")
                self_.send_header("Content-Length", "0")
                self_.end_headers()
            else:
                orig(self_)

        Handler.do_GET = patched
        try:
            with self.assertRaises(scanner.ScanError) as ctx:
                scanner.scan_website(self.base + "/nxredir")
        finally:
            Handler.do_GET = orig
        self.assertIn("Could not resolve host", str(ctx.exception))
        self.assertNotIn("disallowed", str(ctx.exception))

    def test_error_status_adds_a_warning(self):
        r = scanner.scan_website(self.base + "/forbidden")
        self.assertEqual(r["status_code"], 403)
        self.assertIn("403", r["warning"])

    def test_connection_refused_is_a_clean_error(self):
        with self.assertRaises(scanner.ScanError) as ctx:
            scanner.scan_website("http://127.0.0.1:1/")
        self.assertEqual(str(ctx.exception), "Could not connect to the website.")


if __name__ == "__main__":
    unittest.main()
