import os
import sys
import tempfile
import unittest

# Must be set BEFORE main is imported
_TMP = tempfile.mkdtemp()
os.environ["DATABASE_PATH"] = os.path.join(_TMP, "api_test.db")
os.environ["SECRET_KEY"] = "test-secret-test-secret-test-secret-123"
os.environ["RATE_LIMIT_DISABLED"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi.testclient import TestClient

import main

client = TestClient(main.app)
_counter = [0]


def new_user():
    _counter[0] += 1
    name = f"tester{_counter[0]}"
    r = client.post("/register", json={"username": name, "password": "secret1"})
    assert r.status_code == 201, r.text
    return name


def login(name, password="secret1"):
    return client.post("/login", json={"username": name, "password": password})


def auth(name):
    token = login(name).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


class RegisterTests(unittest.TestCase):
    def test_valid_registration_and_duplicate(self):
        name = new_user()
        r = client.post("/register", json={"username": name.upper(), "password": "secret1"})
        self.assertEqual(r.status_code, 400)  # usernames are case-insensitive

    def test_validation_rules(self):
        bad = [
            {"username": "ab", "password": "secret1"},
            {"username": "ab ", "password": "secret1"},      # spaces must not count towards the length
            {"username": "   ", "password": "secret1"},
            {"username": "a" * 31, "password": "secret1"},
            {"username": "bad name", "password": "secret1"},
            {"username": "<script>", "password": "secret1"},
            {"username": "okname", "password": "12345"},
            {"username": "okname", "password": "x" * 73},
            {"username": "okname", "password": "é" * 40},    # 80 bytes
            {"username": "okname"},
        ]
        for body in bad:
            self.assertEqual(client.post("/register", json=body).status_code, 422, body)

    def test_username_is_trimmed(self):
        r = client.post("/register", json={"username": "  spaced_user  ", "password": "secret1"})
        self.assertEqual(r.status_code, 201)
        self.assertEqual(login("spaced_user").status_code, 200)


class LoginAndTokenTests(unittest.TestCase):
    def test_wrong_password_and_unknown_user_look_the_same(self):
        name = new_user()
        a = login(name, "wrongpass")
        b = login("no_such_user_xyz", "wrongpass")
        short = login(name, "x")  # short password must NOT reveal the password rules
        for r in (a, b, short):
            self.assertEqual(r.status_code, 401)
            self.assertEqual(r.json(), {"detail": "Invalid credentials"})

    def test_me_requires_a_valid_token(self):
        name = new_user()
        self.assertEqual(client.get("/me").status_code, 401)
        self.assertEqual(client.get("/me", headers={"Authorization": "Bearer nonsense"}).status_code, 401)
        r = client.get("/me", headers=auth(name))
        self.assertEqual(r.json(), {"username": name})

    def test_protected_routes_need_a_token(self):
        self.assertEqual(client.get("/history").status_code, 401)
        self.assertEqual(client.get("/scan", params={"url": "example.com"}).status_code, 401)


class ScanTests(unittest.TestCase):
    def setUp(self):
        self._orig = main.scan_website
        main.scan_website = lambda t: {
            "url": t, "score": 80, "risk_level": "Low", "checks": ["HTTPS: Passed"],
            "issues": [], "findings": [], "final_url": t,
        }

    def tearDown(self):
        main.scan_website = self._orig

    def test_ssrf_attempts_are_blocked(self):
        h = auth(new_user())
        for url in ["http://127.0.0.1", "localhost", "http://169.254.169.254", "[::1]",
                    "http://[::ffff:127.0.0.1]", "http://2130706433", "http://0x7f.1"]:
            r = client.get("/scan", params={"url": url}, headers=h)
            self.assertEqual(r.status_code, 403, url)
        for url in ["file:///etc/passwd", "ftp://example.com", "http://example.com:8080",
                    "http://user:pw@example.com", "http://a..b"]:
            r = client.get("/scan", params={"url": url}, headers=h)
            self.assertEqual(r.status_code, 400, url)

    def test_history_is_private_and_newest_first(self):
        a, b = new_user(), new_user()
        ha, hb = auth(a), auth(b)
        self.assertEqual(client.get("/history", headers=ha).json(), [])
        for url in ["http://8.8.8.8", "http://1.1.1.1"]:
            self.assertEqual(client.get("/scan", params={"url": url}, headers=ha).status_code, 200)
        urls = [s["url"] for s in client.get("/history", headers=ha).json()]
        self.assertEqual(urls, ["http://1.1.1.1", "http://8.8.8.8"])
        self.assertEqual(client.get("/history", headers=hb).json(), [])

    def test_scan_errors_are_clean(self):
        def boom(t):
            raise RuntimeError("secret path /etc/x 10.0.0.5")
        main.scan_website = boom
        r = client.get("/scan", params={"url": "http://8.8.8.8"}, headers=auth(new_user()))
        self.assertEqual(r.status_code, 502)
        self.assertNotIn("10.0.0.5", r.text)


class RateLimitTests(unittest.TestCase):
    def test_login_is_rate_limited(self):
        main.RATE_LIMIT_DISABLED = False
        main.LOGIN_LIMIT = main.RateLimiter(max_calls=3, per_seconds=60)
        try:
            codes = [login("nobody", "whatever").status_code for _ in range(5)]
        finally:
            main.RATE_LIMIT_DISABLED = True
        self.assertEqual(codes, [401, 401, 401, 429, 429])


class CorsTests(unittest.TestCase):
    def test_allowed_and_blocked_origins(self):
        ok = client.get("/", headers={"Origin": "http://localhost:5500"})
        self.assertEqual(ok.headers.get("access-control-allow-origin"), "http://localhost:5500")
        evil = client.get("/", headers={"Origin": "http://evil.example"})
        self.assertIsNone(evil.headers.get("access-control-allow-origin"))
        null = client.get("/", headers={"Origin": "null"})
        self.assertIsNone(null.headers.get("access-control-allow-origin"))


if __name__ == "__main__":
    unittest.main()
