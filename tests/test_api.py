"""API tests: run with  .venv\\Scripts\\python.exe -m unittest discover -s tests -v"""
import contextlib
import json
import logging
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "server"))

import users as U  # noqa: E402
from app import create_app  # noqa: E402
from db import connect  # noqa: E402

logging.getLogger("notes").setLevel(logging.CRITICAL)

CSRF = {"X-Requested-With": "notes-webapp"}
PW = "Temp-pass-123"
NEW_PW = "Brand-new-pass-456"


class Base(unittest.TestCase):
    app_config = {}

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="notes-test-")
        self.public = os.path.join(self.tmp, "public")
        os.makedirs(os.path.join(self.public, "js"))
        with open(os.path.join(self.public, "index.html"), "w", encoding="utf-8") as f:
            f.write("<!doctype html><title>Notes</title>")
        with open(os.path.join(self.public, "styles.css"), "w", encoding="utf-8") as f:
            f.write("body{color:#000}")
        with open(os.path.join(self.public, "js", "app.js"), "w", encoding="utf-8") as f:
            f.write("console.log(1);")
        with open(os.path.join(self.public, ".hidden"), "w", encoding="utf-8") as f:
            f.write("hidden")
        with open(os.path.join(self.tmp, "secret.txt"), "w", encoding="utf-8") as f:
            f.write("TOP-SECRET")
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        with open(os.path.join(outside, "leak.txt"), "w", encoding="utf-8") as f:
            f.write("LEAKED")
        self.junction = False
        link = os.path.join(self.public, "jlink")
        try:
            if os.name == "nt":
                import _winapi
                _winapi.CreateJunction(outside, link)
            else:
                os.symlink(outside, link)
            self.junction = True
        except (OSError, ImportError, AttributeError):
            pass
        self.db_path = os.path.join(self.tmp, "data", "notes.db")
        cfg = {"DB_PATH": self.db_path, "PUBLIC_DIR": self.public,
               "COOKIE_SECURE": False, "TRUST_PROXY": False, "RATE_LIMIT_MAX": 1000}
        cfg.update(self.app_config)
        self.app = create_app(cfg)
        self.app.testing = True

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # helpers -----------------------------------------------------------
    def db(self):
        return contextlib.closing(connect(self.db_path))

    def client(self, **kw):
        return self.app.test_client(**kw)

    def provision(self, username, password=PW):
        with self.db() as db:
            return U.user_json(U.create_user(db, username, password))

    def login(self, c, username, password=PW):
        return c.post("/api/auth/login", json={"username": username, "password": password}, headers=CSRF)

    def active_user(self, username):
        """Provisioned user who already changed the temporary password; returns logged-in client."""
        self.provision(username)
        c = self.client()
        self.assertEqual(self.login(c, username).status_code, 200)
        r = c.post("/api/auth/change-password", json={"currentPassword": PW, "newPassword": NEW_PW}, headers=CSRF)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return c

    def assertErr(self, r, status, code):
        self.assertEqual(r.status_code, status, r.get_data(as_text=True))
        body = r.get_json()
        self.assertEqual(body["code"], code)
        self.assertIsInstance(body["error"], str)


class AuthTests(Base):
    def test_register_disabled_after_csrf(self):
        c = self.client()
        self.assertErr(c.post("/api/auth/register", json={"username": "abc", "password": PW}), 403, "CSRF_ERROR")
        r = c.post("/api/auth/register", json={"username": "abc", "password": PW}, headers=CSRF)
        self.assertErr(r, 403, "REGISTRATION_DISABLED")
        self.assertEqual(r.get_json()["error"], "Создание пользователей доступно только администратору сервера")

    def test_login_me_logout_flow_and_cookie(self):
        u = self.provision("Alice_1")
        self.assertTrue(u["mustChangePassword"])
        c = self.client()
        r = self.login(c, "alice_1")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["user"], u)
        sc = r.headers.get("Set-Cookie")
        self.assertTrue(sc.startswith("notes_sid="), sc)
        for attr in ("HttpOnly", "Path=/", "SameSite=Lax", "Max-Age=2592000"):
            self.assertIn(attr, sc)
        self.assertNotIn("Secure", sc)
        self.assertEqual(c.get("/api/auth/me").get_json()["user"]["username"], "Alice_1")
        # token is stored only as sha256
        tok = c.get_cookie("notes_sid").value
        with self.db() as db:
            hashes = [r["token_hash"] for r in db.execute("SELECT token_hash FROM sessions")]
            pw_hash = db.execute("SELECT password_hash FROM users").fetchone()[0]
        self.assertTrue(all(len(h) == 64 for h in hashes))
        self.assertNotIn(tok, hashes)
        self.assertTrue(pw_hash.startswith("scrypt:"))
        # logout with an empty body works and revokes server-side
        r = c.post("/api/auth/logout", headers=CSRF)
        self.assertEqual(r.get_json(), {"ok": True})
        cookies = r.headers.getlist("Set-Cookie")
        self.assertTrue(any(x.startswith("__Host-notes_sid=;") and "Secure" in x for x in cookies), cookies)
        self.assertTrue(any(x.startswith("notes_sid=;") for x in cookies), cookies)
        c2 = self.client()
        c2.set_cookie("notes_sid", tok)
        self.assertErr(c2.get("/api/auth/me"), 401, "UNAUTHORIZED")

    def test_logout_with_garbage_body_and_without_session(self):
        c = self.client()
        r = c.post("/api/auth/logout", data="not json", headers=CSRF, content_type="text/plain")
        self.assertIn(r.status_code, (200, 400))
        r = c.post("/api/auth/logout", headers=CSRF)
        self.assertEqual(r.status_code, 200)

    def test_login_failures(self):
        self.provision("bob")
        c = self.client()
        self.assertErr(self.login(c, "bob", "wrong-password"), 401, "INVALID_CREDENTIALS")
        self.assertErr(self.login(c, "nobody"), 401, "INVALID_CREDENTIALS")
        self.assertErr(self.login(c, "x' OR 1=1 --"), 401, "INVALID_CREDENTIALS")
        self.assertErr(self.login(c, "bob", "x" * 200), 401, "INVALID_CREDENTIALS")
        self.assertErr(c.post("/api/auth/login", json={"username": "bob"}, headers=CSRF), 400, "VALIDATION_ERROR")
        self.assertErr(c.post("/api/auth/login", json={"username": 1, "password": []}, headers=CSRF), 400, "VALIDATION_ERROR")

    def test_login_logging_is_sanitized(self):
        with self.assertLogs("notes", level="INFO") as cm:
            logging.getLogger("notes").setLevel(logging.INFO)
            try:
                self.login(self.client(), "evil\nWARNING LOGIN_FAIL ip=1.2.3.4", "whatever1")
                # L1: IPv6 %scope_id in REMOTE_ADDR must never inject log lines/tokens
                self.client().post(
                    "/api/auth/login",
                    json={"username": "bob", "password": "wrong-pass"},
                    headers=CSRF,
                    environ_base={"REMOTE_ADDR": "fe80::1%x user=forged"},
                )
            finally:
                logging.getLogger("notes").setLevel(logging.CRITICAL)
        self.assertEqual(len(cm.output), 2)
        for line in cm.output:
            self.assertNotIn("\n", line)
            self.assertNotIn("forged", line)
        self.assertRegex(cm.output[0], r"^WARNING:notes:LOGIN_FAIL ip=127\.0\.0\.1 user=[A-Za-z0-9_.@?-]*$")
        self.assertRegex(cm.output[1], r"^WARNING:notes:LOGIN_FAIL ip=- user=bob$")

    def test_password_change_required_lock_and_change(self):
        self.provision("carol")
        c = self.client()
        self.login(c, "carol")
        for method, path in (("GET", "/api/notes"), ("POST", "/api/notes"), ("GET", "/api/notes/1"),
                             ("GET", "/api/contacts"), ("POST", "/api/contacts"), ("DELETE", "/api/contacts/abc"),
                             ("GET", "/api/groups"), ("POST", "/api/groups"), ("DELETE", "/api/groups/1"),
                             ("GET", "/api/notes/1/shares"), ("POST", "/api/notes/1/items/bulk"),
                             ("POST", "/api/notes/1/items/reorder")):
            r = c.open(path, method=method, json={"type": "text"}, headers=CSRF)
            self.assertErr(r, 403, "PASSWORD_CHANGE_REQUIRED")
        self.assertEqual(c.get("/api/auth/me").status_code, 200)
        old_tok = c.get_cookie("notes_sid").value
        # validation
        bad = [({"currentPassword": "wrong-pass", "newPassword": NEW_PW}, 401, "INVALID_CREDENTIALS"),
               ({"currentPassword": PW, "newPassword": "short"}, 400, "VALIDATION_ERROR"),
               ({"currentPassword": PW, "newPassword": PW}, 400, "VALIDATION_ERROR"),
               ({"currentPassword": PW, "newPassword": "CAROL"}, 400, "VALIDATION_ERROR"),
               ({"currentPassword": PW, "newPassword": "x" * 129}, 400, "VALIDATION_ERROR"),
               ({"currentPassword": PW}, 400, "VALIDATION_ERROR")]
        for body, status, code in bad:
            self.assertErr(c.post("/api/auth/change-password", json=body, headers=CSRF), status, code)
        # username-as-password check is case-insensitive and needs >= 8 chars to reach it
        self.provision("longusername")
        c3 = self.client()
        self.login(c3, "longusername")
        self.assertErr(c3.post("/api/auth/change-password", json={"currentPassword": PW, "newPassword": "LongUserName"},
                               headers=CSRF), 400, "VALIDATION_ERROR")
        # second session of the same user gets revoked by the change
        other = self.client()
        self.login(other, "carol")
        r = c.post("/api/auth/change-password", json={"currentPassword": PW, "newPassword": NEW_PW}, headers=CSRF)
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.get_json()["user"]["mustChangePassword"])
        self.assertNotEqual(c.get_cookie("notes_sid").value, old_tok)
        self.assertEqual(c.get("/api/notes").status_code, 200)
        self.assertErr(other.get("/api/auth/me"), 401, "UNAUTHORIZED")
        stale = self.client()
        stale.set_cookie("notes_sid", old_tok)
        self.assertErr(stale.get("/api/auth/me"), 401, "UNAUTHORIZED")
        self.assertEqual(self.login(self.client(), "carol", NEW_PW).status_code, 200)
        self.assertErr(self.login(self.client(), "carol", PW), 401, "INVALID_CREDENTIALS")

    def test_expired_and_malformed_sessions(self):
        c = self.active_user("dave")
        with self.db() as db:
            db.execute("UPDATE sessions SET expires_at = '2000-01-01T00:00:00.000Z'")
        self.assertErr(c.get("/api/auth/me"), 401, "UNAUTHORIZED")
        for val in ("abc", "A" * 43, "", "../../etc"):
            c2 = self.client()
            c2.set_cookie("notes_sid", val)
            self.assertErr(c2.get("/api/auth/me"), 401, "UNAUTHORIZED")

    def test_session_gen_mismatch_invalidates(self):
        c = self.active_user("erin")
        with self.db() as db:
            db.execute("UPDATE users SET session_gen = session_gen + 1")
        self.assertErr(c.get("/api/auth/me"), 401, "UNAUTHORIZED")


class SecureCookieTests(Base):
    app_config = {"TRUST_PROXY": True}

    def test_forwarded_https_gets_host_prefixed_secure_cookie(self):
        self.provision("frank")
        c = self.client()
        r = c.post("/api/auth/login", json={"username": "frank", "password": PW},
                   headers={**CSRF, "X-Forwarded-Proto": "https", "X-Forwarded-For": "203.0.113.9"})
        sc = r.headers.get("Set-Cookie")
        self.assertTrue(sc.startswith("__Host-notes_sid="), sc)
        for attr in ("Secure", "HttpOnly", "Path=/", "SameSite=Lax"):
            self.assertIn(attr, sc)
        self.assertNotIn("Domain", sc)
        r = self.client().post("/api/auth/login", json={"username": "frank", "password": PW}, headers=CSRF)
        self.assertTrue(r.headers.get("Set-Cookie").startswith("notes_sid="))


class CookieSecureFlagTests(Base):
    app_config = {"COOKIE_SECURE": True}

    def test_cookie_secure_forces_host_cookie(self):
        self.provision("gina")
        c = self.client()
        r = c.post("/api/auth/login", json={"username": "gina", "password": PW}, headers=CSRF)
        self.assertTrue(r.headers.get("Set-Cookie").startswith("__Host-notes_sid="))
        self.assertIn("Secure", r.headers.get("Set-Cookie"))
        # Strict HTTPS mode: plain notes_sid cookie MUST be rejected; __Host-notes_sid accepted
        tok = c.get_cookie("__Host-notes_sid").value
        c_plain = self.client()
        c_plain.set_cookie("notes_sid", tok)
        self.assertErr(c_plain.get("/api/auth/me"), 401, "UNAUTHORIZED")
        c_host = self.client()
        c_host.set_cookie("__Host-notes_sid", tok)
        self.assertEqual(c_host.get("/api/auth/me").status_code, 200)

class RateLimitTests(Base):
    app_config = {"RATE_LIMIT_MAX": 3, "RATE_LIMIT_WINDOW": 60}

    def test_failed_logins_limited_success_not_counted(self):
        self.provision("henry")
        c = self.client()
        for _ in range(4):
            self.assertEqual(self.login(c, "henry").status_code, 200)
        for _ in range(3):
            self.assertErr(self.login(c, "henry", "wrong-pass"), 401, "INVALID_CREDENTIALS")
        r = self.login(c, "henry")
        self.assertErr(r, 429, "RATE_LIMITED")
        self.assertEqual(r.get_json()["error"], "Слишком много попыток, попробуйте позже")
        self.assertGreaterEqual(int(r.headers.get("Retry-After", "0")), 1)
        # other IP unaffected
        r = self.client().post("/api/auth/login", json={"username": "henry", "password": PW}, headers=CSRF,
                               environ_base={"REMOTE_ADDR": "10.9.9.9"})
        self.assertEqual(r.status_code, 200)

    def test_ipv6_slash64_per_user_cap_and_search_rate_limit(self):
        import app as app_mod

        # 1) IPv6 addresses in the same /64 share one login rate-limit bucket (L3)
        self.provision("ipv6_user")
        for host in ("2001:db8:abcd:1::1", "2001:db8:abcd:1::2", "2001:db8:abcd:1::3"):
            r = self.client().post("/api/auth/login", json={"username": "ipv6_user", "password": "wrong-pass"},
                                   headers=CSRF, environ_base={"REMOTE_ADDR": host})
            self.assertErr(r, 401, "INVALID_CREDENTIALS")
        r4 = self.client().post("/api/auth/login", json={"username": "ipv6_user", "password": PW},
                                headers=CSRF, environ_base={"REMOTE_ADDR": "2001:db8:abcd:1::ffff"})
        self.assertErr(r4, 429, "RATE_LIMITED")
        # Different /64 is unaffected
        r_other = self.client().post("/api/auth/login", json={"username": "ipv6_user", "password": PW},
                                     headers=CSRF, environ_base={"REMOTE_ADDR": "2001:db8:abcd:2::1"})
        self.assertEqual(r_other.status_code, 200)

        # 2) Per-username failure bucket blocks rotating IPv4 addresses (L3)
        uapp = create_app({"DB_PATH": self.db_path, "PUBLIC_DIR": self.public,
                           "RATE_LIMIT_MAX": 100, "RATE_LIMIT_USER_MAX": 3, "RATE_LIMIT_WINDOW": 60,
                           "SEARCH_RATE_MAX": 4, "SEARCH_RATE_WINDOW": 60})
        uapp.testing = True
        for k in range(3):
            r = uapp.test_client().post("/api/auth/login", json={"username": "IPV6_USER", "password": "wrong-pass"},
                                        headers=CSRF, environ_base={"REMOTE_ADDR": f"10.1.0.{k + 1}"})
            self.assertErr(r, 401, "INVALID_CREDENTIALS")
        r_blk = uapp.test_client().post("/api/auth/login", json={"username": "ipv6_user", "password": PW},
                                        headers=CSRF, environ_base={"REMOTE_ADDR": "10.1.0.99"})
        self.assertErr(r_blk, 429, "RATE_LIMITED")

        # 3) SlidingWindowLimiter bounds dict memory under MAX_KEYS (L3)
        lim = app_mod.SlidingWindowLimiter(5, 60)
        lim.MAX_KEYS = 20
        for k in range(35):
            lim.record(f"k:{k}")
        self.assertLessEqual(len(lim.hits), 20)

        # 4) Non-empty search query is rate-limited (M2), while listing without q is not
        self.provision("srch_user")
        sc = uapp.test_client()
        self.assertEqual(sc.post("/api/auth/login", json={"username": "srch_user", "password": PW},
                                 headers=CSRF).status_code, 200)
        self.assertEqual(sc.post("/api/auth/change-password", json={"currentPassword": PW, "newPassword": NEW_PW},
                                 headers=CSRF).status_code, 200)
        for _ in range(4):
            self.assertEqual(sc.get("/api/notes?q=test").status_code, 200)
        self.assertErr(sc.get("/api/notes?q=test"), 429, "RATE_LIMITED")
        self.assertEqual(sc.get("/api/notes").status_code, 200)

        # 5) EXPLAIN QUERY PLAN on actual list_notes CTE SQL confirms indexed auth resolution + PK group lookup (H1 + M2)
        with self.db() as db:
            for scope in ("all", "mine", "shared"):
                for with_q in (False, True):
                    sql = app_mod.build_list_notes_sql(scope, with_q=with_q)
                    plan = [r["detail"] for r in db.execute(
                        "EXPLAIN QUERY PLAN " + sql,
                        {"uid": 1, "limit_plus": 101, "offset": 0, "q": "test"}).fetchall()]
                    joined = " | ".join(plan)
                    self.assertIn("MATERIALIZE auth", joined, (scope, with_q, joined))
                    self.assertNotIn("SCAN notes", joined, (scope, with_q, joined))
                    self.assertNotIn("SCAN n ", joined, (scope, with_q, joined))
                    self.assertNotIn("SCAN cg", joined, (scope, with_q, joined))
                    if with_q:
                        self.assertIn("SEARCH cg USING INTEGER PRIMARY KEY", joined, (scope, joined))

    def test_v20_auth_hardening_scrypt_cap_change_pw_user_limit_and_sessions(self):
        from unittest import mock

        # H2 (#147): SCRYPT_SEM capped at 2 concurrent derivations
        self.assertEqual(U.SCRYPT_SEM._value, 2)

        # M1 + M2 (#146): change-password validates newPassword BEFORE verify_password, enforces user_limiter across IPs
        uapp = create_app({"DB_PATH": self.db_path, "PUBLIC_DIR": self.public,
                           "RATE_LIMIT_MAX": 100, "RATE_LIMIT_USER_MAX": 3, "AUTH_RATE_MAX": 10,
                           "MAX_SESSIONS_PER_USER": 3, "RATE_LIMIT_WINDOW": 60})
        uapp.testing = True
        self.provision("cp_user")
        c = uapp.test_client()
        self.assertEqual(c.post("/api/auth/login", json={"username": "cp_user", "password": PW},
                                headers=CSRF).status_code, 200)
        # Invalid newPassword rejects with 400 and 0 verify_password calls
        with mock.patch.object(U, "verify_password", wraps=U.verify_password) as spy_ver:
            for bad_new in ("short", PW, "CP_USER", "x" * 129):
                r = c.post("/api/auth/change-password", json={"currentPassword": PW, "newPassword": bad_new}, headers=CSRF)
                self.assertErr(r, 400, "VALIDATION_ERROR")
            self.assertEqual(spy_ver.call_count, 0)
        # Wrong currentPassword across rotating IPs triggers user_limiter (429 RATE_LIMITED)
        for k in range(3):
            r = c.post("/api/auth/change-password",
                       json={"currentPassword": "wrong-pass", "newPassword": NEW_PW},
                       headers=CSRF, environ_base={"REMOTE_ADDR": f"10.2.0.{k + 1}"})
            self.assertErr(r, 401, "INVALID_CREDENTIALS")
        r_blk = c.post("/api/auth/change-password",
                       json={"currentPassword": PW, "newPassword": NEW_PW},
                       headers=CSRF, environ_base={"REMOTE_ADDR": "10.2.0.99"})
        self.assertErr(r_blk, 429, "RATE_LIMITED")

        # M2: SCRYPT_SEM timeout returns 503 AUTH_BUSY with Retry-After instead of blocking forever
        self.provision("busy_user")
        orig_timeout = U.SCRYPT_TIMEOUT
        U.SCRYPT_TIMEOUT = 0.05
        self.assertTrue(U.SCRYPT_SEM.acquire(blocking=False))
        self.assertTrue(U.SCRYPT_SEM.acquire(blocking=False))
        try:
            rb = uapp.test_client().post("/api/auth/login", json={"username": "busy_user", "password": PW}, headers=CSRF)
            self.assertErr(rb, 503, "AUTH_BUSY")
            self.assertGreaterEqual(int(rb.headers.get("Retry-After", "0")), 1)
        finally:
            U.SCRYPT_SEM.release()
            U.SCRYPT_SEM.release()
            U.SCRYPT_TIMEOUT = orig_timeout

        # M2: MAX_SESSIONS_PER_USER caps active sessions (evicts oldest) + AUTH_RATE_MAX throttles repeated valid logins
        self.provision("sess_user")
        clients = []
        for idx in range(5):
            sc = uapp.test_client()
            r = sc.post("/api/auth/login", json={"username": "sess_user", "password": PW},
                        headers=CSRF, environ_base={"REMOTE_ADDR": f"10.3.0.{idx + 1}"})
            self.assertEqual(r.status_code, 200)
            clients.append(sc)
        with self.db() as db:
            uid = db.execute("SELECT id FROM users WHERE username = 'sess_user'").fetchone()[0]
            cnt = db.execute("SELECT COUNT(*) FROM sessions WHERE user_id = ?", (uid,)).fetchone()[0]
        self.assertEqual(cnt, 3)
        self.assertErr(clients[0].get("/api/auth/me"), 401, "UNAUTHORIZED")
        self.assertErr(clients[1].get("/api/auth/me"), 401, "UNAUTHORIZED")
        for sc in clients[2:]:
            self.assertEqual(sc.get("/api/auth/me").status_code, 200)

        # Total auth budget throttles valid logins past AUTH_RATE_MAX (10)
        for idx in range(5, 10):
            r = uapp.test_client().post("/api/auth/login", json={"username": "sess_user", "password": PW},
                                        headers=CSRF, environ_base={"REMOTE_ADDR": f"10.3.0.{idx + 1}"})
            self.assertEqual(r.status_code, 200)
        r_cap = uapp.test_client().post("/api/auth/login", json={"username": "sess_user", "password": PW},
                                        headers=CSRF, environ_base={"REMOTE_ADDR": "10.3.0.99"})
        self.assertErr(r_cap, 429, "RATE_LIMITED")


class RequestHygieneTests(Base):
    def test_csrf_required_on_all_mutating_api_routes(self):
        c = self.active_user("ivan")
        nid = c.post("/api/notes", json={"type": "shopping"}, headers=CSRF).get_json()["note"]["id"]
        routes = [("POST", "/api/auth/login"), ("POST", "/api/auth/logout"), ("POST", "/api/auth/change-password"),
                  ("POST", "/api/notes"), ("PATCH", f"/api/notes/{nid}"), ("DELETE", f"/api/notes/{nid}"),
                  ("PUT", f"/api/notes/{nid}"), ("POST", f"/api/notes/{nid}/items"),
                  ("PATCH", f"/api/notes/{nid}/items/1"), ("DELETE", f"/api/notes/{nid}/items/1"),
                  ("POST", f"/api/notes/{nid}/items/bulk"), ("POST", f"/api/notes/{nid}/items/reorder"),
                  ("POST", f"/api/notes/{nid}/shares"),
                  ("DELETE", f"/api/notes/{nid}/shares/bob"), ("POST", "/api/contacts"),
                  ("DELETE", "/api/contacts/bob"), ("POST", "/api/groups"), ("DELETE", "/api/groups/1"),
                  ("POST", "/api/nonexistent")]
        for method, path in routes:
            for hdr in ({}, {"X-Requested-With": "XMLHttpRequest"}, {"X-Requested-With": "Notes-Webapp"}):
                r = c.open(path, method=method, json={}, headers=hdr)
                self.assertEqual(r.status_code, 403, f"{method} {path} {hdr}")
                self.assertEqual(r.get_json(), {"error": "CSRF check failed", "code": "CSRF_ERROR"})
        self.assertEqual(c.get(f"/api/notes/{nid}").status_code, 200)
        self.assertEqual(c.get("/api/auth/me").status_code, 200)
        r = c.post("/api/notes", json={"type": "text"}, headers={"x-requested-with": "notes-webapp"})
        self.assertEqual(r.status_code, 201)

    def test_json_body_errors_and_payload_limit(self):
        c = self.active_user("judy")
        for raw in ("{bad", "[1,2]", "null", "42", '"s"', '{"type": NaN}', '{"a": Infinity}', "\xff"):
            r = c.post("/api/notes", data=raw.encode("latin-1"), headers=CSRF, content_type="application/json")
            self.assertErr(r, 400, "INVALID_JSON")
        # Unpaired UTF-16 surrogates rejected with 400 VALIDATION_ERROR (never 500)
        for raw in ('{"type": "text", "title": "\\ud800"}', '{"type": "text", "content": "ok\\udc00"}'):
            r = c.post("/api/notes", data=raw.encode("utf-8"), headers=CSRF, content_type="application/json")
            self.assertErr(r, 400, "VALIDATION_ERROR")
        self.assertFalse(U.valid_password("ValidPass\ud800"))
        # 100,000-char Cyrillic note (~200 KB UTF-8 JSON) fits within 512 KB MAX_BODY_BYTES
        big_ok = c.post("/api/notes", json={"type": "text", "title": "Большая", "content": "я" * 100000}, headers=CSRF)
        self.assertEqual(big_ok.status_code, 201)
        # > 512 KB payload returns 413
        r = c.post("/api/notes", data=json.dumps({"type": "text", "content": "x" * (560 * 1024)}),
                   headers=CSRF, content_type="application/json")
        self.assertErr(r, 413, "PAYLOAD_TOO_LARGE")
        self.assertEqual(r.get_json()["error"], "Слишком большой запрос")
        # prototype-pollution style keys are just ignored
        r = c.post("/api/notes", json={"type": "text", "__proto__": {"x": 1}, "constructor": 1}, headers=CSRF)
        self.assertEqual(r.status_code, 201)
        # L2: Deeply nested JSON (depth 990 and extreme nesting) + RecursionError must return 400 (never 500)
        from unittest import mock

        for depth in (990, 20000):
            deep_raw = ('{"a":' + "[" * depth + "1" + "]" * depth + "}").encode("utf-8")
            rd = c.post("/api/notes", data=deep_raw, headers=CSRF, content_type="application/json")
            self.assertEqual(rd.status_code, 400, depth)
            self.assertIn(rd.get_json()["code"], ("VALIDATION_ERROR", "INVALID_JSON"))
        with mock.patch("app.json.loads", side_effect=RecursionError("maximum recursion depth exceeded")):
            r_rec = c.post("/api/notes", data=b'{"type":"text"}', headers=CSRF, content_type="application/json")
        self.assertErr(r_rec, 400, "INVALID_JSON")

    def test_db_busy_returns_503_and_session_gen_conflict_returns_409(self):
        import sqlite3
        from unittest import mock

        c = self.active_user("race_user")
        # DB_BUSY 503 when SQLite raises OperationalError("database is locked")
        with mock.patch("app.connect", side_effect=sqlite3.OperationalError("database is locked")):
            r = c.get("/api/notes")
            self.assertErr(r, 503, "DB_BUSY")

        # Concurrent session_gen bump between verify_password and transaction -> 409 SESSION_CONFLICT
        orig_hash = U.hash_password

        def bump_then_hash(pw):
            with self.db() as db:
                db.execute("UPDATE users SET session_gen = session_gen + 1 WHERE username = 'race_user'")
            return orig_hash(pw)

        with mock.patch.object(U, "hash_password", side_effect=bump_then_hash):
            r = c.post("/api/auth/change-password", json={"currentPassword": NEW_PW, "newPassword": "Another-Pass-999"},
                       headers=CSRF)
            self.assertErr(r, 409, "SESSION_CONFLICT")
        # Password was NOT overwritten
        self.assertEqual(self.login(self.client(), "race_user", NEW_PW).status_code, 200)

    def test_ids_routes_methods_and_headers(self):
        c = self.active_user("kate")
        for bad in ("abc", "0", "-1", "1.5", "01", "1e3", "99999999999999999999", "%20"):
            self.assertErr(c.get(f"/api/notes/{bad}"), 400, "VALIDATION_ERROR")
        self.assertErr(c.get("/api/notes/999999"), 404, "NOT_FOUND")
        self.assertErr(c.get("/api/nope"), 404, "NOT_FOUND")
        self.assertErr(c.get("/api"), 404, "NOT_FOUND")
        r = c.put("/api/notes", json={}, headers=CSRF)
        self.assertErr(r, 405, "METHOD_NOT_ALLOWED")
        self.assertIn("POST", r.headers.get("Allow", ""))
        r = c.get("/api/auth/me", headers={"Origin": "https://evil.example"})
        self.assertIsNone(r.headers.get("Access-Control-Allow-Origin"))
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        self.assertEqual(r.headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"])
        self.assertErr(self.client().get("/api/notes"), 401, "UNAUTHORIZED")


class NotesTests(Base):
    def test_crud_text_note(self):
        c = self.active_user("leo")
        r = c.post("/api/notes", json={"type": "text", "title": "  Привет  ", "content": "Тело\n", "color": "sky",
                                       "pinned": True}, headers=CSRF)
        self.assertEqual(r.status_code, 201)
        n = r.get_json()["note"]
        self.assertEqual(sorted(n), sorted(["id", "type", "title", "content", "pinned", "color", "version",
                                            "ownerUsername", "isOwner", "permission", "shareCount", "stats",
                                            "createdAt", "updatedAt", "items", "groups", "recentGroupKeys", "shares"]))
        self.assertEqual(n["version"], 1)
        self.assertEqual((n["title"], n["content"], n["color"], n["pinned"]), ("Привет", "Тело\n", "sky", True))
        self.assertEqual((n["ownerUsername"], n["isOwner"], n["permission"], n["shareCount"]), ("leo", True, "owner", 0))
        self.assertEqual((n["items"], n["groups"], n["recentGroupKeys"], n["shares"], n["stats"]),
                         ([], [], [], [], {"toBuyCount": 0, "boughtCount": 0}))
        self.assertEqual(c.get(f"/api/notes/{n['id']}").get_json()["note"], n)
        p = c.patch(f"/api/notes/{n['id']}", json={"title": "Новый", "pinned": False, "color": "rose"}, headers=CSRF)
        pn = p.get_json()["note"]
        self.assertEqual((pn["title"], pn["pinned"], pn["color"], pn["content"]), ("Новый", False, "rose", "Тело\n"))
        self.assertGreaterEqual(pn["updatedAt"], n["updatedAt"])
        self.assertEqual(c.delete(f"/api/notes/{n['id']}", headers=CSRF).get_json(), {"ok": True})
        self.assertErr(c.get(f"/api/notes/{n['id']}"), 404, "NOT_FOUND")
        self.assertErr(c.delete(f"/api/notes/{n['id']}", headers=CSRF), 404, "NOT_FOUND")

    def test_note_validation(self):
        c = self.active_user("mia")
        for b in ({}, {"type": "bogus"}, {"type": "text", "title": "x" * 201}, {"type": "text", "content": 5},
                  {"type": "text", "pinned": "yes"}, {"type": "text", "pinned": 1}, {"type": "text", "color": "red"},
                  {"type": "text", "title": None}, {"type": "text", "content": "x" * 100001}):
            self.assertErr(c.post("/api/notes", json=b, headers=CSRF), 400, "VALIDATION_ERROR")
        # Both canonical "todo" and legacy alias "shopping" create canonical "todo"
        n = c.post("/api/notes", json={"type": "todo"}, headers=CSRF).get_json()["note"]
        self.assertEqual((n["type"], n["title"], n["color"], n["pinned"]), ("todo", "", "default", False))
        legacy = c.post("/api/notes", json={"type": "shopping"}, headers=CSRF).get_json()["note"]
        self.assertEqual(legacy["type"], "todo")
        self.assertErr(c.patch(f"/api/notes/{n['id']}", json={"color": "black"}, headers=CSRF), 400, "VALIDATION_ERROR")
        self.assertEqual(c.patch(f"/api/notes/{n['id']}", json={"type": "text"}, headers=CSRF)
                         .get_json()["note"]["type"], "todo")

    def test_list_order_filters_and_cyrillic_search(self):
        c = self.active_user("nina")
        post = lambda b: c.post("/api/notes", json=b, headers=CSRF).get_json()["note"]  # noqa: E731
        a = post({"type": "text", "title": "Рецепт БОРЩА", "content": "свёкла"})
        b = post({"type": "todo", "title": "Магазин"})
        c.post(f"/api/notes/{b['id']}/items", json={"text": "Молоко Простоквашино", "quantity": "2 л"}, headers=CSRF)
        d = post({"type": "text", "title": "Work", "content": "Meeting at NOON"})
        e = post({"type": "text", "title": "pinned", "pinned": True})
        ids = lambda qs="": [n["id"] for n in c.get("/api/notes" + qs).get_json()["notes"]]  # noqa: E731
        self.assertEqual(ids(), [e["id"], d["id"], b["id"], a["id"]])
        summary = c.get("/api/notes").get_json()["notes"][2]
        self.assertEqual(summary["type"], "todo")
        self.assertEqual(summary["stats"], {"toBuyCount": 1, "boughtCount": 0})
        self.assertNotIn("items", summary)
        self.assertEqual(ids("?type=todo"), [b["id"]])
        self.assertEqual(ids("?type=shopping"), [b["id"]])  # legacy filter alias
        self.assertEqual(ids("?type=text&scope=mine"), [e["id"], d["id"], a["id"]])
        self.assertEqual(ids("?scope=shared"), [])
        self.assertErr(c.get("/api/notes?type=bogus"), 400, "VALIDATION_ERROR")
        self.assertErr(c.get("/api/notes?scope=bogus"), 400, "VALIDATION_ERROR")
        self.assertErr(c.get("/api/notes?q=" + "x" * 201), 400, "VALIDATION_ERROR")
        q = lambda s, extra="": ids(f"?q={s}{extra}")  # noqa: E731
        self.assertEqual(q("борщ"), [a["id"]])
        self.assertEqual(q("СВЁКЛА"), [a["id"]])
        self.assertEqual(q("молоко"), [b["id"]])
        self.assertEqual(q("ПРОСТОКВАШ"), [b["id"]])
        self.assertEqual(q("noon"), [d["id"]])
        self.assertEqual(q("молоко", "&type=text"), [])
        self.assertEqual(q("%25_"), [])
        self.assertEqual(q("%20%20"), [e["id"], d["id"], b["id"], a["id"]])

    def test_owner_pin_does_not_bump_updated_at_but_edit_does(self):
        c = self.active_user("oleg")
        a = c.post("/api/notes", json={"type": "text", "title": "a"}, headers=CSRF).get_json()["note"]
        b = c.post("/api/notes", json={"type": "text", "title": "b"}, headers=CSRF).get_json()["note"]
        with self.db() as db:
            db.execute("UPDATE notes SET updated_at = '2020-01-01T00:00:00.000Z' WHERE id = ?", (a["id"],))
        ids = lambda: [n["id"] for n in c.get("/api/notes").get_json()["notes"]]  # noqa: E731
        self.assertEqual(ids(), [b["id"], a["id"]])
        r = c.patch(f"/api/notes/{a['id']}", json={"pinned": True}, headers=CSRF).get_json()["note"]
        self.assertEqual(r["updatedAt"], "2020-01-01T00:00:00.000Z")
        self.assertEqual(ids(), [a["id"], b["id"]])
        c.patch(f"/api/notes/{a['id']}", json={"pinned": False}, headers=CSRF)
        c.patch(f"/api/notes/{a['id']}", json={"content": "x"}, headers=CSRF)
        self.assertEqual(ids(), [a["id"], b["id"]])

    def test_notes_pagination_preview_and_version_conflict(self):
        c = self.active_user("page_user")
        long_body = ("А" * 300) + "СЕКРЕТНОЕ_СЛОВО"
        n1 = c.post("/api/notes", json={"type": "text", "title": "Первая", "content": long_body},
                    headers=CSRF).get_json()["note"]
        n2 = c.post("/api/notes", json={"type": "text", "title": "Вторая", "content": "два"},
                    headers=CSRF).get_json()["note"]
        n3 = c.post("/api/notes", json={"type": "text", "title": "Третья", "content": "три"},
                    headers=CSRF).get_json()["note"]
        # Summary truncates content to 240 chars, while GET /api/notes/:id returns full content
        p1 = c.get("/api/notes?limit=2&offset=0").get_json()
        self.assertEqual((len(p1["notes"]), p1["hasMore"], p1["total"]), (2, True, 3))
        p2 = c.get("/api/notes?limit=2&offset=2").get_json()
        self.assertEqual((len(p2["notes"]), p2["hasMore"], p2["total"]), (1, False, 3))
        self.assertEqual(len(p2["notes"][0]["content"]), 240)
        self.assertEqual(c.get(f"/api/notes/{n1['id']}").get_json()["note"]["content"], long_body)
        # SQLite cf_contains finds Cyrillic match BEYOND the 240-char preview cutoff
        hit = c.get("/api/notes?q=секретное_слово").get_json()
        self.assertEqual(([x["id"] for x in hit["notes"]], hit["total"], hit["hasMore"]), ([n1["id"]], 1, False))
        # Invalid pagination parameters -> 400
        for bad_qs in ("?limit=0", "?limit=201", "?limit=abc", "?offset=-1", "?offset=abc"):
            self.assertErr(c.get("/api/notes" + bad_qs), 400, "VALIDATION_ERROR")

        # Optimistic version locking on PATCH /api/notes/:id
        self.assertEqual(n2["version"], 1)
        self.assertErr(c.patch(f"/api/notes/{n2['id']}", json={"title": "x", "expectedVersion": 0}, headers=CSRF),
                       400, "VALIDATION_ERROR")
        self.assertErr(c.patch(f"/api/notes/{n2['id']}", json={"title": "x", "expectedVersion": True}, headers=CSRF),
                       400, "VALIDATION_ERROR")
        ok = c.patch(f"/api/notes/{n2['id']}", json={"title": "Вторая v2", "expectedVersion": 1}, headers=CSRF)
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.get_json()["note"]["version"], 2)
        # Stale expectedVersion=1 -> 409 VERSION_CONFLICT
        self.assertErr(c.patch(f"/api/notes/{n2['id']}", json={"title": "Stale", "expectedVersion": 1}, headers=CSRF),
                       409, "VERSION_CONFLICT")
        # Pin-only PATCH does not bump version and does not fail on version
        pin = c.patch(f"/api/notes/{n2['id']}", json={"pinned": True, "expectedVersion": 1}, headers=CSRF)
        self.assertEqual((pin.status_code, pin.get_json()["note"]["version"]), (200, 2))
        self.assertEqual(n3["version"], 1)


class ItemsTests(Base):
    def test_items_positions_and_transitions(self):
        c = self.active_user("pavel")
        note = c.post("/api/notes", json={"type": "shopping"}, headers=CSRF).get_json()["note"]
        base = f"/api/notes/{note['id']}/items"
        i1 = c.post(base, json={"text": "  Хлеб ", "quantity": " 1 шт "}, headers=CSRF).get_json()["item"]
        self.assertEqual(sorted(i1), sorted(["id", "noteId", "text", "quantity", "status", "position",
                                             "groupKey", "version", "createdAt", "updatedAt"]))
        self.assertEqual((i1["version"], i1["groupKey"]), (1, "other"))
        self.assertEqual((i1["text"], i1["quantity"], i1["status"], i1["position"], i1["noteId"]),
                         ("Хлеб", "1 шт", "to_buy", 1000, note["id"]))
        i2 = c.post(base, json={"text": "Масло"}, headers=CSRF).get_json()["item"]
        self.assertEqual((i2["position"], i2["quantity"]), (2000, ""))
        i3 = c.post(base, json={"text": "Сыр", "status": "bought"}, headers=CSRF).get_json()["item"]
        self.assertEqual((i3["status"], i3["position"]), ("bought", 1000))
        m = c.patch(f"{base}/{i1['id']}", json={"status": "bought"}, headers=CSRF).get_json()["item"]
        self.assertEqual((m["status"], m["position"]), ("bought", 2000))
        m = c.patch(f"{base}/{i1['id']}", json={"status": "to_buy"}, headers=CSRF).get_json()["item"]
        self.assertEqual((m["status"], m["position"]), ("to_buy", 3000))
        m = c.patch(f"{base}/{i1['id']}", json={"position": 1500.5, "text": "Хлеб ржаной"}, headers=CSRF).get_json()["item"]
        self.assertEqual((m["position"], m["text"], m["status"]), (1500.5, "Хлеб ржаной", "to_buy"))
        m = c.patch(f"{base}/{i2['id']}", json={"status": "bought", "position": 10}, headers=CSRF).get_json()["item"]
        self.assertEqual(m["position"], 10)
        detail = c.get(f"/api/notes/{note['id']}").get_json()["note"]
        self.assertEqual([i["id"] for i in detail["items"]], [i2["id"], i3["id"], i1["id"]])
        self.assertEqual(detail["stats"], {"toBuyCount": 1, "boughtCount": 2})
        self.assertEqual(c.delete(f"{base}/{i3['id']}", headers=CSRF).get_json(), {"ok": True})
        self.assertErr(c.delete(f"{base}/{i3['id']}", headers=CSRF), 404, "NOT_FOUND")
        self.assertErr(c.patch(f"{base}/{i3['id']}", json={"text": "x"}, headers=CSRF), 404, "NOT_FOUND")

    def test_item_validation(self):
        c = self.active_user("rita")
        note = c.post("/api/notes", json={"type": "todo"}, headers=CSRF).get_json()["note"]
        base = f"/api/notes/{note['id']}/items"
        r_missing = c.post(base, json={}, headers=CSRF)
        self.assertErr(r_missing, 400, "VALIDATION_ERROR")
        self.assertIn("Пункт", r_missing.get_json()["error"])
        for b in ({"text": "   "}, {"text": "x" * 301}, {"text": "ok", "quantity": "q" * 65},
                  {"text": "ok", "status": "bogus"}, {"text": 5}):
            self.assertErr(c.post(base, json=b, headers=CSRF), 400, "VALIDATION_ERROR")
        # Status input aliases "todo" -> "to_buy" and "done" -> "bought"
        it = c.post(base, json={"text": "ok", "status": "todo"}, headers=CSRF).get_json()["item"]
        self.assertEqual(it["status"], "to_buy")
        it_done = c.patch(f"{base}/{it['id']}", json={"status": "done"}, headers=CSRF).get_json()["item"]
        self.assertEqual(it_done["status"], "bought")
        it_back = c.patch(f"{base}/{it['id']}", json={"status": "todo"}, headers=CSRF).get_json()["item"]
        self.assertEqual(it_back["status"], "to_buy")
        for b in ({"text": ""}, {"position": "a"}, {"position": None}, {"position": True}, {"position": 1e16},
                  {"status": "x"}):
            self.assertErr(c.patch(f"{base}/{it['id']}", json=b, headers=CSRF), 400, "VALIDATION_ERROR")
        r = c.patch(f"{base}/{it['id']}", data='{"position": 1e400}', headers=CSRF, content_type="application/json")
        self.assertEqual(r.status_code, 400)
        r = c.patch(f"{base}/{it['id']}", data='{"position": 1' + '0' * 400 + '}', headers=CSRF,
                    content_type="application/json")
        self.assertEqual(r.status_code, 400)
        text_note = c.post("/api/notes", json={"type": "text"}, headers=CSRF).get_json()["note"]
        r_not_todo = c.post(f"/api/notes/{text_note['id']}/items", json={"text": "x"}, headers=CSRF)
        self.assertErr(r_not_todo, 400, "NOT_TODO_LIST")
        self.assertIn("ToDo", r_not_todo.get_json()["error"])
        self.assertErr(c.post(f"/api/notes/{text_note['id']}/items/bulk", json={"action": "clear_bought"},
                              headers=CSRF), 400, "NOT_TODO_LIST")
        other = c.post("/api/notes", json={"type": "todo"}, headers=CSRF).get_json()["note"]
        self.assertErr(c.patch(f"/api/notes/{other['id']}/items/{it['id']}", json={"text": "y"}, headers=CSRF),
                       404, "NOT_FOUND")
        self.assertErr(c.patch(f"{base}/abc", json={"text": "y"}, headers=CSRF), 400, "VALIDATION_ERROR")

    def test_bulk_actions_keep_order_and_cascade(self):
        c = self.active_user("sam")
        note = c.post("/api/notes", json={"type": "todo"}, headers=CSRF).get_json()["note"]
        base = f"/api/notes/{note['id']}/items"
        ids = [c.post(base, json={"text": t}, headers=CSRF).get_json()["item"]["id"] for t in "abcd"]
        pre = c.post(base, json={"text": "pre", "status": "done"}, headers=CSRF).get_json()["item"]
        self.assertEqual(pre["status"], "bought")
        with self.db() as db:
            db.execute("UPDATE notes SET updated_at = '2020-01-01T00:00:00.000Z'")
        r = c.post(f"{base}/bulk", json={"action": "move_all_to_done"}, headers=CSRF).get_json()["items"]
        self.assertTrue(all(i["status"] == "bought" for i in r))
        self.assertEqual([i["text"] for i in r], ["pre", "a", "b", "c", "d"])
        self.assertGreater(c.get(f"/api/notes/{note['id']}").get_json()["note"]["updatedAt"], "2020-01-02")
        r = c.post(f"{base}/bulk", json={"action": "restore_all_to_todo"}, headers=CSRF).get_json()["items"]
        self.assertTrue(all(i["status"] == "to_buy" for i in r))
        self.assertEqual([i["text"] for i in r], ["pre", "a", "b", "c", "d"])
        c.patch(f"{base}/{ids[1]}", json={"status": "bought"}, headers=CSRF)
        c.patch(f"{base}/{pre['id']}", json={"status": "bought"}, headers=CSRF)
        r = c.post(f"{base}/bulk", json={"action": "clear_done"}, headers=CSRF).get_json()["items"]
        self.assertEqual([i["text"] for i in r], ["a", "c", "d"])
        self.assertErr(c.post(f"{base}/bulk", json={"action": "nuke"}, headers=CSRF), 400, "VALIDATION_ERROR")
        c.delete(f"/api/notes/{note['id']}", headers=CSRF)
        with self.db() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM shopping_items").fetchone()[0], 0)

    def test_quantity_parser_and_formatter(self):
        from decimal import Decimal
        import quantities as Q

        p = Q.parse_qty("10")
        self.assertEqual((p.num, p.unit, p.comma, p.sep), (Decimal("10"), "", False, ""))
        p = Q.parse_qty("  10 шт. ")
        self.assertEqual((p.num, p.unit, p.comma, p.sep), (Decimal("10"), "шт.", False, " "))
        self.assertEqual(Q.norm_unit("ШТ."), Q.norm_unit(" шт "))
        p = Q.parse_qty("10шт")
        self.assertEqual((p.num, p.unit, p.sep), (Decimal("10"), "шт", ""))
        p = Q.parse_qty("2,5 кг")
        self.assertEqual((p.num, p.unit, p.comma, p.sep), (Decimal("2.5"), "кг", True, " "))
        self.assertEqual(Q.format_qty(Decimal("2.00"), "шт"), "2 шт")
        self.assertEqual(Q.format_qty(Decimal("100"), ""), "100")  # no scientific notation 1E+2
        self.assertEqual(Q.format_qty(Decimal("0.750"), "кг", comma=True, sep=" "), "0,75 кг")
        self.assertEqual(Q.format_qty(Decimal("2"), "шт", sep=""), "2шт")
        # High-precision subtraction (> 28 digits) stays exact
        hi = Q.parse_qty("10." + "0" * 28 + "1")
        self.assertEqual(Q.format_qty(Q.sub_qty(hi.num, Decimal("10"))), "0." + "0" * 28 + "1")
        # Non-quantities / pack expressions / zero / out-of-range must NOT parse
        for raw in ("", "   ", "пачка", "0", "0 шт", "0.00", "-5", "1/2", "10-12", "10 - 12",
                    "2x1.5", "2х1,5", "2x500 мл", "2 x 10", "1.2.3", "1000000001",
                    "1e9", "1E9", "1e-5", "1e+5", "2.5e3", "NaN", "Infinity"):
            self.assertIsNone(Q.parse_qty(raw), repr(raw))

    def test_bought_quantity_remainder_split_adjust_and_reunite(self):
        c = self.active_user("vera")
        note = c.post("/api/notes", json={"type": "shopping"}, headers=CSRF).get_json()["note"]
        base = f"/api/notes/{note['id']}/items"

        # 1) Plain integer: 10 -> move to bought -> reduce to 8 -> leaves 2 in to_buy
        it = c.post(base, json={"text": "Яйца", "quantity": "10"}, headers=CSRF).get_json()["item"]
        r = c.patch(f"{base}/{it['id']}", json={"status": "bought"}, headers=CSRF).get_json()
        self.assertEqual(r["item"]["status"], "bought")
        self.assertIsNone(r["remainderItemId"])
        self.assertEqual(len(r["items"]), 1)

        r = c.patch(f"{base}/{it['id']}", json={"quantity": "8"}, headers=CSRF).get_json()
        self.assertEqual(r["item"]["quantity"], "8")
        rem_id = r["remainderItemId"]
        self.assertIsInstance(rem_id, int)
        self.assertNotEqual(rem_id, it["id"])
        by_status = {x["status"]: x for x in r["items"]}
        self.assertEqual((by_status["bought"]["quantity"], by_status["to_buy"]["quantity"],
                          by_status["to_buy"]["id"], by_status["to_buy"]["text"]),
                         ("8", "2", rem_id, "Яйца"))

        # 2) Repeated reduction 8 -> 5 merges into the existing left row -> 5 on left
        r = c.patch(f"{base}/{it['id']}", json={"quantity": "5"}, headers=CSRF).get_json()
        self.assertEqual(r["remainderItemId"], rem_id)
        by_status = {x["status"]: x for x in r["items"]}
        self.assertEqual((by_status["bought"]["quantity"], by_status["to_buy"]["quantity"], len(r["items"])),
                         ("5", "5", 2))

        # 3) Increasing bought 5 -> 7 deducts from left row (5 -> 3)
        r = c.patch(f"{base}/{it['id']}", json={"quantity": "7"}, headers=CSRF).get_json()
        self.assertEqual(r["remainderItemId"], rem_id)
        by_status = {x["status"]: x for x in r["items"]}
        self.assertEqual((by_status["bought"]["quantity"], by_status["to_buy"]["quantity"]), ("7", "3"))

        # 4) Increasing bought 7 -> 10 removes fulfilled left row
        r = c.patch(f"{base}/{it['id']}", json={"quantity": "10"}, headers=CSRF).get_json()
        self.assertIsNone(r["remainderItemId"])
        self.assertEqual(len(r["items"]), 1)
        self.assertEqual((r["item"]["status"], r["item"]["quantity"]), ("bought", "10"))

        # 5) Split again (10 -> 8, left 2), then move left 2 -> bought reunites 10 in bought
        r = c.patch(f"{base}/{it['id']}", json={"quantity": "8"}, headers=CSRF).get_json()
        rem_id = r["remainderItemId"]
        r = c.patch(f"{base}/{rem_id}", json={"status": "bought"}, headers=CSRF).get_json()
        self.assertEqual((r["item"]["id"], r["item"]["status"], r["item"]["quantity"]), (it["id"], "bought", "10"))
        self.assertIsNone(r["remainderItemId"])
        self.assertEqual(len(r["items"]), 1)

        # 6) Split again (10 -> 8, left 2), then return bought 8 -> to_buy reunites 10 in to_buy
        r = c.patch(f"{base}/{it['id']}", json={"quantity": "8"}, headers=CSRF).get_json()
        rem_id = r["remainderItemId"]
        r = c.patch(f"{base}/{it['id']}", json={"status": "to_buy"}, headers=CSRF).get_json()
        self.assertEqual((r["item"]["id"], r["item"]["status"], r["item"]["quantity"]), (rem_id, "to_buy", "10"))
        self.assertIsNone(r["remainderItemId"])
        self.assertEqual(len(r["items"]), 1)

    def test_bought_quantity_units_decimals_and_simultaneous_move(self):
        c = self.active_user("yura")
        note = c.post("/api/notes", json={"type": "shopping"}, headers=CSRF).get_json()["note"]
        base = f"/api/notes/{note['id']}/items"

        # "10 шт" -> bare "8" preserves "шт" on both bought ("8 шт") and remainder ("2 шт")
        a = c.post(base, json={"text": "Бананы", "quantity": "10 шт", "status": "bought"}, headers=CSRF).get_json()["item"]
        r = c.patch(f"{base}/{a['id']}", json={"quantity": "8"}, headers=CSRF).get_json()
        self.assertEqual(r["item"]["quantity"], "8 шт")
        rem = next(x for x in r["items"] if x["id"] == r["remainderItemId"])
        self.assertEqual((rem["status"], rem["quantity"]), ("to_buy", "2 шт"))
        # "8 шт" -> bare "9" deducts 1 from "2 шт" -> "1 шт" and keeps "9 шт"
        r = c.patch(f"{base}/{a['id']}", json={"quantity": "9"}, headers=CSRF).get_json()
        self.assertEqual(r["item"]["quantity"], "9 шт")
        self.assertEqual(next(x for x in r["items"] if x["id"] == rem["id"])["quantity"], "1 шт")

        # No-space unit "10шт" -> "7" preserves no-space formatting
        ns = c.post(base, json={"text": "Гвозди", "quantity": "10шт", "status": "bought"}, headers=CSRF).get_json()["item"]
        r = c.patch(f"{base}/{ns['id']}", json={"quantity": "7"}, headers=CSRF).get_json()
        self.assertEqual(r["item"]["quantity"], "7шт")
        self.assertEqual(next(x for x in r["items"] if x["id"] == r["remainderItemId"])["quantity"], "3шт")

        # Exact Decimal with comma: "2,5 кг" -> "1,75 кг" leaves "0,75 кг" (no float drift)
        d = c.post(base, json={"text": "Картошка", "quantity": "2,5 кг", "status": "bought"}, headers=CSRF).get_json()["item"]
        r = c.patch(f"{base}/{d['id']}", json={"quantity": "1,75 кг"}, headers=CSRF).get_json()
        self.assertEqual(r["item"]["quantity"], "1,75 кг")
        rem_d = next(x for x in r["items"] if x["id"] == r["remainderItemId"])
        self.assertEqual(rem_d["quantity"], "0,75 кг")
        # Unit case/dot normalization: "1,75 кг" -> "1,25 КГ." adds 0,5 -> "1,25 кг"
        r = c.patch(f"{base}/{d['id']}", json={"quantity": "1,25 КГ."}, headers=CSRF).get_json()
        self.assertEqual(next(x for x in r["items"] if x["id"] == rem_d["id"])["quantity"], "1,25 кг")

        # Simultaneous to_buy -> bought with reduced quantity splits remainder in-place in to_buy
        s = c.post(base, json={"text": "Помидоры", "quantity": "6 шт"}, headers=CSRF).get_json()["item"]
        r = c.patch(f"{base}/{s['id']}", json={"status": "bought", "quantity": "4"}, headers=CSRF).get_json()
        self.assertEqual((r["item"]["status"], r["item"]["quantity"]), ("bought", "4 шт"))
        self.assertEqual(r["remainderItemId"], s["id"])
        rem_s = next(x for x in r["items"] if x["id"] == r["remainderItemId"])
        self.assertEqual((rem_s["status"], rem_s["quantity"], rem_s["position"]), ("to_buy", "2 шт", s["position"]))

    def test_multi_step_partial_transfers_preserve_position_and_merge(self):
        c = self.active_user("olga")
        note = c.post("/api/notes", json={"type": "todo"}, headers=CSRF).get_json()["note"]
        base = f"/api/notes/{note['id']}/items"

        # #1 Молоко, #2 Яблоки (10), #3 Хлеб
        m1 = c.post(base, json={"text": "Молоко", "quantity": "1 л"}, headers=CSRF).get_json()["item"]
        m2 = c.post(base, json={"text": "Яблоки", "quantity": "10"}, headers=CSRF).get_json()["item"]
        m3 = c.post(base, json={"text": "Хлеб", "quantity": "1"}, headers=CSRF).get_json()["item"]

        # Step 1: partial transfer 8 of #2 Яблоки (10) -> #2 stays in-place between #1 and #3 with qty 2
        r1 = c.patch(f"{base}/{m2['id']}", json={"status": "bought", "quantity": "8"}, headers=CSRF).get_json()
        self.assertEqual((r1["item"]["status"], r1["item"]["quantity"]), ("bought", "8"))
        self.assertNotEqual(r1["item"]["id"], m2["id"])
        self.assertEqual(r1["remainderItemId"], m2["id"])
        bought_id = r1["item"]["id"]
        left_items = [x for x in r1["items"] if x["status"] == "to_buy"]
        bought_items = [x for x in r1["items"] if x["status"] == "bought"]
        self.assertEqual([x["id"] for x in left_items], [m1["id"], m2["id"], m3["id"]])
        self.assertEqual((left_items[1]["quantity"], left_items[1]["position"]), ("2", m2["position"]))
        self.assertEqual([(x["id"], x["quantity"]) for x in bought_items], [(bought_id, "8")])

        # Step 2: second partial transfer of 1 from #2 Яблоки (2) -> #2 stays in-place with 1, bought merges 8+1=9!
        r2 = c.patch(f"{base}/{m2['id']}", json={"status": "bought", "quantity": "1"}, headers=CSRF).get_json()
        self.assertEqual((r2["item"]["id"], r2["item"]["status"], r2["item"]["quantity"]), (bought_id, "bought", "9"))
        self.assertEqual(r2["remainderItemId"], m2["id"])
        left_items = [x for x in r2["items"] if x["status"] == "to_buy"]
        bought_items = [x for x in r2["items"] if x["status"] == "bought"]
        self.assertEqual([x["id"] for x in left_items], [m1["id"], m2["id"], m3["id"]])
        self.assertEqual((left_items[1]["quantity"], left_items[1]["position"]), ("1", m2["position"]))
        self.assertEqual([(x["id"], x["quantity"]) for x in bought_items], [(bought_id, "9")])

        # Step 3: final full transfer of #2 Яблоки (1) -> #2 removed from to_buy, bought merges 9+1=10!
        r3 = c.patch(f"{base}/{m2['id']}", json={"status": "bought", "quantity": "1"}, headers=CSRF).get_json()
        self.assertEqual((r3["item"]["id"], r3["item"]["status"], r3["item"]["quantity"]), (bought_id, "bought", "10"))
        self.assertIsNone(r3["remainderItemId"])
        left_items = [x for x in r3["items"] if x["status"] == "to_buy"]
        bought_items = [x for x in r3["items"] if x["status"] == "bought"]
        self.assertEqual([x["id"] for x in left_items], [m1["id"], m3["id"]])
        self.assertEqual([(x["id"], x["quantity"]) for x in bought_items], [(bought_id, "10")])

        # Rare case: duplicate row already in to_buy (created via rename) + existing row in bought -> merges both cleanly
        d_left1 = c.post(base, json={"text": "Груши", "quantity": "3 шт"}, headers=CSRF).get_json()["item"]
        d_left2_tmp = c.post(base, json={"text": "Груши-tmp", "quantity": "5 шт"}, headers=CSRF).get_json()["item"]
        d_left2 = c.patch(f"{base}/{d_left2_tmp['id']}", json={"text": "Груши"}, headers=CSRF).get_json()["item"]
        d_bought = c.post(base, json={"text": "Груши", "quantity": "4 шт", "status": "bought"},
                          headers=CSRF).get_json()["item"]
        rd = c.patch(f"{base}/{d_left2['id']}", json={"status": "bought", "quantity": "2"}, headers=CSRF).get_json()
        self.assertEqual((rd["item"]["id"], rd["item"]["quantity"]), (d_bought["id"], "6 шт"))
        self.assertEqual(rd["remainderItemId"], d_left1["id"])
        pears = [x for x in rd["items"] if x["text"] == "Груши"]
        self.assertEqual([(x["id"], x["status"], x["quantity"]) for x in pears],
                         [(d_bought["id"], "bought", "6 шт"), (d_left1["id"], "to_buy", "6 шт")])

        # At MAX_ITEMS_PER_NOTE: creating a new bought row fails atomically, but merging into existing bought succeeds!
        full = c.post("/api/notes", json={"type": "todo"}, headers=CSRF).get_json()["note"]
        fbase = f"/api/notes/{full['id']}/items"
        src = c.post(fbase, json={"text": "Апельсины", "quantity": "10"}, headers=CSRF).get_json()["item"]
        now = U.now_iso()
        with self.db() as db:
            db.executemany(
                "INSERT INTO shopping_items (note_id, text, quantity, status, position, created_at, updated_at) "
                "VALUES (?, ?, '', 'to_buy', ?, ?, ?)",
                [(full["id"], f"pad-{k}", (k + 2) * 1000, now, now) for k in range(999)])
        self.assertErr(c.patch(f"{fbase}/{src['id']}", json={"status": "bought", "quantity": "4"}, headers=CSRF),
                       400, "LIMIT_EXCEEDED")
        # Rolled back: src still has qty 10
        cur_src = next(x for x in c.get(f"/api/notes/{full['id']}").get_json()["note"]["items"] if x["id"] == src["id"])
        self.assertEqual((cur_src["status"], cur_src["quantity"]), ("to_buy", "10"))
        # Replace one filler row with an existing bought "Апельсины" (2) -> merge needs 0 new rows and succeeds!
        with self.db() as db:
            db.execute("UPDATE shopping_items SET text = 'Апельсины', quantity = '2', status = 'bought' "
                       "WHERE note_id = ? AND text = 'pad-0'", (full["id"],))
        rm = c.patch(f"{fbase}/{src['id']}", json={"status": "bought", "quantity": "4"}, headers=CSRF)
        self.assertEqual(rm.status_code, 200)
        self.assertEqual(rm.get_json()["item"]["quantity"], "6")
        self.assertEqual(rm.get_json()["remainderItemId"], src["id"])
        rem_item = next(x for x in rm.get_json()["items"] if x["id"] == src["id"])
        self.assertEqual((rem_item["status"], rem_item["quantity"]), ("to_buy", "6"))

    def test_non_splitting_cases_and_item_limit(self):
        c = self.active_user("zina")
        note = c.post("/api/notes", json={"type": "shopping"}, headers=CSRF).get_json()["note"]
        base = f"/api/notes/{note['id']}/items"

        # Incompatible units ("2 кг" -> "500 г"): no split
        i1 = c.post(base, json={"text": "Мука", "quantity": "2 кг", "status": "bought"}, headers=CSRF).get_json()["item"]
        r = c.patch(f"{base}/{i1['id']}", json={"quantity": "500 г"}, headers=CSRF).get_json()
        self.assertEqual(r["item"]["quantity"], "500 г")
        self.assertIsNone(r["remainderItemId"])
        self.assertEqual(len(r["items"]), 1)

        # Non-numeric / pack expressions / empty / same-num unit removal: no split
        for text, q_old, q_new in (("Творог", "пачка", "полпачки"), ("Сок", "2x1.5", "1"),
                                   ("Арбуз", "1/2", "1/4"), ("Соль", "", "1"),
                                   ("Сахар", "10 шт", "10")):  # same numeric value removes unit cleanly
            it = c.post(base, json={"text": text, "quantity": q_old, "status": "bought"}, headers=CSRF).get_json()["item"]
            before_n = len(c.get(f"/api/notes/{note['id']}").get_json()["note"]["items"])
            r = c.patch(f"{base}/{it['id']}", json={"quantity": q_new}, headers=CSRF).get_json()
            self.assertEqual(r["item"]["quantity"], q_new, (text, q_old, q_new))
            self.assertIsNone(r["remainderItemId"], (text, q_old, q_new))
            self.assertEqual(len(r["items"]), before_n, (text, q_old, q_new))

        # Direct edit in to_buy never creates a remainder row
        tb = c.post(base, json={"text": "Огурцы", "quantity": "10 шт"}, headers=CSRF).get_json()["item"]
        before_n = len(c.get(f"/api/notes/{note['id']}").get_json()["note"]["items"])
        r = c.patch(f"{base}/{tb['id']}", json={"quantity": "6 шт"}, headers=CSRF).get_json()
        self.assertEqual(r["item"]["quantity"], "6 шт")
        self.assertIsNone(r["remainderItemId"])
        self.assertEqual(len(r["items"]), before_n)

        # MAX_ITEMS_PER_NOTE enforced atomically when remainder split needs a new row
        full_note = c.post("/api/notes", json={"type": "shopping"}, headers=CSRF).get_json()["note"]
        fbase = f"/api/notes/{full_note['id']}/items"
        bought_it = c.post(fbase, json={"text": "Лимит", "quantity": "10", "status": "bought"},
                           headers=CSRF).get_json()["item"]
        now = U.now_iso()
        with self.db() as db:
            db.executemany(
                "INSERT INTO shopping_items (note_id, text, quantity, status, position, created_at, updated_at) "
                "VALUES (?, ?, '', 'to_buy', ?, ?, ?)",
                [(full_note["id"], f"fill-{k}", (k + 1) * 1000, now, now) for k in range(999)])
        self.assertErr(c.patch(f"{fbase}/{bought_it['id']}", json={"quantity": "8"}, headers=CSRF),
                       400, "LIMIT_EXCEEDED")
        # Transaction rolled back: bought item is still "10"
        refreshed = next(x for x in c.get(f"/api/notes/{full_note['id']}").get_json()["note"]["items"]
                         if x["id"] == bought_it["id"])
        self.assertEqual(refreshed["quantity"], "10")

    def test_zero_and_negative_quantity_rules(self):
        import quantities as Q

        # Classifier unit checks
        for raw, expected in (("0", ("zero", "")), ("00", ("zero", "")), ("0.0", ("zero", "")),
                              ("0,00", ("zero", "")), ("-0", ("zero", "")), ("+0", ("zero", "")),
                              ("0 шт", ("zero", "шт")), ("0,0 кг", ("zero", "кг")),
                              ("-1", ("negative", "")), ("-2,5 кг", ("negative", "кг")),
                              ("", None), ("0,5 кг", None), ("1", None), ("пачка", None),
                              ("1/2", None), ("0/1", None), ("0-5", None), ("0e5", None), ("-1e9", None)):
            self.assertEqual(Q.classify_non_positive_qty(raw), expected, repr(raw))

        c = self.active_user("zero_tester")
        note = c.post("/api/notes", json={"type": "todo"}, headers=CSRF).get_json()["note"]
        base = f"/api/notes/{note['id']}/items"

        # 1) POST rejects 0 and negative numeric quantities
        for bad_q in ("0", "00", "0.0", "0,00", "-0", "+0", "0 шт", "-1", "-2,5 кг"):
            r = c.post(base, json={"text": "Тест", "quantity": bad_q}, headers=CSRF)
            self.assertErr(r, 400, "VALIDATION_ERROR")
            self.assertIn("больше 0", r.get_json()["error"])
        # POST allows empty, positive numeric, and non-numeric strings
        for ok_q in ("", "0,5 кг", "1", "пачка", "1/2"):
            r = c.post(base, json={"text": f"Ок-{ok_q}", "quantity": ok_q}, headers=CSRF)
            self.assertEqual(r.status_code, 201, ok_q)

        # 2) PATCH on to_buy item rejects 0 and negative, allows "" and positive
        tb = c.post(base, json={"text": "Сыр", "quantity": "3 шт"}, headers=CSRF).get_json()["item"]
        for bad_q in ("0", "0 шт", "0,0", "-1"):
            self.assertErr(c.patch(f"{base}/{tb['id']}", json={"quantity": bad_q}, headers=CSRF),
                           400, "VALIDATION_ERROR")
            # Also reject on to_buy -> bought transfer with quantity 0 / negative
            self.assertErr(c.patch(f"{base}/{tb['id']}", json={"status": "bought", "quantity": bad_q}, headers=CSRF),
                           400, "VALIDATION_ERROR")
        self.assertEqual(c.patch(f"{base}/{tb['id']}", json={"quantity": ""}, headers=CSRF).get_json()["item"]["quantity"], "")
        self.assertEqual(c.patch(f"{base}/{tb['id']}", json={"quantity": "5"}, headers=CSRF).get_json()["item"]["quantity"], "5")

        # 3) PATCH on bought item with negative -> 400; with explicit status="to_buy" & quantity="0" -> 400
        b1 = c.post(base, json={"text": "Груши", "quantity": "10 шт", "status": "bought"}, headers=CSRF).get_json()["item"]
        self.assertErr(c.patch(f"{base}/{b1['id']}", json={"quantity": "-2 шт"}, headers=CSRF), 400, "VALIDATION_ERROR")
        self.assertErr(c.patch(f"{base}/{b1['id']}", json={"status": "to_buy", "quantity": "0"}, headers=CSRF),
                       400, "VALIDATION_ERROR")
        # Incompatible unit "0 кг" on "10 шт" -> 400
        self.assertErr(c.patch(f"{base}/{b1['id']}", json={"quantity": "0 кг"}, headers=CSRF), 400, "VALIDATION_ERROR")

        # 4) Unsplit bought item ("10 шт") edited to "0" / "0 шт" -> returns to to_buy with "10 шт"
        r = c.patch(f"{base}/{b1['id']}", json={"quantity": "0 шт"}, headers=CSRF).get_json()
        self.assertEqual((r["item"]["id"], r["item"]["status"], r["item"]["quantity"]), (b1["id"], "to_buy", "10 шт"))
        self.assertEqual(r["remainderItemId"], b1["id"])
        self.assertEqual([x for x in r["items"] if x["text"] == "Груши" and x["status"] == "bought"], [])

        # 5) Partially split item (2 шт in to_buy + 8 шт in bought) -> editing bought to "0,0" merges back into 10 шт in to_buy!
        split_res = c.patch(f"{base}/{b1['id']}", json={"status": "bought", "quantity": "8"}, headers=CSRF).get_json()
        bought_id = split_res["item"]["id"]
        left_id = split_res["remainderItemId"]
        self.assertEqual(left_id, b1["id"])
        ret = c.patch(f"{base}/{bought_id}", json={"quantity": "0,0"}, headers=CSRF).get_json()
        self.assertEqual((ret["item"]["id"], ret["item"]["status"], ret["item"]["quantity"]), (left_id, "to_buy", "10 шт"))
        self.assertEqual(ret["remainderItemId"], left_id)
        pears = [x for x in ret["items"] if x["text"] == "Груши"]
        self.assertEqual([(x["id"], x["status"], x["quantity"]) for x in pears], [(left_id, "to_buy", "10 шт")])

        # 6) Non-numeric / empty quantity bought items edited to "0" -> return to to_buy preserving original quantity
        for name, orig_q in (("Хлеб", ""), ("Масло", "пачка")):
            bi = c.post(base, json={"text": name, "quantity": orig_q, "status": "bought"}, headers=CSRF).get_json()["item"]
            r = c.patch(f"{base}/{bi['id']}", json={"quantity": "0"}, headers=CSRF).get_json()
            self.assertEqual((r["item"]["id"], r["item"]["status"], r["item"]["quantity"]), (bi["id"], "to_buy", orig_q))
            self.assertEqual(r["remainderItemId"], bi["id"])

    def test_item_version_conflict_bare_unit_inherit_and_multirow_case2(self):
        c = self.active_user("ver_items")
        note = c.post("/api/notes", json={"type": "todo"}, headers=CSRF).get_json()["note"]
        base = f"/api/notes/{note['id']}/items"

        # 1) Item optimistic version conflict
        it = c.post(base, json={"text": "Кофе", "quantity": "2 шт"}, headers=CSRF).get_json()["item"]
        self.assertEqual(it["version"], 1)
        self.assertErr(c.patch(f"{base}/{it['id']}", json={"text": "Чай", "expectedVersion": "1"}, headers=CSRF),
                       400, "VALIDATION_ERROR")
        u1 = c.patch(f"{base}/{it['id']}", json={"text": "Кофе в зёрнах", "expectedVersion": 1}, headers=CSRF)
        self.assertEqual((u1.status_code, u1.get_json()["item"]["version"]), (200, 2))
        self.assertErr(c.patch(f"{base}/{it['id']}", json={"status": "bought", "expectedVersion": 1}, headers=CSRF),
                       409, "VERSION_CONFLICT")

        # 2) Full transfer with bare number inherits original unit & merges into bought
        b_exist = c.post(base, json={"text": "Картофель", "quantity": "1 кг", "status": "bought"},
                         headers=CSRF).get_json()["item"]
        t_src = c.post(base, json={"text": "Картофель", "quantity": "2 кг"}, headers=CSRF).get_json()["item"]
        rm = c.patch(f"{base}/{t_src['id']}", json={"status": "bought", "quantity": "2"}, headers=CSRF).get_json()
        self.assertEqual((rm["item"]["id"], rm["item"]["quantity"], rm["item"]["version"]), (b_exist["id"], "3 кг", 2))
        # Also works when transferring bare number > original (e.g. "2 кг" with bare "3" -> "3 кг" + "3 кг" = "6 кг")
        t_src2 = c.post(base, json={"text": "Картофель", "quantity": "2 кг"}, headers=CSRF).get_json()["item"]
        rm2 = c.patch(f"{base}/{t_src2['id']}", json={"status": "bought", "quantity": "3"}, headers=CSRF).get_json()
        self.assertEqual((rm2["item"]["id"], rm2["item"]["quantity"]), (b_exist["id"], "6 кг"))

        # 3) Multi-row case2 deduction across multiple matching to_buy rows (2nd created via rename)
        l1 = c.post(base, json={"text": "Яблоки", "quantity": "2 шт"}, headers=CSRF).get_json()["item"]
        l2_tmp = c.post(base, json={"text": "Яблоки-2", "quantity": "3 шт"}, headers=CSRF).get_json()["item"]
        l2 = c.patch(f"{base}/{l2_tmp['id']}", json={"text": "Яблоки"}, headers=CSRF).get_json()["item"]
        rb = c.post(base, json={"text": "Яблоки", "quantity": "5 шт", "status": "bought"}, headers=CSRF).get_json()["item"]
        # Increase bought 5 -> 9 (extra = 4): deletes l1 (2), reduces l2 (3 -> 1)
        inc = c.patch(f"{base}/{rb['id']}", json={"quantity": "9"}, headers=CSRF).get_json()
        self.assertEqual((inc["item"]["quantity"], inc["remainderItemId"]), ("9 шт", l2["id"]))
        apples = [x for x in inc["items"] if x["text"] == "Яблоки"]
        self.assertEqual([(x["id"], x["status"], x["quantity"]) for x in apples],
                         [(rb["id"], "bought", "9 шт"), (l2["id"], "to_buy", "1 шт")])
        self.assertNotIn(l1["id"], [x["id"] for x in apples])

    def test_create_item_merges_duplicate_quantities(self):
        c = self.active_user("dup_merger")
        note = c.post("/api/notes", json={"type": "todo"}, headers=CSRF).get_json()["note"]
        base = f"/api/notes/{note['id']}/items"

        # 1) Plain integers: "2" + "3" -> "5" (200, merged=True, version=2, same id & position)
        r1 = c.post(base, json={"text": "Яйца", "quantity": "2"}, headers=CSRF)
        self.assertEqual(r1.status_code, 201)
        b1 = r1.get_json()
        self.assertFalse(b1["merged"])
        r2 = c.post(base, json={"text": "яйца", "quantity": "3"}, headers=CSRF)
        self.assertEqual(r2.status_code, 200)
        b2 = r2.get_json()
        self.assertTrue(b2["merged"])
        self.assertEqual((b2["item"]["id"], b2["item"]["position"], b2["item"]["quantity"], b2["item"]["version"]),
                         (b1["item"]["id"], b1["item"]["position"], "5", 2))
        self.assertEqual(len([x for x in b2["items"] if x["text"].casefold() == "яйца"]), 1)

        # 2) Same unit, bare number inheriting unit, decimals, case-insensitive Cyrillic
        u1 = c.post(base, json={"text": "Бананы", "quantity": "2 шт"}, headers=CSRF).get_json()["item"]
        u2 = c.post(base, json={"text": "БАНАНЫ", "quantity": "3 ШТ."}, headers=CSRF)
        self.assertEqual((u2.status_code, u2.get_json()["merged"], u2.get_json()["item"]["quantity"]), (200, True, "5 шт"))
        self.assertEqual(u2.get_json()["item"]["id"], u1["id"])

        k1 = c.post(base, json={"text": "молоко", "quantity": "2 кг"}, headers=CSRF).get_json()["item"]
        k2 = c.post(base, json={"text": "МОЛОКО", "quantity": "3"}, headers=CSRF)  # bare number inherits "кг"
        self.assertEqual((k2.status_code, k2.get_json()["merged"], k2.get_json()["item"]["quantity"]), (200, True, "5 кг"))
        self.assertEqual(k2.get_json()["item"]["id"], k1["id"])

        d1 = c.post(base, json={"text": "Сахар", "quantity": "2,5 кг"}, headers=CSRF).get_json()["item"]
        d2 = c.post(base, json={"text": "  сахар  ", "quantity": "0,5 кг"}, headers=CSRF)
        self.assertEqual((d2.status_code, d2.get_json()["merged"], d2.get_json()["item"]["quantity"]), (200, True, "3 кг"))
        self.assertEqual(d2.get_json()["item"]["id"], d1["id"])

        # 3) Empty quantity implicit +1: "" + "" -> "2", "2" + "" -> "3", "3 шт" + "" -> "4 шт",
        #    "2,5 кг" + "" -> "3,5 кг", "" + "3 шт" -> "4 шт"
        e1 = c.post(base, json={"text": "Хлеб", "quantity": ""}, headers=CSRF).get_json()["item"]
        e2 = c.post(base, json={"text": "хлеб"}, headers=CSRF)
        self.assertEqual((e2.status_code, e2.get_json()["merged"], e2.get_json()["item"]["quantity"]), (200, True, "2"))
        self.assertEqual(e2.get_json()["item"]["id"], e1["id"])
        e3 = c.post(base, json={"text": "Хлеб", "quantity": ""}, headers=CSRF)
        self.assertEqual((e3.status_code, e3.get_json()["merged"], e3.get_json()["item"]["quantity"]), (200, True, "3"))

        s1 = c.post(base, json={"text": "Огурцы", "quantity": "3 шт"}, headers=CSRF).get_json()["item"]
        s2 = c.post(base, json={"text": "огурцы", "quantity": ""}, headers=CSRF)
        self.assertEqual((s2.status_code, s2.get_json()["merged"], s2.get_json()["item"]["quantity"]), (200, True, "4 шт"))
        self.assertEqual(s2.get_json()["item"]["id"], s1["id"])

        cm1 = c.post(base, json={"text": "Сметана", "quantity": "2,5 кг"}, headers=CSRF).get_json()["item"]
        cm2 = c.post(base, json={"text": "сметана", "quantity": ""}, headers=CSRF)
        self.assertEqual((cm2.status_code, cm2.get_json()["merged"], cm2.get_json()["item"]["quantity"]), (200, True, "3,5 кг"))
        self.assertEqual(cm2.get_json()["item"]["id"], cm1["id"])

        w1 = c.post(base, json={"text": "Помидоры", "quantity": ""}, headers=CSRF).get_json()["item"]
        w2 = c.post(base, json={"text": "помидоры", "quantity": "3 шт"}, headers=CSRF)
        self.assertEqual((w2.status_code, w2.get_json()["merged"], w2.get_json()["item"]["quantity"]), (200, True, "4 шт"))
        self.assertEqual(w2.get_json()["item"]["id"], w1["id"])

        # 3b) Priority order when multiple rows share text (created via rename):
        #     "" vs "2 кг" + bare "3" -> Priority 2 prefers numeric "2 кг" ("5 кг") over ""
        pr_empty = c.post(base, json={"text": "Крупа", "quantity": ""}, headers=CSRF).get_json()["item"]
        pr_kg_tmp = c.post(base, json={"text": "Крупа-tmp", "quantity": "2 кг"}, headers=CSRF).get_json()["item"]
        pr_kg = c.patch(f"{base}/{pr_kg_tmp['id']}", json={"text": "Крупа"}, headers=CSRF).get_json()["item"]
        pr_res = c.post(base, json={"text": "крупа", "quantity": "3"}, headers=CSRF)
        self.assertEqual((pr_res.status_code, pr_res.get_json()["merged"], pr_res.get_json()["item"]["id"],
                          pr_res.get_json()["item"]["quantity"]), (200, True, pr_kg["id"], "5 кг"))
        self.assertNotEqual(pr_res.get_json()["item"]["id"], pr_empty["id"])

        # 4) Incompatible units ("2 кг" + "500 г") and non-numeric ("пачка") do NOT merge
        m1 = c.post(base, json={"text": "Мука", "quantity": "2 кг"}, headers=CSRF)
        m2 = c.post(base, json={"text": "Мука", "quantity": "500 г"}, headers=CSRF)
        self.assertEqual((m1.status_code, m2.status_code, m2.get_json()["merged"]), (201, 201, False))
        self.assertNotEqual(m1.get_json()["item"]["id"], m2.get_json()["item"]["id"])

        p1 = c.post(base, json={"text": "Масло", "quantity": "пачка"}, headers=CSRF)
        p2 = c.post(base, json={"text": "Масло", "quantity": "пачка"}, headers=CSRF)
        p3 = c.post(base, json={"text": "Масло", "quantity": ""}, headers=CSRF)
        self.assertEqual((p1.status_code, p2.status_code, p3.status_code), (201, 201, 201))
        self.assertFalse(p2.get_json()["merged"])
        self.assertFalse(p3.get_json()["merged"])

        # 5) Same text in DIFFERENT column (bought vs to_buy) does NOT merge across columns,
        #    while adding a second duplicate directly into bought DOES merge within bought
        diff_col = c.post(base, json={"text": "Яйца", "quantity": "2", "status": "bought"}, headers=CSRF)
        self.assertEqual((diff_col.status_code, diff_col.get_json()["merged"]), (201, False))
        self.assertEqual(diff_col.get_json()["item"]["status"], "bought")
        same_bought = c.post(base, json={"text": "яйца", "quantity": "3", "status": "done"}, headers=CSRF)
        self.assertEqual((same_bought.status_code, same_bought.get_json()["merged"],
                          same_bought.get_json()["item"]["id"], same_bought.get_json()["item"]["quantity"]),
                         (200, True, diff_col.get_json()["item"]["id"], "5"))

        # 6) Overflow (1000000000 + 1, 1000000000 + "", and >64-char decimal) -> 400 VALIDATION_ERROR
        c.post(base, json={"text": "Гигант", "quantity": "1000000000"}, headers=CSRF)
        self.assertErr(c.post(base, json={"text": "Гигант", "quantity": "1"}, headers=CSRF), 400, "VALIDATION_ERROR")
        self.assertErr(c.post(base, json={"text": "Гигант", "quantity": ""}, headers=CSRF), 400, "VALIDATION_ERROR")
        long_dec = "0." + ("0" * 61) + "1"  # 64 chars
        c.post(base, json={"text": "Точность", "quantity": long_dec}, headers=CSRF)
        self.assertErr(c.post(base, json={"text": "Точность", "quantity": "10"}, headers=CSRF), 400, "VALIDATION_ERROR")

        # 7) Merging still works when note is ALREADY at MAX_ITEMS_PER_NOTE (1000), while new item fails
        full = c.post("/api/notes", json={"type": "todo"}, headers=CSRF).get_json()["note"]
        fbase = f"/api/notes/{full['id']}/items"
        ex = c.post(fbase, json={"text": "ЛимитПункт", "quantity": "2"}, headers=CSRF).get_json()["item"]
        now = U.now_iso()
        with self.db() as db:
            db.executemany(
                "INSERT INTO shopping_items (note_id, text, quantity, status, position, created_at, updated_at) "
                "VALUES (?, ?, '', 'to_buy', ?, ?, ?)",
                [(full["id"], f"filler-{k}", (k + 2) * 1000, now, now) for k in range(999)])
        self.assertErr(c.post(fbase, json={"text": "НовыйНеВлезет", "quantity": "1"}, headers=CSRF),
                       400, "LIMIT_EXCEEDED")
        rm = c.post(fbase, json={"text": "лимитпункт", "quantity": "3"}, headers=CSRF)
        self.assertEqual((rm.status_code, rm.get_json()["merged"], rm.get_json()["item"]["id"],
                          rm.get_json()["item"]["quantity"]), (200, True, ex["id"], "5"))

    def test_v16_precision_case2_unit_control_chars_and_unified_merge(self):
        from decimal import Decimal
        import quantities as Q

        c = self.active_user("v16_items")
        note = c.post("/api/notes", json={"type": "todo", "title": "v16"}, headers=CSRF).get_json()["note"]
        base = f"/api/notes/{note['id']}/items"

        # L1: 1000000000 - 0.<61 zeros>1 must NOT round back to 1000000000 (72-char remainder rejected cleanly)
        big = c.post(base, json={"text": "Точный", "quantity": "1000000000", "status": "bought"}, headers=CSRF).get_json()["item"]
        tiny = "0." + ("0" * 61) + "1"
        self.assertErr(c.patch(f"{base}/{big['id']}", json={"quantity": tiny}, headers=CSRF), 400, "VALIDATION_ERROR")
        # Exceeding 200-digit working precision raises QtyPrecisionError (never silently rounds)
        with self.assertRaises(Q.QtyPrecisionError):
            Q.add_qty(Decimal("1e100"), Decimal("1e-110"))
        with self.assertRaises(Q.QtyPrecisionError):
            Q.sub_qty(Decimal("1e100"), Decimal("1e-110"))

        # L5: Cc/Cf control & format chars rejected in item text and quantity
        for bad in ("Хлеб\u200b", "Хлеб\nновая", "Хлеб\x00", "Хлеб\u202e"):
            self.assertErr(c.post(base, json={"text": bad}, headers=CSRF), 400, "VALIDATION_ERROR")
            self.assertErr(c.post(base, json={"text": "Норм", "quantity": bad}, headers=CSRF), 400, "VALIDATION_ERROR")
            self.assertErr(c.patch(f"{base}/{big['id']}", json={"text": bad}, headers=CSRF), 400, "VALIDATION_ERROR")
            self.assertErr(c.patch(f"{base}/{big['id']}", json={"quantity": bad}, headers=CSRF), 400, "VALIDATION_ERROR")

        # L6: bought -> bought increase with NO to_buy match preserves original unit ("3 кг" -> "5" = "5 кг")
        solo = c.post(base, json={"text": "Арбуз", "quantity": "3 кг", "status": "bought"}, headers=CSRF).get_json()["item"]
        inc_solo = c.patch(f"{base}/{solo['id']}", json={"quantity": "5"}, headers=CSRF)
        self.assertEqual((inc_solo.status_code, inc_solo.get_json()["item"]["quantity"]), (200, "5 кг"))

        # L7a: patch_item status move merges empty-qty & numeric <-> empty-qty
        m_b = c.post(base, json={"text": "Молоко", "status": "bought"}, headers=CSRF).get_json()["item"]
        m_t = c.post(base, json={"text": "молоко", "groupKey": "dairy"}, headers=CSRF).get_json()["item"]
        rm1 = c.patch(f"{base}/{m_t['id']}", json={"status": "bought"}, headers=CSRF).get_json()
        self.assertEqual((rm1["item"]["id"], rm1["item"]["quantity"], rm1["item"]["groupKey"]),
                         (m_b["id"], "2", "dairy"))
        # Move another empty-qty Milk onto bought "2" -> "3"
        m_t2 = c.post(base, json={"text": "Молоко"}, headers=CSRF).get_json()["item"]
        rm2 = c.patch(f"{base}/{m_t2['id']}", json={"status": "bought"}, headers=CSRF).get_json()
        self.assertEqual((rm2["item"]["id"], rm2["item"]["quantity"]), (m_b["id"], "3"))
        # Move numeric "4 шт" onto empty-qty target in to_buy -> "5 шт"
        k_t = c.post(base, json={"text": "Киви"}, headers=CSRF).get_json()["item"]
        k_b = c.post(base, json={"text": "киви", "quantity": "4 шт", "status": "bought"}, headers=CSRF).get_json()["item"]
        rk = c.patch(f"{base}/{k_b['id']}", json={"status": "to_buy"}, headers=CSRF).get_json()
        self.assertEqual((rk["item"]["id"], rk["item"]["quantity"]), (k_t["id"], "5 шт"))

        # L7b: bulk move_all_to_bought & restore_all_to_buy merge duplicates and safely skip overflows
        bn = c.post("/api/notes", json={"type": "todo", "title": "BulkMerge"}, headers=CSRF).get_json()["note"]
        bb = f"/api/notes/{bn['id']}/items"
        c.post(bb, json={"text": "Яйца", "quantity": "2", "groupKey": "dairy"}, headers=CSRF)
        c.post(bb, json={"text": "Яйца", "quantity": "3", "status": "bought"}, headers=CSRF)
        c.post(bb, json={"text": "Хлеб"}, headers=CSRF)
        c.post(bb, json={"text": "хлеб", "status": "bought"}, headers=CSRF)
        c.post(bb, json={"text": "Гигант", "quantity": "1000000000"}, headers=CSRF)
        c.post(bb, json={"text": "Гигант", "quantity": "1", "status": "bought"}, headers=CSRF)
        r_bulk = c.post(f"{bb}/bulk", json={"action": "move_all_to_bought"}, headers=CSRF)
        self.assertEqual(r_bulk.status_code, 200)
        items_b = r_bulk.get_json()["items"]
        self.assertTrue(all(x["status"] == "bought" for x in items_b))
        eggs = [x for x in items_b if x["text"].casefold() == "яйца"]
        bread = [x for x in items_b if x["text"].casefold() == "хлеб"]
        giants = [x for x in items_b if x["text"].casefold() == "гигант"]
        self.assertEqual([(x["quantity"], x["groupKey"]) for x in eggs], [("5", "dairy")])
        self.assertEqual([x["quantity"] for x in bread], ["2"])
        self.assertEqual(len(giants), 2)  # overflow left unmerged safely
        # restore_all_to_buy also merges duplicates cleanly
        c.post(bb, json={"text": "Яйца", "quantity": "4"}, headers=CSRF)
        r_rest = c.post(f"{bb}/bulk", json={"action": "restore_all_to_buy"}, headers=CSRF)
        self.assertEqual(r_rest.status_code, 200)
        eggs2 = [x for x in r_rest.get_json()["items"] if x["text"].casefold() == "яйца"]
        self.assertEqual([(x["status"], x["quantity"]) for x in eggs2], [("to_buy", "9")])

    def test_v20_case2_conservation_and_zero_qty_non_numeric_unit_reject(self):
        c = self.active_user("v20_items")
        note = c.post("/api/notes", json={"type": "todo", "title": "v20"}, headers=CSRF).get_json()["note"]
        base = f"/api/notes/{note['id']}/items"

        # M3(a): to_buy "" (implicit 1) + bought "2", increase bought 2 -> 3 consumes to_buy row (total conserved: 3)
        c.post(base, json={"text": "Яблоки", "quantity": ""}, headers=CSRF)
        ab = c.post(base, json={"text": "Яблоки", "quantity": "2", "status": "bought"}, headers=CSRF).get_json()["item"]
        r1 = c.patch(f"{base}/{ab['id']}", json={"quantity": "3"}, headers=CSRF).get_json()
        apples = [(x["status"], x["quantity"]) for x in r1["items"] if x["text"] == "Яблоки"]
        self.assertEqual(apples, [("bought", "3")])

        # M3(a2): to_buy "" + bought "" -> increase bought "" -> "2" consumes to_buy row
        c.post(base, json={"text": "Груши", "quantity": ""}, headers=CSRF)
        gb = c.post(base, json={"text": "Груши", "quantity": "", "status": "bought"}, headers=CSRF).get_json()["item"]
        r2 = c.patch(f"{base}/{gb['id']}", json={"quantity": "2"}, headers=CSRF).get_json()
        pears = [(x["status"], x["quantity"]) for x in r2["items"] if x["text"] == "Груши"]
        self.assertEqual(pears, [("bought", "2")])

        # M3(b): to_buy "5 кг" + bought "10" -> reduce 10 -> 8 ("7 кг", "8") -> undo 8 -> 10 restores ("5 кг", "10")
        c.post(base, json={"text": "Мука", "quantity": "5 кг"}, headers=CSRF)
        fb = c.post(base, json={"text": "Мука", "quantity": "10", "status": "bought"}, headers=CSRF).get_json()["item"]
        r_down = c.patch(f"{base}/{fb['id']}", json={"quantity": "8"}, headers=CSRF).get_json()
        flour_down = [(x["status"], x["quantity"]) for x in r_down["items"] if x["text"] == "Мука"]
        self.assertEqual(flour_down, [("to_buy", "7 кг"), ("bought", "8")])
        r_up = c.patch(f"{base}/{fb['id']}", json={"quantity": "10"}, headers=CSRF).get_json()
        flour_up = [(x["status"], x["quantity"]) for x in r_up["items"] if x["text"] == "Мука"]
        self.assertEqual(flour_up, [("to_buy", "5 кг"), ("bought", "10")])

        # L2: 0-qty return with incompatible unit on non-numeric bought item ("пачка" -> "0 кг") returns 400
        pack = c.post(base, json={"text": "Масло", "quantity": "пачка", "status": "bought"}, headers=CSRF).get_json()["item"]
        self.assertErr(c.patch(f"{base}/{pack['id']}", json={"quantity": "0 кг"}, headers=CSRF), 400, "VALIDATION_ERROR")
        # Plain "0" still returns it to to_buy preserving "пачка"
        ok_ret = c.patch(f"{base}/{pack['id']}", json={"quantity": "0"}, headers=CSRF).get_json()
        self.assertEqual((ok_ret["item"]["status"], ok_ret["item"]["quantity"]), ("to_buy", "пачка"))

    def test_reorder_items_full_subset_noop_conflicts_and_auth(self):
        owner = self.active_user("reord_owner")
        reader = self.active_user("reord_reader")
        writer = self.active_user("reord_writer")
        stranger = self.active_user("reord_stranger")

        note = owner.post("/api/notes", json={"type": "todo", "title": "Порядок"}, headers=CSRF).get_json()["note"]
        text_note = owner.post("/api/notes", json={"type": "text", "title": "Текст"}, headers=CSRF).get_json()["note"]
        nid = note["id"]
        base = f"/api/notes/{nid}/items"
        reorder_url = f"{base}/reorder"

        owner.post(f"/api/notes/{nid}/shares", json={"username": "reord_reader", "permission": "read"}, headers=CSRF)
        owner.post(f"/api/notes/{nid}/shares", json={"username": "reord_writer", "permission": "write"}, headers=CSRF)

        # Create 5 to_buy items across groups + 3 bought items
        v1 = owner.post(base, json={"text": "Морковь", "groupKey": "vegetables"}, headers=CSRF).get_json()["item"]
        d1 = owner.post(base, json={"text": "Молоко", "groupKey": "dairy"}, headers=CSRF).get_json()["item"]
        v2 = owner.post(base, json={"text": "Огурцы", "groupKey": "vegetables"}, headers=CSRF).get_json()["item"]
        m1 = owner.post(base, json={"text": "Курица", "groupKey": "meat"}, headers=CSRF).get_json()["item"]
        v3 = owner.post(base, json={"text": "Томаты", "groupKey": "vegetables"}, headers=CSRF).get_json()["item"]

        b1 = owner.post(base, json={"text": "Соль", "status": "bought"}, headers=CSRF).get_json()["item"]
        b2 = owner.post(base, json={"text": "Сахар", "status": "bought"}, headers=CSRF).get_json()["item"]
        b3 = owner.post(base, json={"text": "Мука", "status": "bought"}, headers=CSRF).get_json()["item"]

        # 1) Subset reorder (3 vegetables items while dairy & meat stay in their exact slots 1 & 3!)
        r_sub = owner.post(reorder_url, json={"status": "to_buy", "itemIds": [v3["id"], v1["id"], v2["id"]]}, headers=CSRF)
        self.assertEqual(r_sub.status_code, 200)
        sub_body = r_sub.get_json()
        self.assertTrue(sub_body["ok"])
        tb_after_sub = [x for x in sub_body["items"] if x["status"] == "to_buy"]
        bt_after_sub = [x for x in sub_body["items"] if x["status"] == "bought"]
        self.assertEqual([x["id"] for x in tb_after_sub], [v3["id"], d1["id"], v1["id"], m1["id"], v2["id"]])
        self.assertEqual([x["position"] for x in tb_after_sub], [1000.0, 2000.0, 3000.0, 4000.0, 5000.0])
        # Moved items bumped version to 2; unmoved d1, m1 and opposite column untouched (version == 1)
        by_id = {x["id"]: x for x in sub_body["items"]}
        self.assertEqual((by_id[v3["id"]]["version"], by_id[v1["id"]]["version"], by_id[v2["id"]]["version"]), (2, 2, 2))
        self.assertEqual((by_id[d1["id"]]["version"], by_id[m1["id"]]["version"]), (1, 1))
        self.assertEqual([(x["id"], x["version"]) for x in bt_after_sub],
                         [(b1["id"], 1), (b2["id"], 1), (b3["id"], 1)])

        # 2) No-op reorder (same relative order) -> 200 and zero version bumps
        r_noop = owner.post(reorder_url, json={"status": "todo", "itemIds": [v3["id"], v1["id"], v2["id"]]}, headers=CSRF)
        self.assertEqual(r_noop.status_code, 200)
        noop_by_id = {x["id"]: x for x in r_noop.get_json()["items"]}
        self.assertEqual((noop_by_id[v3["id"]]["version"], noop_by_id[v1["id"]]["version"], noop_by_id[v2["id"]]["version"]),
                         (2, 2, 2))

        # 3) Full reorder in to_buy (via write collaborator) and in bought (via status alias "done")
        r_full_tb = writer.post(reorder_url,
                                json={"status": "to_buy", "itemIds": [m1["id"], v2["id"], v3["id"], d1["id"], v1["id"]]},
                                headers=CSRF)
        self.assertEqual(r_full_tb.status_code, 200)
        self.assertEqual([x["id"] for x in r_full_tb.get_json()["items"] if x["status"] == "to_buy"],
                         [m1["id"], v2["id"], v3["id"], d1["id"], v1["id"]])

        r_full_bt = owner.post(reorder_url, json={"status": "done", "itemIds": [b3["id"], b1["id"], b2["id"]]}, headers=CSRF)
        self.assertEqual(r_full_bt.status_code, 200)
        bt_items = [x for x in r_full_bt.get_json()["items"] if x["status"] == "bought"]
        self.assertEqual([(x["id"], x["position"], x["version"]) for x in bt_items],
                         [(b3["id"], 1000.0, 2), (b1["id"], 2000.0, 2), (b2["id"], 3000.0, 2)])

        # Persists cleanly across GET /api/notes/<id>
        detail = owner.get(f"/api/notes/{nid}").get_json()["note"]
        self.assertEqual([x["id"] for x in detail["items"] if x["status"] == "to_buy"],
                         [m1["id"], v2["id"], v3["id"], d1["id"], v1["id"]])
        self.assertEqual([x["id"] for x in detail["items"] if x["status"] == "bought"],
                         [b3["id"], b1["id"], b2["id"]])

        # 4) Access control & note-type checks
        self.assertErr(reader.post(reorder_url, json={"status": "to_buy", "itemIds": [m1["id"]]}, headers=CSRF),
                       403, "FORBIDDEN")
        self.assertErr(stranger.post(reorder_url, json={"status": "to_buy", "itemIds": [m1["id"]]}, headers=CSRF),
                       404, "NOT_FOUND")
        self.assertErr(owner.post(f"/api/notes/{text_note['id']}/items/reorder",
                                  json={"status": "to_buy", "itemIds": [1]}, headers=CSRF),
                       400, "NOT_TODO_LIST")

        # 5) Validation errors (status & itemIds)
        for bad_payload in (
            {},
            {"itemIds": [m1["id"]]},
            {"status": "bogus", "itemIds": [m1["id"]]},
            {"status": 1, "itemIds": [m1["id"]]},
            {"status": "to_buy"},
            {"status": "to_buy", "itemIds": []},
            {"status": "to_buy", "itemIds": "123"},
            {"status": "to_buy", "itemIds": [m1["id"], m1["id"]]},
            {"status": "to_buy", "itemIds": [True]},
            {"status": "to_buy", "itemIds": [False]},
            {"status": "to_buy", "itemIds": [str(m1["id"])]},
            {"status": "to_buy", "itemIds": [1.5]},
            {"status": "to_buy", "itemIds": [0]},
            {"status": "to_buy", "itemIds": [-1]},
            {"status": "to_buy", "itemIds": [2 ** 53 + 1]},
            {"status": "to_buy", "itemIds": list(range(1, 1002))},
        ):
            self.assertErr(owner.post(reorder_url, json=bad_payload, headers=CSRF), 400, "VALIDATION_ERROR")

        # 6) Conflicts (item in opposite column, deleted item, item from another note) -> 409 REORDER_CONFLICT
        self.assertErr(owner.post(reorder_url, json={"status": "to_buy", "itemIds": [m1["id"], b1["id"]]}, headers=CSRF),
                       409, "REORDER_CONFLICT")
        self.assertErr(owner.post(reorder_url, json={"status": "bought", "itemIds": [v1["id"]]}, headers=CSRF),
                       409, "REORDER_CONFLICT")
        other_note = owner.post("/api/notes", json={"type": "todo"}, headers=CSRF).get_json()["note"]
        other_it = owner.post(f"/api/notes/{other_note['id']}/items", json={"text": "Чужой"}, headers=CSRF).get_json()["item"]
        self.assertErr(owner.post(reorder_url, json={"status": "to_buy", "itemIds": [other_it["id"]]}, headers=CSRF),
                       409, "REORDER_CONFLICT")
        owner.delete(f"{base}/{v1['id']}", headers=CSRF)
        self.assertErr(owner.post(reorder_url, json={"status": "to_buy", "itemIds": [m1["id"], v1["id"]]}, headers=CSRF),
                       409, "REORDER_CONFLICT")


class SharingTests(Base):
    def setUp(self):
        super().setUp()
        self.owner = self.active_user("owner")
        self.reader = self.active_user("reader")
        self.writer = self.active_user("writer")
        self.stranger = self.active_user("stranger")
        self.note = self.owner.post("/api/notes", json={"type": "shopping", "title": "Общий список"},
                                    headers=CSRF).get_json()["note"]
        self.nid = self.note["id"]
        self.item = self.owner.post(f"/api/notes/{self.nid}/items", json={"text": "тайный товар"},
                                    headers=CSRF).get_json()["item"]
        r = self.owner.post(f"/api/notes/{self.nid}/shares", json={"username": "READER", "permission": "read"},
                            headers=CSRF)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.owner.post(f"/api/notes/{self.nid}/shares", json={"username": "writer", "permission": "write"},
                        headers=CSRF)

    def test_share_entries_contacts_and_summaries(self):
        shares = self.owner.get(f"/api/notes/{self.nid}/shares").get_json()["shares"]
        self.assertEqual([(s["username"], s["permission"]) for s in shares], [("reader", "read"), ("writer", "write")])
        self.assertEqual(sorted(shares[0]), ["createdAt", "permission", "username"])
        contacts = self.owner.get("/api/contacts").get_json()["contacts"]
        self.assertEqual([x["username"] for x in contacts], ["reader", "writer"])
        own = self.owner.get(f"/api/notes/{self.nid}").get_json()["note"]
        self.assertEqual((own["shareCount"], len(own["shares"]), own["isOwner"]), (2, 2, True))
        rn = self.reader.get(f"/api/notes/{self.nid}").get_json()["note"]
        self.assertEqual((rn["isOwner"], rn["permission"], rn["ownerUsername"], rn["shareCount"], rn["shares"]),
                         (False, "read", "owner", 0, []))
        self.assertEqual([i["text"] for i in rn["items"]], ["тайный товар"])
        lst = self.reader.get("/api/notes?scope=shared").get_json()["notes"]
        self.assertEqual([n["id"] for n in lst], [self.nid])
        self.assertEqual(self.reader.get("/api/notes?scope=mine").get_json()["notes"], [])
        self.assertEqual([n["id"] for n in self.reader.get("/api/notes?q=OWNER").get_json()["notes"]], [self.nid])
        self.assertEqual([n["id"] for n in self.reader.get("/api/notes?q=ТАЙНЫЙ").get_json()["notes"]], [self.nid])
        self.assertEqual(self.owner.get("/api/notes?scope=shared").get_json()["notes"], [])

    def test_read_permission_enforced(self):
        r, n, it = self.reader, f"/api/notes/{self.nid}", f"/api/notes/{self.nid}/items/{self.item['id']}"
        for resp in (r.patch(n, json={"title": "hacked"}, headers=CSRF),
                     r.patch(n, json={"content": "x", "pinned": True}, headers=CSRF),
                     r.patch(n, json={"color": "rose"}, headers=CSRF),
                     r.delete(n, headers=CSRF),
                     r.post(f"{n}/items", json={"text": "inject"}, headers=CSRF),
                     r.patch(it, json={"status": "bought"}, headers=CSRF),
                     r.delete(it, headers=CSRF),
                     r.post(f"{n}/items/bulk", json={"action": "clear_bought"}, headers=CSRF),
                     r.get(f"{n}/shares"),
                     r.post(f"{n}/shares", json={"username": "stranger", "permission": "write"}, headers=CSRF),
                     r.delete(f"{n}/shares/writer", headers=CSRF)):
            self.assertErr(resp, 403, "FORBIDDEN")
        note = self.owner.get(n).get_json()["note"]
        self.assertEqual((note["title"], note["pinned"], len(note["items"]), note["shareCount"]),
                         ("Общий список", False, 1, 2))

    def test_personal_pin_for_recipients(self):
        n = f"/api/notes/{self.nid}"
        with self.db() as db:
            db.execute("UPDATE notes SET updated_at = '2020-01-01T00:00:00.000Z'")
        rp = self.reader.patch(n, json={"pinned": True}, headers=CSRF)
        self.assertEqual(rp.status_code, 200)
        self.assertTrue(rp.get_json()["note"]["pinned"])
        self.assertEqual(rp.get_json()["note"]["updatedAt"], "2020-01-01T00:00:00.000Z")
        self.assertFalse(self.owner.get(n).get_json()["note"]["pinned"])
        self.assertFalse(self.writer.get(n).get_json()["note"]["pinned"])
        self.assertTrue(self.reader.get("/api/notes").get_json()["notes"][0]["pinned"])
        self.owner.patch(n, json={"pinned": True}, headers=CSRF)
        self.assertTrue(self.owner.get(n).get_json()["note"]["pinned"])
        self.writer.patch(n, json={"pinned": False}, headers=CSRF)
        self.assertTrue(self.owner.get(n).get_json()["note"]["pinned"])

    def test_write_permission_allows_editing_not_owner_actions(self):
        w, n = self.writer, f"/api/notes/{self.nid}"
        self.assertEqual(w.patch(n, json={"title": "Изменено", "color": "amber"}, headers=CSRF).status_code, 200)
        it = w.post(f"{n}/items", json={"text": "хлеб"}, headers=CSRF)
        self.assertEqual(it.status_code, 201)
        iid = it.get_json()["item"]["id"]
        self.assertEqual(w.patch(f"{n}/items/{iid}", json={"status": "bought"}, headers=CSRF).status_code, 200)
        self.assertEqual(w.post(f"{n}/items/bulk", json={"action": "restore_all_to_buy"}, headers=CSRF).status_code, 200)
        self.assertEqual(w.delete(f"{n}/items/{iid}", headers=CSRF).status_code, 200)
        self.assertErr(w.delete(n, headers=CSRF), 403, "FORBIDDEN")
        self.assertErr(w.get(f"{n}/shares"), 403, "FORBIDDEN")
        self.assertErr(w.post(f"{n}/shares", json={"username": "stranger", "permission": "read"}, headers=CSRF),
                       403, "FORBIDDEN")
        self.assertEqual(self.owner.get(n).get_json()["note"]["title"], "Изменено")

    def test_stranger_gets_404_everywhere(self):
        s, n, it = self.stranger, f"/api/notes/{self.nid}", f"/api/notes/{self.nid}/items/{self.item['id']}"
        for resp in (s.get(n), s.patch(n, json={"pinned": True}, headers=CSRF), s.delete(n, headers=CSRF),
                     s.post(f"{n}/items", json={"text": "x"}, headers=CSRF),
                     s.patch(it, json={"text": "x"}, headers=CSRF), s.delete(it, headers=CSRF),
                     s.post(f"{n}/items/bulk", json={"action": "clear_bought"}, headers=CSRF),
                     s.get(f"{n}/shares"), s.post(f"{n}/shares", json={"username": "x_x", "permission": "read"},
                                                  headers=CSRF)):
            self.assertErr(resp, 404, "NOT_FOUND")
        self.assertEqual(s.get("/api/notes").get_json()["notes"], [])
        self.assertEqual(s.get("/api/notes?q=тайный").get_json()["notes"], [])
        # item id from another user's note via own note
        own = s.post("/api/notes", json={"type": "shopping"}, headers=CSRF).get_json()["note"]
        self.assertErr(s.patch(f"/api/notes/{own['id']}/items/{self.item['id']}", json={"text": "x"}, headers=CSRF),
                       404, "NOT_FOUND")
        self.assertErr(s.delete(f"/api/notes/{own['id']}/items/{self.item['id']}", headers=CSRF), 404, "NOT_FOUND")

    def test_share_validation_update_and_revoke(self):
        o, n = self.owner, f"/api/notes/{self.nid}/shares"
        for b in ({"username": "owner", "permission": "read"}, {"username": "OWNER", "permission": "read"},
                  {"username": "ab", "permission": "read"}, {"username": "bad name", "permission": "read"},
                  {"username": "-flag", "permission": "read"}, {"username": ".dot", "permission": "read"},
                  {"username": "_under", "permission": "read"},
                  {"username": "zed", "permission": "admin"}, {"username": "zed"}, {"permission": "read"}):
            self.assertErr(o.post(n, json=b, headers=CSRF), 400, "VALIDATION_ERROR")
        r = o.post(n, json={"username": "reader", "permission": "write"}, headers=CSRF).get_json()["shares"]
        self.assertEqual([(s["username"], s["permission"]) for s in r], [("reader", "write"), ("writer", "write")])
        self.assertEqual(self.reader.patch(f"/api/notes/{self.nid}", json={"title": "ok"}, headers=CSRF).status_code, 200)
        r = o.delete(f"{n}/READER", headers=CSRF).get_json()["shares"]
        self.assertEqual([s["username"] for s in r], ["writer"])
        self.assertErr(self.reader.get(f"/api/notes/{self.nid}"), 404, "NOT_FOUND")
        self.assertErr(o.delete(f"{n}/bad%20name", headers=CSRF), 400, "VALIDATION_ERROR")

    def test_pending_share_activates_on_provision_and_cascades_on_delete(self):
        o, n = self.owner, f"/api/notes/{self.nid}/shares"
        # 1) Pending share & anti-enumeration: existing and unknown usernames are normalized identically (lowercase)
        self.active_user("MixedCase")
        r_exist = o.post(n, json={"username": "MIXEDCASE", "permission": "read"}, headers=CSRF)
        r_ghost = o.post(n, json={"username": "Future_User", "permission": "read"}, headers=CSRF)
        self.assertEqual(r_exist.status_code, 200)
        self.assertEqual(r_ghost.status_code, 200)
        share_names = [s["username"] for s in r_ghost.get_json()["shares"]]
        self.assertIn("mixedcase", share_names)
        self.assertIn("future_user", share_names)
        self.assertNotIn("MixedCase", share_names)
        self.assertNotIn("Future_User", share_names)
        self.assertNotIn("exists", json.dumps(r_ghost.get_json()))
        fut = self.active_user("future_user")
        self.assertEqual([x["id"] for x in fut.get("/api/notes").get_json()["notes"]], [self.nid])
        with self.db() as db:
            uid = db.execute("SELECT id FROM users WHERE username = 'future_user'").fetchone()[0]
        with self.db() as db:
            U.delete_user(db, uid)
        shares = o.get(n).get_json()["shares"]
        self.assertNotIn("future_user", [s["username"].lower() for s in shares])
        # owner deletion removes the note for recipients
        with self.db() as db:
            oid = db.execute("SELECT id FROM users WHERE username = 'owner'").fetchone()[0]
        with self.db() as db:
            U.delete_user(db, oid)
        self.assertEqual(self.reader.get("/api/notes").get_json()["notes"], [])

    def test_contacts_crud(self):
        c = self.stranger
        r = c.post("/api/contacts", json={"username": "Zeta"}, headers=CSRF)
        self.assertEqual(r.status_code, 201)
        self.assertEqual(r.get_json()["contact"]["username"], "Zeta")
        r = c.post("/api/contacts", json={"username": "zeta"}, headers=CSRF)
        self.assertEqual(r.status_code, 200)
        c.post("/api/contacts", json={"username": "alpha"}, headers=CSRF)
        self.assertEqual([x["username"] for x in c.get("/api/contacts").get_json()["contacts"]], ["alpha", "Zeta"])
        for b in ({"username": "stranger"}, {"username": "x"}, {"username": "-flag"}, {"username": ".dot"},
                  {"username": "_under"}, {"username": 5}, {}):
            self.assertErr(c.post("/api/contacts", json=b, headers=CSRF), 400, "VALIDATION_ERROR")
        r = c.delete("/api/contacts/ZETA", headers=CSRF).get_json()
        self.assertEqual((r["ok"], [x["username"] for x in r["contacts"]]), (True, ["alpha"]))
        self.assertErr(c.delete("/api/contacts/a%20b", headers=CSRF), 400, "VALIDATION_ERROR")
        self.assertEqual(self.owner.get("/api/contacts").get_json()["contacts"][0]["username"], "reader")


class StandaloneSurfaceTests(Base):
    def test_internal_endpoints_not_exposed(self):
        c = self.client()
        for path in ("/internal", "/internal/users", "/internal/login"):
            self.assertErr(c.get(path, environ_base={"REMOTE_ADDR": "127.0.0.1"}), 404, "NOT_FOUND")
            for method in ("POST", "DELETE"):
                r = c.open(path, method=method, headers=CSRF, environ_base={"REMOTE_ADDR": "127.0.0.1"})
                self.assertIn(r.status_code, (404, 405), r.get_data(as_text=True))


class StaticTests(Base):
    def test_index_assets_and_headers(self):
        c = self.client()
        r = c.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.headers["Content-Type"], "text/html; charset=utf-8")
        self.assertIn("<title>Notes</title>", r.get_data(as_text=True))
        self.assertEqual(r.headers["Referrer-Policy"], "same-origin")
        self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])
        r.close()
        r = c.get("/js/app.js")
        self.assertEqual((r.status_code, r.headers["Content-Type"], r.headers["Cache-Control"]),
                         (200, "text/javascript; charset=utf-8", "no-cache"))
        js_etag = r.headers.get("ETag")
        self.assertTrue(js_etag)
        r.close()
        r304 = c.get("/js/app.js", headers={"If-None-Match": js_etag})
        self.assertEqual((r304.status_code, r304.headers["Cache-Control"], r304.get_data()),
                         (304, "no-cache", b""))
        r304.close()
        rcss = c.get("/styles.css")
        self.assertEqual((rcss.status_code, rcss.headers["Content-Type"], rcss.headers["Cache-Control"]),
                         (200, "text/css; charset=utf-8", "no-cache"))
        css_etag = rcss.headers.get("ETag")
        self.assertTrue(css_etag)
        rcss.close()
        rcss304 = c.get("/styles.css", headers={"If-None-Match": css_etag})
        self.assertEqual((rcss304.status_code, rcss304.headers["Cache-Control"], rcss304.get_data()),
                         (304, "no-cache", b""))
        rcss304.close()
        r = c.head("/js/app.js")
        self.assertEqual((r.status_code, r.get_data()), (200, b""))
        r.close()
        # Strict static serving: nested unknown paths return 404 (not index.html)
        self.assertErr(c.get("/some/route"), 404, "NOT_FOUND")
        self.assertErr(c.get("/one/two"), 404, "NOT_FOUND")
        self.assertErr(c.get("/missing.css"), 404, "NOT_FOUND")
        self.assertErr(c.post("/", headers=CSRF), 405, "METHOD_NOT_ALLOWED")
        self.assertErr(c.get("/internal"), 404, "NOT_FOUND")
        self.assertErr(c.get("/internal/nope"), 404, "NOT_FOUND")

    def test_traversal_hidden_ads_and_junction(self):
        c = self.client()
        for p in ("/../secret.txt", "/..%2fsecret.txt", "/%2e%2e/secret.txt", "/%2e%2e%2fsecret.txt",
                  "/..%5csecret.txt", "/%5c..%5csecret.txt", "/.hidden", "/%2ehidden", "/js/app.js::$DATA",
                  "/js/app.js%3a%3a$DATA", "/js/app.js.", "/js/app.js%20", "/%00", "/C:%5cWindows%5cwin.ini",
                  "/jlink/leak.txt", "/jlink%2fleak.txt", "/js/../../secret.txt"):
            r = c.get(p)
            body = r.get_data(as_text=True)
            r.close()
            self.assertNotIn("TOP-SECRET", body, p)
            self.assertNotIn("LEAKED", body, p)
            self.assertIn(r.status_code, (400, 404), f"{p} -> {r.status_code}")
        if self.junction:
            self.assertEqual(c.get("/jlink/leak.txt").status_code, 404)

    def test_missing_public_dir(self):
        app = create_app({"DB_PATH": self.db_path, "PUBLIC_DIR": os.path.join(self.tmp, "nope")})
        r = app.test_client().get("/")
        self.assertErr(r, 404, "NOT_FOUND")

    def test_group_webp_sprite_served_and_cached(self):
        import app as app_mod
        import groups as G

        real_pub = app_mod.DEFAULT_PUBLIC_DIR
        app = create_app({"DB_PATH": self.db_path, "PUBLIC_DIR": real_pub,
                          "COOKIE_SECURE": False, "TRUST_PROXY": False})
        client = app.test_client()
        self.assertEqual(len(G.BUILTIN_GROUPS), 16)
        sprite_path = os.path.join(real_pub, "img", "groups", "sprite.webp")
        self.assertTrue(os.path.isfile(sprite_path), sprite_path)

        # Unversioned WebP: served as image/webp with valid RIFF/WEBP header and short 5m cache
        r = client.get("/img/groups/sprite.webp")
        try:
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.headers["Content-Type"], "image/webp")
            self.assertIn("max-age=300", r.headers.get("Cache-Control", ""))
            self.assertNotIn("immutable", r.headers.get("Cache-Control", ""))
            data = r.get_data()
            self.assertEqual(data[:4], b"RIFF")
            self.assertEqual(data[8:12], b"WEBP")
        finally:
            r.close()

        # Versioned WebP (?v=21): served with 1-year immutable Cache-Control
        r_ver = client.get("/img/groups/sprite.webp?v=21")
        try:
            self.assertEqual(r_ver.status_code, 200)
            self.assertEqual(r_ver.headers["Content-Type"], "image/webp")
            self.assertEqual(r_ver.headers.get("Cache-Control"), "public, max-age=31536000, immutable")
        finally:
            r_ver.close()

        # HTML/JS/CSS keep Cache-Control: no-cache even with ?v=
        r_js = client.get("/js/app.js?v=21")
        try:
            self.assertEqual(r_js.status_code, 200)
            self.assertEqual(r_js.headers.get("Cache-Control"), "no-cache")
        finally:
            r_js.close()


class StartupTests(Base):
    def test_expired_sessions_purged_on_startup_and_schema(self):
        self.active_user("tom")
        with self.db() as db:
            db.execute("UPDATE sessions SET expires_at = '2000-01-01T00:00:00.000Z'")
        create_app({"DB_PATH": self.db_path, "PUBLIC_DIR": self.public})
        with self.db() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 0)
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], "wal")
            self.assertEqual(db.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            gen = db.execute("SELECT session_gen FROM users").fetchone()[0]
        self.assertGreater(gen, 1000)

    def test_legacy_shopping_db_migration(self):
        import sqlite3
        from db import init_db

        legacy_path = os.path.join(self.tmp, "legacy.db")
        now = U.now_iso()
        pw_hash = U.hash_password(NEW_PW)
        con = sqlite3.connect(legacy_path)
        try:
            con.executescript("""
                PRAGMA foreign_keys = ON;
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    must_change_password INTEGER NOT NULL DEFAULT 1,
                    session_gen INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    session_gen INTEGER NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE notes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    type TEXT NOT NULL CHECK(type IN ('text','shopping')),
                    title TEXT NOT NULL DEFAULT '',
                    content TEXT NOT NULL DEFAULT '',
                    pinned INTEGER NOT NULL DEFAULT 0,
                    color TEXT NOT NULL DEFAULT 'default',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE shopping_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    note_id INTEGER NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
                    text TEXT NOT NULL,
                    quantity TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL CHECK(status IN ('to_buy','bought')),
                    position REAL NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE user_contacts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    contact_username TEXT NOT NULL COLLATE NOCASE,
                    created_at TEXT NOT NULL,
                    UNIQUE(owner_user_id, contact_username)
                );
                CREATE TABLE note_shares (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    note_id INTEGER NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
                    target_username TEXT NOT NULL COLLATE NOCASE,
                    target_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                    permission TEXT NOT NULL CHECK(permission IN ('read','write')),
                    pinned INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(note_id, target_username)
                );
                CREATE INDEX idx_notes_user_pinned_updated ON notes(user_id, pinned, updated_at);
            """)
            con.execute("INSERT INTO users (id, username, password_hash, must_change_password, session_gen, created_at) "
                        "VALUES (1, 'alice', ?, 0, 111, ?), (2, 'bob', ?, 0, 222, ?)",
                        (pw_hash, now, pw_hash, now))
            con.execute("INSERT INTO notes (id, user_id, type, title, content, pinned, color, created_at, updated_at) "
                        "VALUES (5, 1, 'text', 'Текстовая', 'Привет', 1, 'sky', ?, ?), "
                        "       (10, 1, 'shopping', 'Старый список', '', 0, 'amber', ?, ?), "
                        "       (15, 1, 'text', 'Удалённая', '', 0, 'default', ?, ?)",
                        (now, now, now, now, now, now))
            con.execute("DELETE FROM notes WHERE id = 15")
            con.execute("INSERT INTO shopping_items (id, note_id, text, quantity, status, position, created_at, updated_at) "
                        "VALUES (101, 10, 'Молоко', '2 л', 'to_buy', 1000, ?, ?), "
                        "       (102, 10, 'Хлеб', '1 шт', 'bought', 1000, ?, ?)",
                        (now, now, now, now))
            con.execute("INSERT INTO note_shares (id, note_id, target_username, target_user_id, permission, pinned, created_at, updated_at) "
                        "VALUES (201, 10, 'bob', 2, 'write', 1, ?, ?), "
                        "       (202, 10, 'future_user', NULL, 'read', 0, ?, ?)",
                        (now, now, now, now))
            con.commit()
        finally:
            con.close()

        # Run migration twice (must be lossless and idempotent)
        init_db(legacy_path)
        init_db(legacy_path)

        with contextlib.closing(connect(legacy_path)) as db:
            ddl = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='notes'").fetchone()[0]
            self.assertIn("'todo'", ddl)
            idx = db.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_notes_user_pinned_updated'").fetchone()
            self.assertIsNotNone(idx)
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(db.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 3)
            notes = {r["id"]: dict(r) for r in db.execute("SELECT * FROM notes")}
            self.assertEqual(sorted(notes), [5, 10])
            self.assertEqual((notes[5]["type"], notes[5]["title"], notes[5]["content"], notes[5]["pinned"], notes[5]["version"]),
                             ("text", "Текстовая", "Привет", 1, 1))
            self.assertEqual((notes[10]["type"], notes[10]["title"], notes[10]["color"], notes[10]["version"]),
                             ("todo", "Старый список", "amber", 1))
            items = [dict(r) for r in db.execute("SELECT * FROM shopping_items ORDER BY id")]
            self.assertEqual([(i["id"], i["note_id"], i["text"], i["status"], i["group_key"], i["version"]) for i in items],
                             [(101, 10, "Молоко", "to_buy", "other", 1), (102, 10, "Хлеб", "bought", "other", 1)])
            shares = [dict(r) for r in db.execute("SELECT * FROM note_shares ORDER BY id")]
            self.assertEqual([(s["id"], s["note_id"], s["target_username"], s["target_user_id"], s["permission"], s["pinned"])
                              for s in shares],
                             [(201, 10, "bob", 2, "write", 1), (202, 10, "future_user", None, "read", 0)])
            seq = db.execute("SELECT seq FROM sqlite_sequence WHERE name='notes'").fetchone()[0]
            self.assertGreaterEqual(seq, 15)

        # Boot Flask app against migrated DB and verify full CRUD + FK cascade
        app = create_app({"DB_PATH": legacy_path, "PUBLIC_DIR": self.public,
                          "COOKIE_SECURE": False, "TRUST_PROXY": False, "RATE_LIMIT_MAX": 1000})
        app.testing = True
        alice = app.test_client()
        self.assertEqual(alice.post("/api/auth/login", json={"username": "alice", "password": NEW_PW},
                                    headers=CSRF).status_code, 200)
        d10 = alice.get("/api/notes/10").get_json()["note"]
        self.assertEqual(d10["type"], "todo")
        self.assertEqual(len(d10["items"]), 2)
        self.assertEqual([i["groupKey"] for i in d10["items"]], ["other", "other"])
        self.assertEqual(len(d10["groups"]), 16)
        self.assertEqual(len(d10["recentGroupKeys"]), 5)
        self.assertEqual(len(d10["shares"]), 2)
        new_todo = alice.post("/api/notes", json={"type": "todo", "title": "Новый ToDo"}, headers=CSRF).get_json()["note"]
        self.assertEqual(new_todo["type"], "todo")
        self.assertGreater(new_todo["id"], 15)  # old deleted id=15 not reused
        # Deleting migrated note still cascades to shopping_items and note_shares
        self.assertEqual(alice.delete("/api/notes/10", headers=CSRF).status_code, 200)
        with contextlib.closing(connect(legacy_path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM shopping_items WHERE note_id = 10").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM note_shares WHERE note_id = 10").fetchone()[0], 0)

    def test_v2_to_v3_lossless_migration(self):
        import sqlite3
        from db import init_db

        v2_path = os.path.join(self.tmp, "v2.db")
        now = U.now_iso()
        pw_hash = U.hash_password(NEW_PW)
        con = sqlite3.connect(v2_path)
        try:
            con.executescript("""
                PRAGMA foreign_keys = ON;
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    must_change_password INTEGER NOT NULL DEFAULT 1,
                    session_gen INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    session_gen INTEGER NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE notes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    type TEXT NOT NULL CHECK(type IN ('text','todo','shopping')),
                    title TEXT NOT NULL DEFAULT '',
                    content TEXT NOT NULL DEFAULT '',
                    pinned INTEGER NOT NULL DEFAULT 0,
                    color TEXT NOT NULL DEFAULT 'default',
                    version INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE shopping_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    note_id INTEGER NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
                    text TEXT NOT NULL,
                    quantity TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL CHECK(status IN ('to_buy','bought')),
                    position REAL NOT NULL DEFAULT 0,
                    version INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE user_contacts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    contact_username TEXT NOT NULL COLLATE NOCASE,
                    created_at TEXT NOT NULL,
                    UNIQUE(owner_user_id, contact_username)
                );
                CREATE TABLE note_shares (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    note_id INTEGER NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
                    target_username TEXT NOT NULL COLLATE NOCASE,
                    target_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                    permission TEXT NOT NULL CHECK(permission IN ('read','write')),
                    pinned INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(note_id, target_username)
                );
                PRAGMA user_version = 2;
            """)
            con.execute("INSERT INTO users (id, username, password_hash, must_change_password, session_gen, created_at) "
                        "VALUES (1, 'v2user', ?, 0, 555, ?)", (pw_hash, now))
            con.execute("INSERT INTO notes (id, user_id, type, title, content, pinned, color, version, created_at, updated_at) "
                        "VALUES (7, 1, 'todo', 'Список v2', '', 0, 'emerald', 3, ?, ?)", (now, now))
            con.execute("INSERT INTO shopping_items (id, note_id, text, quantity, status, position, version, created_at, updated_at) "
                        "VALUES (50, 7, 'Кефир', '1 л', 'to_buy', 1000, 4, ?, ?)", (now, now))
            con.commit()
        finally:
            con.close()

        init_db(v2_path)
        init_db(v2_path)

        with contextlib.closing(connect(v2_path)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 3)
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            row = db.execute("SELECT * FROM shopping_items WHERE id = 50").fetchone()
            self.assertEqual((row["text"], row["quantity"], row["group_key"], row["version"]),
                             ("Кефир", "1 л", "other", 4))
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue({"custom_groups", "user_recent_groups"}.issubset(tables))
            idx = db.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name='idx_recent_groups_user_seq'").fetchone()
            self.assertIsNotNone(idx)


class GroupsTests(Base):
    def test_builtin_groups_custom_crud_distinct_colors_and_limits(self):
        import re
        import groups as G

        c = self.active_user("grp_owner")
        other_u = self.active_user("grp_other")

        # 1) Exact 16 built-ins including "deli" («Гастрономия») right after "meat" and "other" («Прочее»)
        r0 = c.get("/api/groups")
        self.assertEqual(r0.status_code, 200)
        d0 = r0.get_json()
        self.assertEqual(len(d0["groups"]), 16)
        self.assertEqual(
            [(g["key"], g["name"], g["color"], g["builtin"], g["isOwner"]) for g in d0["groups"]],
            [(k, n, col, True, False) for k, n, col in G.BUILTIN_GROUPS],
        )
        keys_order = [g["key"] for g in d0["groups"]]
        self.assertEqual(keys_order[keys_order.index("meat") + 1], "deli")
        self.assertEqual(keys_order[keys_order.index("deli") + 1], "fish")
        self.assertEqual(d0["recentGroupKeys"], ["vegetables", "fruits", "dairy", "bakery", "meat"])

        # 2) Validation errors on POST /api/groups & DELETE /api/groups/<id>
        for bad_body in ({}, {"name": ""}, {"name": "   "}, {"name": "x" * 49}, {"name": 123}, {"name": None}):
            self.assertErr(c.post("/api/groups", json=bad_body, headers=CSRF), 400, "VALIDATION_ERROR")
        r_surr = c.post("/api/groups", data='{"name": "bad\\ud800"}'.encode("utf-8"),
                        headers=CSRF, content_type="application/json")
        self.assertErr(r_surr, 400, "VALIDATION_ERROR")
        for bad_id in ("other", "vegetables", "custom:1", "0", "-1", "abc"):
            self.assertErr(c.delete(f"/api/groups/{bad_id}", headers=CSRF), 400, "VALIDATION_ERROR")
        self.assertErr(c.delete("/api/groups/99999", headers=CSRF), 404, "NOT_FOUND")

        # 3) Collision with built-in names (case-insensitive Cyrillic) -> 409 GROUP_EXISTS
        for dup_name in ("Овощи и зелень", "ОВОЩИ И ЗЕЛЕНЬ", "  прочее  ", "молочка и яйца",
                         "Гастрономия", "ГАСТРОНОМИЯ"):
            self.assertErr(c.post("/api/groups", json={"name": dup_name}, headers=CSRF), 409, "GROUP_EXISTS")

        # 4) Create 25 custom groups -> all 25 get distinct #rrggbb hex colors (16 palette + 9 golden-angle HSL)
        hex_re = re.compile(r"^#[0-9a-f]{6}$")
        created = []
        for idx in range(25):
            r = c.post("/api/groups", json={"name": f"  Кастом-{idx:02d}  "}, headers=CSRF)
            self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
            body = r.get_json()
            grp = body["group"]
            self.assertRegex(grp["key"], r"^custom:[1-9]\d*$")
            self.assertEqual(grp["name"], f"Кастом-{idx:02d}")
            self.assertRegex(grp["color"], hex_re)
            self.assertFalse(grp["builtin"])
            self.assertTrue(grp["isOwner"])
            self.assertEqual(body["recentGroupKeys"][0], grp["key"])
            self.assertEqual(len(body["recentGroupKeys"]), 5)
            created.append(grp)
        colors = [g["color"] for g in created]
        self.assertEqual(len(set(colors)), 25)
        self.assertEqual(colors[:16], list(G.CUSTOM_PALETTE))

        # 5) Collision with own custom group (Cyrillic case-insensitive) -> 409; other user CAN create same name
        self.assertErr(c.post("/api/groups", json={"name": "кастом-00"}, headers=CSRF), 409, "GROUP_EXISTS")
        other_dup = other_u.post("/api/groups", json={"name": "Кастом-00"}, headers=CSRF)
        self.assertEqual(other_dup.status_code, 201)
        self.assertTrue(other_dup.get_json()["group"]["isOwner"])

        # 6) Other user cannot delete grp_owner's custom group -> 404
        g0_id = int(created[0]["key"].split(":")[1])
        self.assertErr(other_u.delete(f"/api/groups/{g0_id}", headers=CSRF), 404, "NOT_FOUND")

        # 7) Deleting custom group resets items using it to "other" and removes it from recentGroupKeys
        note = c.post("/api/notes", json={"type": "todo", "title": "Тест удаления"}, headers=CSRF).get_json()["note"]
        g24_key = created[24]["key"]
        g24_id = int(g24_key.split(":")[1])
        it = c.post(f"/api/notes/{note['id']}/items",
                    json={"text": "Палатка", "groupKey": g24_key}, headers=CSRF).get_json()["item"]
        self.assertEqual(it["groupKey"], g24_key)
        del_r = c.delete(f"/api/groups/{g24_id}", headers=CSRF)
        self.assertEqual(del_r.status_code, 200)
        del_body = del_r.get_json()
        self.assertTrue(del_body["ok"])
        self.assertNotIn(g24_key, [g["key"] for g in del_body["groups"]])
        self.assertNotIn(g24_key, del_body["recentGroupKeys"])
        self.assertEqual(len(del_body["recentGroupKeys"]), 5)
        refreshed = c.get(f"/api/notes/{note['id']}").get_json()["note"]
        self.assertEqual(refreshed["items"][0]["groupKey"], "other")

        # 8) MAX_CUSTOM_GROUPS = 100 enforced cleanly
        with self.db() as db:
            uid = db.execute("SELECT id FROM users WHERE username = 'grp_other'").fetchone()[0]
            now = U.now_iso()
            db.executemany(
                "INSERT INTO custom_groups (user_id, name, color, created_at) VALUES (?, ?, ?, ?)",
                [(uid, f"fill-{k}", f"#{k:06x}", now) for k in range(99)])
        self.assertErr(other_u.post("/api/groups", json={"name": "Лишняя"}, headers=CSRF), 400, "LIMIT_EXCEEDED")

    def test_recent_group_keys_mru_padding_and_item_interactions(self):
        c = self.active_user("grp_mru")
        note = c.post("/api/notes", json={"type": "todo", "title": "Поход"}, headers=CSRF).get_json()["note"]
        base = f"/api/notes/{note['id']}/items"

        # Default note detail has 16 groups and 5 default recents
        self.assertEqual(len(note["groups"]), 16)
        self.assertEqual(note["recentGroupKeys"], ["vegetables", "fruits", "dairy", "bakery", "meat"])

        # Adding without groupKey defaults to "other" and does NOT pollute recents
        r_plain = c.post(base, json={"text": "Фонарик"}, headers=CSRF)
        self.assertEqual(r_plain.status_code, 201)
        self.assertEqual(r_plain.get_json()["item"]["groupKey"], "other")
        self.assertEqual(r_plain.get_json()["recentGroupKeys"][0], "other")  # padded from note's used items since 0 recents!

        # Create a custom group "Дача" and use 6 distinct groups -> MRU top-5 tracks last 5 in order
        cg = c.post("/api/groups", json={"name": "Дача", "noteId": note["id"]}, headers=CSRF).get_json()["group"]
        cg_key = cg["key"]
        for idx, gk in enumerate(("fish", "drinks", "sweets", "frozen", "pets", "hardware")):
            resp = c.post(base, json={"text": f"Пункт-{idx}", "groupKey": gk}, headers=CSRF)
            self.assertEqual(resp.status_code, 201)
            self.assertEqual(resp.get_json()["item"]["groupKey"], gk)
        # Re-use custom group via PATCH -> moves to index 0 of recentGroupKeys, increments version, checks expectedVersion
        plain_id = r_plain.get_json()["item"]["id"]
        self.assertErr(c.patch(f"{base}/{plain_id}", json={"groupKey": cg_key, "expectedVersion": 99}, headers=CSRF),
                       409, "VERSION_CONFLICT")
        self.assertErr(c.patch(f"{base}/{plain_id}", json={"groupKey": "bogus"}, headers=CSRF), 400, "VALIDATION_ERROR")
        self.assertErr(c.post(base, json={"text": "X", "groupKey": "custom:999999"}, headers=CSRF),
                       400, "VALIDATION_ERROR")
        p_grp = c.patch(f"{base}/{plain_id}", json={"groupKey": cg_key, "expectedVersion": 1}, headers=CSRF)
        self.assertEqual(p_grp.status_code, 200)
        pb = p_grp.get_json()
        self.assertEqual((pb["item"]["groupKey"], pb["item"]["version"]), (cg_key, 2))
        self.assertEqual(pb["recentGroupKeys"], [cg_key, "hardware", "pets", "frozen", "sweets"])

        # Duplicate merge group rules:
        # a) Existing "other" upgraded to explicit non-"other" ("dairy")
        m1 = c.post(base, json={"text": "Сыр", "quantity": "2 шт"}, headers=CSRF).get_json()["item"]
        self.assertEqual(m1["groupKey"], "other")
        m2 = c.post(base, json={"text": "сыр", "quantity": "3 шт", "groupKey": "dairy"}, headers=CSRF)
        self.assertEqual((m2.status_code, m2.get_json()["merged"], m2.get_json()["item"]["quantity"],
                          m2.get_json()["item"]["groupKey"]), (200, True, "5 шт", "dairy"))
        # b) Omitted groupKey or explicit "other" keeps existing "dairy"
        m3 = c.post(base, json={"text": "СЫР", "quantity": "1 шт"}, headers=CSRF)
        self.assertEqual((m3.status_code, m3.get_json()["item"]["quantity"], m3.get_json()["item"]["groupKey"]),
                         (200, "6 шт", "dairy"))
        m4 = c.post(base, json={"text": "Сыр", "quantity": "1 шт", "groupKey": "other"}, headers=CSRF)
        self.assertEqual((m4.status_code, m4.get_json()["item"]["quantity"], m4.get_json()["item"]["groupKey"]),
                         (200, "7 шт", "dairy"))
        # c) Explicit different non-"other" overrides existing group
        m5 = c.post(base, json={"text": "Сыр", "quantity": "1 шт", "groupKey": "grocery"}, headers=CSRF)
        self.assertEqual((m5.status_code, m5.get_json()["item"]["quantity"], m5.get_json()["item"]["groupKey"]),
                         (200, "8 шт", "grocery"))

        # Partial quantity split preserves & copies groupKey onto newly created bought AND remainder rows
        sp1 = c.patch(f"{base}/{m1['id']}", json={"status": "bought", "quantity": "5 шт"}, headers=CSRF).get_json()
        bought_id = sp1["item"]["id"]
        self.assertEqual((sp1["item"]["groupKey"], sp1["item"]["quantity"]), ("grocery", "5 шт"))
        rem_row = next(x for x in sp1["items"] if x["id"] == m1["id"])
        self.assertEqual((rem_row["status"], rem_row["quantity"], rem_row["groupKey"]), ("to_buy", "3 шт", "grocery"))

        # Partial split from bought-only item creates new to_buy remainder with same custom groupKey
        b_only = c.post(base, json={"text": "Доски", "quantity": "10 шт", "status": "bought", "groupKey": cg_key},
                        headers=CSRF).get_json()["item"]
        sp2 = c.patch(f"{base}/{b_only['id']}", json={"quantity": "6 шт"}, headers=CSRF).get_json()
        rem2 = next(x for x in sp2["items"] if x["id"] == sp2["remainderItemId"])
        self.assertEqual((sp2["item"]["groupKey"], rem2["status"], rem2["quantity"], rem2["groupKey"]),
                         (cg_key, "to_buy", "4 шт", cg_key))

        # Zero-quantity return to to_buy preserves groupKey
        b_zero = c.post(base, json={"text": "Гвозди", "quantity": "5 шт", "status": "bought", "groupKey": "hardware"},
                        headers=CSRF).get_json()["item"]
        rz = c.patch(f"{base}/{b_zero['id']}", json={"quantity": "0"}, headers=CSRF).get_json()
        self.assertEqual((rz["item"]["status"], rz["item"]["groupKey"]), ("to_buy", "hardware"))

        # Built-in "deli" («Гастрономия»): create, patch, and Cyrillic group-name search
        deli_it = c.post(base, json={"text": "Салями", "groupKey": "deli"}, headers=CSRF)
        self.assertEqual((deli_it.status_code, deli_it.get_json()["item"]["groupKey"]), (201, "deli"))
        deli_patched = c.patch(f"{base}/{b_zero['id']}", json={"groupKey": "deli"}, headers=CSRF)
        self.assertEqual((deli_patched.status_code, deli_patched.get_json()["item"]["groupKey"]), (200, "deli"))

        # Search by built-in and custom group names (Cyrillic case-insensitive)
        other_note = c.post("/api/notes", json={"type": "todo", "title": "Пустая"}, headers=CSRF).get_json()["note"]
        q_builtin = c.get("/api/notes?q=бакалея").get_json()["notes"]
        self.assertEqual([n["id"] for n in q_builtin], [note["id"]])
        q_deli = c.get("/api/notes?q=гастроном").get_json()["notes"]
        self.assertEqual([n["id"] for n in q_deli], [note["id"]])
        q_custom = c.get("/api/notes?q=ДАЧА").get_json()["notes"]
        self.assertEqual([n["id"] for n in q_custom], [note["id"]])
        self.assertNotIn(other_note["id"], [n["id"] for n in q_custom])

    def test_shared_note_custom_group_visibility_isolation_and_orphan_fallback(self):
        owner = self.active_user("sh_owner")
        reader = self.active_user("sh_reader")
        writer = self.active_user("sh_writer")
        stranger = self.active_user("sh_stranger")

        used_cg = owner.post("/api/groups", json={"name": "Ферма"}, headers=CSRF).get_json()["group"]
        priv_cg = owner.post("/api/groups", json={"name": "Секретная"}, headers=CSRF).get_json()["group"]
        writer_cg = writer.post("/api/groups", json={"name": "ОтПисателя"}, headers=CSRF).get_json()["group"]

        note = owner.post("/api/notes", json={"type": "todo", "title": "Общие дела"}, headers=CSRF).get_json()["note"]
        nid = note["id"]
        owner.post(f"/api/notes/{nid}/items", json={"text": "Творог", "groupKey": used_cg["key"]}, headers=CSRF)
        owner.post(f"/api/notes/{nid}/shares", json={"username": "sh_reader", "permission": "read"}, headers=CSRF)
        owner.post(f"/api/notes/{nid}/shares", json={"username": "sh_writer", "permission": "write"}, headers=CSRF)

        # Reader sees owner's USED custom group (isOwner=False) on note, NOT owner's private unused group
        rd = reader.get(f"/api/notes/{nid}").get_json()["note"]
        rd_keys = {g["key"]: g for g in rd["groups"]}
        self.assertIn(used_cg["key"], rd_keys)
        self.assertFalse(rd_keys[used_cg["key"]]["isOwner"])
        self.assertNotIn(priv_cg["key"], rd_keys)
        self.assertEqual(rd["items"][0]["groupKey"], used_cg["key"])

        # GET /api/groups?noteId=... checks access; stranger gets 404
        self.assertErr(stranger.get(f"/api/groups?noteId={nid}"), 404, "NOT_FOUND")
        self.assertErr(stranger.post("/api/groups", json={"name": "Хак", "noteId": nid}, headers=CSRF), 404, "NOT_FOUND")
        self.assertErr(reader.get("/api/groups?noteId=bad"), 400, "VALIDATION_ERROR")
        rg = reader.get(f"/api/groups?noteId={nid}").get_json()
        self.assertIn(used_cg["key"], [g["key"] for g in rg["groups"]])
        self.assertNotIn(priv_cg["key"], [g["key"] for g in rg["groups"]])

        # Writer can assign owner's shared-note custom group & own custom group, CANNOT assign owner's private group
        self.assertErr(writer.post(f"/api/notes/{nid}/items",
                                   json={"text": "Подмена", "groupKey": priv_cg["key"]}, headers=CSRF),
                       400, "VALIDATION_ERROR")
        w_used = writer.post(f"/api/notes/{nid}/items",
                             json={"text": "Сливки", "groupKey": used_cg["key"]}, headers=CSRF)
        self.assertEqual((w_used.status_code, w_used.get_json()["item"]["groupKey"]), (201, used_cg["key"]))
        # Writer's recentGroupKeys includes used_cg on this shared note, but does NOT leak it on writer's own note!
        self.assertEqual(w_used.get_json()["recentGroupKeys"][0], used_cg["key"])
        w_own_note = writer.post("/api/notes", json={"type": "todo", "title": "Личный"}, headers=CSRF).get_json()["note"]
        self.assertNotIn(used_cg["key"], w_own_note["recentGroupKeys"])
        self.assertNotIn(used_cg["key"], [g["key"] for g in w_own_note["groups"]])

        # Writer adds item with writer's own custom group -> owner sees it on shared note; deleting writer cleans it up
        w_it = writer.post(f"/api/notes/{nid}/items",
                           json={"text": "Кофе", "groupKey": writer_cg["key"]}, headers=CSRF).get_json()["item"]
        owner_view = owner.get(f"/api/notes/{nid}").get_json()["note"]
        self.assertIn(writer_cg["key"], [g["key"] for g in owner_view["groups"]])
        with self.db() as db:
            writer_uid = db.execute("SELECT id FROM users WHERE username = 'sh_writer'").fetchone()[0]
            U.delete_user(db, writer_uid)
        owner_after_del = owner.get(f"/api/notes/{nid}").get_json()["note"]
        coffee = next(x for x in owner_after_del["items"] if x["id"] == w_it["id"])
        self.assertEqual(coffee["groupKey"], "other")

        # Orphaned custom:<missing> group_key in DB is defensively normalized to "other" on GET & bulk
        with self.db() as db:
            db.execute("UPDATE shopping_items SET group_key = 'custom:888888' WHERE id = ?", (w_it["id"],))
        norm_note = owner.get(f"/api/notes/{nid}").get_json()["note"]
        self.assertEqual(next(x for x in norm_note["items"] if x["id"] == w_it["id"])["groupKey"], "other")
        bulk_items = owner.post(f"/api/notes/{nid}/items/bulk", json={"action": "move_all_to_bought"},
                                headers=CSRF).get_json()["items"]
        self.assertEqual(next(x for x in bulk_items if x["id"] == w_it["id"])["groupKey"], "other")

    def test_v16_group_normalization_and_delete_permissions_version_bump(self):
        # L5: NFC normalization, whitespace collapse, and Cc/Cf rejection on custom group names
        alice = self.active_user("v16_alice")
        bob = self.active_user("v16_bob")
        # NFD form of "Молочка и яйца" (й = и + U+0306) collides with built-in -> 409 GROUP_EXISTS
        self.assertErr(alice.post("/api/groups", json={"name": "Молочка и я\u0438\u0306ца"}, headers=CSRF),
                       409, "GROUP_EXISTS")
        # Collapsed internal spaces collide with built-in -> 409 GROUP_EXISTS
        self.assertErr(alice.post("/api/groups", json={"name": "  Овощи   и   зелень "}, headers=CSRF),
                       409, "GROUP_EXISTS")
        # Control / format chars (Cc / Cf) rejected -> 400 VALIDATION_ERROR
        for bad in ("Прочее\u200b", "Дача\n2", "Дача\x00", "Дача\u202e", "Дача\t2"):
            self.assertErr(alice.post("/api/groups", json={"name": bad}, headers=CSRF), 400, "VALIDATION_ERROR")

        # M1: Downgraded sharee deleting a custom group MUST NOT mutate owner's item row in DB,
        #     while writable notes DO bump item version & touch note updated_at!
        bob_cg = bob.post("/api/groups", json={"name": "ОтБоба"}, headers=CSRF).get_json()["group"]
        bob_gid = int(bob_cg["key"].split(":")[1])
        alice_note = alice.post("/api/notes", json={"type": "todo", "title": "У Алисы"}, headers=CSRF).get_json()["note"]
        bob_note = bob.post("/api/notes", json={"type": "todo", "title": "У Боба"}, headers=CSRF).get_json()["note"]
        alice.post(f"/api/notes/{alice_note['id']}/shares", json={"username": "v16_bob", "permission": "write"}, headers=CSRF)
        a_it = bob.post(f"/api/notes/{alice_note['id']}/items",
                        json={"text": "Сыр", "groupKey": bob_cg["key"]}, headers=CSRF).get_json()["item"]
        b_it = bob.post(f"/api/notes/{bob_note['id']}/items",
                        json={"text": "Хлеб", "groupKey": bob_cg["key"]}, headers=CSRF).get_json()["item"]
        # Downgrade Bob to read-only on Alice's note and freeze timestamps to detect touch()
        alice.post(f"/api/notes/{alice_note['id']}/shares", json={"username": "v16_bob", "permission": "read"}, headers=CSRF)
        with self.db() as db:
            db.execute("UPDATE notes SET updated_at = '2020-01-01T00:00:00.000Z' WHERE id IN (?, ?)",
                       (alice_note["id"], bob_note["id"]))
        self.assertEqual(bob.delete(f"/api/groups/{bob_gid}", headers=CSRF).status_code, 200)
        with self.db() as db:
            # Bob's own note: item reset to 'other', version bumped 1->2, note touched
            b_row = db.execute("SELECT group_key, version FROM shopping_items WHERE id = ?", (b_it["id"],)).fetchone()
            b_note_upd = db.execute("SELECT updated_at FROM notes WHERE id = ?", (bob_note["id"],)).fetchone()[0]
            self.assertEqual((b_row["group_key"], int(b_row["version"])), ("other", 2))
            self.assertNotEqual(b_note_upd, "2020-01-01T00:00:00.000Z")
            # Alice's note (Bob only has read): DB row untouched (version stays 1, updated_at stays frozen)
            a_row = db.execute("SELECT group_key, version FROM shopping_items WHERE id = ?", (a_it["id"],)).fetchone()
            a_note_upd = db.execute("SELECT updated_at FROM notes WHERE id = ?", (alice_note["id"],)).fetchone()[0]
            self.assertEqual((a_row["group_key"], int(a_row["version"])), (bob_cg["key"], 1))
            self.assertEqual(a_note_upd, "2020-01-01T00:00:00.000Z")
        # Alice's API view still renders the orphaned group safely as "other"
        a_view = alice.get(f"/api/notes/{alice_note['id']}").get_json()["note"]
        self.assertEqual(next(x for x in a_view["items"] if x["id"] == a_it["id"])["groupKey"], "other")
        # L3 (#146): orphaned custom group key matches search for «Прочее»
        q_other = alice.get("/api/notes?q=Прочее").get_json()["notes"]
        self.assertIn(alice_note["id"], [n["id"] for n in q_other])

        # H1 (#146): zero-note attacker triggers 0 cf_contains calls on victim's private notes across all scopes
        import db as db_mod
        from unittest import mock

        victim = self.active_user("v20_victim")
        attacker = self.active_user("v20_attacker")
        for idx in range(5):
            vn = victim.post("/api/notes", json={"type": "todo", "title": f"Secret-{idx}", "content": "needle_secret"},
                             headers=CSRF).get_json()["note"]
            victim.post(f"/api/notes/{vn['id']}/items", json={"text": f"PrivateItem-{idx}"}, headers=CSRF)
        orig_cf = db_mod._cf_contains
        calls = []

        def spy_cf(hay, needle):
            calls.append((hay, needle))
            return orig_cf(hay, needle)

        with mock.patch.object(db_mod, "_cf_contains", side_effect=spy_cf):
            for scope in ("all", "mine", "shared"):
                res = attacker.get(f"/api/notes?scope={scope}&q=needle_secret")
                self.assertEqual((res.status_code, res.get_json()["notes"]), (200, []))
            self.assertEqual(calls, [], f"expected 0 cross-tenant cf_contains calls, got {len(calls)}")
            # Sanity: spy actually fires when searching the owner's own notes
            vres = victim.get("/api/notes?scope=mine&q=needle_secret")
            self.assertEqual(len(vres.get_json()["notes"]), 5)
            self.assertGreater(len(calls), 0)

        # M1b: delete_user resets shared items, bumps version, and touches affected notes
        bob_cg2 = bob.post("/api/groups", json={"name": "ПередУдалением"}, headers=CSRF).get_json()["group"]
        alice.post(f"/api/notes/{alice_note['id']}/shares", json={"username": "v16_bob", "permission": "write"}, headers=CSRF)
        a_it2 = bob.post(f"/api/notes/{alice_note['id']}/items",
                         json={"text": "Чай", "groupKey": bob_cg2["key"]}, headers=CSRF).get_json()["item"]
        with self.db() as db:
            db.execute("UPDATE notes SET updated_at = '2020-01-01T00:00:00.000Z' WHERE id = ?", (alice_note["id"],))
            bob_uid = db.execute("SELECT id FROM users WHERE username = 'v16_bob'").fetchone()[0]
            U.delete_user(db, bob_uid)
            row2 = db.execute("SELECT group_key, version FROM shopping_items WHERE id = ?", (a_it2["id"],)).fetchone()
            upd2 = db.execute("SELECT updated_at FROM notes WHERE id = ?", (alice_note["id"],)).fetchone()[0]
        self.assertEqual((row2["group_key"], int(row2["version"])), ("other", 2))
        self.assertNotEqual(upd2, "2020-01-01T00:00:00.000Z")


class ManageCliTests(Base):
    def test_cli_create_reset_delete(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout

        import manage
        old_env = os.environ.get("NOTES_DB")
        os.environ["NOTES_DB"] = self.db_path
        try:
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(manage.main(["create-user", "cli_user", "--gen-password"]), 0)
            pw = out.getvalue().strip().splitlines()[-1].split(": ", 1)[1]
            self.assertEqual(len(pw), 16)
            self.assertEqual(self.login(self.client(), "cli_user", pw).status_code, 200)
            old_stdin = sys.stdin
            sys.stdin = io.StringIO("Stdin-pass-123\n")
            try:
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(manage.main(["reset-password", "cli_user", "--password-stdin"]), 0)
            finally:
                sys.stdin = old_stdin
            self.assertEqual(self.login(self.client(), "cli_user", "Stdin-pass-123").status_code, 200)
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(manage.main(["list"]), 0)
                self.assertEqual(manage.main(["list", "--yes"]), 2)
                self.assertEqual(manage.main(["list", "-a"]), 2)
                self.assertEqual(manage.main(["list", "extra"]), 2)
                self.assertEqual(manage.main(["create-user", "cli_user", "--gen-password"]), 1)
                self.assertEqual(manage.main(["create-user", "bad!name", "--gen-password"]), 1)
                self.assertEqual(manage.main(["create-user", ".dotuser", "--gen-password"]), 1)
                self.assertEqual(manage.main(["create-user", "_underuser", "--gen-password"]), 1)
                self.assertEqual(manage.main(["create-user", "-flag", "--gen-password"]), 2)
                self.assertEqual(manage.main(["create-user", "--yes", "--gen-password"]), 2)
                self.assertEqual(manage.main(["create-user", "gooduser", "--yes", "--gen-password"]), 2)
                self.assertEqual(manage.main(["create-user", "gooduser", "-g"]), 2)
                self.assertEqual(manage.main(["create-user", "gooduser", "--gen-password", "--gen-password"]), 2)
                self.assertEqual(manage.main(["create-user", "x", "--password-stdin", "--gen-password"]), 2)
                self.assertEqual(manage.main(["reset-password", "cli_user", "--yes"]), 2)
                self.assertEqual(manage.main(["delete-user", "cli_user", "--gen-password"]), 2)
                self.assertEqual(manage.main(["bogus"]), 2)
                self.assertEqual(manage.main(["delete-user", "cli_user", "--yes"]), 0)
                self.assertEqual(manage.main(["delete-user", "cli_user", "--yes"]), 1)
        finally:
            if old_env is None:
                os.environ.pop("NOTES_DB", None)
            else:
                os.environ["NOTES_DB"] = old_env


if __name__ == "__main__":
    unittest.main()
