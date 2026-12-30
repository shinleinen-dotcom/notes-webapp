"""Unit & integration tests for server/backup.py (AES-256-GCM, SigV4 S3/R2, retention, restore)."""
import contextlib
import datetime
import hashlib
import hmac
import http.server
import io
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.parse
import xml.sax.saxutils as xmlutils

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "server"))

import backup  # noqa: E402
import db as notes_db  # noqa: E402
import users as notes_users  # noqa: E402


class MockS3State:
    """In-memory S3 server verifying AWS SigV4 signatures, HEAD, pagination, retries, broken error bodies, redirects."""

    def __init__(self, bucket, access_key, secret_key, region="auto"):
        self.bucket = bucket
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.objects = {}  # key -> bytes
        self.fail_once = {}  # (method, key_or_empty) -> status code
        self.fail_once_trunc_body = {}  # (method, key_or_empty) -> status code (sends truncated body to trigger IncompleteRead)
        self.always_status = {}  # (method, key_or_empty) -> status code
        self.list_page_size = 1000
        self.return_dtd_xml = False
        self.requests = []
        self.lock = threading.Lock()


def _make_mock_s3_handler(state):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def _verify_sigv4(self, method, raw_path, body):
            auth = self.headers.get("Authorization", "")
            amz_date = self.headers.get("X-Amz-Date", "")
            payload_hash = self.headers.get("X-Amz-Content-Sha256", "")
            expected_hash = hashlib.sha256(body).hexdigest()
            if payload_hash != expected_hash:
                return False, "XAmzContentSHA256Mismatch"
            prefix = "AWS4-HMAC-SHA256 "
            if not auth.startswith(prefix):
                return False, "InvalidAuthorizationHeader"
            parts = {}
            for chunk in auth[len(prefix) :].split(","):
                k, _, v = chunk.strip().partition("=")
                parts[k] = v
            cred = parts.get("Credential", "")
            signed_hdrs = parts.get("SignedHeaders", "")
            sig = parts.get("Signature", "")
            cred_parts = cred.split("/")
            if len(cred_parts) != 5 or cred_parts[0] != state.access_key or cred_parts[2] != state.region:
                return False, "InvalidAccessKeyId"
            datestamp = cred_parts[1]
            parsed = urllib.parse.urlsplit(raw_path)
            qs_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
            canonical_qs = "&".join(
                f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
                for k, v in sorted(qs_pairs)
            )
            hdr_names = signed_hdrs.split(";")
            canonical_headers = "".join(f"{h}:{(self.headers.get(h) or '').strip()}\n" for h in hdr_names)
            canonical_req = "\n".join(
                [method, parsed.path, canonical_qs, canonical_headers, signed_hdrs, payload_hash]
            )
            scope = f"{datestamp}/{state.region}/s3/aws4_request"
            sts = "\n".join(
                [
                    "AWS4-HMAC-SHA256",
                    amz_date,
                    scope,
                    hashlib.sha256(canonical_req.encode("utf-8")).hexdigest(),
                ]
            )
            skey = backup._sigv4_signing_key(state.secret_key, datestamp, state.region, "s3")
            expected_sig = hmac.new(skey, sts.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected_sig):
                return False, "SignatureDoesNotMatch"
            return True, "OK"

        def _send_bytes(self, status, body=b"", content_type="application/xml", extra_headers=None, *, head_only=False):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if body and not head_only:
                self.wfile.write(body)

        def _dispatch(self, method):
            clen = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(clen) if clen > 0 else b""
            ok, err_code = self._verify_sigv4(method, self.path, body)
            if not ok:
                xml = f"<Error><Code>{err_code}</Code></Error>".encode("utf-8")
                return self._send_bytes(403, xml, head_only=(method == "HEAD"))

            parsed = urllib.parse.urlsplit(self.path)
            parts = parsed.path.lstrip("/").split("/", 1)
            bucket = urllib.parse.unquote(parts[0])
            key = urllib.parse.unquote(parts[1]) if len(parts) > 1 else ""
            if bucket != state.bucket:
                return self._send_bytes(404, b"<Error><Code>NoSuchBucket</Code></Error>", head_only=(method == "HEAD"))

            with state.lock:
                state.requests.append((method, key, parsed.query))
                if (method, key) in state.always_status:
                    st = state.always_status[(method, key)]
                    extra = {"Location": "http://127.0.0.1:1/evil"} if 300 <= st < 400 else None
                    return self._send_bytes(
                        st, b"<Error><Code>Injected</Code></Error>", extra_headers=extra, head_only=(method == "HEAD")
                    )
                if (method, key) in state.fail_once_trunc_body:
                    st = state.fail_once_trunc_body.pop((method, key))
                    # Advertise 500 bytes, send 5 bytes, and abruptly close -> triggers IncompleteRead in client.
                    self.send_response(st)
                    self.send_header("Content-Type", "application/xml")
                    self.send_header("Content-Length", "500")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(b"<Err>")
                    self.close_connection = True
                    return
                if (method, key) in state.fail_once:
                    st = state.fail_once.pop((method, key))
                    return self._send_bytes(st, b"<Error><Code>Transient</Code></Error>", head_only=(method == "HEAD"))

                if method == "HEAD" and key:
                    if key not in state.objects:
                        return self._send_bytes(404, b"", head_only=True)
                    return self._send_bytes(
                        200,
                        b"x" * len(state.objects[key]),
                        content_type="application/octet-stream",
                        head_only=True,
                    )

                if method == "PUT" and key:
                    state.objects[key] = body
                    return self._send_bytes(200, b"")

                if method == "DELETE" and key:
                    state.objects.pop(key, None)
                    return self._send_bytes(204, b"")

                if method == "GET" and not key:
                    if state.return_dtd_xml:
                        return self._send_bytes(200, b"<!DOCTYPE foo []><ListBucketResult/>")
                    qs = dict(urllib.parse.parse_qsl(parsed.query))
                    pref = qs.get("prefix", "")
                    all_keys = sorted(k for k in state.objects if k.startswith(pref))
                    start = int(qs.get("continuation-token", "0") or "0")
                    page = all_keys[start : start + state.list_page_size]
                    truncated = (start + len(page)) < len(all_keys)
                    rows = []
                    for k in page:
                        sz = len(state.objects[k])
                        rows.append(
                            f"<Contents><Key>{xmlutils.escape(k)}</Key>"
                            f"<LastModified>2026-12-29T00:00:00Z</LastModified>"
                            f"<Size>{sz}</Size></Contents>"
                        )
                    nxt = f"<NextContinuationToken>{start + len(page)}</NextContinuationToken>" if truncated else ""
                    xml = (
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                        f"<IsTruncated>{'true' if truncated else 'false'}</IsTruncated>"
                        f"{nxt}{''.join(rows)}</ListBucketResult>"
                    ).encode("utf-8")
                    return self._send_bytes(200, xml)

                if method == "GET" and key:
                    if key not in state.objects:
                        return self._send_bytes(404, b"<Error><Code>NoSuchKey</Code></Error>")
                    return self._send_bytes(200, state.objects[key], content_type="application/octet-stream")

            return self._send_bytes(400, b"<Error><Code>BadRequest</Code></Error>")

        def do_HEAD(self):
            self._dispatch("HEAD")

        def do_GET(self):
            self._dispatch("GET")

        def do_PUT(self):
            self._dispatch("PUT")

        def do_DELETE(self):
            self._dispatch("DELETE")

    return Handler


def _seed_notes_db(db_path, *, note_title="Groceries", items=("Milk", "Bread"), with_session=True):
    notes_db.init_db(db_path)
    con = notes_db.connect(db_path)
    try:
        u = notes_users.create_user(con, "alice", "StrongPass123!")
        now = notes_users.now_iso()
        with notes_db.transaction(con):
            if with_session:
                con.execute(
                    "INSERT INTO sessions (token_hash, user_id, session_gen, created_at, expires_at) "
                    "VALUES (?, ?, 1, ?, '2099-01-01T00:00:00Z')",
                    ("a" * 64, u["id"], now),
                )
            cur = con.execute(
                "INSERT INTO notes (user_id, type, title, content, pinned, color, version, created_at, updated_at) "
                "VALUES (?, 'todo', ?, '', 0, 'default', 1, ?, ?)",
                (u["id"], note_title, now, now),
            )
            nid = cur.lastrowid
            for idx, text in enumerate(items, start=1):
                con.execute(
                    "INSERT INTO shopping_items (note_id, text, quantity, status, position, group_key, version, created_at, updated_at) "
                    "VALUES (?, ?, '2', 'to_buy', ?, 'other', 1, ?, ?)",
                    (nid, text, idx * 1000, now, now),
                )
    finally:
        con.close()


def _session_count(db_path):
    con = sqlite3.connect(db_path)
    try:
        return con.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
    finally:
        con.close()


class BackupCryptoAndValidationTests(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip_and_tamper_detection(self):
        key = bytes.fromhex(backup.generate_master_key())
        plain = b"SQLite format 3\x00" + os.urandom(4096)

        blob1 = backup.encrypt_bytes(plain, key)
        blob2 = backup.encrypt_bytes(plain, key)
        self.assertNotEqual(blob1, blob2)  # fresh salt & nonce every time
        self.assertEqual(backup.decrypt_bytes(blob1, key), plain)
        self.assertEqual(backup.decrypt_bytes(blob2, key), plain)

        wrong_key = bytes.fromhex(backup.generate_master_key())
        with self.assertRaises(backup.BackupError):
            backup.decrypt_bytes(blob1, wrong_key)

        for idx in (0, 4, 10, 40, backup.HEADER_LEN, len(blob1) - 1):
            tampered = bytearray(blob1)
            tampered[idx] ^= 0x01
            with self.assertRaises(backup.BackupError, msg=f"tamper at byte {idx} was not rejected"):
                backup.decrypt_bytes(bytes(tampered), key)

        with self.assertRaises(backup.BackupError):
            backup.decrypt_bytes(blob1[: backup.HEADER_LEN], key)

    def test_gzip_bomb_cap_rejected_in_memory_and_to_file(self):
        key = bytes.fromhex(backup.generate_master_key())
        plain = b"A" * (512 * 1024)
        blob = backup.encrypt_bytes(plain, key)
        self.assertEqual(backup.decrypt_bytes(blob, key, max_size=len(plain)), plain)
        with self.assertRaises(backup.BackupError):
            backup.decrypt_bytes(blob, key, max_size=65536)

        tmp = tempfile.mkdtemp(prefix="notes-dec-cap-")
        try:
            out_file = os.path.join(tmp, "out.db")
            with self.assertRaises(backup.BackupError):
                backup.decrypt_to_file(blob, key, out_file, max_size=65536)
            self.assertFalse(os.path.exists(out_file))
            n = backup.decrypt_to_file(blob, key, out_file, max_size=len(plain))
            self.assertEqual(n, len(plain))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_config_and_key_validation(self):
        for bad_key in ("", "abc", "g" * 64, "a" * 63, "a" * 65):
            with self.assertRaises(backup.BackupError):
                backup.parse_master_key(bad_key)

        for bad_ep in (
            "",
            "http://example.com",
            "https://<ACCOUNT_ID>.r2.cloudflarestorage.com",
            "https://acct.r2.cloudflarestorage.com/bucket",
            "https://user:pass@acct.r2.cloudflarestorage.com",
            "ftp://acct.r2.cloudflarestorage.com",
        ):
            with self.assertRaises(backup.BackupError, msg=bad_ep):
                backup.validate_endpoint(bad_ep)
        self.assertEqual(
            backup.validate_endpoint("https://acct123.r2.cloudflarestorage.com/"),
            "https://acct123.r2.cloudflarestorage.com",
        )

        for bad_bucket in ("", "A", "-bad", "bad-", "UPPER", "a..b", "bad/slash"):
            with self.assertRaises(backup.BackupError, msg=bad_bucket):
                backup.validate_bucket(bad_bucket)
        self.assertEqual(backup.validate_bucket("notes-backups"), "notes-backups")

        for bad_prefix in ("../escape", "a/../b", "has space", "a" * 129):
            with self.assertRaises(backup.BackupError, msg=bad_prefix):
                backup.normalize_prefix(bad_prefix)
        self.assertEqual(backup.normalize_prefix("/notes-webapp/prod/"), "notes-webapp/prod")

    def test_retention_policy_calendar_utc_window_and_prefix_isolation(self):
        pref = "notes-webapp"
        keys = []
        base = datetime.datetime(2026, 12, 10, 8, 0, 0, tzinfo=datetime.timezone.utc)
        for d in range(6):
            for h in (0, 4, 8):
                dt = base + datetime.timedelta(days=d, hours=h)
                keys.append(f"{pref}/snapshots/notes-{dt.strftime('%Y%m%dT%H%M%SZ')}-{'a'*12}.db.gz.nwbk")
        unrelated = [
            f"{pref}/snapshots/readme.txt",
            f"{pref}/snapshots/nested/notes-20261201T000000Z-{'b'*12}.db.gz.nwbk",
            f"other/snapshots/notes-20261201T000000Z-{'c'*12}.db.gz.nwbk",
        ]

        to_del = backup.select_keys_to_prune(
            keys + unrelated,
            pref,
            keep_recent=4,
            keep_daily=3,
            protect_key=keys[-1],
            now=datetime.datetime(2026, 12, 15, 17, 0, 0, tzinfo=datetime.timezone.utc),
        )
        self.assertEqual(len(to_del), 13)
        for u in unrelated:
            self.assertNotIn(u, to_del)
        self.assertNotIn(keys[-1], to_del)
        self.assertNotIn(keys[11], to_del)
        self.assertIn(keys[10], to_del)
        self.assertIn(keys[8], to_del)

        # L2: sparse uploads far apart obey the true calendar UTC window (not "30 active upload days")
        now_dt = datetime.datetime(2026, 12, 29, 12, 0, 0, tzinfo=datetime.timezone.utc)
        sparse = [
            f"{pref}/snapshots/notes-20261229T120000Z-{'a'*12}.db.gz.nwbk",  # today (kept by recent & daily)
            f"{pref}/snapshots/notes-20261210T120000Z-{'b'*12}.db.gz.nwbk",  # 19 days ago (within 30-day UTC window)
            f"{pref}/snapshots/notes-20261110T120000Z-{'c'*12}.db.gz.nwbk",  # 49 days ago (outside 30-day UTC window)
        ]
        pruned_sparse = backup.select_keys_to_prune(sparse, pref, keep_recent=1, keep_daily=30, now=now_dt)
        self.assertEqual(pruned_sparse, [sparse[2]])

    def test_verify_sqlite_snapshot_checks_columns_and_schema_version(self):
        tmp = tempfile.mkdtemp(prefix="notes-schema-chk-")
        try:
            # Missing required column notes.content must be rejected BEFORE stopping live service
            bad_db = os.path.join(tmp, "missing_col.db")
            con = sqlite3.connect(bad_db)
            try:
                con.executescript(
                    "PRAGMA user_version = 1;"
                    "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, must_change_password INT, session_gen INT, created_at TEXT);"
                    "CREATE TABLE sessions (id INTEGER PRIMARY KEY, user_id INT, session_gen INT, token_hash TEXT, expires_at TEXT, created_at TEXT);"
                    "CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INT, type TEXT, title TEXT, pinned INT, color TEXT, created_at TEXT, updated_at TEXT);"
                    "CREATE TABLE shopping_items (id INTEGER PRIMARY KEY, note_id INT, text TEXT, quantity TEXT, status TEXT, position REAL, created_at TEXT, updated_at TEXT);"
                )
            finally:
                con.close()
            with self.assertRaises(backup.BackupError) as cm:
                backup.verify_sqlite_snapshot(bad_db)
            self.assertIn("content", str(cm.exception))

            # Unsupported future schema version is rejected
            fut_db = os.path.join(tmp, "future.db")
            _seed_notes_db(fut_db)
            con2 = sqlite3.connect(fut_db)
            try:
                con2.execute("PRAGMA user_version = 99")
            finally:
                con2.close()
            with self.assertRaises(backup.BackupError):
                backup.verify_sqlite_snapshot(fut_db)

            # M3: v3 DB missing note_shares.created_at or updated_at MUST be rejected
            for missing_col in ("created_at", "updated_at"):
                bad_v3 = os.path.join(tmp, f"missing_share_{missing_col}.db")
                _seed_notes_db(bad_v3)
                con3 = sqlite3.connect(bad_v3)
                try:
                    con3.execute("DROP TABLE note_shares")
                    cols = [
                        "id INTEGER PRIMARY KEY AUTOINCREMENT",
                        "note_id INTEGER NOT NULL REFERENCES notes(id) ON DELETE CASCADE",
                        "target_username TEXT NOT NULL COLLATE NOCASE",
                        "target_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE",
                        "permission TEXT NOT NULL CHECK(permission IN ('read','write'))",
                        "pinned INTEGER NOT NULL DEFAULT 0",
                    ]
                    if missing_col != "created_at":
                        cols.append("created_at TEXT NOT NULL")
                    if missing_col != "updated_at":
                        cols.append("updated_at TEXT NOT NULL")
                    con3.execute(f"CREATE TABLE note_shares ({', '.join(cols)})")
                    con3.commit()
                finally:
                    con3.close()
                with self.assertRaises(backup.BackupError) as cm_v3:
                    backup.verify_sqlite_snapshot(bad_v3)
                self.assertIn(missing_col, str(cm_v3.exception))

            # M3: legacy v1 DB migrates cleanly on staging copy during verify_sqlite_snapshot (source stays v1)
            legacy_db = os.path.join(tmp, "legacy_v1.db")
            con4 = sqlite3.connect(legacy_db)
            try:
                con4.executescript(
                    "PRAGMA user_version = 1;"
                    "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, must_change_password INT NOT NULL DEFAULT 0, session_gen INT NOT NULL DEFAULT 1, created_at TEXT NOT NULL);"
                    "CREATE TABLE sessions (id INTEGER PRIMARY KEY, user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE, session_gen INT NOT NULL, token_hash TEXT NOT NULL UNIQUE, expires_at TEXT NOT NULL, created_at TEXT NOT NULL);"
                    "CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE, type TEXT NOT NULL CHECK(type IN ('text','shopping')), title TEXT NOT NULL DEFAULT '', content TEXT NOT NULL DEFAULT '', pinned INT NOT NULL DEFAULT 0, color TEXT NOT NULL DEFAULT 'default', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);"
                    "CREATE TABLE shopping_items (id INTEGER PRIMARY KEY, note_id INT NOT NULL REFERENCES notes(id) ON DELETE CASCADE, text TEXT NOT NULL, quantity TEXT NOT NULL DEFAULT '', status TEXT NOT NULL CHECK(status IN ('to_buy','bought')), position REAL NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);"
                    "INSERT INTO users (id, username, password_hash, must_change_password, session_gen, created_at) VALUES (1, 'bob', 'hash', 0, 1, '2026-01-01T00:00:00Z');"
                    "INSERT INTO notes (id, user_id, type, title, content, pinned, color, created_at, updated_at) VALUES (1, 1, 'shopping', 'Old Shop', '', 0, 'default', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');"
                    "INSERT INTO shopping_items (id, note_id, text, quantity, status, position, created_at, updated_at) VALUES (1, 1, 'Apples', '3', 'to_buy', 1000, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');"
                )
            finally:
                con4.close()
            meta_leg = backup.verify_sqlite_snapshot(legacy_db)
            self.assertEqual(meta_leg["schema_version"], 1)
            self.assertEqual(meta_leg["notes"], 1)
            con4_chk = sqlite3.connect(legacy_db)
            try:
                self.assertEqual(con4_chk.execute("PRAGMA user_version").fetchone()[0], 1)
            finally:
                con4_chk.close()

            # M3: legacy v1 DB with pre-existing broken note_shares fails post-migration v3 check!
            broken_leg = os.path.join(tmp, "legacy_broken_shares.db")
            shutil.copyfile(legacy_db, broken_leg)
            con5 = sqlite3.connect(broken_leg)
            try:
                con5.execute(
                    "CREATE TABLE note_shares (id INTEGER PRIMARY KEY, note_id INT, target_username TEXT, target_user_id INT, permission TEXT, pinned INT)"
                )
                con5.commit()
            finally:
                con5.close()
            with self.assertRaises(backup.BackupError) as cm_leg:
                backup.verify_sqlite_snapshot(broken_leg)
            self.assertIn("created_at", str(cm_leg.exception))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_streaming_decrypt_file_to_file_tamper_cap_and_nonblocking(self):
        tmp = tempfile.mkdtemp(prefix="notes-stream-dec-")
        try:
            key = bytes.fromhex(backup.generate_master_key())
            plain = b"SQLite format 3\x00" + (b"X" * (200 * 1024))
            blob = backup.encrypt_bytes(plain, key)
            ct_tag = hashlib.sha256(blob).hexdigest()[:12]
            enc_path = os.path.join(tmp, "snap.db.gz.nwbk")
            out_path = os.path.join(tmp, "out.db")
            with open(enc_path, "wb") as fh:
                fh.write(blob)

            # Valid streaming round-trip + expected_ct_tag verification
            n = backup.decrypt_file_to_file(enc_path, key, out_path, expected_ct_tag=ct_tag)
            self.assertEqual(n, len(plain))
            with open(out_path, "rb") as fh:
                self.assertEqual(fh.read(), plain)

            # Wrong expected_ct_tag rejected BEFORE touching existing out_path
            with open(out_path, "wb") as fh:
                fh.write(b"KEEP_EXISTING")
            with self.assertRaises(backup.BackupError):
                backup.decrypt_file_to_file(enc_path, key, out_path, expected_ct_tag="000000000000")
            with open(out_path, "rb") as fh:
                self.assertEqual(fh.read(), b"KEEP_EXISTING")

            # Tampered ciphertext or tag rejected
            for idx in (0, 5, backup.HEADER_LEN, len(blob) - 1):
                tamp = bytearray(blob)
                tamp[idx] ^= 0x01
                tamp_path = os.path.join(tmp, f"tamp_{idx}.nwbk")
                with open(tamp_path, "wb") as fh:
                    fh.write(tamp)
                tamp_out = os.path.join(tmp, f"tamp_out_{idx}.db")
                with self.assertRaises(backup.BackupError):
                    backup.decrypt_file_to_file(tamp_path, key, tamp_out)
                self.assertFalse(os.path.exists(tamp_out))

            # Gzip bomb / max_plain_bytes cap removes partial output file
            cap_out = os.path.join(tmp, "cap_out.db")
            with self.assertRaises(backup.BackupError):
                backup.decrypt_file_to_file(enc_path, key, cap_out, max_plain_bytes=32768)
            self.assertFalse(os.path.exists(cap_out))

            # max_enc_bytes cap rejected before decrypting
            with self.assertRaises(backup.BackupError):
                backup.decrypt_file_to_file(enc_path, key, cap_out, max_enc_bytes=16)
            self.assertFalse(os.path.exists(cap_out))

            # L2: on POSIX, FIFO does NOT hang decrypt_file_to_file thanks to O_NONBLOCK
            if os.name == "posix" and hasattr(os, "mkfifo"):
                fifo = os.path.join(tmp, "evil.fifo")
                os.mkfifo(fifo)
                with self.assertRaises(backup.BackupError) as cm_fifo:
                    backup.decrypt_file_to_file(fifo, key, cap_out)
                self.assertIn("regular file", str(cm_fifo.exception))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class BackupEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="notes-bk-e2e-")
        self.db_path = os.path.join(self.tmp, "notes.db")
        self.backup_env = os.path.join(self.tmp, "backup.env")
        self.notes_env = os.path.join(self.tmp, "notes.env")
        self.state_file = os.path.join(self.tmp, "state.json")
        self.lock_file = os.path.join(self.tmp, "ops.lock")
        self.pre_dir = os.path.join(self.tmp, "pre-restore")
        _seed_notes_db(self.db_path)

        self.s3_state = MockS3State("notes-backups", "AKIA_TEST_KEY", "SECRET_TEST_VALUE", region="auto")
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_mock_s3_handler(self.s3_state))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

        self.master_key_hex = backup.generate_master_key()
        self.endpoint = f"http://127.0.0.1:{self.port}"
        self._write_env(enabled="1")

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write_env(self, *, enabled="1", prefix="notes-webapp", keep_recent="2", keep_daily="0", heartbeat="0", key_hex=None):
        k = key_hex or self.master_key_hex
        with open(self.backup_env, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(
                f"BACKUP_ENABLED={enabled}\n"
                f"BACKUP_S3_ENDPOINT={self.endpoint}\n"
                f"BACKUP_S3_BUCKET=notes-backups\n"
                f"BACKUP_S3_REGION=auto\n"
                f"BACKUP_S3_PREFIX={prefix}\n"
                f"BACKUP_S3_ACCESS_KEY_ID=AKIA_TEST_KEY\n"
                f"BACKUP_S3_SECRET_ACCESS_KEY=SECRET_TEST_VALUE\n"
                f"BACKUP_ENCRYPTION_KEY={k}\n"
                f"BACKUP_KEEP_RECENT={keep_recent}\n"
                f"BACKUP_KEEP_DAILY={keep_daily}\n"
                f"BACKUP_HEARTBEAT_HOURS={heartbeat}\n"
                f"BACKUP_DB_USER=root\n"
                f"BACKUP_STATE_FILE='{self.state_file}'\n"
                f"BACKUP_LOCK_FILE='/tmp/should-be-ignored.lock'\n"
                f"BACKUP_PRE_RESTORE_DIR='{self.pre_dir}'\n"
            )
        if os.name == "posix":
            os.chmod(self.backup_env, 0o600)

    def _cfg(self, notes_env_path="", db_override=None):
        return backup.load_config(
            self.backup_env,
            notes_env_path=notes_env_path,
            db_override=self.db_path if db_override is None else db_override,
            lock_file_override=self.lock_file,
            allow_http=True,
        )

    def test_defaults_notes_env_port_and_db_touching_health_probe(self):
        self.assertEqual(backup.DEFAULT_LOCK_FILE, "/run/notes-webapp/ops.lock")
        self.assertEqual(backup.DEFAULT_PRE_RESTORE_DIR, "/var/backups/notes-webapp")
        self.assertLessEqual(backup.MAX_UPLOAD_DB_BYTES, backup.MAX_DECOMPRESSED_BYTES)
        self.assertLessEqual(backup.MAX_UPLOAD_ENC_BYTES, backup.MAX_DOWNLOAD_BYTES)

        # H3: BACKUP_LOCK_FILE inside backup.env is ignored in production (stays DEFAULT_LOCK_FILE)
        cfg_prod_lock = backup.load_config(self.backup_env, notes_env_path="", allow_http=True)
        self.assertEqual(cfg_prod_lock["lock_file"], backup.DEFAULT_LOCK_FILE)

        with open(self.notes_env, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(f"NOTES_DB='{self.db_path}'\nNOTES_PORT=8095\n")
        cfg = backup.load_config(self.backup_env, notes_env_path=self.notes_env, allow_http=True)
        self.assertEqual(cfg["notes_db"], self.db_path)
        self.assertEqual(cfg["notes_port"], 8095)

        with open(self.notes_env, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(f"NOTES_DB='{self.db_path}'\nNOTES_PORT=notaport\n")
        with self.assertRaises(backup.BackupError):
            backup.load_config(self.backup_env, notes_env_path=self.notes_env, allow_http=True)

        # Health probe sends the dummy 43-char session cookies (forcing DB query) and requires 401 UNAUTHORIZED JSON.
        responses = [(200, b"ok"), (401, b"not json"), (401, b'{"code":"UNAUTHORIZED","error":"auth"}')]
        seen_cookies = []
        idx = [0]

        class HealthHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                seen_cookies.append(self.headers.get("Cookie", ""))
                st, payload = responses[min(idx[0], len(responses) - 1)]
                idx[0] += 1
                self.send_response(st)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        hsrv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), HealthHandler)
        hthr = threading.Thread(target=hsrv.serve_forever, daemon=True)
        hthr.start()
        try:
            hport = hsrv.server_address[1]
            self.assertFalse(backup._probe_notes_health(port=hport, timeout_s=0.5, check_systemd=False))
            self.assertFalse(backup._probe_notes_health(port=hport, timeout_s=0.5, check_systemd=False))
            self.assertTrue(backup._probe_notes_health(port=hport, timeout_s=2.0, check_systemd=False))
            self.assertTrue(all("__Host-notes_sid=" in c and "notes_sid=" in c for c in seen_cookies))
        finally:
            hsrv.shutdown()
            hsrv.server_close()
            hthr.join(timeout=5)

    def test_s3_probe_retry_truncated_error_body_pagination_and_redirect(self):
        cfg = self._cfg()
        # M4: transient 503 with truncated/broken error body MUST still retry and succeed!
        self.s3_state.fail_once_trunc_body[("GET", "")] = 503
        res = backup.test_backup_setup(cfg)
        self.assertEqual(res["db_meta"]["users"], 1)
        self.assertEqual(res["db_meta"]["notes"], 1)
        self.assertEqual(res["db_meta"]["items"], 2)
        self.assertEqual(self.s3_state.objects, {})

        client, _ = backup.build_client_and_key(cfg)
        # H4: HEAD returns False on missing key, True on present key, raises on 403
        self.assertFalse(client.head_object("notes-webapp/snapshots/missing"))
        self.s3_state.list_page_size = 2
        for i in range(5):
            client.put_object(f"notes-webapp/snapshots/obj-{i}", b"x")
        self.assertTrue(client.head_object("notes-webapp/snapshots/obj-0"))
        listed = client.list_objects("notes-webapp/snapshots/")
        self.assertEqual(len(listed), 5)

        self.s3_state.always_status[("HEAD", "notes-webapp/snapshots/obj-0")] = 403
        with self.assertRaises(backup.BackupError):
            client.head_object("notes-webapp/snapshots/obj-0")

        self.s3_state.always_status[("GET", "notes-webapp/snapshots/obj-0")] = 307
        with self.assertRaises(backup.BackupError):
            client.get_object("notes-webapp/snapshots/obj-0")

        self.s3_state.return_dtd_xml = True
        with self.assertRaises(backup.BackupError):
            client.list_objects("notes-webapp/")

    def test_backup_dedup_head_verify_key_rotation_upload_cap_and_restore_hardening(self):
        cfg = self._cfg()
        t0 = datetime.datetime(2026, 12, 29, 10, 0, 0, tzinfo=datetime.timezone.utc)
        r1 = backup.run_backup(cfg, now=t0)
        self.assertTrue(r1["uploaded"])
        self.assertEqual(len(self.s3_state.objects), 1)
        self.assertNotIn(r1["sha256"][:12], r1["key"])

        # Unchanged DB + remote object exists -> HEAD confirms 200 -> skipped
        t1 = t0 + datetime.timedelta(minutes=15)
        r2 = backup.run_backup(cfg, now=t1)
        self.assertFalse(r2["uploaded"])
        self.assertEqual(r2["reason"], "unchanged")

        # H4: remote object deleted externally -> HEAD gets 404 -> MUST re-upload even though DB unchanged!
        self.s3_state.objects.pop(r1["key"])
        t1b = t0 + datetime.timedelta(minutes=18)
        r2b = backup.run_backup(cfg, now=t1b)
        self.assertTrue(r2b["uploaded"])
        self.assertEqual(len(self.s3_state.objects), 1)

        # Key rotation forces upload even when DB bytes are unchanged and heartbeat=0
        rotated_key = backup.generate_master_key()
        self._write_env(enabled="1", key_hex=rotated_key)
        cfg_rot = self._cfg()
        t_rot = t0 + datetime.timedelta(minutes=20)
        r_rot = backup.run_backup(cfg_rot, now=t_rot)
        self.assertTrue(r_rot["uploaded"])
        self._write_env(enabled="1", key_hex=self.master_key_hex)
        cfg = self._cfg()

        # M1: Upload size cap aborts BEFORE put_object and pruning
        before_count = len(self.s3_state.objects)
        with self.assertRaises(backup.BackupError):
            backup.run_backup(cfg, force=True, now=t0 + datetime.timedelta(minutes=25), max_plain_bytes=1024)
        self.assertEqual(len(self.s3_state.objects), before_count)

        # Mutate live DB (in WAL mode) -> detected and uploaded
        con = notes_db.connect(self.db_path)
        try:
            with notes_db.transaction(con):
                con.execute(
                    "INSERT INTO notes (user_id, type, title, content, pinned, color, version, created_at, updated_at) "
                    "VALUES (1, 'text', 'Second Note', 'Hello R2', 0, 'sky', 1, '2026-12-29T10:20:00Z', '2026-12-29T10:20:00Z')"
                )
        finally:
            con.close()

        t2 = t0 + datetime.timedelta(minutes=30)
        r3 = backup.run_backup(cfg, now=t2)
        self.assertTrue(r3["uploaded"])
        self.assertEqual(r3["meta"]["notes"], 2)
        self.assertEqual(len(self.s3_state.objects), 2)

        # M5: valid snapshot copied under a key with mismatched ct_tag suffix MUST be rejected!
        real_blob = self.s3_state.objects[r3["key"]]
        spoofed_key = f"{backup.snapshot_prefix(cfg['prefix'])}notes-20261229T110000Z-000000000000.db.gz.nwbk"
        self.s3_state.objects[spoofed_key] = real_blob
        with self.assertRaises(backup.BackupError) as cm_m5:
            backup.restore_backup(cfg, key=spoofed_key, yes=True, manage_service=False)
        self.assertIn("hash suffix", str(cm_m5.exception))
        self.s3_state.objects.pop(spoofed_key)

        # Restore refuses to overwrite live DB without --yes
        with self.assertRaises(backup.BackupError):
            backup.restore_backup(cfg, latest=True, yes=False, manage_service=False)

        # M3: Restore --to refuses live DB from notes.env even when --db overrides source path!
        other_db = os.path.join(self.tmp, "other.db")
        with open(self.notes_env, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(f"NOTES_DB='{self.db_path}'\n")
        cfg_other = self._cfg(notes_env_path=self.notes_env, db_override=other_db)
        for bad_to in (self.db_path, self.db_path + "-wal", self.db_path + "-shm", self.db_path + "-journal", other_db):
            with self.assertRaises(backup.BackupError, msg=bad_to):
                backup.restore_backup(cfg_other, latest=True, to_path=bad_to, force=True, manage_service=False)

        # Restore --to exports without overwriting existing files unless --force
        alt = os.path.join(self.tmp, "alt.db")
        res_alt = backup.restore_backup(cfg, latest=True, to_path=alt, manage_service=False)
        self.assertEqual(res_alt["meta"]["notes"], 2)
        self.assertEqual(_session_count(alt), 1)
        with self.assertRaises(backup.BackupError):
            backup.restore_backup(cfg, latest=True, to_path=alt, manage_service=False)
        res_alt_force = backup.restore_backup(cfg, latest=True, to_path=alt, force=True, manage_service=False)
        self.assertEqual(res_alt_force["meta"]["notes"], 2)

        # --force without --to and --keep-sessions with --to are rejected
        with self.assertRaises(backup.BackupError):
            backup.restore_backup(cfg, latest=True, yes=True, force=True, manage_service=False)
        with self.assertRaises(backup.BackupError):
            backup.restore_backup(cfg, latest=True, to_path=os.path.join(self.tmp, "alt2.db"), keep_sessions=True, manage_service=False)

        # Live restore revokes sessions by default!
        res_live = backup.restore_backup(cfg, latest=True, yes=True, manage_service=False)
        self.assertTrue(res_live["sessions_revoked"])
        self.assertEqual(_session_count(self.db_path), 0)

        # Live restore with --keep-sessions preserves sessions
        res_keep = backup.restore_backup(cfg, latest=True, yes=True, keep_sessions=True, manage_service=False)
        self.assertFalse(res_keep["sessions_revoked"])
        self.assertEqual(_session_count(self.db_path), 1)

        # H2: Corrupt live DB + WAL sidecar: disaster-recovery preserves BOTH DB and -wal,
        # and if health_probe fails, does NOT auto-rollback unverified raw bytes onto live_db!
        with open(self.db_path, "wb") as fh:
            fh.write(b"CORRUPTED_LIVE_DB_BYTES")
        with open(self.db_path + "-wal", "wb") as fh:
            fh.write(b"PRESERVE_THIS_WAL_PAYLOAD")
        with open(self.db_path + "-shm", "wb") as fh:
            fh.write(b"PRESERVE_THIS_SHM_PAYLOAD")

        err_rb = io.StringIO()
        with contextlib.redirect_stderr(err_rb):
            with self.assertRaises(backup.BackupError):
                backup.restore_backup(
                    cfg,
                    latest=True,
                    yes=True,
                    manage_service=False,
                    health_probe=lambda: False,
                )
        self.assertIn("automatic DB rollback skipped", err_rb.getvalue())
        # Live DB was NOT overwritten back with CORRUPTED_LIVE_DB_BYTES
        self.assertEqual(backup.verify_sqlite_snapshot(self.db_path)["notes"], 2)
        # M2: Verify raw DB and -wal/-shm sidecars were saved inside an isolated `.raw` dir (never mixed with `.db`)
        raw_dirs = sorted(d for d in os.listdir(self.pre_dir) if d.endswith(".raw"))
        self.assertGreaterEqual(len(raw_dirs), 1)
        latest_raw = os.path.join(self.pre_dir, raw_dirs[-1])
        self.assertTrue(os.path.isdir(latest_raw))
        with open(os.path.join(latest_raw, "notes.db"), "rb") as fh:
            self.assertEqual(fh.read(), b"CORRUPTED_LIVE_DB_BYTES")
        with open(os.path.join(latest_raw, "notes.db-wal"), "rb") as fh:
            self.assertEqual(fh.read(), b"PRESERVE_THIS_WAL_PAYLOAD")
        with open(os.path.join(latest_raw, "notes.db-shm"), "rb") as fh:
            self.assertEqual(fh.read(), b"PRESERVE_THIS_SHM_PAYLOAD")
        # No standalone `.db` file shares the stem of the unverified `.raw` dir
        self.assertFalse(os.path.exists(os.path.join(self.pre_dir, raw_dirs[-1][:-4] + ".db")))

        # Clean restore over a valid different DB + rollback succeeds when pre-backup WAS verified
        os.unlink(self.db_path)
        _seed_notes_db(self.db_path, note_title="Keep On Rollback", items=("OnlyOne",))
        raw_dirs_before = set(d for d in os.listdir(self.pre_dir) if d.endswith(".raw"))
        with self.assertRaises(backup.BackupError):
            backup.restore_backup(
                cfg,
                latest=True,
                yes=True,
                manage_service=False,
                health_probe=lambda: False,
            )
        rb_meta = backup.verify_sqlite_snapshot(self.db_path)
        self.assertEqual(rb_meta["notes"], 1)
        self.assertEqual(rb_meta["items"], 1)
        # Verified snapshot is published as a standalone `.db` and its `.raw` dir is cleaned up
        raw_dirs_after = set(d for d in os.listdir(self.pre_dir) if d.endswith(".raw"))
        self.assertEqual(raw_dirs_before, raw_dirs_after)
        self.assertGreaterEqual(len([f for f in os.listdir(self.pre_dir) if f.endswith(".db")]), 1)

    def test_restore_rejects_corrupt_snapshot_without_touching_live_db(self):
        cfg = self._cfg()
        client, master_key = backup.build_client_and_key(cfg)
        bad_payload = backup.encrypt_bytes(b"definitely not sqlite", master_key)
        bad_key = backup.make_snapshot_key(
            cfg["prefix"],
            bad_payload,
            now=datetime.datetime(2026, 12, 30, 0, 0, 0, tzinfo=datetime.timezone.utc),
        )
        client.put_object(bad_key, bad_payload)

        before = backup.verify_sqlite_snapshot(self.db_path)
        with self.assertRaises(backup.BackupError):
            backup.restore_backup(cfg, key=bad_key, yes=True, manage_service=False)
        after = backup.verify_sqlite_snapshot(self.db_path)
        self.assertEqual(before, after)

        with self.assertRaises(backup.BackupError):
            backup.restore_backup(cfg, key="other-prefix/snapshots/evil.db.gz.nwbk", yes=True, manage_service=False)

    def test_init_key_cli_lock_before_config_and_decrypt_live_db_guard(self):
        env_path = os.path.join(self.tmp, "fresh.env")
        k1 = backup.init_key_in_env(env_path)
        self.assertEqual(len(k1), 64)
        with self.assertRaises(backup.BackupError):
            backup.init_key_in_env(env_path, rotate=False)
        k2 = backup.init_key_in_env(env_path, rotate=True)
        self.assertNotEqual(k1, k2)

        self._write_env(enabled="0")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = backup.main(
                [
                    "--config",
                    self.backup_env,
                    "--notes-env",
                    "",
                    "--db",
                    self.db_path,
                    "--lock-file",
                    self.lock_file,
                    "run",
                    "--if-enabled",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertIn("skipping", out.getvalue())

        snap = os.path.join(self.tmp, "plain.db")
        backup.take_snapshot(self.db_path, snap, db_user="root")
        with open(snap, "rb") as fh:
            raw = fh.read()
        enc_file = os.path.join(self.tmp, "test.db.gz.nwbk")
        dec_file = os.path.join(self.tmp, "sub", "restored.db")
        with open(enc_file, "wb") as fh:
            fh.write(backup.encrypt_bytes(raw, bytes.fromhex(self.master_key_hex)))

        with open(self.notes_env, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(f"NOTES_DB='{self.db_path}'\n")

        old_env = os.environ.get("BACKUP_ENCRYPTION_KEY")
        os.environ["BACKUP_ENCRYPTION_KEY"] = self.master_key_hex
        try:
            # M3: decrypt --force MUST refuse overwriting the live DB from --notes-env (and its -wal)
            for bad_out in (self.db_path, self.db_path + "-wal"):
                err_live = io.StringIO()
                with contextlib.redirect_stderr(err_live):
                    rc_bad = backup.main(["--notes-env", self.notes_env, "decrypt", "--force", enc_file, bad_out])
                self.assertEqual(rc_bad, 1)
                self.assertIn("live database", err_live.getvalue())

            out2 = io.StringIO()
            with contextlib.redirect_stdout(out2):
                rc2 = backup.main(["--notes-env", self.notes_env, "decrypt", enc_file, dec_file])
            self.assertEqual(rc2, 0)
            self.assertIn("users=1 notes=1 items=2", out2.getvalue())
            self.assertEqual(backup.verify_sqlite_snapshot(dec_file)["items"], 2)

            err2 = io.StringIO()
            with contextlib.redirect_stderr(err2):
                rc3 = backup.main(["--notes-env", self.notes_env, "decrypt", enc_file, dec_file])
            self.assertEqual(rc3, 1)
            self.assertIn("--force", err2.getvalue())

            out3 = io.StringIO()
            with contextlib.redirect_stdout(out3):
                rc4 = backup.main(["--notes-env", self.notes_env, "decrypt", "--force", enc_file, dec_file])
            self.assertEqual(rc4, 0)
        finally:
            if old_env is None:
                os.environ.pop("BACKUP_ENCRYPTION_KEY", None)
            else:
                os.environ["BACKUP_ENCRYPTION_KEY"] = old_env

    def test_s3_get_object_to_file_streaming_retry_and_cap(self):
        cfg = self._cfg()
        client, _ = backup.build_client_and_key(cfg)
        payload = b"S3_STREAM_PAYLOAD_" * 5000
        key = "notes-webapp/snapshots/stream-test"
        client.put_object(key, payload)

        # Transient 503 retries cleanly and streams full bytes to disk
        self.s3_state.fail_once[("GET", key)] = 503
        dst = os.path.join(self.tmp, "dl.bin")
        client.get_object_to_file(key, dst, max_bytes=len(payload))
        with open(dst, "rb") as fh:
            self.assertEqual(fh.read(), payload)

        # Exceeding max_bytes rejects and deletes partial file
        dst_cap = os.path.join(self.tmp, "dl_cap.bin")
        with self.assertRaises(backup.BackupError):
            client.get_object_to_file(key, dst_cap, max_bytes=1024)
        self.assertFalse(os.path.exists(dst_cap))

    def test_restore_pre_mutation_restarts_service_and_orphan_sidecars_preserved(self):
        cfg = self._cfg()
        t0 = datetime.datetime(2026, 12, 29, 10, 0, 0, tzinfo=datetime.timezone.utc)
        backup.run_backup(cfg, now=t0)

        # Corrupt live DB so pre_backup_verified == False (only raw emergency dump exists)
        with open(self.db_path, "wb") as fh:
            fh.write(b"CORRUPT_RAW_DB")

        # M1: PreMutationInstallError MUST restart notes-webapp even when pre_backup_verified == False
        systemctl_calls = []

        def fake_systemctl(*args):
            systemctl_calls.append(args)
            return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

        with (
            mock.patch.object(backup, "_has_systemd", return_value=True),
            mock.patch.object(backup, "_service_active_state", return_value=(0, "active")),
            mock.patch.object(backup, "_stop_service_confirmed", return_value=True),
            mock.patch.object(backup, "_systemctl", side_effect=fake_systemctl),
            mock.patch.object(backup, "_install_db_file", side_effect=backup.PreMutationInstallError("staging full")),
        ):
            err_pre = io.StringIO()
            with contextlib.redirect_stderr(err_pre):
                with self.assertRaises(backup.PreMutationInstallError):
                    backup.restore_backup(cfg, latest=True, yes=True, manage_service=True)
        self.assertIn(("start", "notes-webapp"), systemctl_calls)

        # Contrast M1: post-mutation BackupError with unverified raw pre-backup MUST NOT restart blindly or overwrite DB
        systemctl_calls.clear()
        with (
            mock.patch.object(backup, "_has_systemd", return_value=True),
            mock.patch.object(backup, "_service_active_state", return_value=(0, "active")),
            mock.patch.object(backup, "_stop_service_confirmed", return_value=True),
            mock.patch.object(backup, "_systemctl", side_effect=fake_systemctl),
            mock.patch.object(backup, "_install_db_file", side_effect=backup.BackupError("failed mid-replace")),
        ):
            err_post = io.StringIO()
            with contextlib.redirect_stderr(err_post):
                with self.assertRaises(backup.BackupError):
                    backup.restore_backup(cfg, latest=True, yes=True, manage_service=True)
        self.assertNotIn(("start", "notes-webapp"), systemctl_calls)
        self.assertIn("automatic DB rollback skipped", err_post.getvalue())

        # M2: Orphaned sidecar (-wal without live notes.db) is preserved inside `.raw/` dir
        os.unlink(self.db_path)
        with open(self.db_path + "-wal", "wb") as fh:
            fh.write(b"ORPHAN_WAL_ONLY")
        err_orph = io.StringIO()
        with contextlib.redirect_stderr(err_orph):
            res_orph = backup.restore_backup(cfg, latest=True, yes=True, manage_service=False)
        self.assertIn("orphaned sidecar", err_orph.getvalue())
        self.assertTrue(res_orph["pre_restore_backup"].endswith(".raw"))
        self.assertEqual(len(res_orph["pre_restore_sidecars"]), 1)
        with open(res_orph["pre_restore_sidecars"][0], "rb") as fh:
            self.assertEqual(fh.read(), b"ORPHAN_WAL_ONLY")

        # M2: Cleanup failure of `.raw` dir after verified snapshot emits loud WARNING (not silenced)
        real_rmtree = shutil.rmtree

        def flaky_rmtree(path, *a, **kw):
            if str(path).endswith(".raw") and not kw.get("ignore_errors"):
                raise PermissionError("simulated cleanup failure")
            return real_rmtree(path, *a, **kw)

        err_rm = io.StringIO()
        with mock.patch.object(shutil, "rmtree", side_effect=flaky_rmtree), contextlib.redirect_stderr(err_rm):
            res_rm = backup.restore_backup(cfg, latest=True, yes=True, manage_service=False)
        self.assertTrue(res_rm["pre_restore_backup"].endswith(".db"))
        self.assertIn("cleanup of temporary raw copy", err_rm.getvalue())

    def test_protected_live_db_systemd_dropin_and_strict_force_fail_closed(self):
        cfg = self._cfg()
        t0 = datetime.datetime(2026, 12, 29, 10, 0, 0, tzinfo=datetime.timezone.utc)
        backup.run_backup(cfg, now=t0)

        dropin_db = os.path.join(self.tmp, "dropin_live.db")
        dropin_env = os.path.join(self.tmp, "dropin.env")
        ef_db = os.path.join(self.tmp, "ef_live.db")
        with open(dropin_env, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(f"DB_PATH='{ef_db}'\n")

        fake_show = (
            "LoadState=loaded\n"
            f'Environment=FOO=1 NOTES_DB="{dropin_db}"\n'
            f"EnvironmentFiles={dropin_env} (ignore_errors=no)\n"
        ).encode("utf-8")

        # M4: systemd drop-in Environment and EnvironmentFiles live paths are both protected
        with (
            mock.patch.object(backup, "_has_systemd", return_value=True),
            mock.patch.object(
                backup,
                "_systemctl",
                return_value=subprocess.CompletedProcess(["systemctl"], 0, stdout=fake_show, stderr=b""),
            ),
        ):
            for protected_target in (dropin_db, dropin_db + "-wal", ef_db, ef_db + "-shm"):
                with self.assertRaises(backup.BackupError, msg=protected_target):
                    backup.restore_backup(
                        cfg, latest=True, to_path=protected_target, force=True, manage_service=False
                    )

        # M4: fail closed on --force when systemd cannot be inspected
        with (
            mock.patch.object(backup, "_has_systemd", return_value=True),
            mock.patch.object(
                backup,
                "_systemctl",
                return_value=subprocess.CompletedProcess(["systemctl"], 1, stdout=b"", stderr=b"bus error"),
            ),
        ):
            with self.assertRaises(backup.BackupError) as cm_sys:
                backup.restore_backup(
                    cfg,
                    latest=True,
                    to_path=os.path.join(self.tmp, "export_failclosed.db"),
                    force=True,
                    manage_service=False,
                )
            self.assertIn("--force", str(cm_sys.exception))

        # M4: fail closed on --force when notes.env cannot be parsed
        corrupt_env = os.path.join(self.tmp, "corrupt_notes.env")
        with open(corrupt_env, "w", encoding="utf-8", newline="\n") as fh:
            fh.write('NOTES_DB="/var/lib/unclosed\n')
        cfg_bad_env = dict(cfg)
        cfg_bad_env["notes_env"] = corrupt_env
        with self.assertRaises(backup.BackupError):
            backup.restore_backup(
                cfg_bad_env,
                latest=True,
                to_path=os.path.join(self.tmp, "export_badenv.db"),
                force=True,
                manage_service=False,
            )

    def test_periodic_retention_pruning_and_retry_on_unchanged_runs(self):
        self._write_env(enabled="1", keep_recent="1", keep_daily="30")
        cfg = self._cfg()
        t0 = datetime.datetime(2026, 11, 1, 10, 0, 0, tzinfo=datetime.timezone.utc)
        r1 = backup.run_backup(cfg, now=t0)
        self.assertTrue(r1["uploaded"])

        # Mutate DB and upload a second snapshot 1 day later (both kept: r2 by recent, r1 by 30-day daily window)
        con = notes_db.connect(self.db_path)
        try:
            with notes_db.transaction(con):
                con.execute(
                    "INSERT INTO notes (user_id, type, title, content, pinned, color, version, created_at, updated_at) "
                    "VALUES (1, 'text', 'Day2', 'Body', 0, 'default', 1, '2026-11-02T10:00:00Z', '2026-11-02T10:00:00Z')"
                )
        finally:
            con.close()
        t1 = t0 + datetime.timedelta(days=1)
        r2 = backup.run_backup(cfg, now=t1)
        self.assertTrue(r2["uploaded"])
        self.assertEqual(len(self.s3_state.objects), 2)

        # Unchanged run 15 minutes later (< 24h): skips BOTH upload AND ListObjectsV2 pruning!
        req_before = len(self.s3_state.requests)
        r_skip = backup.run_backup(cfg, now=t1 + datetime.timedelta(minutes=15))
        self.assertFalse(r_skip["uploaded"])
        self.assertEqual(r_skip["pruned"], [])
        new_reqs = self.s3_state.requests[req_before:]
        self.assertFalse(any(m == "GET" and k == "" for m, k, _ in new_reqs))

        # L3: Unchanged run 35 days later: skips upload, runs periodic prune, deletes expired r1, protects r2!
        t_late = t0 + datetime.timedelta(days=35)
        r_prune = backup.run_backup(cfg, now=t_late)
        self.assertFalse(r_prune["uploaded"])
        self.assertEqual(r_prune["pruned"], [r1["key"]])
        self.assertIsNone(r_prune["prune_error"])
        self.assertEqual(list(self.s3_state.objects.keys()), [r2["key"]])
        st = backup.read_state(self.state_file)
        self.assertEqual(st["last_pruned_at"], t_late.strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.assertFalse(st["prune_failed"])

        # L3: Failed prune sets prune_failed=True and retries on the VERY NEXT unchanged run (even < 24h later)
        con2 = notes_db.connect(self.db_path)
        try:
            with notes_db.transaction(con2):
                con2.execute(
                    "INSERT INTO notes (user_id, type, title, content, pinned, color, version, created_at, updated_at) "
                    "VALUES (1, 'text', 'Day36', 'Body2', 0, 'default', 1, '2026-12-07T10:00:00Z', '2026-12-07T10:00:00Z')"
                )
        finally:
            con2.close()
        t_fail = t_late + datetime.timedelta(days=1)
        self.s3_state.always_status[("GET", "")] = 403
        r3 = backup.run_backup(cfg, now=t_fail)
        self.assertTrue(r3["uploaded"])
        self.assertIsNotNone(r3["prune_error"])
        self.assertTrue(backup.read_state(self.state_file)["prune_failed"])
        self.assertEqual(len(self.s3_state.objects), 2)

        # Clear 403 -> unchanged run only 15 minutes later immediately retries pruning and deletes r2 (35 days old)!
        self.s3_state.always_status.pop(("GET", ""))
        r_retry = backup.run_backup(cfg, now=t_fail + datetime.timedelta(minutes=15))
        self.assertFalse(r_retry["uploaded"])
        self.assertEqual(r_retry["pruned"], [r2["key"]])
        self.assertIsNone(r_retry["prune_error"])
        self.assertFalse(backup.read_state(self.state_file)["prune_failed"])
        self.assertEqual(list(self.s3_state.objects.keys()), [r3["key"]])


if __name__ == "__main__":
    unittest.main()
