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
import sys
import tempfile
import threading
import unittest
import urllib.parse
import xml.sax.saxutils as xmlutils

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "server"))

import backup  # noqa: E402
import db as notes_db  # noqa: E402
import users as notes_users  # noqa: E402


class MockS3State:
    """In-memory S3 server verifying AWS SigV4 signatures, pagination, retries, and redirects."""

    def __init__(self, bucket, access_key, secret_key, region="auto"):
        self.bucket = bucket
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.objects = {}  # key -> bytes
        self.fail_once = {}  # (method, key_or_empty) -> status code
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

        def _send_bytes(self, status, body=b"", content_type="application/xml", extra_headers=None):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _dispatch(self, method):
            clen = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(clen) if clen > 0 else b""
            ok, err_code = self._verify_sigv4(method, self.path, body)
            if not ok:
                xml = f"<Error><Code>{err_code}</Code></Error>".encode("utf-8")
                return self._send_bytes(403, xml)

            parsed = urllib.parse.urlsplit(self.path)
            parts = parsed.path.lstrip("/").split("/", 1)
            bucket = urllib.parse.unquote(parts[0])
            key = urllib.parse.unquote(parts[1]) if len(parts) > 1 else ""
            if bucket != state.bucket:
                return self._send_bytes(404, b"<Error><Code>NoSuchBucket</Code></Error>")

            with state.lock:
                state.requests.append((method, key, parsed.query))
                if (method, key) in state.always_status:
                    st = state.always_status[(method, key)]
                    extra = {"Location": "http://127.0.0.1:1/evil"} if 300 <= st < 400 else None
                    return self._send_bytes(st, b"<Error><Code>Injected</Code></Error>", extra_headers=extra)
                if (method, key) in state.fail_once:
                    st = state.fail_once.pop((method, key))
                    return self._send_bytes(st, b"<Error><Code>Transient</Code></Error>")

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

    def test_gzip_bomb_cap_rejected(self):
        key = bytes.fromhex(backup.generate_master_key())
        plain = b"A" * (512 * 1024)
        blob = backup.encrypt_bytes(plain, key)
        self.assertEqual(backup.decrypt_bytes(blob, key, max_size=len(plain)), plain)
        with self.assertRaises(backup.BackupError):
            backup.decrypt_bytes(blob, key, max_size=65536)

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

    def test_retention_policy_and_prefix_isolation(self):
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
        )
        self.assertEqual(len(to_del), 13)
        for u in unrelated:
            self.assertNotIn(u, to_del)
        self.assertNotIn(keys[-1], to_del)
        self.assertNotIn(keys[11], to_del)
        self.assertIn(keys[10], to_del)
        self.assertIn(keys[8], to_del)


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
                f"BACKUP_STATE_FILE='{self.state_file}'\n"
                f"BACKUP_LOCK_FILE='{self.lock_file}'\n"
                f"BACKUP_PRE_RESTORE_DIR='{self.pre_dir}'\n"
            )

    def _cfg(self, notes_env_path=""):
        return backup.load_config(self.backup_env, notes_env_path=notes_env_path, db_override=self.db_path, allow_http=True)

    def test_defaults_and_notes_env_port_resolution(self):
        self.assertEqual(backup.DEFAULT_LOCK_FILE, "/run/notes-webapp/ops.lock")
        self.assertEqual(backup.DEFAULT_PRE_RESTORE_DIR, "/var/backups/notes-webapp")
        self.assertLessEqual(backup.MAX_UPLOAD_DB_BYTES, backup.MAX_DECOMPRESSED_BYTES)
        self.assertLessEqual(backup.MAX_UPLOAD_ENC_BYTES, backup.MAX_DOWNLOAD_BYTES)

        with open(self.notes_env, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(f"NOTES_DB='{self.db_path}'\nNOTES_PORT=8095\n")
        cfg = backup.load_config(self.backup_env, notes_env_path=self.notes_env, allow_http=True)
        self.assertEqual(cfg["notes_db"], self.db_path)
        self.assertEqual(cfg["notes_port"], 8095)

        # Malformed NOTES_PORT must fail closed rather than silently falling back to 8081.
        with open(self.notes_env, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(f"NOTES_DB='{self.db_path}'\nNOTES_PORT=notaport\n")
        with self.assertRaises(backup.BackupError):
            backup.load_config(self.backup_env, notes_env_path=self.notes_env, allow_http=True)

        # Health probe accepts ONLY notes-webapp's 401 UNAUTHORIZED JSON response, never generic 200/401.
        responses = [(200, b"ok"), (401, b"not json"), (401, b'{"code":"UNAUTHORIZED","error":"auth"}')]
        idx = [0]

        class HealthHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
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
        finally:
            hsrv.shutdown()
            hsrv.server_close()
            hthr.join(timeout=5)

    def test_s3_probe_retry_pagination_and_redirect_rejection(self):
        cfg = self._cfg()
        self.s3_state.fail_once[("GET", "")] = 503
        res = backup.test_backup_setup(cfg)
        self.assertEqual(res["db_meta"]["users"], 1)
        self.assertEqual(res["db_meta"]["notes"], 1)
        self.assertEqual(res["db_meta"]["items"], 2)
        self.assertEqual(self.s3_state.objects, {})

        client, _ = backup.build_client_and_key(cfg)
        self.s3_state.list_page_size = 2
        for i in range(5):
            client.put_object(f"notes-webapp/snapshots/obj-{i}", b"x")
        listed = client.list_objects("notes-webapp/snapshots/")
        self.assertEqual(len(listed), 5)

        self.s3_state.always_status[("GET", "notes-webapp/snapshots/obj-0")] = 307
        with self.assertRaises(backup.BackupError):
            client.get_object("notes-webapp/snapshots/obj-0")

        self.s3_state.return_dtd_xml = True
        with self.assertRaises(backup.BackupError):
            client.list_objects("notes-webapp/")

    def test_backup_dedup_key_rotation_upload_cap_and_restore_hardening(self):
        cfg = self._cfg()
        t0 = datetime.datetime(2026, 12, 29, 10, 0, 0, tzinfo=datetime.timezone.utc)
        r1 = backup.run_backup(cfg, now=t0)
        self.assertTrue(r1["uploaded"])
        self.assertEqual(len(self.s3_state.objects), 1)
        self.assertNotIn(r1["sha256"][:12], r1["key"])

        # Unchanged DB + same key -> skipped
        t1 = t0 + datetime.timedelta(minutes=15)
        r2 = backup.run_backup(cfg, now=t1)
        self.assertFalse(r2["uploaded"])
        self.assertEqual(r2["reason"], "unchanged")

        # Key rotation forces upload even when DB bytes are unchanged and heartbeat=0!
        rotated_key = backup.generate_master_key()
        self._write_env(enabled="1", key_hex=rotated_key)
        cfg_rot = self._cfg()
        t_rot = t0 + datetime.timedelta(minutes=20)
        r_rot = backup.run_backup(cfg_rot, now=t_rot)
        self.assertTrue(r_rot["uploaded"])
        # Restore back to original key for subsequent tests
        self._write_env(enabled="1", key_hex=self.master_key_hex)
        cfg = self._cfg()

        # Upload size cap is enforced BEFORE put_object and pruning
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
        # keep_recent=2 -> pruned back to 2 objects
        self.assertEqual(len(self.s3_state.objects), 2)

        # Restore refuses to overwrite live DB without --yes
        with self.assertRaises(backup.BackupError):
            backup.restore_backup(cfg, latest=True, yes=False, manage_service=False)

        # Restore --to refuses live DB path and its WAL/SHM/journal sidecars!
        for bad_to in (self.db_path, self.db_path + "-wal", self.db_path + "-shm", self.db_path + "-journal"):
            with self.assertRaises(backup.BackupError, msg=bad_to):
                backup.restore_backup(cfg, latest=True, to_path=bad_to, force=True, manage_service=False)

        # Restore --to exports without overwriting existing files unless --force
        alt = os.path.join(self.tmp, "alt.db")
        res_alt = backup.restore_backup(cfg, latest=True, to_path=alt, manage_service=False)
        self.assertEqual(res_alt["meta"]["notes"], 2)
        self.assertEqual(_session_count(alt), 1)  # export keeps snapshot intact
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

        # Corrupt live DB + plant stale -wal/-shm: disaster-recovery restore MUST succeed
        with open(self.db_path, "wb") as fh:
            fh.write(b"CORRUPTED_LIVE_DB_BYTES")
        with open(self.db_path + "-wal", "wb") as fh:
            fh.write(b"STALE_WAL_GARBAGE")
        with open(self.db_path + "-shm", "wb") as fh:
            fh.write(b"STALE_SHM_GARBAGE")

        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            res_disaster = backup.restore_backup(cfg, latest=True, yes=True, manage_service=False)
        self.assertIn("WARNING:", err_buf.getvalue())
        self.assertTrue(os.path.isfile(res_disaster["pre_restore_backup"]))
        self.assertFalse(os.path.exists(self.db_path + "-wal"))
        self.assertFalse(os.path.exists(self.db_path + "-shm"))
        self.assertEqual(backup.verify_sqlite_snapshot(self.db_path)["notes"], 2)
        self.assertEqual(_session_count(self.db_path), 0)

        # Clean restore over a valid different DB + rollback test when health_probe fails
        os.unlink(self.db_path)
        _seed_notes_db(self.db_path, note_title="Keep On Rollback", items=("OnlyOne",))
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

    def test_init_key_cli_if_enabled_and_offline_decrypt(self):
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
            rc = backup.main(["--config", self.backup_env, "--notes-env", "", "--db", self.db_path, "run", "--if-enabled"])
        self.assertEqual(rc, 0)
        self.assertIn("skipping", out.getvalue())

        snap = os.path.join(self.tmp, "plain.db")
        backup.take_snapshot(self.db_path, snap)
        with open(snap, "rb") as fh:
            raw = fh.read()
        enc_file = os.path.join(self.tmp, "test.db.gz.nwbk")
        dec_file = os.path.join(self.tmp, "sub", "restored.db")
        with open(enc_file, "wb") as fh:
            fh.write(backup.encrypt_bytes(raw, bytes.fromhex(self.master_key_hex)))

        old_env = os.environ.get("BACKUP_ENCRYPTION_KEY")
        os.environ["BACKUP_ENCRYPTION_KEY"] = self.master_key_hex
        try:
            out2 = io.StringIO()
            with contextlib.redirect_stdout(out2):
                rc2 = backup.main(["decrypt", enc_file, dec_file])
            self.assertEqual(rc2, 0)
            self.assertIn("users=1 notes=1 items=2", out2.getvalue())
            self.assertEqual(backup.verify_sqlite_snapshot(dec_file)["items"], 2)
            # Refuses overwriting existing dec_file without --force
            err2 = io.StringIO()
            with contextlib.redirect_stderr(err2):
                rc3 = backup.main(["decrypt", enc_file, dec_file])
            self.assertEqual(rc3, 1)
            self.assertIn("--force", err2.getvalue())
        finally:
            if old_env is None:
                os.environ.pop("BACKUP_ENCRYPTION_KEY", None)
            else:
                os.environ["BACKUP_ENCRYPTION_KEY"] = old_env


if __name__ == "__main__":
    unittest.main()
