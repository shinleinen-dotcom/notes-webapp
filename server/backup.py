"""Encrypted S3/Cloudflare R2 backup and restore for notes-webapp.

Uses Ubuntu's system python3 + python3-cryptography (AES-256-GCM + HKDF-SHA256) and a
stdlib-only AWS SigV4 S3 client (no pip, no rclone, no external secrets exposed to `notesapp`).

Security properties:
- /etc/notes-webapp/backup.env must be 0600 root:root (never readable by the web service `notesapp`).
- Live SQLite snapshots and disaster-recovery raw reads ALWAYS stream over stdout from a
  clean-environment `notesapp` child process (no root path operations inside DB_DIR, no silent
  fallback to root when db_user != root, and `notesapp` never sees R2 or encryption keys).
- Live DB restores stream over stdin into a `notesapp` child process (separating staging errors
  from live-DB mutation, atomic temp file + replace + WAL/SHM/journal cleanup) after verifying
  full schema/columns + legacy migration on a staging copy, revoking sessions by default, and
  confirming `notes-webapp` is stopped via systemd ActiveState.
- All operations acquire /run/notes-webapp/ops.lock BEFORE reading backup.env (eliminating key
  rotation races and sharing the lock with install.sh).
- Every backup gets a fresh 32-byte random salt + 12-byte random nonce -> HKDF-SHA256 unique DEK
  -> AES-256-GCM with the binary header bound as AAD; download and decryption stream through
  staged temp files so peak RAM stays flat even on large archives, and S3 key suffix uses
  ciphertext SHA-256 verified on restore.
"""
import argparse
import contextlib
import datetime
import getpass
import gzip
import hashlib
import hmac
import http.client
import io
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import envfile  # noqa: E402

MAGIC = b"NWBK"
FORMAT_VERSION = 1
SALT_LEN = 32
NONCE_LEN = 12
HEADER_LEN = len(MAGIC) + 1 + SALT_LEN + NONCE_LEN  # 49 bytes
HKDF_INFO = b"notes-webapp-backup-v1"
GCM_TAG_LEN = 16

DEFAULT_BACKUP_ENV = "/etc/notes-webapp/backup.env"
DEFAULT_NOTES_ENV = "/etc/notes-webapp/notes.env"
DEFAULT_NOTES_DB = "/var/lib/notes-webapp/notes.db"
DEFAULT_NOTES_PORT = 8081
DEFAULT_STATE_FILE = "/var/lib/notes-backup/state.json"
DEFAULT_LOCK_FILE = "/run/notes-webapp/ops.lock"
DEFAULT_PRE_RESTORE_DIR = "/var/backups/notes-webapp"
DEFAULT_DB_USER = "notesapp"

# Upload limits are strictly below restore limits and fit comfortably inside
# notes-backup.service MemoryMax=384M even for an incompressible SQLite DB.
MAX_UPLOAD_DB_BYTES = 64 * 1024 * 1024      # 64 MiB uncompressed DB cap for upload
MAX_UPLOAD_ENC_BYTES = 72 * 1024 * 1024     # 72 MiB encrypted upload cap (<= MAX_DOWNLOAD_BYTES)
MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024  # 512 MiB gzip-bomb cap on restore/decrypt
MAX_DOWNLOAD_BYTES = 520 * 1024 * 1024
MAX_XML_BYTES = 16 * 1024 * 1024
S3_TIMEOUT_S = 30
S3_MAX_ATTEMPTS = 3
LOCK_WAIT_S = 30
PRUNE_INTERVAL_S = 24 * 3600
TRANSIENT_HTTP_CODES = frozenset({429, 500, 502, 503, 504})
MAX_SCHEMA_VERSION = 3

# Synthetic 43-char session token matching app.py TOKEN_RE: forces /api/auth/me to execute a
# live SQLite SELECT against sessions JOIN users before returning 401 UNAUTHORIZED.
_PROBE_DUMMY_TOKEN = "A" * 43
_PROBE_COOKIE_HEADER = f"__Host-notes_sid={_PROBE_DUMMY_TOKEN}; notes_sid={_PROBE_DUMMY_TOKEN}"

HEX_KEY_RE = re.compile(r"^[0-9a-fA-F]{64}$")
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
REGION_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
PREFIX_SEG_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
SNAP_NAME_RE = re.compile(r"^notes-(\d{8}T\d{6}Z)-([0-9a-f]{8,16})\.db\.gz\.nwbk$")
_SYSTEMD_EF_RE = re.compile(r"(.+?)\s+\(ignore_errors=(yes|no)\)(?:\s+|$)")
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

REQUIRED_BASE_SCHEMA = {
    "users": frozenset({"id", "username", "password_hash", "must_change_password", "session_gen", "created_at"}),
    "sessions": frozenset({"id", "user_id", "session_gen", "token_hash", "expires_at", "created_at"}),
    "notes": frozenset({"id", "user_id", "type", "title", "content", "pinned", "color", "created_at", "updated_at"}),
    "shopping_items": frozenset({"id", "note_id", "text", "quantity", "status", "position", "created_at", "updated_at"}),
}
REQUIRED_V3_SCHEMA = {
    "notes": frozenset({"version"}),
    "shopping_items": frozenset({"version", "group_key"}),
    "custom_groups": frozenset({"id", "user_id", "name", "color", "created_at"}),
    "user_recent_groups": frozenset({"user_id", "group_key", "used_seq", "updated_at"}),
    "user_contacts": frozenset({"id", "owner_user_id", "contact_username", "created_at"}),
    "note_shares": frozenset(
        {"id", "note_id", "target_username", "target_user_id", "permission", "pinned", "created_at", "updated_at"}
    ),
}


class BackupError(Exception):
    """Expected operational or configuration error (safe to show without secrets)."""


class PreMutationInstallError(BackupError):
    """Install failed while staging temp file BEFORE live DB or sidecars were touched."""


def _load_crypto():
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    except ImportError as exc:
        raise BackupError(
            "python3-cryptography is not installed (install via: sudo apt install python3-cryptography)"
        ) from exc
    return AESGCM, HKDF, hashes, InvalidTag, Cipher, algorithms, modes


def parse_master_key(hex_key):
    if not isinstance(hex_key, str) or not HEX_KEY_RE.fullmatch(hex_key.strip()):
        raise BackupError(
            "BACKUP_ENCRYPTION_KEY must be exactly 64 hex characters (256 bits); "
            "generate one with: sudo notes-backup init-key"
        )
    return bytes.fromhex(hex_key.strip())


def generate_master_key():
    return secrets.token_hex(32)


def _key_fingerprint(master_key_bytes):
    """Domain-separated truncated hash of the master key (for rotation detection in state.json)."""
    return hashlib.sha256(b"notes-backup-key-id:" + bytes(master_key_bytes)).hexdigest()[:16]


def _encrypt_gzip_bytes(gz_bytes, master_key_bytes, *, max_enc_bytes=None):
    if not isinstance(master_key_bytes, (bytes, bytearray)) or len(master_key_bytes) != 32:
        raise BackupError("master key must be 32 bytes")
    AESGCM, HKDF, hashes, _, _, _, _ = _load_crypto()
    salt = secrets.token_bytes(SALT_LEN)
    nonce = secrets.token_bytes(NONCE_LEN)
    header = MAGIC + bytes([FORMAT_VERSION]) + salt + nonce
    dek = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=HKDF_INFO,
    ).derive(bytes(master_key_bytes))
    ct = AESGCM(dek).encrypt(nonce, gz_bytes, header)
    blob = header + ct
    if max_enc_bytes is not None and len(blob) > max_enc_bytes:
        raise BackupError(
            f"encrypted backup ({len(blob)} bytes) exceeds upload safety limit ({max_enc_bytes} bytes)"
        )
    return blob


def encrypt_bytes(plaintext, master_key_bytes):
    """Gzip (mtime=0) + per-backup HKDF-SHA256 DEK + AES-256-GCM with header AAD."""
    if not isinstance(master_key_bytes, (bytes, bytearray)) or len(master_key_bytes) != 32:
        raise BackupError("master key must be 32 bytes")
    gz = gzip.compress(plaintext, compresslevel=6, mtime=0)
    return _encrypt_gzip_bytes(gz, master_key_bytes)


def encrypt_file(src_path, master_key_bytes, *, max_plain_bytes=MAX_UPLOAD_DB_BYTES, max_enc_bytes=MAX_UPLOAD_ENC_BYTES):
    """Stream-compress a snapshot file into gzip and encrypt with AES-256-GCM while enforcing upload caps."""
    if not isinstance(master_key_bytes, (bytes, bytearray)) or len(master_key_bytes) != 32:
        raise BackupError("master key must be 32 bytes")
    gz_buf = io.BytesIO()
    total_plain = 0
    with open(src_path, "rb") as sfh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=6, mtime=0) as gzf:
            while True:
                chunk = sfh.read(65536)
                if not chunk:
                    break
                total_plain += len(chunk)
                if max_plain_bytes is not None and total_plain > max_plain_bytes:
                    raise BackupError(
                        f"database snapshot exceeds maximum upload size ({max_plain_bytes} bytes)"
                    )
                gzf.write(chunk)
    gz_bytes = gz_buf.getvalue()
    gz_buf.close()
    if max_enc_bytes is not None and (HEADER_LEN + len(gz_bytes) + GCM_TAG_LEN) > max_enc_bytes:
        raise BackupError(
            f"compressed backup exceeds maximum upload size ({max_enc_bytes} bytes)"
        )
    return _encrypt_gzip_bytes(gz_bytes, master_key_bytes, max_enc_bytes=max_enc_bytes)


def _decrypt_to_gzip(blob, master_key_bytes):
    if not isinstance(master_key_bytes, (bytes, bytearray)) or len(master_key_bytes) != 32:
        raise BackupError("master key must be 32 bytes")
    if not isinstance(blob, (bytes, bytearray, memoryview)) or len(blob) < HEADER_LEN + GCM_TAG_LEN:
        raise BackupError("backup file is truncated or not a valid notes-webapp backup")
    view = memoryview(blob)
    if bytes(view[:4]) != MAGIC:
        raise BackupError("invalid backup header magic (not a notes-webapp backup)")
    version = view[4]
    if version != FORMAT_VERSION:
        raise BackupError(f"unsupported backup format version: {version}")
    header = bytes(view[:HEADER_LEN])
    salt = header[5 : 5 + SALT_LEN]
    nonce = header[5 + SALT_LEN : HEADER_LEN]
    ct_view = view[HEADER_LEN:]

    AESGCM, HKDF, hashes, InvalidTag, _, _, _ = _load_crypto()
    dek = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=HKDF_INFO,
    ).derive(bytes(master_key_bytes))
    try:
        return AESGCM(dek).decrypt(nonce, ct_view, header)
    except InvalidTag as exc:
        raise BackupError("decryption failed: wrong BACKUP_ENCRYPTION_KEY or corrupted backup") from exc


def decrypt_bytes(blob, master_key_bytes, *, max_size=MAX_DECOMPRESSED_BYTES):
    """Verify header + AES-256-GCM tag and gunzip into memory with a strict size limit."""
    gz = _decrypt_to_gzip(blob, master_key_bytes)
    out = bytearray()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(gz), mode="rb") as gzf:
            while True:
                chunk = gzf.read(65536)
                if not chunk:
                    break
                if len(out) + len(chunk) > max_size:
                    raise BackupError(f"decompressed backup exceeds safety limit ({max_size} bytes)")
                out.extend(chunk)
    except (OSError, EOFError, ValueError) as exc:
        raise BackupError(f"corrupted gzip payload inside backup: {exc}") from exc
    return bytes(out)


def decrypt_to_file(blob, master_key_bytes, dst_path, *, max_size=MAX_DECOMPRESSED_BYTES):
    """Verify header + AES-256-GCM tag and stream-gunzip directly to a 0600 file on disk."""
    gz = _decrypt_to_gzip(blob, master_key_bytes)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(dst_path, flags, 0o600)
    total = 0
    try:
        with os.fdopen(fd, "wb") as dfh:
            fd = -1
            try:
                with gzip.GzipFile(fileobj=io.BytesIO(gz), mode="rb") as gzf:
                    while True:
                        chunk = gzf.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_size:
                            raise BackupError(f"decompressed backup exceeds safety limit ({max_size} bytes)")
                        dfh.write(chunk)
            except (OSError, EOFError, ValueError) as exc:
                raise BackupError(f"corrupted gzip payload inside backup: {exc}") from exc
            dfh.flush()
            os.fsync(dfh.fileno())
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(dst_path)
        raise
    return total


def decrypt_file_to_file(
    src_enc_path,
    master_key_bytes,
    dst_db_path,
    *,
    max_enc_bytes=MAX_DOWNLOAD_BYTES,
    max_plain_bytes=MAX_DECOMPRESSED_BYTES,
    expected_ct_tag=None,
):
    """Stream-decrypt an encrypted backup file on disk via AES-256-GCM, authenticate tag BEFORE gunzip,
    and stream-gunzip directly to `dst_db_path` with flat O(1) RAM overhead.

    Opens `src_enc_path` once with O_NOFOLLOW|O_NONBLOCK and verifies S_ISREG + bounds on that FD.
    """
    if not isinstance(master_key_bytes, (bytes, bytearray)) or len(master_key_bytes) != 32:
        raise BackupError("master key must be 32 bytes")
    _, HKDF, hashes, InvalidTag, Cipher, algorithms, modes = _load_crypto()

    flags_in = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        in_fd = os.open(src_enc_path, flags_in)
    except FileNotFoundError:
        raise BackupError(f"input file not found: {src_enc_path}") from None
    except OSError as exc:
        raise BackupError(f"failed to open {src_enc_path}: {exc}") from exc

    gz_tmp = None
    gz_fd = -1
    out_fd = -1
    out_created = False
    dst_parent = os.path.dirname(os.path.abspath(dst_db_path)) or "."
    try:
        st = os.fstat(in_fd)
        if not stat.S_ISREG(st.st_mode):
            raise BackupError(f"input path is not a regular file: {src_enc_path}")
        file_size = st.st_size
        if file_size < HEADER_LEN + GCM_TAG_LEN:
            raise BackupError("backup file is truncated or not a valid notes-webapp backup")
        if max_enc_bytes is not None and file_size > max_enc_bytes:
            raise BackupError(f"encrypted input file exceeds maximum allowed size ({max_enc_bytes} bytes)")

        ct_len = file_size - HEADER_LEN - GCM_TAG_LEN
        with os.fdopen(in_fd, "rb") as sfh:
            in_fd = -1
            header = sfh.read(HEADER_LEN)
            if len(header) != HEADER_LEN or header[:4] != MAGIC:
                raise BackupError("invalid backup header magic (not a notes-webapp backup)")
            version = header[4]
            if version != FORMAT_VERSION:
                raise BackupError(f"unsupported backup format version: {version}")
            salt = header[5 : 5 + SALT_LEN]
            nonce = header[5 + SALT_LEN : HEADER_LEN]

            # Read the trailing 16-byte GCM authentication tag before streaming ciphertext
            sfh.seek(HEADER_LEN + ct_len)
            tag = sfh.read(GCM_TAG_LEN)
            if len(tag) != GCM_TAG_LEN:
                raise BackupError("backup file is truncated (missing authentication tag)")
            sfh.seek(HEADER_LEN)

            dek = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                info=HKDF_INFO,
            ).derive(bytes(master_key_bytes))
            decryptor = Cipher(algorithms.AES(dek), modes.GCM(nonce, tag)).decryptor()
            decryptor.authenticate_additional_data(header)

            ct_hasher = hashlib.sha256()
            ct_hasher.update(header)

            gz_fd, gz_tmp = tempfile.mkstemp(prefix=".notes-gz-", suffix=".tmp", dir=dst_parent)
            if os.name == "posix":
                os.fchmod(gz_fd, 0o600)
            with os.fdopen(gz_fd, "wb") as gfh:
                gz_fd = -1
                remaining = ct_len
                while remaining > 0:
                    chunk = sfh.read(min(65536, remaining))
                    if not chunk:
                        raise BackupError("backup file truncated while reading ciphertext")
                    remaining -= len(chunk)
                    ct_hasher.update(chunk)
                    pt_chunk = decryptor.update(chunk)
                    if pt_chunk:
                        gfh.write(pt_chunk)
                # Ensure file did not grow past expected size during read
                extra_tail = sfh.read(GCM_TAG_LEN + 1)
                if extra_tail != tag:
                    raise BackupError("backup file changed concurrently during decryption")
                ct_hasher.update(tag)
                if expected_ct_tag is not None and not ct_hasher.hexdigest().startswith(expected_ct_tag):
                    raise BackupError(
                        "ciphertext integrity mismatch: downloaded payload does not match object hash suffix"
                    )
                try:
                    final_pt = decryptor.finalize()
                except InvalidTag as exc:
                    raise BackupError("decryption failed: wrong BACKUP_ENCRYPTION_KEY or corrupted backup") from exc
                if final_pt:
                    gfh.write(final_pt)
                gfh.flush()

        # Authentication tag verified! Now stream-gunzip into dst_db_path with strict size cap.
        flags_out = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        out_fd = os.open(dst_db_path, flags_out, 0o600)
        out_created = True
        total = 0
        with os.fdopen(out_fd, "wb") as dfh:
            out_fd = -1
            try:
                with gzip.open(gz_tmp, "rb") as gzf:
                    while True:
                        chunk = gzf.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if max_plain_bytes is not None and total > max_plain_bytes:
                            raise BackupError(f"decompressed backup exceeds safety limit ({max_plain_bytes} bytes)")
                        dfh.write(chunk)
            except (OSError, EOFError, ValueError) as exc:
                raise BackupError(f"corrupted gzip payload inside backup: {exc}") from exc
            dfh.flush()
            os.fsync(dfh.fileno())
        return total
    except BaseException:
        if out_created:
            with contextlib.suppress(OSError):
                os.unlink(dst_db_path)
        raise
    finally:
        if in_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(in_fd)
        if gz_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(gz_fd)
        if out_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(out_fd)
        if gz_tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(gz_tmp)


# ------------------------------------------------------------------ S3 SigV4


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _sigv4_quote(s, safe="-_.~"):
    return urllib.parse.quote(s, safe=safe)


def _hmac_sha256(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_signing_key(secret_key, datestamp, region, service="s3"):
    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), datestamp)
    k_region = hmac.new(k_date, region.encode("utf-8"), hashlib.sha256).digest()
    k_service = hmac.new(k_region, service.encode("utf-8"), hashlib.sha256).digest()
    return hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()


def _canonical_query(params):
    if not params:
        return ""
    encoded = sorted(
        (_sigv4_quote(str(k)), _sigv4_quote(str(v)))
        for k, v in params.items()
        if v is not None
    )
    return "&".join(f"{k}={v}" for k, v in encoded)


def _validate_credential(name, value):
    if not isinstance(value, str) or not value:
        raise BackupError(f"{name} is not set")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) >= 127 for ch in value):
        raise BackupError(f"{name} contains invalid whitespace or non-ASCII characters")
    if "<" in value or ">" in value:
        raise BackupError(f"{name} still contains a placeholder value")
    return value


def validate_endpoint(endpoint, *, allow_http=False):
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise BackupError("BACKUP_S3_ENDPOINT is not set")
    raw = endpoint.strip().rstrip("/")
    if "<" in raw or ">" in raw:
        raise BackupError("BACKUP_S3_ENDPOINT still contains a placeholder (<ACCOUNT_ID>)")
    p = urllib.parse.urlsplit(raw)
    if p.scheme == "http":
        if not (allow_http and p.hostname in ("127.0.0.1", "localhost", "::1")):
            raise BackupError("BACKUP_S3_ENDPOINT must use https://")
    elif p.scheme != "https":
        raise BackupError("BACKUP_S3_ENDPOINT must use https://")
    if not p.hostname or p.username or p.password or p.path or p.query or p.fragment:
        raise BackupError(
            "BACKUP_S3_ENDPOINT must be a bare origin like https://<ACCOUNT_ID>.r2.cloudflarestorage.com "
            "(without bucket name or trailing path)"
        )
    return raw


def validate_bucket(bucket):
    if not isinstance(bucket, str):
        raise BackupError("BACKUP_S3_BUCKET is not set")
    b = bucket.strip()
    if not BUCKET_RE.fullmatch(b) or ".." in b:
        raise BackupError(f"invalid BACKUP_S3_BUCKET: {b!r}")
    return b


def validate_region(region):
    r = (region or "auto").strip()
    if not REGION_RE.fullmatch(r):
        raise BackupError(f"invalid BACKUP_S3_REGION: {r!r}")
    return r


def normalize_prefix(prefix):
    if not prefix:
        return ""
    p = prefix.strip().strip("/")
    if not p:
        return ""
    if len(p) > 128:
        raise BackupError("BACKUP_S3_PREFIX is too long (max 128 chars)")
    parts = p.split("/")
    for seg in parts:
        if seg in ("", ".", "..") or not PREFIX_SEG_RE.fullmatch(seg):
            raise BackupError(f"invalid BACKUP_S3_PREFIX segment: {seg!r}")
    return "/".join(parts)


def _read_bounded(fp, limit, label):
    chunks = []
    total = 0
    while True:
        chunk = fp.read(min(65536, limit + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise BackupError(f"{label} exceeded maximum allowed size ({limit} bytes)")
        chunks.append(chunk)
    return b"".join(chunks)


def _local_tag(tag):
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


class S3Client:
    """Minimal path-style AWS SigV4 S3 client (Cloudflare R2 / Backblaze B2 / S3)."""

    def __init__(
        self,
        endpoint,
        bucket,
        access_key_id,
        secret_access_key,
        *,
        region="auto",
        timeout=S3_TIMEOUT_S,
        max_attempts=S3_MAX_ATTEMPTS,
        allow_http=False,
    ):
        self.endpoint = validate_endpoint(endpoint, allow_http=allow_http)
        self.bucket = validate_bucket(bucket)
        self.region = validate_region(region)
        self.access_key_id = _validate_credential("BACKUP_S3_ACCESS_KEY_ID", access_key_id)
        self.secret_access_key = _validate_credential("BACKUP_S3_SECRET_ACCESS_KEY", secret_access_key)
        self.timeout = float(timeout)
        self.max_attempts = max(1, int(max_attempts))

        parsed = urllib.parse.urlsplit(self.endpoint)
        host = parsed.hostname
        if ":" in host:  # IPv6 literal
            host = f"[{host}]"
        default_port = 443 if parsed.scheme == "https" else 80
        self.host_header = f"{host}:{parsed.port}" if (parsed.port and parsed.port != default_port) else host
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        )

    def _canonical_uri(self, key=""):
        if not key:
            return "/" + _sigv4_quote(self.bucket)
        segs = [_sigv4_quote(self.bucket)] + [_sigv4_quote(s) for s in key.split("/")]
        return "/" + "/".join(segs)

    def _build_signed_request(self, method, key="", *, params=None, body=b"", content_type=None, now=None):
        now = now or datetime.datetime.now(datetime.timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        datestamp = now.strftime("%Y%m%d")
        payload_hash = EMPTY_SHA256 if not body else hashlib.sha256(body).hexdigest()

        canonical_uri = self._canonical_uri(key)
        canonical_qs = _canonical_query(params)

        headers_to_sign = {
            "host": self.host_header,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if content_type is not None:
            headers_to_sign["content-type"] = content_type

        sorted_keys = sorted(headers_to_sign.keys())
        canonical_headers = "".join(f"{k}:{headers_to_sign[k]}\n" for k in sorted_keys)
        signed_headers = ";".join(sorted_keys)

        canonical_request = "\n".join(
            [method, canonical_uri, canonical_qs, canonical_headers, signed_headers, payload_hash]
        )
        credential_scope = f"{datestamp}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )
        signing_key = _sigv4_signing_key(self.secret_access_key, datestamp, self.region, "s3")
        signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        auth_header = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key_id}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )

        url = self.endpoint + canonical_uri + (f"?{canonical_qs}" if canonical_qs else "")
        req_headers = {
            "Host": self.host_header,
            "X-Amz-Date": amz_date,
            "X-Amz-Content-Sha256": payload_hash,
            "Authorization": auth_header,
        }
        if content_type is not None:
            req_headers["Content-Type"] = content_type
        return urllib.request.Request(
            url,
            data=(body if method in ("PUT", "POST") else None),
            headers=req_headers,
            method=method,
        )

    def _send(
        self,
        method,
        key="",
        *,
        params=None,
        body=b"",
        content_type=None,
        max_bytes=MAX_XML_BYTES,
        allow_404=False,
        dst_path=None,
    ):
        last_err = None
        for attempt in range(1, self.max_attempts + 1):
            req = self._build_signed_request(
                method, key, params=params, body=body, content_type=content_type
            )
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    if method == "HEAD" or (max_bytes == 0 and dst_path is None):
                        return resp.status, b""
                    if dst_path is not None:
                        flags_out = (
                            os.O_WRONLY
                            | os.O_CREAT
                            | os.O_TRUNC
                            | getattr(os, "O_NOFOLLOW", 0)
                            | getattr(os, "O_BINARY", 0)
                        )
                        fd = os.open(dst_path, flags_out, 0o600)
                        total = 0
                        try:
                            with os.fdopen(fd, "wb") as dfh:
                                fd = -1
                                while True:
                                    chunk = resp.read(min(65536, max_bytes + 1 - total))
                                    if not chunk:
                                        break
                                    total += len(chunk)
                                    if total > max_bytes:
                                        raise BackupError(
                                            f"S3 {method} response exceeded maximum allowed size ({max_bytes} bytes)"
                                        )
                                    dfh.write(chunk)
                                dfh.flush()
                        except BaseException:
                            if fd >= 0:
                                with contextlib.suppress(OSError):
                                    os.close(fd)
                            with contextlib.suppress(OSError):
                                os.unlink(dst_path)
                            raise
                        return resp.status, b""
                    return resp.status, _read_bounded(resp, max_bytes, f"S3 {method} response")
            except urllib.error.HTTPError as exc:
                err_code = exc.code
                try:
                    if method == "HEAD":
                        err_snippet = ""
                    else:
                        err_snippet = _read_bounded(exc, 4096, "S3 error body").decode("utf-8", errors="replace")
                except (BackupError, TimeoutError, http.client.HTTPException, OSError):
                    err_snippet = ""
                finally:
                    with contextlib.suppress(Exception):
                        exc.close()
                if allow_404 and err_code == 404:
                    return 404, b""
                s3_code = ""
                m = re.search(r"<Code>([A-Za-z0-9_.-]{1,64})</Code>", err_snippet)
                if m:
                    s3_code = f" ({m.group(1)})"
                last_err = BackupError(f"S3 {method} failed with HTTP {err_code}{s3_code}")
                if err_code in TRANSIENT_HTTP_CODES and attempt < self.max_attempts:
                    time.sleep(0.5 * (2 ** (attempt - 1)))
                    continue
                raise last_err from None
            except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
                last_err = BackupError(f"S3 {method} network error: {type(exc).__name__}")
                if attempt < self.max_attempts:
                    time.sleep(0.5 * (2 ** (attempt - 1)))
                    continue
                raise last_err from None
        raise last_err  # pragma: no cover

    def head_object(self, key):
        status, _ = self._send("HEAD", key, max_bytes=0, allow_404=True)
        if status == 200:
            return True
        if status == 404:
            return False
        raise BackupError(f"S3 HEAD unexpected status {status}")

    def put_object(self, key, data, content_type="application/octet-stream"):
        status, _ = self._send("PUT", key, body=data, content_type=content_type, max_bytes=65536)
        if status not in (200, 201, 204):
            raise BackupError(f"S3 PUT unexpected status {status}")

    def get_object(self, key, *, max_bytes=MAX_DOWNLOAD_BYTES):
        status, body = self._send("GET", key, max_bytes=max_bytes)
        if status != 200:
            raise BackupError(f"S3 GET unexpected status {status}")
        return body

    def get_object_to_file(self, key, dst_path, *, max_bytes=MAX_DOWNLOAD_BYTES):
        status, _ = self._send("GET", key, max_bytes=max_bytes, dst_path=dst_path)
        if status != 200:
            with contextlib.suppress(OSError):
                os.unlink(dst_path)
            raise BackupError(f"S3 GET unexpected status {status}")

    def delete_object(self, key):
        status, _ = self._send("DELETE", key, max_bytes=65536)
        if status not in (200, 204):
            raise BackupError(f"S3 DELETE unexpected status {status}")

    def list_objects(self, prefix=""):
        items = []
        token = None
        seen_tokens = set()
        while True:
            params = {"list-type": "2"}
            if prefix:
                params["prefix"] = prefix
            if token:
                params["continuation-token"] = token
            status, body = self._send("GET", "", params=params, max_bytes=MAX_XML_BYTES)
            if status != 200:
                raise BackupError(f"S3 ListObjectsV2 unexpected status {status}")
            if b"<!DOCTYPE" in body or b"<!ENTITY" in body:
                raise BackupError("S3 ListObjectsV2 returned unsafe XML DTD")
            try:
                root = ET.fromstring(body)
            except ET.ParseError as exc:
                raise BackupError(f"S3 ListObjectsV2 returned invalid XML: {exc}") from exc

            is_truncated = False
            next_token = None
            for child in root:
                tag = _local_tag(child.tag)
                if tag == "Contents":
                    key_val = None
                    size_val = 0
                    lm_val = ""
                    for sub in child:
                        st = _local_tag(sub.tag)
                        if st == "Key":
                            key_val = sub.text or ""
                        elif st == "Size":
                            try:
                                size_val = int(sub.text or "0")
                            except ValueError:
                                size_val = 0
                        elif st == "LastModified":
                            lm_val = sub.text or ""
                    if key_val:
                        items.append({"key": key_val, "size": size_val, "last_modified": lm_val})
                elif tag == "IsTruncated":
                    is_truncated = (child.text or "").strip().lower() == "true"
                elif tag == "NextContinuationToken":
                    next_token = (child.text or "").strip() or None

            if not is_truncated:
                break
            if not next_token or next_token in seen_tokens:
                raise BackupError("S3 ListObjectsV2 pagination stalled")
            seen_tokens.add(next_token)
            token = next_token
        return items


# ------------------------------------------------------------------ Config & Lock


def _parse_int(name, raw, default, *, minimum=0, maximum=100000):
    if raw is None or str(raw).strip() == "":
        return default
    try:
        val = int(str(raw).strip())
    except ValueError as exc:
        raise BackupError(f"{name} must be an integer") from exc
    if val < minimum or val > maximum:
        raise BackupError(f"{name} must be between {minimum} and {maximum}")
    return val


def _parse_port(raw_port, source_label):
    if raw_port is None or str(raw_port).strip() == "":
        return DEFAULT_NOTES_PORT
    s = str(raw_port).strip()
    if not s.isascii() or not s.isdigit() or not (1024 <= int(s) <= 65535):
        raise BackupError(f"invalid NOTES_PORT in {source_label}: {s!r} (must be 1024-65535)")
    return int(s)


def _check_secret_env_file(path):
    if os.path.islink(path):
        raise BackupError(f"refusing symlinked backup config: {path}")
    if not os.path.isfile(path):
        raise BackupError(f"backup config not found: {path}")
    if os.name == "posix" and os.geteuid() == 0:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            raise BackupError(f"backup config is not a regular file: {path}")
        if st.st_uid != 0 or (st.st_mode & 0o077) != 0:
            raise BackupError(
                f"{path} must be owned by root with mode 0600 "
                f"(fix with: sudo chown root:root {path} && sudo chmod 0600 {path})"
            )


def _read_notes_env(notes_env_path):
    if not notes_env_path or not os.path.exists(notes_env_path):
        return {}
    if os.path.islink(notes_env_path):
        raise BackupError(f"refusing symlinked notes env file: {notes_env_path}")
    if not os.path.isfile(notes_env_path):
        raise BackupError(f"notes env path is not a regular file: {notes_env_path}")
    try:
        return envfile.parse_env_file(notes_env_path, strict=True)
    except (OSError, ValueError) as exc:
        raise BackupError(f"failed to parse {notes_env_path}: {exc}") from exc


def _has_systemd():
    return os.name == "posix" and os.path.isfile("/usr/bin/systemctl") and os.path.isdir("/run/systemd/system")


def _try_read_notes_env(path, *, strict=False):
    if not path:
        return {}
    try:
        os.lstat(path)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        if strict:
            raise BackupError(f"cannot access {path} to verify live DB path: {exc}") from exc
        return {}
    try:
        return _read_notes_env(path)
    except BackupError:
        if strict:
            raise
        return {}


def _read_systemd_notes_db_paths(unit="notes-webapp", *, strict=False):
    """Inspect systemd unit + drop-ins for Environment / EnvironmentFiles NOTES_DB/DB_PATH overrides.

    When strict=True (used before --force overwrite), fails closed if systemd or a configured
    EnvironmentFile cannot be reliably inspected.
    """
    if not _has_systemd():
        return []
    found = []
    try:
        res = _systemctl("show", "-p", "LoadState", "-p", "Environment", "-p", "EnvironmentFiles", unit)
    except (OSError, subprocess.SubprocessError) as exc:
        if strict:
            raise BackupError(
                f"cannot inspect systemd unit {unit} to verify live DB path ({exc}); refusing --force overwrite"
            ) from exc
        return []
    if res.returncode != 0:
        if strict:
            raise BackupError(
                f"cannot inspect systemd unit {unit} to verify live DB path "
                f"(systemctl exited {res.returncode}); refusing --force overwrite"
            )
        return []

    load_state = ""
    env_values = []
    ef_entries = []
    for raw_line in res.stdout.decode("utf-8", errors="replace").splitlines():
        key, sep, val = raw_line.partition("=")
        if not sep:
            continue
        if key == "LoadState":
            load_state = val.strip()
        elif key == "Environment" and val.strip():
            env_values.append(val.strip())
        elif key == "EnvironmentFiles" and val.strip():
            ef_entries.append(val.strip())

    if load_state == "not-found":
        return []
    if strict and load_state and load_state not in ("loaded", "masked"):
        raise BackupError(
            f"systemd unit {unit} is in unexpected LoadState={load_state!r}; refusing --force overwrite"
        )

    for text in env_values:
        try:
            tokens = shlex.split(text)
        except ValueError as exc:
            if strict:
                raise BackupError(
                    f"failed to parse systemd Environment for {unit}: {exc}; refusing --force overwrite"
                ) from exc
            continue
        for token in tokens:
            if token.startswith(("NOTES_DB=", "DB_PATH=")):
                _, _, val = token.partition("=")
                if val:
                    found.append(val)

    for entry in ef_entries:
        matches = _SYSTEMD_EF_RE.findall(entry)
        ef_paths = [m[0].strip().lstrip("-") for m in matches] if matches else [entry.split(" ", 1)[0].strip().lstrip("-")]
        for ef_path in ef_paths:
            d = _try_read_notes_env(ef_path, strict=strict)
            for k in ("NOTES_DB", "DB_PATH"):
                if d.get(k):
                    found.append(d[k])
    return found


def _resolve_protected_live_dbs(notes_env_path=DEFAULT_NOTES_ENV, extra_db=None, *, strict_env=False):
    """Collect all candidate live DB paths (default, env, notes.env, systemd drop-ins) so export
    and decrypt can never overwrite the live DB or its sidecar files."""
    paths = [DEFAULT_NOTES_DB]
    for env_key in ("NOTES_DB", "DB_PATH"):
        v = os.environ.get(env_key)
        if v:
            paths.append(v)
    env_files = []
    if notes_env_path:
        env_files.append(notes_env_path)
    if DEFAULT_NOTES_ENV not in env_files:
        env_files.append(DEFAULT_NOTES_ENV)
    for ef in env_files:
        d = _try_read_notes_env(ef, strict=strict_env)
        for k in ("NOTES_DB", "DB_PATH"):
            if d.get(k):
                paths.append(d[k])
    paths.extend(_read_systemd_notes_db_paths("notes-webapp", strict=strict_env))
    if extra_db:
        paths.append(extra_db)
    return list(dict.fromkeys(paths))


def resolve_notes_db(notes_env_path=DEFAULT_NOTES_ENV, override=None):
    if override:
        return override
    env_override = os.environ.get("NOTES_DB") or os.environ.get("DB_PATH")
    if env_override:
        return env_override
    d = _read_notes_env(notes_env_path)
    if d.get("NOTES_DB"):
        return d["NOTES_DB"]
    if d.get("DB_PATH"):
        return d["DB_PATH"]
    return DEFAULT_NOTES_DB


def load_config(
    backup_env_path=DEFAULT_BACKUP_ENV,
    notes_env_path=DEFAULT_NOTES_ENV,
    db_override=None,
    *,
    lock_file_override=None,
    allow_http=False,
):
    _check_secret_env_file(backup_env_path)
    try:
        raw = envfile.parse_env_file(backup_env_path, strict=True)
    except (OSError, ValueError) as exc:
        raise BackupError(f"failed to read {backup_env_path}: {exc}") from exc

    notes_env = _read_notes_env(notes_env_path)
    notes_db = (
        db_override
        or raw.get("NOTES_DB")
        or os.environ.get("NOTES_DB")
        or os.environ.get("DB_PATH")
        or notes_env.get("NOTES_DB")
        or notes_env.get("DB_PATH")
        or DEFAULT_NOTES_DB
    )
    notes_port = _parse_port(
        raw.get("NOTES_PORT") or notes_env.get("NOTES_PORT"),
        notes_env_path or backup_env_path,
    )

    enabled = raw.get("BACKUP_ENABLED", "0").strip().lower() in ("1", "true", "yes", "on")
    cfg = {
        "enabled": enabled,
        "backup_env": backup_env_path,
        "notes_env": notes_env_path,
        "notes_db": notes_db,
        "notes_port": notes_port,
        "state_file": raw.get("BACKUP_STATE_FILE", DEFAULT_STATE_FILE).strip() or DEFAULT_STATE_FILE,
        # Production lock is pinned to DEFAULT_LOCK_FILE (/run/notes-webapp/ops.lock) so backup.env
        # can never diverge from install.sh; tests may pass lock_file_override.
        "lock_file": lock_file_override or DEFAULT_LOCK_FILE,
        "pre_restore_dir": raw.get("BACKUP_PRE_RESTORE_DIR", DEFAULT_PRE_RESTORE_DIR).strip() or DEFAULT_PRE_RESTORE_DIR,
        "db_user": raw.get("BACKUP_DB_USER", DEFAULT_DB_USER).strip() or DEFAULT_DB_USER,
        "endpoint": raw.get("BACKUP_S3_ENDPOINT", "").strip(),
        "bucket": raw.get("BACKUP_S3_BUCKET", "").strip(),
        "region": raw.get("BACKUP_S3_REGION", "auto").strip() or "auto",
        "prefix": normalize_prefix(raw.get("BACKUP_S3_PREFIX", "notes-webapp")),
        "access_key_id": raw.get("BACKUP_S3_ACCESS_KEY_ID", "").strip(),
        "secret_access_key": raw.get("BACKUP_S3_SECRET_ACCESS_KEY", "").strip(),
        "encryption_key_hex": raw.get("BACKUP_ENCRYPTION_KEY", "").strip(),
        "keep_recent": _parse_int("BACKUP_KEEP_RECENT", raw.get("BACKUP_KEEP_RECENT"), 48, minimum=1, maximum=10000),
        "keep_daily": _parse_int("BACKUP_KEEP_DAILY", raw.get("BACKUP_KEEP_DAILY"), 30, minimum=0, maximum=3650),
        "heartbeat_hours": _parse_int(
            "BACKUP_HEARTBEAT_HOURS", raw.get("BACKUP_HEARTBEAT_HOURS"), 0, minimum=0, maximum=8760
        ),
        "allow_http": allow_http,
    }
    return cfg


def build_client_and_key(cfg):
    master_key = parse_master_key(cfg["encryption_key_hex"])
    client = S3Client(
        cfg["endpoint"],
        cfg["bucket"],
        cfg["access_key_id"],
        cfg["secret_access_key"],
        region=cfg["region"],
        allow_http=cfg.get("allow_http", False),
    )
    return client, master_key


@contextlib.contextmanager
def lock_ops(lock_path, *, shared=False, timeout=0):
    """Acquire an advisory flock on POSIX (shared or exclusive) without following symlinks."""
    abs_lock = os.path.abspath(lock_path)
    parent = os.path.dirname(abs_lock)
    if parent:
        parent_existed = os.path.isdir(parent)
        os.makedirs(parent, exist_ok=True)
        if os.name == "posix" and (not parent_existed or parent == os.path.dirname(DEFAULT_LOCK_FILE)):
            with contextlib.suppress(OSError):
                os.chmod(parent, 0o700)
    if os.path.islink(abs_lock):
        raise BackupError(f"refusing symlinked lock file: {lock_path}")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(abs_lock, flags, 0o600)
    try:
        if os.name == "posix":
            import fcntl

            op = (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB
            deadline = time.monotonic() + max(0.0, float(timeout))
            while True:
                try:
                    fcntl.flock(fd, op)
                    break
                except BlockingIOError as exc:
                    if time.monotonic() >= deadline:
                        raise BackupError("another notes-webapp maintenance / backup process is already running") from exc
                    time.sleep(0.2)
        yield
    finally:
        if os.name == "posix":
            import fcntl

            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


@contextlib.contextmanager
def exclusive_lock(lock_path, *, timeout=0):
    """Acquire exclusive advisory lock on POSIX."""
    with lock_ops(lock_path, shared=False, timeout=timeout):
        yield


# ------------------------------------------------------------------ SQLite Snapshot & Verify


def _resolve_db_user_drop(db_user):
    """Resolve privilege drop when running as root on POSIX.

    Never silently falls back to root when db_user != 'root'; raises BackupError if user is missing.
    """
    if os.name != "posix" or os.geteuid() != 0:
        return False, None, None
    if not db_user or db_user == "root":
        return False, None, None
    import grp
    import pwd

    try:
        pw = pwd.getpwnam(db_user)
        gr = grp.getgrgid(pw.pw_gid)
    except KeyError as exc:
        raise BackupError(f"configured database user does not exist: {db_user!r}") from exc
    return True, pw, gr


def _snapshot_db_inprocess(src_db, dst_db, *, max_bytes=None):
    if not os.path.isfile(src_db):
        raise BackupError(f"source database not found: {src_db}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(dst_db, flags, 0o600)
    os.close(fd)
    src = sqlite3.connect(src_db, timeout=15)
    dst = None
    try:
        if max_bytes is not None:
            ps = src.execute("PRAGMA page_size").fetchone()[0]
            pc = src.execute("PRAGMA page_count").fetchone()[0]
            if ps * pc > max_bytes:
                raise BackupError(f"database snapshot exceeds maximum allowed size ({max_bytes} bytes)")

            def _progress(_status, _remaining, total):
                if total * ps > max_bytes:
                    raise BackupError(f"database snapshot exceeds maximum allowed size ({max_bytes} bytes)")

            dst = sqlite3.connect(dst_db, timeout=15)
            src.backup(dst, pages=256, progress=_progress, sleep=0.05)
        else:
            dst = sqlite3.connect(dst_db, timeout=15)
            src.backup(dst, pages=256, sleep=0.05)
    except BaseException:
        with contextlib.suppress(OSError):
            if dst is not None:
                dst.close()
                dst = None
        with contextlib.suppress(OSError):
            os.unlink(dst_db)
        raise
    finally:
        if dst is not None:
            dst.close()
        src.close()
    if max_bytes is not None and os.path.getsize(dst_db) > max_bytes:
        with contextlib.suppress(OSError):
            os.unlink(dst_db)
        raise BackupError(f"database snapshot exceeds maximum allowed size ({max_bytes} bytes)")


_CHILD_SNAPSHOT_STREAM_PY = (
    "import os, sqlite3, sys\n"
    "src_path = sys.argv[1]\n"
    "max_bytes = int(sys.argv[2])\n"
    "if not os.path.isfile(src_path):\n"
    "    sys.stderr.write(f'NOT_FOUND:{src_path}\\n')\n"
    "    sys.exit(44)\n"
    "src = sqlite3.connect(src_path, timeout=15)\n"
    "dst = sqlite3.connect(':memory:')\n"
    "try:\n"
    "    ps = src.execute('PRAGMA page_size').fetchone()[0]\n"
    "    pc = src.execute('PRAGMA page_count').fetchone()[0]\n"
    "    if max_bytes > 0 and ps * pc > max_bytes:\n"
    "        sys.stderr.write(f'DB_TOO_LARGE:{ps * pc}>{max_bytes}\\n')\n"
    "        sys.exit(45)\n"
    "    def _progress(_status, _remaining, total):\n"
    "        if max_bytes > 0 and total * ps > max_bytes:\n"
    "            raise RuntimeError(f'DB_TOO_LARGE:{total * ps}>{max_bytes}')\n"
    "    src.backup(dst, pages=256, progress=_progress, sleep=0.05)\n"
    "    data = dst.serialize()\n"
    "finally:\n"
    "    dst.close()\n"
    "    src.close()\n"
    "if not data:\n"
    "    raise RuntimeError('empty SQLite backup stream')\n"
    "if max_bytes > 0 and len(data) > max_bytes:\n"
    "    sys.stderr.write(f'DB_TOO_LARGE:{len(data)}>{max_bytes}\\n')\n"
    "    sys.exit(45)\n"
    "sys.stdout.buffer.write(data)\n"
    "sys.stdout.buffer.flush()\n"
)

_CHILD_READ_RAW_PY = (
    "import errno, os, stat, sys\n"
    "src_path = sys.argv[1]\n"
    "max_bytes = int(sys.argv[2])\n"
    "flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)\n"
    "try:\n"
    "    fd = os.open(src_path, flags)\n"
    "except OSError as exc:\n"
    "    if exc.errno == errno.ENOENT:\n"
    "        sys.exit(44)\n"
    "    raise\n"
    "try:\n"
    "    st = os.fstat(fd)\n"
    "    if not stat.S_ISREG(st.st_mode):\n"
    "        sys.stderr.write(f'NOT_REGULAR:{src_path}\\n')\n"
    "        sys.exit(46)\n"
    "    if max_bytes > 0 and st.st_size > max_bytes:\n"
    "        sys.stderr.write(f'DB_TOO_LARGE:{st.st_size}>{max_bytes}\\n')\n"
    "        sys.exit(45)\n"
    "    total = 0\n"
    "    with os.fdopen(fd, 'rb') as sfh:\n"
    "        fd = -1\n"
    "        while True:\n"
    "            chunk = sfh.read(65536)\n"
    "            if not chunk:\n"
    "                break\n"
    "            total += len(chunk)\n"
    "            if max_bytes > 0 and total > max_bytes:\n"
    "                sys.stderr.write(f'DB_TOO_LARGE:{total}>{max_bytes}\\n')\n"
    "                sys.exit(45)\n"
    "            sys.stdout.buffer.write(chunk)\n"
    "        sys.stdout.buffer.flush()\n"
    "finally:\n"
    "    if fd >= 0:\n"
    "        os.close(fd)\n"
)


def _run_stream_child_to_file(cmd, pw, gr, dst_path, *, max_bytes=None, missing_ok=False, label="SQLite snapshot"):
    proc = subprocess.Popen(
        cmd,
        user=pw.pw_uid,
        group=gr.gr_gid,
        extra_groups=[],
        env={"PATH": "/usr/bin:/bin"},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    stderr_chunks = []

    def _drain_stderr():
        total_err = 0
        try:
            assert proc.stderr is not None
            while total_err < 16384:
                chunk = proc.stderr.read(4096)
                if not chunk:
                    break
                stderr_chunks.append(chunk)
                total_err += len(chunk)
        except OSError:
            pass

    err_thread = threading.Thread(target=_drain_stderr, daemon=True)
    err_thread.start()

    timed_out = [False]

    def _on_timeout():
        timed_out[0] = True
        with contextlib.suppress(OSError):
            proc.kill()

    timer = threading.Timer(120.0, _on_timeout)
    timer.start()
    fd = -1
    total = 0
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(dst_path, flags, 0o600)
        with os.fdopen(fd, "wb") as dfh:
            fd = -1
            assert proc.stdout is not None
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if max_bytes is not None and total > max_bytes:
                    with contextlib.suppress(OSError):
                        proc.kill()
                    raise BackupError(f"{label} exceeds maximum allowed size ({max_bytes} bytes)")
                dfh.write(chunk)
            dfh.flush()
            os.fsync(dfh.fileno())
        rc = proc.wait(timeout=10)
        err_thread.join(timeout=2)
        err = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
        if timed_out[0]:
            with contextlib.suppress(OSError):
                os.unlink(dst_path)
            raise BackupError(f"{label} timed out after 120s")
        if rc == 44:
            with contextlib.suppress(OSError):
                os.unlink(dst_path)
            if missing_ok:
                return False
            raise BackupError(f"source database not found: {cmd[-2]}")
        if rc == 45 or "DB_TOO_LARGE:" in err:
            with contextlib.suppress(OSError):
                os.unlink(dst_path)
            raise BackupError(f"{label} exceeds maximum allowed size ({max_bytes} bytes)")
        if rc != 0:
            with contextlib.suppress(OSError):
                os.unlink(dst_path)
            raise BackupError(f"{label} failed (exit {rc}): {err}")
        if total == 0 and not missing_ok:
            with contextlib.suppress(OSError):
                os.unlink(dst_path)
            raise BackupError(f"{label} produced 0 bytes")
        return True
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            if proc.poll() is None:
                proc.kill()
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc.wait(timeout=5)
        with contextlib.suppress(OSError):
            os.unlink(dst_path)
        raise
    finally:
        timer.cancel()
        with contextlib.suppress(OSError):
            if proc.stdout:
                proc.stdout.close()
        with contextlib.suppress(OSError):
            if proc.stderr:
                proc.stderr.close()


def take_snapshot(src_db, dst_db, *, db_user=DEFAULT_DB_USER, max_bytes=None):
    """Take a consistent online SQLite snapshot streamed from `notesapp` over stdout.

    Root never creates WAL/SHM files or performs path operations inside DB_DIR.
    """
    try:
        drop_to_user, pw, gr = _resolve_db_user_drop(db_user)
    except BackupError as exc:
        raise PreMutationInstallError(str(exc)) from exc
    if drop_to_user:
        limit_arg = str(int(max_bytes)) if max_bytes is not None else "0"
        _run_stream_child_to_file(
            ["/usr/bin/python3", "-I", "-c", _CHILD_SNAPSHOT_STREAM_PY, src_db, limit_arg],
            pw,
            gr,
            dst_db,
            max_bytes=max_bytes,
            missing_ok=False,
            label="database snapshot",
        )
    else:
        _snapshot_db_inprocess(src_db, dst_db, max_bytes=max_bytes)


def _copy_raw_regular_file(src_path, dst_path, *, max_bytes=None, missing_ok=False):
    flags_in = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        in_fd = os.open(src_path, flags_in)
    except FileNotFoundError:
        if missing_ok:
            return False
        raise BackupError(f"source file not found: {src_path}") from None
    try:
        st = os.fstat(in_fd)
        if not stat.S_ISREG(st.st_mode):
            raise BackupError(f"refusing to copy non-regular file: {src_path}")
        if max_bytes is not None and st.st_size > max_bytes:
            raise BackupError(f"raw copy exceeds maximum allowed size ({max_bytes} bytes)")
        flags_out = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        out_fd = os.open(dst_path, flags_out, 0o600)
        total = 0
        try:
            with os.fdopen(in_fd, "rb") as sfh, os.fdopen(out_fd, "wb") as dfh:
                in_fd = -1
                out_fd = -1
                while True:
                    chunk = sfh.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if max_bytes is not None and total > max_bytes:
                        raise BackupError(f"raw copy exceeds maximum allowed size ({max_bytes} bytes)")
                    dfh.write(chunk)
                dfh.flush()
                os.fsync(dfh.fileno())
        except BaseException:
            if out_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(out_fd)
            with contextlib.suppress(OSError):
                os.unlink(dst_path)
            raise
    finally:
        if in_fd >= 0:
            os.close(in_fd)
    return True


def _stream_raw_file_as_user(src_path, dst_path, *, db_user=DEFAULT_DB_USER, max_bytes=None, missing_ok=False):
    """Stream a raw regular file from `db_user` over stdout so root never opens files in DB_DIR."""
    try:
        drop_to_user, pw, gr = _resolve_db_user_drop(db_user)
    except BackupError as exc:
        raise PreMutationInstallError(str(exc)) from exc
    if drop_to_user:
        limit_arg = str(int(max_bytes)) if max_bytes is not None else "0"
        return _run_stream_child_to_file(
            ["/usr/bin/python3", "-I", "-c", _CHILD_READ_RAW_PY, src_path, limit_arg],
            pw,
            gr,
            dst_path,
            max_bytes=max_bytes,
            missing_ok=missing_ok,
            label="raw backup copy",
        )
    return _copy_raw_regular_file(src_path, dst_path, max_bytes=max_bytes, missing_ok=missing_ok)


def _check_schema_and_smoke_read(con, *, require_v3):
    tables = {
        r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    }
    missing = sorted(set(REQUIRED_BASE_SCHEMA.keys()) - tables)
    if missing:
        raise BackupError(f"database is missing required tables: {', '.join(missing)}")
    for tbl, req_cols in REQUIRED_BASE_SCHEMA.items():
        cols = {r[1] for r in con.execute(f"PRAGMA table_info({tbl})").fetchall()}
        miss_cols = sorted(req_cols - cols)
        if miss_cols:
            raise BackupError(f"table {tbl!r} is missing required columns: {', '.join(miss_cols)}")
    if require_v3:
        missing_v3 = sorted(set(REQUIRED_V3_SCHEMA.keys()) - tables)
        if missing_v3:
            raise BackupError(f"v3 database is missing required tables: {', '.join(missing_v3)}")
        for tbl, req_cols in REQUIRED_V3_SCHEMA.items():
            cols = {r[1] for r in con.execute(f"PRAGMA table_info({tbl})").fetchall()}
            miss_cols = sorted(req_cols - cols)
            if miss_cols:
                raise BackupError(f"v3 table {tbl!r} is missing required columns: {', '.join(miss_cols)}")
        con.execute(
            "SELECT id, note_id, target_username, target_user_id, permission, pinned, created_at, updated_at "
            "FROM note_shares LIMIT 1"
        ).fetchall()
        con.execute("SELECT id, user_id, name, color, created_at FROM custom_groups LIMIT 1").fetchall()
        con.execute("SELECT user_id, group_key, used_seq, updated_at FROM user_recent_groups LIMIT 1").fetchall()
        con.execute("SELECT id, owner_user_id, contact_username, created_at FROM user_contacts LIMIT 1").fetchall()

    fk_bad = con.execute("PRAGMA foreign_key_check").fetchall()
    if fk_bad:
        raise BackupError(f"SQLite foreign_key_check failed ({len(fk_bad)} violation(s))")

    con.execute("SELECT id, title, content FROM notes LIMIT 1").fetchall()
    con.execute("SELECT id, text, quantity, status, position FROM shopping_items LIMIT 1").fetchall()


def verify_sqlite_snapshot(snap_path, *, verify_migration=True):
    """Verify SQLite magic, integrity_check, FK check, full table/column schema, and legacy migration."""
    if not os.path.isfile(snap_path):
        raise BackupError(f"snapshot missing: {snap_path}")
    size = os.path.getsize(snap_path)
    if size < 100:
        raise BackupError("snapshot is too small to be a valid SQLite database")
    with open(snap_path, "rb") as fh:
        magic = fh.read(16)
    if magic != b"SQLite format 3\x00":
        raise BackupError("decrypted file is not a SQLite 3 database")
    uri = Path(snap_path).resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=10)
    try:
        rows = con.execute("PRAGMA integrity_check").fetchall()
        if rows != [("ok",)]:
            raise BackupError(f"SQLite integrity_check failed: {rows[:3]}")
        ver = con.execute("PRAGMA user_version").fetchone()[0]
        if not isinstance(ver, int) or ver < 0 or ver > MAX_SCHEMA_VERSION:
            raise BackupError(f"unsupported notes-webapp schema version: {ver}")

        _check_schema_and_smoke_read(con, require_v3=(ver >= MAX_SCHEMA_VERSION))
        users_cnt = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        notes_cnt = con.execute("SELECT COUNT(*) FROM notes").fetchone()[0]
        items_cnt = con.execute("SELECT COUNT(*) FROM shopping_items").fetchone()[0]
    except sqlite3.DatabaseError as exc:
        raise BackupError(f"SQLite validation error: {exc}") from exc
    finally:
        con.close()

    # For older schema versions (< 3), verify the real db.init_db() migration succeeds on a throwaway copy
    # BEFORE stopping the live service.
    if verify_migration and ver < MAX_SCHEMA_VERSION:
        try:
            import db as notes_db_mod
        except ImportError as exc:
            raise BackupError(f"cannot import server/db.py to verify legacy schema v{ver} migration: {exc}") from exc
        mig_dir = tempfile.mkdtemp(prefix="notes-migchk-")
        try:
            if os.name == "posix":
                os.chmod(mig_dir, 0o700)
            mig_copy = os.path.join(mig_dir, "mig.db")
            shutil.copyfile(snap_path, mig_copy)
            try:
                notes_db_mod.init_db(mig_copy)
            except Exception as exc:
                raise BackupError(f"legacy schema v{ver} migration check failed: {exc}") from exc
            mig_con = sqlite3.connect(mig_copy, timeout=10)
            try:
                mig_ver = mig_con.execute("PRAGMA user_version").fetchone()[0]
                if mig_ver != MAX_SCHEMA_VERSION:
                    raise BackupError(
                        f"legacy schema v{ver} migration produced unexpected user_version={mig_ver}"
                    )
                if mig_con.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                    raise BackupError("SQLite integrity_check failed after legacy migration check")
                _check_schema_and_smoke_read(mig_con, require_v3=True)
            except sqlite3.DatabaseError as exc:
                raise BackupError(f"post-migration schema check failed: {exc}") from exc
            finally:
                mig_con.close()
        finally:
            shutil.rmtree(mig_dir, ignore_errors=True)

    return {
        "schema_version": ver,
        "users": users_cnt,
        "notes": notes_cnt,
        "items": items_cnt,
        "size": size,
    }


# ------------------------------------------------------------------ Retention & State


def snapshot_prefix(prefix):
    return f"{prefix}/snapshots/" if prefix else "snapshots/"


def parse_snapshot_key(key, prefix):
    sp = snapshot_prefix(prefix)
    if not key.startswith(sp):
        return None
    name = key[len(sp) :]
    if "/" in name:
        return None
    m = SNAP_NAME_RE.fullmatch(name)
    if not m:
        return None
    return m.group(1), m.group(2)  # (YYYYMMDDTHHMMSSZ, ct_sha_prefix)


def make_snapshot_key(prefix, ct_bytes, *, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    ct_tag = hashlib.sha256(ct_bytes).hexdigest()[:12]
    return f"{snapshot_prefix(prefix)}notes-{stamp}-{ct_tag}.db.gz.nwbk"


def select_keys_to_prune(keys, prefix, *, keep_recent=48, keep_daily=30, protect_key=None, now=None):
    """Select snapshot keys to delete while keeping `keep_recent` latest + 1 per UTC calendar day
    within the last `keep_daily` calendar days (UTC)."""
    parsed = []
    for k in keys:
        info = parse_snapshot_key(k, prefix)
        if info is not None:
            parsed.append((info[0], k))
    if not parsed:
        return []
    parsed.sort(key=lambda pair: (pair[0], pair[1]), reverse=True)

    keep = set()
    if protect_key and any(k == protect_key for _, k in parsed):
        keep.add(protect_key)
    for _, k in parsed[: max(1, keep_recent)]:
        keep.add(k)

    if keep_daily > 0:
        if now is not None:
            ref_date = now.astimezone(datetime.timezone.utc).date()
        else:
            ref_date = datetime.datetime.strptime(parsed[0][0][:8], "%Y%m%d").date()
        cutoff_day = (ref_date - datetime.timedelta(days=keep_daily - 1)).strftime("%Y%m%d")
        kept_days = set()
        for stamp, k in parsed:
            day = stamp[:8]
            if day < cutoff_day:
                break
            if day not in kept_days:
                kept_days.add(day)
                keep.add(k)

    if not keep:
        keep.add(parsed[0][1])
    return [k for _, k in parsed if k not in keep]


def read_state(path):
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_state(path, state):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        parent_existed = os.path.isdir(parent)
        os.makedirs(parent, exist_ok=True)
        if os.name == "posix" and (not parent_existed or parent == os.path.dirname(DEFAULT_STATE_FILE)):
            with contextlib.suppress(OSError):
                os.chmod(parent, 0o700)
    envfile.atomic_write_text(path, json.dumps(state, indent=2, sort_keys=True) + "\n", mode=0o600)


def _file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ Operations


def _prune_remote_snapshots(client, cfg, *, protect_key, now):
    pruned = []
    prune_error = None
    try:
        objs = client.list_objects(snapshot_prefix(cfg["prefix"]))
        to_delete = select_keys_to_prune(
            [o["key"] for o in objs],
            cfg["prefix"],
            keep_recent=cfg["keep_recent"],
            keep_daily=cfg["keep_daily"],
            protect_key=protect_key,
            now=now,
        )
        for old_key in to_delete:
            client.delete_object(old_key)
            pruned.append(old_key)
    except BackupError as exc:
        prune_error = str(exc)
    return pruned, prune_error


def _prune_is_due(state, now):
    if state.get("prune_failed"):
        return True
    last_pruned = state.get("last_pruned_at")
    if not last_pruned:
        return True
    try:
        prev_dt = datetime.datetime.strptime(last_pruned, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc
        )
        return (now - prev_dt).total_seconds() >= PRUNE_INTERVAL_S
    except ValueError:
        return True


def run_backup(
    cfg,
    *,
    force=False,
    now=None,
    client=None,
    max_plain_bytes=MAX_UPLOAD_DB_BYTES,
    max_enc_bytes=MAX_UPLOAD_ENC_BYTES,
):
    """Snapshot, verify, check size limits & remote existence, encrypt, upload if needed, update state, prune."""
    if client is None:
        client, master_key = build_client_and_key(cfg)
    else:
        master_key = parse_master_key(cfg["encryption_key_hex"])

    key_fp = _key_fingerprint(master_key)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    tmp_dir = tempfile.mkdtemp(prefix="notes-bkrun-")
    try:
        if os.name == "posix":
            os.chmod(tmp_dir, 0o700)
        snap_path = os.path.join(tmp_dir, "snapshot.db")
        take_snapshot(cfg["notes_db"], snap_path, db_user=cfg["db_user"], max_bytes=max_plain_bytes)
        meta = verify_sqlite_snapshot(snap_path)
        if max_plain_bytes is not None and meta["size"] > max_plain_bytes:
            raise BackupError(
                f"database snapshot ({meta['size']} bytes) exceeds maximum upload size ({max_plain_bytes} bytes)"
            )
        snap_sha = _file_sha256(snap_path)

        state = read_state(cfg["state_file"])
        same_target = (
            state.get("endpoint") == cfg["endpoint"].rstrip("/")
            and state.get("bucket") == cfg["bucket"]
            and state.get("prefix") == cfg["prefix"]
            and state.get("key_fingerprint") == key_fp
        )
        heartbeat_due = False
        if cfg["heartbeat_hours"] > 0 and state.get("last_uploaded_at"):
            try:
                prev_dt = datetime.datetime.strptime(state["last_uploaded_at"], "%Y-%m-%dT%H:%M:%SZ").replace(
                    tzinfo=datetime.timezone.utc
                )
                heartbeat_due = (now - prev_dt).total_seconds() >= cfg["heartbeat_hours"] * 3600
            except ValueError:
                heartbeat_due = True

        if not force and same_target and state.get("last_sha256") == snap_sha and not heartbeat_due:
            last_key = state.get("last_key", "")
            if last_key and parse_snapshot_key(last_key, cfg["prefix"]) is not None and client.head_object(last_key):
                pruned = []
                prune_error = None
                if _prune_is_due(state, now):
                    pruned, prune_error = _prune_remote_snapshots(client, cfg, protect_key=last_key, now=now)
                    if prune_error is None:
                        state["last_pruned_at"] = now_iso
                        state["prune_failed"] = False
                    else:
                        state["prune_failed"] = True
                state["last_checked_at"] = now_iso
                write_state(cfg["state_file"], state)
                return {
                    "uploaded": False,
                    "reason": "unchanged",
                    "sha256": snap_sha,
                    "meta": meta,
                    "pruned": pruned,
                    "prune_error": prune_error,
                }

        encrypted = encrypt_file(
            snap_path,
            master_key,
            max_plain_bytes=max_plain_bytes,
            max_enc_bytes=min(max_enc_bytes, MAX_DOWNLOAD_BYTES) if max_enc_bytes is not None else MAX_DOWNLOAD_BYTES,
        )
        key = make_snapshot_key(cfg["prefix"], encrypted, now=now)
        client.put_object(key, encrypted)

        new_state = {
            "endpoint": cfg["endpoint"].rstrip("/"),
            "bucket": cfg["bucket"],
            "prefix": cfg["prefix"],
            "key_fingerprint": key_fp,
            "last_sha256": snap_sha,
            "last_key": key,
            "last_uploaded_at": now_iso,
            "last_checked_at": now_iso,
            "last_db_bytes": meta["size"],
            "last_enc_bytes": len(encrypted),
            "schema_version": meta["schema_version"],
            "users": meta["users"],
            "notes": meta["notes"],
            "items": meta["items"],
            "last_pruned_at": state.get("last_pruned_at"),
            "prune_failed": True,
        }
        write_state(cfg["state_file"], new_state)

        pruned, prune_error = _prune_remote_snapshots(client, cfg, protect_key=key, now=now)
        if prune_error is None:
            new_state["last_pruned_at"] = now_iso
            new_state["prune_failed"] = False
        else:
            new_state["prune_failed"] = True
        write_state(cfg["state_file"], new_state)

        return {
            "uploaded": True,
            "key": key,
            "sha256": snap_sha,
            "enc_bytes": len(encrypted),
            "meta": meta,
            "pruned": pruned,
            "prune_error": prune_error,
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def list_backups(cfg, *, client=None):
    if client is None:
        client, _ = build_client_and_key(cfg)
    objs = client.list_objects(snapshot_prefix(cfg["prefix"]))
    snaps = []
    for o in objs:
        info = parse_snapshot_key(o["key"], cfg["prefix"])
        if info is not None:
            snaps.append(
                {
                    "timestamp": info[0],
                    "key": o["key"],
                    "size": o["size"],
                    "last_modified": o["last_modified"],
                }
            )
    snaps.sort(key=lambda s: (s["timestamp"], s["key"]), reverse=True)
    return snaps


def _systemctl(*args):
    return subprocess.run(
        ["/usr/bin/systemctl", *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=60,
    )


def _service_active_state(unit="notes-webapp"):
    res = _systemctl("show", "-p", "ActiveState", "--value", unit)
    return res.returncode, res.stdout.decode("utf-8", errors="replace").strip()


def _stop_service_confirmed(unit="notes-webapp", timeout_s=30):
    """Stop systemd unit and confirm ActiveState is inactive or failed (never trust !is-active)."""
    stop_res = _systemctl("stop", unit)
    if stop_res.returncode != 0:
        return False
    deadline = time.monotonic() + timeout_s
    while True:
        rc, state = _service_active_state(unit)
        if rc == 0 and state in ("inactive", "failed"):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.5)


def _probe_notes_health(*, port=DEFAULT_NOTES_PORT, timeout_s=30, check_systemd=True):
    """Verify notes-webapp is active and answers 401 UNAUTHORIZED after querying its live SQLite DB."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout_s
    has_systemctl = check_systemd and _has_systemd()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/auth/me",
        headers={"Cookie": _PROBE_COOKIE_HEADER, "Accept": "application/json"},
        method="GET",
    )
    while time.monotonic() < deadline:
        if has_systemctl:
            rc, state = _service_active_state("notes-webapp")
            if rc != 0 or state != "active":
                time.sleep(1)
                continue
        try:
            with opener.open(req, timeout=2) as resp:
                _ = resp.read(256)
        except urllib.error.HTTPError as exc:
            try:
                body = _read_bounded(exc, 4096, "health body")
            except (BackupError, TimeoutError, http.client.HTTPException, OSError):
                body = b""
            finally:
                with contextlib.suppress(Exception):
                    exc.close()
            if exc.code == 401:
                try:
                    data = json.loads(body.decode("utf-8", errors="replace"))
                    if isinstance(data, dict) and data.get("code") == "UNAUTHORIZED":
                        return True
                except ValueError:
                    pass
        except Exception:
            pass
        time.sleep(1)
    return False


# Exit code 47 means staging failed BEFORE live DB or its sidecar files were mutated.
_CHILD_INSTALL_DB_PY = (
    "import os, sys, tempfile\n"
    "dst_path = sys.argv[1]\n"
    "dst_dir = os.path.dirname(os.path.abspath(dst_path))\n"
    "tmp_path = None\n"
    "mutated = False\n"
    "try:\n"
    "    fd, tmp_path = tempfile.mkstemp(prefix='.notes-restore-', suffix='.tmp', dir=dst_dir)\n"
    "    try:\n"
    "        os.fchmod(fd, 0o600)\n"
    "        total = 0\n"
    "        with os.fdopen(fd, 'wb') as df:\n"
    "            fd = -1\n"
    "            while True:\n"
    "                chunk = sys.stdin.buffer.read(65536)\n"
    "                if not chunk:\n"
    "                    break\n"
    "                df.write(chunk)\n"
    "                total += len(chunk)\n"
    "            df.flush()\n"
    "            os.fsync(df.fileno())\n"
    "        if total == 0:\n"
    "            raise RuntimeError('empty restore stream')\n"
    "    finally:\n"
    "        if fd >= 0:\n"
    "            os.close(fd)\n"
    "    for suf in ('-wal', '-shm', '-journal'):\n"
    "        p = dst_path + suf\n"
    "        if os.path.lexists(p):\n"
    "            mutated = True\n"
    "            os.unlink(p)\n"
    "    os.replace(tmp_path, dst_path)\n"
    "    mutated = True\n"
    "    tmp_path = None\n"
    "    for suf in ('-wal', '-shm', '-journal'):\n"
    "        p = dst_path + suf\n"
    "        if os.path.lexists(p):\n"
    "            os.unlink(p)\n"
    "except BaseException as exc:\n"
    "    sys.stderr.write(f'{exc}\\n')\n"
    "    sys.exit(47 if not mutated else 1)\n"
    "finally:\n"
    "    if tmp_path is not None:\n"
    "        try:\n"
    "            os.unlink(tmp_path)\n"
    "        except OSError:\n"
    "            pass\n"
)


def _install_db_file(src_path, dst_path, *, db_user=DEFAULT_DB_USER):
    """Atomically replace live DB and clean stale WAL/SHM/journal.

    Raises PreMutationInstallError if failure occurs while staging BEFORE any live file or sidecar
    is modified; raises BackupError if failure occurs after mutation has started.
    """
    abs_dst = os.path.abspath(dst_path)
    parent = os.path.dirname(abs_dst)
    if os.path.islink(parent):
        raise PreMutationInstallError(f"refusing symlinked database directory: {parent}")

    try:
        drop_to_user, pw, gr = _resolve_db_user_drop(db_user)
    except BackupError as exc:
        raise PreMutationInstallError(str(exc)) from exc
    if drop_to_user:
        try:
            if not os.path.isdir(parent):
                os.makedirs(parent, mode=0o700, exist_ok=True)
                os.chmod(parent, 0o700)
                os.chown(parent, pw.pw_uid, gr.gr_gid)
            with open(src_path, "rb") as sfh:
                res = subprocess.run(
                    ["/usr/bin/python3", "-I", "-c", _CHILD_INSTALL_DB_PY, abs_dst],
                    user=pw.pw_uid,
                    group=gr.gr_gid,
                    extra_groups=[],
                    env={"PATH": "/usr/bin:/bin"},
                    stdin=sfh,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=120,
                )
        except OSError as exc:
            raise PreMutationInstallError(f"failed to stage restored database as {db_user}: {exc}") from exc
        if res.returncode == 47:
            err = res.stderr.decode("utf-8", errors="replace").strip()
            raise PreMutationInstallError(f"failed to stage restored database as {db_user}: {err}")
        if res.returncode != 0:
            err = res.stderr.decode("utf-8", errors="replace").strip()
            raise BackupError(f"failed to install restored database as {db_user}: {err}")
        return

    tmp_path = None
    fd = -1
    mutated = False
    try:
        os.makedirs(parent, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".notes-restore-", suffix=".tmp", dir=parent)
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        with open(src_path, "rb") as sfh, os.fdopen(fd, "wb") as dfh:
            fd = -1
            shutil.copyfileobj(sfh, dfh, 65536)
            dfh.flush()
            os.fsync(dfh.fileno())
        for suffix in ("-wal", "-shm", "-journal"):
            p = abs_dst + suffix
            if os.path.lexists(p):
                mutated = True
                os.unlink(p)
        os.replace(tmp_path, abs_dst)
        mutated = True
        tmp_path = None
        for suffix in ("-wal", "-shm", "-journal"):
            p = abs_dst + suffix
            if os.path.lexists(p):
                os.unlink(p)
    except OSError as exc:
        if not mutated:
            raise PreMutationInstallError(f"failed to stage restored database: {exc}") from exc
        raise BackupError(f"failed to install restored database: {exc}") from exc
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)


def _forbidden_live_targets(live_dbs):
    """Build forbidden absolute/realpath file paths and (parent_dev_ino, basename) pairs."""
    if not live_dbs:
        return set(), set()
    if isinstance(live_dbs, str):
        live_dbs = [live_dbs]
    forbidden_paths = set()
    forbidden_dir_names = set()
    for live_db in live_dbs:
        if not live_db:
            continue
        for base in (os.path.abspath(live_db), os.path.realpath(live_db)):
            for suf in ("", "-wal", "-shm", "-journal"):
                p = base + suf
                forbidden_paths.add(p)
                parent = os.path.dirname(p) or "."
                bname = os.path.basename(p)
                with contextlib.suppress(OSError):
                    st = os.stat(parent)
                    forbidden_dir_names.add((st.st_dev, st.st_ino, bname))
    return forbidden_paths, forbidden_dir_names


def _validate_export_path(to_path, live_dbs=None, *, force=False):
    if not isinstance(to_path, str) or not to_path.strip():
        raise BackupError("destination path must not be empty")
    if to_path.startswith("-"):
        raise BackupError("destination path must not start with '-'")
    if to_path.endswith(("/", "\\")) or os.path.isdir(to_path):
        raise BackupError(f"destination must be a file path, not a directory: {to_path}")
    abs_to = os.path.abspath(to_path)
    if os.path.islink(abs_to):
        raise BackupError(f"refusing to write to symlink: {to_path}")
    if live_dbs:
        to_parent_real = os.path.realpath(os.path.dirname(abs_to) or ".")
        to_real = os.path.join(to_parent_real, os.path.basename(abs_to))
        forbidden_paths, forbidden_dir_names = _forbidden_live_targets(live_dbs)
        if abs_to in forbidden_paths or to_real in forbidden_paths:
            raise BackupError(
                f"refusing export targeting live database or its WAL/SHM/journal sidecar ({to_path}); "
                "use 'notes-backup restore --latest --yes' for a live restore"
            )
        with contextlib.suppress(OSError):
            pst = os.stat(to_parent_real)
            if (pst.st_dev, pst.st_ino, os.path.basename(abs_to)) in forbidden_dir_names:
                raise BackupError(
                    f"refusing export targeting live database or its WAL/SHM/journal sidecar ({to_path}); "
                    "use 'notes-backup restore --latest --yes' for a live restore"
                )
    if not force and os.path.lexists(abs_to):
        raise BackupError(f"destination already exists: {to_path} (pass --force to overwrite)")
    return abs_to


def _export_db_file(src_path, dst_path, *, force=False, live_dbs=None):
    """Export verified DB file pinned to an open parent directory FD on POSIX (no parent-symlink TOCTOU),
    never touching WAL/SHM or overwriting existing files unless --force."""
    abs_dst = os.path.abspath(dst_path)
    parent = os.path.dirname(abs_dst) or "."
    base_name = os.path.basename(abs_dst)
    if os.path.islink(abs_dst):
        raise BackupError(f"refusing to write to symlink: {dst_path}")
    if not os.path.isdir(parent):
        os.makedirs(parent, mode=0o700, exist_ok=True)

    use_dir_fd = (
        os.name == "posix"
        and hasattr(os, "O_DIRECTORY")
        and os.open in os.supports_dir_fd
        and os.link in os.supports_dir_fd
        and os.replace in os.supports_dir_fd
    )
    if use_dir_fd:
        dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        tmp_name = None
        fd = -1
        try:
            # Re-verify pinned parent directory FD against forbidden live DB directories
            if live_dbs:
                _, forbidden_dir_names = _forbidden_live_targets(live_dbs)
                dst_dir_st = os.fstat(dir_fd)
                if (dst_dir_st.st_dev, dst_dir_st.st_ino, base_name) in forbidden_dir_names:
                    raise BackupError(
                        f"refusing export targeting live database or its WAL/SHM/journal sidecar ({dst_path})"
                    )
            try:
                existing_st = os.lstat(base_name, dir_fd=dir_fd)
                if stat.S_ISLNK(existing_st.st_mode):
                    raise BackupError(f"refusing to write to symlink: {dst_path}")
                if stat.S_ISDIR(existing_st.st_mode):
                    raise BackupError(f"destination must be a file path, not a directory: {dst_path}")
                if not force:
                    raise BackupError(f"destination already exists: {dst_path} (pass --force to overwrite)")
            except FileNotFoundError:
                pass

            for _ in range(32):
                cand = f".notes-export-{os.getpid()}-{secrets.token_hex(6)}.tmp"
                try:
                    fd = os.open(
                        cand,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                        0o600,
                        dir_fd=dir_fd,
                    )
                    tmp_name = cand
                    break
                except FileExistsError:
                    continue
            if tmp_name is None:
                raise BackupError("failed to create temporary export file")
            os.fchmod(fd, 0o600)
            with open(src_path, "rb") as sfh, os.fdopen(fd, "wb") as dfh:
                fd = -1
                shutil.copyfileobj(sfh, dfh, 65536)
                dfh.flush()
                os.fsync(dfh.fileno())
            if force:
                os.replace(tmp_name, base_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                tmp_name = None
            else:
                try:
                    os.link(tmp_name, base_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                except FileExistsError:
                    raise BackupError(f"destination already exists: {dst_path} (pass --force to overwrite)") from None
                except OSError as exc:
                    raise BackupError(
                        f"destination filesystem does not support atomic non-overwriting export ({exc}); "
                        "use a local filesystem or pass --force explicitly"
                    ) from None
                os.unlink(tmp_name, dir_fd=dir_fd)
                tmp_name = None
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            if tmp_name is not None:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_name, dir_fd=dir_fd)
            os.close(dir_fd)
        return

    tmp_path = None
    fd = -1
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".notes-export-", suffix=".tmp", dir=parent)
        with open(src_path, "rb") as sfh, os.fdopen(fd, "wb") as dfh:
            fd = -1
            shutil.copyfileobj(sfh, dfh, 65536)
            dfh.flush()
            os.fsync(dfh.fileno())
        if force:
            os.replace(tmp_path, abs_dst)
            tmp_path = None
        else:
            try:
                os.link(tmp_path, abs_dst)
            except FileExistsError:
                raise BackupError(f"destination already exists: {dst_path} (pass --force to overwrite)") from None
            except OSError as exc:
                raise BackupError(
                    f"destination filesystem does not support atomic non-overwriting export ({exc}); "
                    "use a local filesystem or pass --force explicitly"
                ) from None
            os.unlink(tmp_path)
            tmp_path = None
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)


def _revoke_sessions_in_staged_db(db_path):
    """Clear sessions table in the staged DB and switch journal_mode to DELETE before installation."""
    con = sqlite3.connect(db_path, timeout=15)
    try:
        con.execute("PRAGMA journal_mode = DELETE")
        con.execute("DELETE FROM sessions")
        con.commit()
    except sqlite3.DatabaseError as exc:
        raise BackupError(f"failed to revoke sessions in staged backup: {exc}") from exc
    finally:
        con.close()
    for suf in ("-wal", "-shm", "-journal"):
        p = db_path + suf
        if os.path.lexists(p):
            with contextlib.suppress(OSError):
                os.unlink(p)


def _read_regular_file_bounded(path, limit, label):
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise BackupError(f"input file not found: {path}") from None
    except OSError as exc:
        raise BackupError(f"failed to open {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BackupError(f"input path is not a regular file: {path}")
        if st.st_size > limit:
            raise BackupError(f"{label} exceeds maximum allowed size ({limit} bytes)")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return _read_bounded(fh, limit, label)
    finally:
        if fd >= 0:
            os.close(fd)


def restore_backup(
    cfg,
    *,
    latest=False,
    key=None,
    to_path=None,
    yes=False,
    force=False,
    keep_sessions=False,
    manage_service=True,
    client=None,
    health_probe=None,
):
    """Download, verify ciphertext tag, stream-decrypt, verify schema, and restore (or export with --to)."""
    if bool(latest) == bool(key):
        raise BackupError("specify exactly one of --latest or --key <s3-key>")
    if force and not to_path:
        raise BackupError("--force is only valid with --to <file>")
    if keep_sessions and to_path:
        raise BackupError("--keep-sessions is only valid for live restore (without --to)")

    live_db = cfg["notes_db"]
    protected_dbs = _resolve_protected_live_dbs(
        cfg.get("notes_env", DEFAULT_NOTES_ENV),
        extra_db=live_db,
        strict_env=bool(to_path and force),
    )
    abs_to = None
    if to_path:
        abs_to = _validate_export_path(to_path, live_dbs=protected_dbs, force=force)
    else:
        if os.path.lexists(live_db) and not yes:
            raise BackupError(
                f"refusing to overwrite existing live database {live_db} without --yes "
                f"(or use --to <file> to export elsewhere)"
            )

    if client is None:
        client, master_key = build_client_and_key(cfg)
    else:
        master_key = parse_master_key(cfg["encryption_key_hex"])

    if latest:
        snaps = list_backups(cfg, client=client)
        if not snaps:
            raise BackupError(f"no backups found under {snapshot_prefix(cfg['prefix'])}")
        target_key = snaps[0]["key"]
    else:
        if parse_snapshot_key(key, cfg["prefix"]) is None:
            raise BackupError(f"invalid snapshot key for prefix {cfg['prefix']!r}: {key!r}")
        target_key = key

    parsed_info = parse_snapshot_key(target_key, cfg["prefix"])
    assert parsed_info is not None
    expected_ct_tag = parsed_info[1]

    tmp_dir = tempfile.mkdtemp(prefix="notes-bkres-")
    try:
        if os.name == "posix":
            os.chmod(tmp_dir, 0o700)
        enc_path = os.path.join(tmp_dir, "downloaded.nwbk")
        client.get_object_to_file(target_key, enc_path, max_bytes=MAX_DOWNLOAD_BYTES)
        verified_path = os.path.join(tmp_dir, "restored.db")
        decrypt_file_to_file(
            enc_path,
            master_key,
            verified_path,
            max_enc_bytes=MAX_DOWNLOAD_BYTES,
            max_plain_bytes=MAX_DECOMPRESSED_BYTES,
            expected_ct_tag=expected_ct_tag,
        )
        with contextlib.suppress(OSError):
            os.unlink(enc_path)
        meta = verify_sqlite_snapshot(verified_path)

        if abs_to:
            _export_db_file(verified_path, abs_to, force=force, live_dbs=protected_dbs)
            return {
                "key": target_key,
                "target": to_path,
                "meta": meta,
                "pre_restore_backup": None,
                "pre_restore_sidecars": [],
                "sessions_revoked": False,
            }

        if not keep_sessions:
            _revoke_sessions_in_staged_db(verified_path)
            meta = verify_sqlite_snapshot(verified_path)

        use_systemd = manage_service and _has_systemd()
        probe_fn = health_probe or (
            lambda: _probe_notes_health(port=cfg["notes_port"], check_systemd=use_systemd)
        )
        was_active = False
        if use_systemd:
            rc, state = _service_active_state("notes-webapp")
            was_active = rc == 0 and state in ("active", "reloading", "activating")

        pre_backup = None
        pre_backup_verified = False
        pre_backup_sidecars = []
        db_replaced = False
        try:
            if use_systemd:
                rc, state = _service_active_state("notes-webapp")
                if state not in ("inactive", "failed"):
                    if not _stop_service_confirmed("notes-webapp"):
                        raise BackupError("failed to confirm notes-webapp stopped before restore")

            # Prepare pre-restore safety backup in an isolated `.raw/` directory so raw sidecars
            # can NEVER mix with a verified standalone `.db` snapshot.
            pre_dir = cfg["pre_restore_dir"]
            pre_dir_existed = os.path.isdir(pre_dir)
            if not pre_dir_existed:
                os.makedirs(pre_dir, mode=0o700, exist_ok=True)
            if os.name == "posix" and (not pre_dir_existed or os.path.abspath(pre_dir) == DEFAULT_PRE_RESTORE_DIR):
                with contextlib.suppress(OSError):
                    os.chmod(pre_dir, 0o700)
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            pre_stem = f"notes-webapp-pre-restore-{stamp}-{os.getpid()}-{secrets.token_hex(3)}"
            raw_dir = os.path.join(pre_dir, pre_stem + ".raw")
            verified_pre_path = os.path.join(pre_dir, pre_stem + ".db")
            os.makedirs(raw_dir, mode=0o700, exist_ok=False)
            if os.name == "posix":
                os.chmod(raw_dir, 0o700)

            raw_db_dst = os.path.join(raw_dir, "notes.db")
            got_raw_db = _stream_raw_file_as_user(
                live_db,
                raw_db_dst,
                db_user=cfg["db_user"],
                max_bytes=MAX_DECOMPRESSED_BYTES,
                missing_ok=True,
            )
            raw_sidecars = []
            for suf in ("-wal", "-shm", "-journal"):
                sidecar_dst = os.path.join(raw_dir, "notes.db" + suf)
                if _stream_raw_file_as_user(
                    live_db + suf,
                    sidecar_dst,
                    db_user=cfg["db_user"],
                    max_bytes=MAX_DECOMPRESSED_BYTES,
                    missing_ok=True,
                ):
                    raw_sidecars.append((suf, sidecar_dst))

            if not got_raw_db and not raw_sidecars:
                # Fresh install: no live DB or sidecars existed yet.
                shutil.rmtree(raw_dir, ignore_errors=True)
            elif not got_raw_db:
                # Live DB file was missing, but orphaned sidecar files existed -> preserve `.raw/` for forensics.
                pre_backup = raw_dir
                pre_backup_sidecars = [p for _, p in raw_sidecars]
                print(
                    f"WARNING: live DB missing, preserved orphaned sidecar files in {raw_dir}",
                    file=sys.stderr,
                )
            else:
                work_dir = os.path.join(tmp_dir, "pre_work")
                os.makedirs(work_dir, mode=0o700, exist_ok=True)
                work_db = os.path.join(work_dir, "live.db")
                clean_pre = os.path.join(work_dir, "clean.db")
                shutil.copyfile(raw_db_dst, work_db)
                for suf, sc_path in raw_sidecars:
                    shutil.copyfile(sc_path, work_db + suf)
                try:
                    _snapshot_db_inprocess(work_db, clean_pre, max_bytes=MAX_DECOMPRESSED_BYTES)
                    verify_sqlite_snapshot(clean_pre)
                    # Publish verified snapshot under a separate standalone path (never sharing a dir with raw sidecars)
                    _export_db_file(clean_pre, verified_pre_path, force=False)
                    pre_backup = verified_pre_path
                    pre_backup_verified = True
                    try:
                        shutil.rmtree(raw_dir)
                    except OSError as rm_exc:
                        print(
                            f"WARNING: verified pre-restore snapshot saved at {verified_pre_path}, "
                            f"but cleanup of temporary raw copy {raw_dir} failed: {rm_exc}",
                            file=sys.stderr,
                        )
                except (BackupError, sqlite3.DatabaseError) as exc:
                    pre_backup = raw_db_dst
                    pre_backup_sidecars = [p for _, p in raw_sidecars]
                    print(
                        f"WARNING: pre-restore SQLite snapshot failed ({exc}); "
                        f"preserved pristine raw DB and sidecars in {raw_dir} for manual recovery",
                        file=sys.stderr,
                    )

            try:
                _install_db_file(verified_path, live_db, db_user=cfg["db_user"])
                db_replaced = True
            except PreMutationInstallError:
                # Live DB and sidecars were NOT mutated -> outer except will restart notes-webapp cleanly.
                raise
            except BaseException:
                db_replaced = True
                raise

            if was_active:
                res = _systemctl("start", "notes-webapp")
                if res.returncode != 0 or not probe_fn():
                    raise BackupError("notes-webapp failed readiness check after restore")
            elif health_probe is not None and not health_probe():
                raise BackupError("post-restore health probe failed")
        except BaseException:
            if db_replaced:
                if pre_backup_verified and pre_backup and os.path.isfile(pre_backup):
                    try:
                        stopped_ok = True
                        if use_systemd:
                            stopped_ok = _stop_service_confirmed("notes-webapp")
                        if not stopped_ok:
                            print(
                                "WARNING: notes-webapp could not be confirmed stopped during rollback; "
                                f"skipping automatic DB overwrite (pre-restore DB preserved at {pre_backup})",
                                file=sys.stderr,
                            )
                        else:
                            _install_db_file(pre_backup, live_db, db_user=cfg["db_user"])
                            if was_active and use_systemd:
                                start_res = _systemctl("start", "notes-webapp")
                                if start_res.returncode != 0 or not probe_fn():
                                    print(
                                        "WARNING: notes-webapp failed readiness check after rollback; "
                                        f"pre-restore DB preserved at {pre_backup}",
                                        file=sys.stderr,
                                    )
                    except Exception as rb_exc:
                        print(
                            f"WARNING: rollback after failed restore hit an error ({rb_exc}); "
                            f"pre-restore DB preserved at {pre_backup}",
                            file=sys.stderr,
                        )
                elif pre_backup:
                    saved = ", ".join([pre_backup, *pre_backup_sidecars])
                    print(
                        "WARNING: automatic DB rollback skipped because pre-restore copy was an unverified raw "
                        f"emergency dump (preserved for manual recovery at: {saved})",
                        file=sys.stderr,
                    )
            elif was_active and use_systemd:
                try:
                    start_res = _systemctl("start", "notes-webapp")
                    if start_res.returncode != 0:
                        print(
                            "WARNING: failed to restart notes-webapp after aborted pre-replace restore step",
                            file=sys.stderr,
                        )
                except Exception as rb_exc:
                    print(
                        f"WARNING: failed to restart notes-webapp after aborted restore ({rb_exc})",
                        file=sys.stderr,
                    )
            raise

        return {
            "key": target_key,
            "target": live_db,
            "meta": meta,
            "pre_restore_backup": pre_backup,
            "pre_restore_sidecars": pre_backup_sidecars,
            "sessions_revoked": not keep_sessions,
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def test_backup_setup(cfg, *, client=None):
    """Validate config, S3 write/head/read/delete probe, and snapshot encrypt/decrypt round-trip."""
    if client is None:
        client, master_key = build_client_and_key(cfg)
    else:
        master_key = parse_master_key(cfg["encryption_key_hex"])

    tmp_dir = tempfile.mkdtemp(prefix="notes-bktest-")
    try:
        if os.name == "posix":
            os.chmod(tmp_dir, 0o700)
        snap_path = os.path.join(tmp_dir, "snap.db")
        take_snapshot(cfg["notes_db"], snap_path, db_user=cfg["db_user"], max_bytes=MAX_UPLOAD_DB_BYTES)
        meta = verify_sqlite_snapshot(snap_path)
        enc = encrypt_file(snap_path, master_key)
        dec = decrypt_bytes(enc, master_key)
        with open(snap_path, "rb") as fh:
            raw = fh.read()
        if dec != raw:
            raise BackupError("encrypt/decrypt round-trip mismatch")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    probe_key = f"{cfg['prefix']}/_probe-{secrets.token_hex(8)}" if cfg["prefix"] else f"_probe-{secrets.token_hex(8)}"
    probe_payload = encrypt_bytes(b"notes-webapp-r2-probe:" + secrets.token_bytes(16), master_key)
    existing = client.list_objects(snapshot_prefix(cfg["prefix"]))
    client.put_object(probe_key, probe_payload)
    try:
        if not client.head_object(probe_key):
            raise BackupError("S3 probe HEAD returned 404 right after PUT")
        got = client.get_object(probe_key, max_bytes=65536)
        if got != probe_payload:
            raise BackupError("S3 probe GET payload mismatch")
    finally:
        client.delete_object(probe_key)

    return {
        "db_meta": meta,
        "encrypted_size": len(enc),
        "existing_snapshots": sum(1 for o in existing if parse_snapshot_key(o["key"], cfg["prefix"]) is not None),
    }


def init_key_in_env(backup_env_path, *, rotate=False):
    """Generate a 256-bit BACKUP_ENCRYPTION_KEY and store it in backup.env (0600 root:root)."""
    if os.path.islink(backup_env_path):
        raise BackupError(f"refusing symlinked backup config: {backup_env_path}")
    existing_raw = ""
    if os.path.isfile(backup_env_path):
        if os.name == "posix" and os.geteuid() == 0:
            _check_secret_env_file(backup_env_path)
        with open(backup_env_path, "r", encoding="utf-8", newline="") as fh:
            existing_raw = fh.read()
        try:
            eff = envfile.parse_env_text(existing_raw, strict=True)
        except ValueError as exc:
            raise BackupError(f"failed to parse {backup_env_path}: {exc}") from exc
        cur = eff.get("BACKUP_ENCRYPTION_KEY", "").strip()
        if cur and not rotate:
            raise BackupError(
                f"BACKUP_ENCRYPTION_KEY is already set in {backup_env_path}; "
                "pass --rotate only if you intentionally want a new key (old backups need the previous key!)"
            )
    new_key = generate_master_key()
    new_text, _, _ = envfile.update_env_text(existing_raw, {"BACKUP_ENCRYPTION_KEY": new_key})
    owner = "root" if (os.name == "posix" and os.geteuid() == 0) else None
    group = "root" if (os.name == "posix" and os.geteuid() == 0) else None
    envfile.atomic_write_text(backup_env_path, new_text, mode=0o600, owner=owner, group=group)
    return new_key


def _install_signal_handlers():
    def _handle(signum, _frame):
        raise SystemExit(128 + signum)

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            with contextlib.suppress(ValueError, OSError):
                signal.signal(sig, _handle)


def main(argv=None):
    _install_signal_handlers()
    ap = argparse.ArgumentParser(prog="notes-backup", description="Encrypted S3/R2 backup & restore for notes-webapp")
    ap.add_argument("--config", default=DEFAULT_BACKUP_ENV, help=f"Path to backup.env (default: {DEFAULT_BACKUP_ENV})")
    ap.add_argument("--notes-env", default=DEFAULT_NOTES_ENV, help=f"Path to notes.env (default: {DEFAULT_NOTES_ENV})")
    ap.add_argument("--db", default=None, help="Override path to notes.db")
    ap.add_argument("--lock-file", default=None, help=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-key", help="Generate BACKUP_ENCRYPTION_KEY and save into backup.env")
    p_init.add_argument("--rotate", action="store_true", help="Replace an existing BACKUP_ENCRYPTION_KEY")

    sub.add_parser("test", help="Test config, DB snapshot encryption, and S3/R2 read/write/delete")

    p_run = sub.add_parser("run", help="Run encrypted backup (skips upload if DB, key, and remote object unchanged)")
    p_run.add_argument("--force", action="store_true", help="Upload even if DB hash is unchanged")
    p_run.add_argument("--if-enabled", action="store_true", help="Exit 0 quietly when BACKUP_ENABLED != 1")

    sub.add_parser("list", help="List encrypted snapshots stored in S3/R2")

    p_res = sub.add_parser("restore", help="Download, decrypt, verify, and restore a snapshot")
    p_res.add_argument("--latest", action="store_true", help="Restore the newest snapshot")
    p_res.add_argument("--key", default=None, help="Exact S3 key of the snapshot to restore")
    p_res.add_argument("--to", default=None, help="Export decrypted DB to a custom file path (does not touch live DB)")
    p_res.add_argument("--force", action="store_true", help="Allow --to to overwrite an existing destination file")
    p_res.add_argument("--keep-sessions", action="store_true", help="Keep old login sessions on live restore (not recommended)")
    p_res.add_argument("--yes", action="store_true", help="Confirm overwriting an existing live database")

    sub.add_parser("status", help="Show backup configuration and last run summary (no secrets)")

    p_dec = sub.add_parser("decrypt", help="Offline decrypt a downloaded .db.gz.nwbk file")
    p_dec.add_argument("--force", action="store_true", help="Allow overwriting an existing output file")
    p_dec.add_argument("input_file", help="Path to encrypted .db.gz.nwbk file")
    p_dec.add_argument("output_file", help="Destination path for decrypted SQLite DB")

    args = ap.parse_args(argv)
    lock_path = args.lock_file or DEFAULT_LOCK_FILE
    try:
        if args.cmd == "init-key":
            with exclusive_lock(lock_path, timeout=LOCK_WAIT_S):
                new_key = init_key_in_env(args.config, rotate=args.rotate)
            print(f"Generated BACKUP_ENCRYPTION_KEY and saved to {args.config} (mode 0600).")
            print("SAVE THIS KEY IN YOUR PASSWORD MANAGER (required to restore backups on any VPS):")
            print(new_key)
            if args.rotate:
                print(
                    "Note: keep your previous key if you ever need older snapshots. "
                    "The next 'notes-backup run' will upload a fresh snapshot encrypted with the new key."
                )
            return 0

        if args.cmd == "decrypt":
            protected_dbs = _resolve_protected_live_dbs(
                args.notes_env, extra_db=args.db, strict_env=bool(args.force)
            )
            abs_out = _validate_export_path(args.output_file, live_dbs=protected_dbs, force=args.force)
            key_hex = os.environ.get("BACKUP_ENCRYPTION_KEY", "").strip()
            if not key_hex:
                key_hex = getpass.getpass("BACKUP_ENCRYPTION_KEY (64 hex chars): ").strip()
            master_key = parse_master_key(key_hex)
            tmp_dir = tempfile.mkdtemp(prefix="notes-bkdec-")
            try:
                if os.name == "posix":
                    os.chmod(tmp_dir, 0o700)
                staged = os.path.join(tmp_dir, "decrypted.db")
                decrypt_file_to_file(
                    args.input_file,
                    master_key,
                    staged,
                    max_enc_bytes=MAX_DOWNLOAD_BYTES,
                    max_plain_bytes=MAX_DECOMPRESSED_BYTES,
                )
                meta = verify_sqlite_snapshot(staged)
                _export_db_file(staged, abs_out, force=args.force, live_dbs=protected_dbs)
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            print(
                f"Decrypted and verified {args.output_file}: "
                f"schema=v{meta['schema_version']} users={meta['users']} notes={meta['notes']} items={meta['items']}"
            )
            return 0

        if args.cmd == "status":
            cfg = load_config(args.config, args.notes_env, db_override=args.db, lock_file_override=lock_path)
            st = read_state(cfg["state_file"])
            key_set = bool(HEX_KEY_RE.fullmatch(cfg["encryption_key_hex"]))
            creds_set = bool(cfg["access_key_id"] and cfg["secret_access_key"])
            print(f"enabled:        {'yes' if cfg['enabled'] else 'no'}")
            print(f"notes_db:       {cfg['notes_db']}")
            print(f"notes_port:     {cfg['notes_port']}")
            print(f"endpoint:       {cfg['endpoint'] or '(not set)'}")
            print(f"bucket/prefix:  {cfg['bucket'] or '(not set)'} / {cfg['prefix'] or '(root)'}")
            print(f"s3_creds:       {'configured' if creds_set else 'missing'}")
            print(f"encryption_key: {'configured (256-bit)' if key_set else 'missing/invalid'}")
            print(f"retention:      keep_recent={cfg['keep_recent']} keep_daily={cfg['keep_daily']}")
            if st:
                print(f"last_uploaded:  {st.get('last_uploaded_at', '-')}")
                print(f"last_checked:   {st.get('last_checked_at', '-')}")
                print(f"last_pruned:    {st.get('last_pruned_at', '-')}")
                print(f"last_key:       {st.get('last_key', '-')}")
                print(f"last_sizes:     db={st.get('last_db_bytes', '-')}B enc={st.get('last_enc_bytes', '-')}B")
            else:
                print("last_uploaded:  (never)")
            return 0

        # Acquire lock BEFORE load_config so concurrent init-key --rotate cannot race with run/restore/test/list.
        use_shared = args.cmd in ("test", "list")
        with lock_ops(lock_path, shared=use_shared, timeout=LOCK_WAIT_S):
            cfg = load_config(args.config, args.notes_env, db_override=args.db, lock_file_override=lock_path)

            if args.cmd == "run" and args.if_enabled and not cfg["enabled"]:
                print("notes-backup: BACKUP_ENABLED is not 1; skipping")
                return 0

            if args.cmd == "test":
                res = test_backup_setup(cfg)
                m = res["db_meta"]
                print(
                    f"BACKUP TEST OK: db={m['size']}B -> enc={res['encrypted_size']}B "
                    f"(schema=v{m['schema_version']} users={m['users']} notes={m['notes']} items={m['items']}), "
                    f"R2 read/write/delete OK, existing_snapshots={res['existing_snapshots']}"
                )
                return 0

            if args.cmd == "run":
                res = run_backup(cfg, force=args.force)
                m = res["meta"]
                extra = f", pruned={len(res['pruned'])}" if res.get("pruned") else ""
                if not res["uploaded"]:
                    print(
                        f"notes-backup: unchanged (sha256={res['sha256'][:12]}, "
                        f"users={m['users']} notes={m['notes']} items={m['items']}{extra}); skipped"
                    )
                    if res.get("prune_error"):
                        print(f"WARNING: retention pruning failed: {res['prune_error']}", file=sys.stderr)
                    return 0
                print(
                    f"notes-backup: uploaded {res['key']} ({res['enc_bytes']}B enc / {m['size']}B db, "
                    f"users={m['users']} notes={m['notes']} items={m['items']}{extra})"
                )
                if res["prune_error"]:
                    print(f"WARNING: retention pruning failed: {res['prune_error']}", file=sys.stderr)
                return 0

            if args.cmd == "list":
                snaps = list_backups(cfg)
                if not snaps:
                    print(f"No snapshots found in {cfg['bucket']}/{snapshot_prefix(cfg['prefix'])}")
                    return 0
                for s in snaps:
                    print(f"{s['timestamp']}  {s['size']:>9} B  {s['key']}")
                return 0

            if args.cmd == "restore":
                res = restore_backup(
                    cfg,
                    latest=args.latest,
                    key=args.key,
                    to_path=args.to,
                    yes=args.yes,
                    force=args.force,
                    keep_sessions=args.keep_sessions,
                )
                m = res["meta"]
                sess_note = ""
                if not args.to:
                    sess_note = (
                        "; old sessions kept"
                        if not res["sessions_revoked"]
                        else "; previous sessions revoked"
                    )
                print(
                    f"notes-backup: restored {res['key']} -> {res['target']} "
                    f"(schema=v{m['schema_version']} users={m['users']} notes={m['notes']} items={m['items']}{sess_note})"
                )
                if res["pre_restore_backup"]:
                    print(f"pre-restore safety copy saved at: {res['pre_restore_backup']}")
                    if res["pre_restore_sidecars"]:
                        print(f"pre-restore sidecars saved at: {', '.join(res['pre_restore_sidecars'])}")
                return 0

        return 0
    except BackupError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
