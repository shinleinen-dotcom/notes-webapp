"""Encrypted S3/Cloudflare R2 backup and restore for notes-webapp.

Uses Ubuntu's system python3 + python3-cryptography (AES-256-GCM + HKDF-SHA256) and a
stdlib-only AWS SigV4 S3 client (no pip, no rclone, no external secrets exposed to `notesapp`).

Security properties:
- /etc/notes-webapp/backup.env must be 0600 root:root (never readable by the web service `notesapp`).
- Live SQLite snapshots stream over stdout from a clean-environment `notesapp` child process
  (sqlite3.backup(':memory:') + serialize()), so root never creates WAL/SHM files or performs
  path operations inside DB_DIR, and `notesapp` never sees R2 or encryption keys.
- Live DB restores stream over stdin into a `notesapp` child process (atomic temp file + replace +
  WAL/SHM cleanup), matching restore.sh and install.sh.
- All operations serialize on /run/notes-webapp/ops.lock alongside install.sh/restore.sh/backup.sh.
- Every backup gets a fresh 32-byte random salt + 12-byte random nonce -> HKDF-SHA256 unique DEK
  -> AES-256-GCM with the binary header bound as AAD.
- S3 object names use a truncated hash of the *ciphertext* (never the plaintext DB hash).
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
MAX_UPLOAD_DB_BYTES = 64 * 1024 * 1024     # 64 MiB uncompressed DB cap for upload
MAX_UPLOAD_ENC_BYTES = 72 * 1024 * 1024    # 72 MiB encrypted upload cap (<= MAX_DOWNLOAD_BYTES)
MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024 # 512 MiB gzip-bomb cap on restore/decrypt
MAX_DOWNLOAD_BYTES = 520 * 1024 * 1024
MAX_XML_BYTES = 16 * 1024 * 1024
S3_TIMEOUT_S = 30
S3_MAX_ATTEMPTS = 3
LOCK_WAIT_S = 30
TRANSIENT_HTTP_CODES = frozenset({429, 500, 502, 503, 504})

HEX_KEY_RE = re.compile(r"^[0-9a-fA-F]{64}$")
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
REGION_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
PREFIX_SEG_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
SNAP_NAME_RE = re.compile(r"^notes-(\d{8}T\d{6}Z)-([0-9a-f]{8,16})\.db\.gz\.nwbk$")
REQUIRED_TABLES = frozenset({"users", "sessions", "notes", "shopping_items"})
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


class BackupError(Exception):
    """Expected operational or configuration error (safe to show without secrets)."""


def _load_crypto():
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    except ImportError as exc:
        raise BackupError(
            "python3-cryptography is not installed (install via: sudo apt install python3-cryptography)"
        ) from exc
    return AESGCM, HKDF, hashes, InvalidTag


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
    AESGCM, HKDF, hashes, _ = _load_crypto()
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


def decrypt_bytes(blob, master_key_bytes, *, max_size=MAX_DECOMPRESSED_BYTES):
    """Verify header + AES-256-GCM tag and gunzip with a strict decompressed size limit."""
    if not isinstance(master_key_bytes, (bytes, bytearray)) or len(master_key_bytes) != 32:
        raise BackupError("master key must be 32 bytes")
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < HEADER_LEN + GCM_TAG_LEN:
        raise BackupError("backup file is truncated or not a valid notes-webapp backup")
    if blob[:4] != MAGIC:
        raise BackupError("invalid backup header magic (not a notes-webapp backup)")
    version = blob[4]
    if version != FORMAT_VERSION:
        raise BackupError(f"unsupported backup format version: {version}")
    header = bytes(blob[:HEADER_LEN])
    salt = header[5 : 5 + SALT_LEN]
    nonce = header[5 + SALT_LEN : HEADER_LEN]
    ct = bytes(blob[HEADER_LEN:])

    AESGCM, HKDF, hashes, InvalidTag = _load_crypto()
    dek = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=HKDF_INFO,
    ).derive(bytes(master_key_bytes))
    try:
        gz = AESGCM(dek).decrypt(nonce, ct, header)
    except InvalidTag as exc:
        raise BackupError("decryption failed: wrong BACKUP_ENCRYPTION_KEY or corrupted backup") from exc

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

    def _send(self, method, key="", *, params=None, body=b"", content_type=None, max_bytes=MAX_XML_BYTES):
        last_err = None
        for attempt in range(1, self.max_attempts + 1):
            req = self._build_signed_request(
                method, key, params=params, body=body, content_type=content_type
            )
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    return resp.status, _read_bounded(resp, max_bytes, f"S3 {method} response")
            except urllib.error.HTTPError as exc:
                err_code = exc.code
                try:
                    err_snippet = _read_bounded(exc, 4096, "S3 error body").decode("utf-8", errors="replace")
                except BackupError:
                    err_snippet = ""
                finally:
                    exc.close()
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

    def put_object(self, key, data, content_type="application/octet-stream"):
        status, _ = self._send("PUT", key, body=data, content_type=content_type, max_bytes=65536)
        if status not in (200, 201, 204):
            raise BackupError(f"S3 PUT unexpected status {status}")

    def get_object(self, key, *, max_bytes=MAX_DOWNLOAD_BYTES):
        status, body = self._send("GET", key, max_bytes=max_bytes)
        if status != 200:
            raise BackupError(f"S3 GET unexpected status {status}")
        return body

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
        "lock_file": raw.get("BACKUP_LOCK_FILE", DEFAULT_LOCK_FILE).strip() or DEFAULT_LOCK_FILE,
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
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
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


def _snapshot_db_inprocess(src_db, dst_db, *, max_bytes=None):
    if not os.path.isfile(src_db):
        raise BackupError(f"source database not found: {src_db}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(dst_db, flags, 0o600)
    os.close(fd)
    src = sqlite3.connect(src_db, timeout=15)
    dst = None
    try:
        dst = sqlite3.connect(dst_db, timeout=15)
        src.backup(dst, pages=256, sleep=0.05)
    finally:
        if dst is not None:
            dst.close()
        src.close()
    if max_bytes is not None and os.path.getsize(dst_db) > max_bytes:
        with contextlib.suppress(OSError):
            os.unlink(dst_db)
        raise BackupError(f"database snapshot exceeds maximum allowed size ({max_bytes} bytes)")


def _user_exists(username):
    if os.name != "posix" or not username:
        return False
    import pwd

    try:
        pwd.getpwnam(username)
        return True
    except KeyError:
        return False


_CHILD_SNAPSHOT_STREAM_PY = (
    "import sqlite3, sys\n"
    "src = sqlite3.connect(sys.argv[1], timeout=15)\n"
    "dst = sqlite3.connect(':memory:')\n"
    "try:\n"
    "    src.backup(dst, pages=256, sleep=0.05)\n"
    "    data = dst.serialize()\n"
    "finally:\n"
    "    dst.close()\n"
    "    src.close()\n"
    "if not data:\n"
    "    raise RuntimeError('empty SQLite backup stream')\n"
    "sys.stdout.buffer.write(data)\n"
    "sys.stdout.buffer.flush()\n"
)


def _should_drop_to_db_user(src_db, db_user):
    if not (os.name == "posix" and os.geteuid() == 0 and db_user and db_user != "root" and _user_exists(db_user)):
        return False, None, None
    import grp
    import pwd

    pw = pwd.getpwnam(db_user)
    gr = grp.getgrgid(pw.pw_gid)
    src_uid = os.lstat(src_db).st_uid
    dir_uid = os.stat(os.path.dirname(os.path.abspath(src_db)) or ".").st_uid
    if (src_uid == pw.pw_uid) or (dir_uid == pw.pw_uid):
        return True, pw, gr
    return False, None, None


def take_snapshot(src_db, dst_db, *, db_user=DEFAULT_DB_USER, max_bytes=None):
    """Take a consistent online SQLite snapshot streamed from `notesapp` over stdout.

    Root never creates WAL/SHM files or opens any path inside `notesapp`-writable directories.
    """
    if not os.path.isfile(src_db):
        raise BackupError(f"source database not found: {src_db}")
    drop_to_user, pw, gr = _should_drop_to_db_user(src_db, db_user)

    if drop_to_user:
        proc = subprocess.Popen(
            ["/usr/bin/python3", "-I", "-c", _CHILD_SNAPSHOT_STREAM_PY, src_db],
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
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(dst_db, flags, 0o600)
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
                        raise BackupError(
                            f"database snapshot exceeds maximum allowed size ({max_bytes} bytes)"
                        )
                    dfh.write(chunk)
                dfh.flush()
                os.fsync(dfh.fileno())
            rc = proc.wait(timeout=10)
            err_thread.join(timeout=2)
            if timed_out[0]:
                raise BackupError("SQLite snapshot timed out after 120s")
            if rc != 0:
                err = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
                raise BackupError(f"SQLite snapshot failed (exit {rc}): {err}")
            if total == 0:
                raise BackupError("SQLite snapshot produced 0 bytes")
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
                os.unlink(dst_db)
            raise
        finally:
            timer.cancel()
            with contextlib.suppress(OSError):
                if proc.stdout:
                    proc.stdout.close()
            with contextlib.suppress(OSError):
                if proc.stderr:
                    proc.stderr.close()
    else:
        _snapshot_db_inprocess(src_db, dst_db, max_bytes=max_bytes)


def verify_sqlite_snapshot(snap_path):
    """Verify SQLite magic, PRAGMA integrity_check == ok, and required notes-webapp tables."""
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
        tables = {
            r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        }
        missing = sorted(REQUIRED_TABLES - tables)
        if missing:
            raise BackupError(f"database is missing required tables: {', '.join(missing)}")
        ver = con.execute("PRAGMA user_version").fetchone()[0]
        users_cnt = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        notes_cnt = con.execute("SELECT COUNT(*) FROM notes").fetchone()[0]
        items_cnt = con.execute("SELECT COUNT(*) FROM shopping_items").fetchone()[0]
        return {
            "schema_version": ver,
            "users": users_cnt,
            "notes": notes_cnt,
            "items": items_cnt,
            "size": size,
        }
    except sqlite3.DatabaseError as exc:
        raise BackupError(f"SQLite validation error: {exc}") from exc
    finally:
        con.close()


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


def select_keys_to_prune(keys, prefix, *, keep_recent=48, keep_daily=30, protect_key=None):
    """Select snapshot keys to delete while keeping `keep_recent` latest + `keep_daily` daily snapshots."""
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

    kept_days = set()
    if keep_daily > 0:
        for stamp, k in parsed:
            day = stamp[:8]
            if day not in kept_days:
                if len(kept_days) < keep_daily:
                    kept_days.add(day)
                    keep.add(k)
                else:
                    break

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


def run_backup(
    cfg,
    *,
    force=False,
    now=None,
    client=None,
    max_plain_bytes=MAX_UPLOAD_DB_BYTES,
    max_enc_bytes=MAX_UPLOAD_ENC_BYTES,
):
    """Snapshot, verify, check size limits, encrypt, upload if changed/rotated/forced, update state, prune."""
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
            state["last_checked_at"] = now_iso
            write_state(cfg["state_file"], state)
            return {"uploaded": False, "reason": "unchanged", "sha256": snap_sha, "meta": meta}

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
        }
        write_state(cfg["state_file"], new_state)

        pruned = []
        prune_error = None
        try:
            objs = client.list_objects(snapshot_prefix(cfg["prefix"]))
            to_delete = select_keys_to_prune(
                [o["key"] for o in objs],
                cfg["prefix"],
                keep_recent=cfg["keep_recent"],
                keep_daily=cfg["keep_daily"],
                protect_key=key,
            )
            for old_key in to_delete:
                client.delete_object(old_key)
                pruned.append(old_key)
        except BackupError as exc:
            prune_error = str(exc)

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
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout_s
    has_systemctl = check_systemd and os.name == "posix" and os.path.isfile("/usr/bin/systemctl")
    while time.monotonic() < deadline:
        if has_systemctl:
            rc, state = _service_active_state("notes-webapp")
            if rc != 0 or state != "active":
                time.sleep(1)
                continue
        try:
            with opener.open(f"http://127.0.0.1:{port}/api/auth/me", timeout=2) as resp:
                # Unauthenticated /api/auth/me on notes-webapp returns 401 UNAUTHORIZED, never 200.
                _ = resp.read(256)
        except urllib.error.HTTPError as exc:
            try:
                body = _read_bounded(exc, 4096, "health body")
            except BackupError:
                body = b""
            finally:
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


_CHILD_INSTALL_DB_PY = (
    "import os, sys, tempfile\n"
    "dst_path = sys.argv[1]\n"
    "dst_dir = os.path.dirname(os.path.abspath(dst_path))\n"
    "tmp_path = None\n"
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
    "            raise SystemExit('empty restore stream')\n"
    "    finally:\n"
    "        if fd >= 0:\n"
    "            os.close(fd)\n"
    "    for suf in ('-wal', '-shm', '-journal'):\n"
    "        p = dst_path + suf\n"
    "        if os.path.lexists(p):\n"
    "            os.unlink(p)\n"
    "    os.replace(tmp_path, dst_path)\n"
    "    tmp_path = None\n"
    "    for suf in ('-wal', '-shm', '-journal'):\n"
    "        p = dst_path + suf\n"
    "        if os.path.lexists(p):\n"
    "            os.unlink(p)\n"
    "finally:\n"
    "    if tmp_path is not None:\n"
    "        try:\n"
    "            os.unlink(tmp_path)\n"
    "        except OSError:\n"
    "            pass\n"
)


def _install_db_file(src_path, dst_path, *, db_user=DEFAULT_DB_USER):
    """Atomically replace live DB and clean stale WAL/SHM/journal.

    When running as root for `notesapp`, streams bytes over stdin into a `notesapp` child process
    so root never performs open/chown/chmod/unlink/replace inside DB_DIR.
    """
    abs_dst = os.path.abspath(dst_path)
    parent = os.path.dirname(abs_dst)
    if os.path.islink(parent):
        raise BackupError(f"refusing symlinked database directory: {parent}")

    if os.name == "posix" and os.geteuid() == 0 and db_user and db_user != "root" and _user_exists(db_user):
        import grp
        import pwd

        pw = pwd.getpwnam(db_user)
        gr = grp.getgrgid(pw.pw_gid)
        if not os.path.isdir(parent):
            os.makedirs(parent, mode=0o700, exist_ok=True)
            os.chown(parent, pw.pw_uid, gr.gr_gid)
            os.chmod(parent, 0o700)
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
        if res.returncode != 0:
            err = res.stderr.decode("utf-8", errors="replace").strip()
            raise BackupError(f"failed to install restored database as {db_user}: {err}")
        return

    os.makedirs(parent, exist_ok=True)
    tmp_path = None
    fd = -1
    try:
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
                os.unlink(p)
        os.replace(tmp_path, abs_dst)
        tmp_path = None
        for suffix in ("-wal", "-shm", "-journal"):
            p = abs_dst + suffix
            if os.path.lexists(p):
                os.unlink(p)
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)


def _validate_export_path(to_path, live_db=None, *, force=False):
    if not isinstance(to_path, str) or not to_path.strip():
        raise BackupError("destination path must not be empty")
    if to_path.startswith("-"):
        raise BackupError("destination path must not start with '-'")
    if to_path.endswith(("/", "\\")) or os.path.isdir(to_path):
        raise BackupError(f"destination must be a file path, not a directory: {to_path}")
    abs_to = os.path.abspath(to_path)
    if os.path.islink(abs_to):
        raise BackupError(f"refusing to write to symlink: {to_path}")
    if live_db:
        live_abs = os.path.abspath(live_db)
        live_real = os.path.realpath(live_db)
        to_parent_real = os.path.realpath(os.path.dirname(abs_to) or ".")
        to_real = os.path.join(to_parent_real, os.path.basename(abs_to))
        forbidden = set()
        for base in (live_abs, live_real):
            forbidden.update({base, base + "-wal", base + "-shm", base + "-journal"})
        if abs_to in forbidden or to_real in forbidden:
            raise BackupError(
                f"refusing --to targeting live database or its WAL/SHM/journal sidecar ({to_path}); "
                "omit --to and pass --yes for a live restore"
            )
    if not force and os.path.lexists(abs_to):
        raise BackupError(f"destination already exists: {to_path} (pass --force to overwrite)")
    return abs_to


def _export_db_file(src_path, dst_path, *, force=False):
    """Export verified DB file without touching WAL/SHM or overwriting existing files unless --force."""
    abs_dst = os.path.abspath(dst_path)
    parent = os.path.dirname(abs_dst) or "."
    if os.path.islink(abs_dst):
        raise BackupError(f"refusing to write to symlink: {dst_path}")
    if not os.path.isdir(parent):
        os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp_path = None
    fd = -1
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".notes-export-", suffix=".tmp", dir=parent)
        if os.name == "posix":
            os.fchmod(fd, 0o600)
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


def _copy_raw_regular_file(src_path, dst_path):
    flags_in = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    in_fd = os.open(src_path, flags_in)
    try:
        st = os.fstat(in_fd)
        if not stat.S_ISREG(st.st_mode):
            raise BackupError(f"refusing to copy non-regular file: {src_path}")
        flags_out = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        out_fd = os.open(dst_path, flags_out, 0o600)
        try:
            with os.fdopen(in_fd, "rb") as sfh, os.fdopen(out_fd, "wb") as dfh:
                in_fd = -1
                out_fd = -1
                shutil.copyfileobj(sfh, dfh, 65536)
                dfh.flush()
                os.fsync(dfh.fileno())
        finally:
            if out_fd >= 0:
                os.close(out_fd)
    finally:
        if in_fd >= 0:
            os.close(in_fd)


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
    """Download, decrypt, verify, and restore (or export with --to) a backup snapshot."""
    if bool(latest) == bool(key):
        raise BackupError("specify exactly one of --latest or --key <s3-key>")
    if force and not to_path:
        raise BackupError("--force is only valid with --to <file>")
    if keep_sessions and to_path:
        raise BackupError("--keep-sessions is only valid for live restore (without --to)")

    live_db = cfg["notes_db"]
    abs_to = None
    if to_path:
        abs_to = _validate_export_path(to_path, live_db=live_db, force=force)
    else:
        if os.path.isfile(live_db) and not yes:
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

    tmp_dir = tempfile.mkdtemp(prefix="notes-bkres-")
    try:
        if os.name == "posix":
            os.chmod(tmp_dir, 0o700)
        blob = client.get_object(target_key)
        raw_db = decrypt_bytes(blob, master_key)
        verified_path = os.path.join(tmp_dir, "restored.db")
        fd = os.open(verified_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fd = -1
                fh.write(raw_db)
                fh.flush()
                os.fsync(fh.fileno())
        finally:
            if fd >= 0:
                os.close(fd)
        meta = verify_sqlite_snapshot(verified_path)

        if abs_to:
            _export_db_file(verified_path, abs_to, force=force)
            return {
                "key": target_key,
                "target": to_path,
                "meta": meta,
                "pre_restore_backup": None,
                "sessions_revoked": False,
            }

        if not keep_sessions:
            _revoke_sessions_in_staged_db(verified_path)
            meta = verify_sqlite_snapshot(verified_path)

        use_systemd = manage_service and os.name == "posix" and os.path.isfile("/usr/bin/systemctl")
        was_active = False
        if use_systemd:
            rc, state = _service_active_state("notes-webapp")
            was_active = rc == 0 and state in ("active", "reloading", "activating")
            if state not in ("inactive", "failed"):
                if not _stop_service_confirmed("notes-webapp"):
                    raise BackupError("failed to confirm notes-webapp stopped before restore")

        pre_backup = None
        db_replaced = False
        try:
            if os.path.isfile(live_db):
                pre_dir = cfg["pre_restore_dir"]
                pre_dir_existed = os.path.isdir(pre_dir)
                if not pre_dir_existed:
                    os.makedirs(pre_dir, mode=0o700, exist_ok=True)
                if os.name == "posix" and (not pre_dir_existed or os.path.abspath(pre_dir) == DEFAULT_PRE_RESTORE_DIR):
                    with contextlib.suppress(OSError):
                        os.chmod(pre_dir, 0o700)
                stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                pre_backup = os.path.join(pre_dir, f"notes-webapp-pre-restore-{stamp}-{os.getpid()}.db")
                try:
                    take_snapshot(live_db, pre_backup, db_user=cfg["db_user"], max_bytes=MAX_DECOMPRESSED_BYTES)
                except (BackupError, sqlite3.DatabaseError) as exc:
                    print(
                        f"WARNING: pre-restore SQLite snapshot failed ({exc}); saving raw copy to {pre_backup}",
                        file=sys.stderr,
                    )
                    _copy_raw_regular_file(live_db, pre_backup)

            db_replaced = True
            _install_db_file(verified_path, live_db, db_user=cfg["db_user"])

            if was_active:
                res = _systemctl("start", "notes-webapp")
                probe_fn = health_probe or (
                    lambda: _probe_notes_health(port=cfg["notes_port"], check_systemd=use_systemd)
                )
                if res.returncode != 0 or not probe_fn():
                    raise BackupError("notes-webapp failed readiness check after restore")
            elif health_probe is not None and not health_probe():
                raise BackupError("post-restore health probe failed")
        except BaseException:
            if db_replaced and pre_backup and os.path.isfile(pre_backup):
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
                            _systemctl("start", "notes-webapp")
                except Exception as rb_exc:
                    print(
                        f"WARNING: rollback after failed restore hit an error ({rb_exc}); "
                        f"pre-restore DB preserved at {pre_backup}",
                        file=sys.stderr,
                    )
            elif was_active and use_systemd:
                with contextlib.suppress(Exception):
                    _systemctl("start", "notes-webapp")
            raise

        return {
            "key": target_key,
            "target": live_db,
            "meta": meta,
            "pre_restore_backup": pre_backup,
            "sessions_revoked": not keep_sessions,
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def test_backup_setup(cfg, *, client=None):
    """Validate config, S3 write/read/delete probe, and snapshot encrypt/decrypt round-trip."""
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


def _resolve_lock_file_for_init(backup_env_path):
    if os.path.isfile(backup_env_path) and not os.path.islink(backup_env_path):
        try:
            raw = envfile.parse_env_file(backup_env_path, strict=True)
            lf = raw.get("BACKUP_LOCK_FILE", "").strip()
            if lf:
                return lf
        except (OSError, ValueError):
            pass
    return DEFAULT_LOCK_FILE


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
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-key", help="Generate BACKUP_ENCRYPTION_KEY and save into backup.env")
    p_init.add_argument("--rotate", action="store_true", help="Replace an existing BACKUP_ENCRYPTION_KEY")

    sub.add_parser("test", help="Test config, DB snapshot encryption, and S3/R2 read/write/delete")

    p_run = sub.add_parser("run", help="Run encrypted backup (skips upload if DB and key unchanged)")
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
    try:
        if args.cmd == "init-key":
            lock_path = _resolve_lock_file_for_init(args.config)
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
            abs_out = _validate_export_path(args.output_file, force=args.force)
            key_hex = os.environ.get("BACKUP_ENCRYPTION_KEY", "").strip()
            if not key_hex:
                key_hex = getpass.getpass("BACKUP_ENCRYPTION_KEY (64 hex chars): ").strip()
            master_key = parse_master_key(key_hex)
            try:
                if not os.path.isfile(args.input_file):
                    raise BackupError(f"input file not found: {args.input_file}")
                if os.path.getsize(args.input_file) > MAX_DOWNLOAD_BYTES:
                    raise BackupError(f"input file exceeds maximum allowed size ({MAX_DOWNLOAD_BYTES} bytes)")
                with open(args.input_file, "rb") as fh:
                    blob = fh.read()
            except OSError as exc:
                raise BackupError(f"failed to read {args.input_file}: {exc}") from exc
            raw_db = decrypt_bytes(blob, master_key)
            tmp_dir = tempfile.mkdtemp(prefix="notes-bkdec-")
            try:
                if os.name == "posix":
                    os.chmod(tmp_dir, 0o700)
                staged = os.path.join(tmp_dir, "decrypted.db")
                fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                try:
                    with os.fdopen(fd, "wb") as fh:
                        fd = -1
                        fh.write(raw_db)
                        fh.flush()
                        os.fsync(fh.fileno())
                finally:
                    if fd >= 0:
                        os.close(fd)
                meta = verify_sqlite_snapshot(staged)
                _export_db_file(staged, abs_out, force=args.force)
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            print(
                f"Decrypted and verified {args.output_file}: "
                f"schema=v{meta['schema_version']} users={meta['users']} notes={meta['notes']} items={meta['items']}"
            )
            return 0

        cfg = load_config(args.config, args.notes_env, db_override=args.db)

        if args.cmd == "status":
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
                print(f"last_key:       {st.get('last_key', '-')}")
                print(f"last_sizes:     db={st.get('last_db_bytes', '-')}B enc={st.get('last_enc_bytes', '-')}B")
            else:
                print("last_uploaded:  (never)")
            return 0

        if args.cmd == "run" and args.if_enabled and not cfg["enabled"]:
            print("notes-backup: BACKUP_ENABLED is not 1; skipping")
            return 0

        use_shared = args.cmd in ("test", "list")
        with lock_ops(cfg["lock_file"], shared=use_shared, timeout=LOCK_WAIT_S):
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
                if not res["uploaded"]:
                    print(
                        f"notes-backup: unchanged (sha256={res['sha256'][:12]}, "
                        f"users={m['users']} notes={m['notes']} items={m['items']}); skipped"
                    )
                    return 0
                extra = f", pruned={len(res['pruned'])}" if res["pruned"] else ""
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
                return 0

        return 0
    except BackupError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
