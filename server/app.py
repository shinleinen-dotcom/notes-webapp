"""notes-webapp: Flask backend (notes, ToDo lists, sharing).

Failed logins are logged as `LOGIN_FAIL ip=<addr> user=<safe>` / `PW_FAIL ...` (fail2ban-friendly).
"""
import contextlib
import hashlib
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import threading
import time
import unicodedata
from collections import deque
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from functools import wraps
from ipaddress import ip_address, ip_network

from flask import Flask, g, jsonify, request, send_file
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

import groups as G
import quantities as Q
import users as U
from db import connect, init_db, transaction

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DB_PATH = os.path.join(ROOT, "data", "notes.db")
DEFAULT_PUBLIC_DIR = os.path.join(ROOT, "public")

MAX_BODY_BYTES = 512 * 1024
SESSION_TTL = 30 * 24 * 3600  # 2592000
COOKIE_SECURE_NAME = "__Host-notes_sid"
COOKIE_PLAIN_NAME = "notes_sid"
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
ID_RE = re.compile(r"^[1-9][0-9]{0,15}$")
COLORS = {"default", "amber", "emerald", "sky", "rose", "violet"}
NOTE_TYPE_ALIASES = {"text": "text", "todo": "todo", "shopping": "todo"}
LIST_TYPE_FILTERS = {"all": "all", "text": "text", "todo": "todo", "shopping": "todo"}
ITEM_STATUS_ALIASES = {"to_buy": "to_buy", "bought": "bought", "todo": "to_buy", "done": "bought"}
PERMISSIONS = {"read", "write"}
BULK_ACTION_ALIASES = {
    "clear_bought": "clear_bought",
    "restore_all_to_buy": "restore_all_to_buy",
    "move_all_to_bought": "move_all_to_bought",
    "clear_done": "clear_bought",
    "restore_all_to_todo": "restore_all_to_buy",
    "move_all_to_done": "move_all_to_bought",
}
MUTATING = {"POST", "PATCH", "PUT", "DELETE"}
POSITION_STEP = 1000
MAX_NOTES_PER_USER = 5000
MAX_ITEMS_PER_NOTE = 1000
MAX_SHARES_PER_NOTE = 100
MAX_CONTACTS = 500
MAX_SESSIONS_PER_USER = 20
SEARCH_TIMEOUT_S = 3.0

CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; script-src 'self'; "
       "connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
NO_CACHE_EXTS = {".html", ".css", ".js", ".mjs", ".svg", ".webmanifest"}
IMMUTABLE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2"})
MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".svg": "image/svg+xml; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".ico": "image/x-icon",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
}
HTTP_MESSAGES = {
    400: ("Некорректный запрос", "BAD_REQUEST"),
    404: ("Не найдено", "NOT_FOUND"),
    405: ("Метод не поддерживается", "METHOD_NOT_ALLOWED"),
    413: ("Слишком большой запрос", "PAYLOAD_TOO_LARGE"),
}

log = logging.getLogger("notes")
logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")


class ApiError(Exception):
    def __init__(self, status, message, code, extra=None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code
        self.extra = extra


def validation_error(msg):
    return ApiError(400, msg, "VALIDATION_ERROR")


def not_found(msg="Не найдено"):
    return ApiError(404, msg, "NOT_FOUND")


def forbidden(msg="Недостаточно прав"):
    return ApiError(403, msg, "FORBIDDEN")


class RateLimitedError(Exception):
    def __init__(self, retry_after):
        super().__init__("rate limited")
        self.retry_after = max(1, int(retry_after))


class SlidingWindowLimiter:
    """Thread-safe in-memory sliding window with in-flight reservation (1 gunicorn worker)."""

    MAX_KEYS = 10000

    def __init__(self, max_hits, window_s):
        self.max_hits = max_hits
        self.window_s = window_s
        self.hits = {}
        self.in_flight = {}
        self.lock = threading.Lock()

    def _cap_unlocked(self, now):
        """Bound memory: prune expired keys, then drop the stalest keys if still above MAX_KEYS."""
        if len(self.hits) <= self.MAX_KEYS:
            return
        for key in list(self.hits):
            self._recent(key, now)
        excess = len(self.hits) - int(self.MAX_KEYS * 0.9)
        if excess > 0:
            for key in sorted(self.hits, key=lambda k: self.hits[k][-1])[:excess]:
                del self.hits[key]

    def _recent(self, key, now):
        dq = self.hits.get(key)
        if dq is None:
            return None
        cutoff = now - self.window_s
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if not dq:
            del self.hits[key]
            return None
        return dq

    def _retry_after_unlocked(self, dq, now):
        if dq:
            rem = dq[0] + self.window_s - now
            return max(1, int(math.ceil(rem)))
        return 1

    def is_limited(self, key):
        with self.lock:
            now = time.monotonic()
            dq = self._recent(key, now)
            used = (len(dq) if dq else 0) + self.in_flight.get(key, 0)
            return used >= self.max_hits

    def retry_after(self, key):
        with self.lock:
            now = time.monotonic()
            dq = self._recent(key, now)
            used = (len(dq) if dq else 0) + self.in_flight.get(key, 0)
            if used < self.max_hits:
                return 0
            return self._retry_after_unlocked(dq, now)

    @contextlib.contextmanager
    def attempt(self, key):
        with self.lock:
            now = time.monotonic()
            dq = self._recent(key, now)
            used = (len(dq) if dq else 0) + self.in_flight.get(key, 0)
            if used >= self.max_hits:
                raise RateLimitedError(self._retry_after_unlocked(dq, now))
            self.in_flight[key] = self.in_flight.get(key, 0) + 1
        try:
            yield
        finally:
            with self.lock:
                cur = self.in_flight.get(key, 0) - 1
                if cur <= 0:
                    self.in_flight.pop(key, None)
                else:
                    self.in_flight[key] = cur

    def record(self, key):
        with self.lock:
            now = time.monotonic()
            dq = self._recent(key, now)
            if dq is None:
                dq = self.hits[key] = deque()
            dq.append(now)
            self._cap_unlocked(now)

    def hit(self, key):
        """Atomically count one request; return 0 if allowed, else Retry-After seconds (not counted)."""
        with self.lock:
            now = time.monotonic()
            dq = self._recent(key, now)
            used = (len(dq) if dq else 0) + self.in_flight.get(key, 0)
            if used >= self.max_hits:
                return self._retry_after_unlocked(dq, now)
            if dq is None:
                dq = self.hits[key] = deque()
            dq.append(now)
            self._cap_unlocked(now)
            return 0

    def prune(self):
        with self.lock:
            now = time.monotonic()
            for key in list(self.hits):
                self._recent(key, now)


def _env_flag(name):
    return os.environ.get(name, "") == "1"


def hash_token(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


# Item-level search clause for GET /api/notes?q= (custom group join resolves via INTEGER PRIMARY KEY;
# orphaned custom:<id> keys resolve to 'other' so searching «Прочее» matches rendered items).
ITEM_SEARCH_EXISTS = (
    "EXISTS (SELECT 1 FROM shopping_items i "
    "LEFT JOIN custom_groups cg ON i.group_key LIKE 'custom:%' "
    "AND cg.id = CAST(substr(i.group_key, 8) AS INTEGER) "
    "WHERE i.note_id = n.id AND (cf_contains(i.text, :q) "
    "OR cf_contains(builtin_group_name("
    "CASE WHEN cg.id IS NULL AND i.group_key LIKE 'custom:%' THEN 'other' ELSE i.group_key END), :q) "
    "OR cf_contains(cg.name, :q)))"
)

# Materialized per-scope CTEs resolve ONLY the caller's authorized notes via indexes BEFORE any
# text/item search predicates run (eliminates cross-tenant full-table scans & search timing oracles).
AUTH_CTE_BY_SCOPE = {
    "mine": (
        "WITH auth AS MATERIALIZED ("
        "SELECT id AS note_id, pinned AS eff_pinned, 'owner' AS permission "
        "FROM notes WHERE user_id = :uid)"
    ),
    "shared": (
        "WITH auth AS MATERIALIZED ("
        "SELECT s.note_id AS note_id, s.pinned AS eff_pinned, s.permission AS permission "
        "FROM note_shares s JOIN notes n2 ON n2.id = s.note_id "
        "WHERE s.target_user_id = :uid AND n2.user_id != :uid)"
    ),
    "all": (
        "WITH auth AS MATERIALIZED ("
        "SELECT id AS note_id, pinned AS eff_pinned, 'owner' AS permission "
        "FROM notes WHERE user_id = :uid "
        "UNION ALL "
        "SELECT s.note_id AS note_id, s.pinned AS eff_pinned, s.permission AS permission "
        "FROM note_shares s JOIN notes n2 ON n2.id = s.note_id "
        "WHERE s.target_user_id = :uid AND n2.user_id != :uid)"
    ),
}

AUTH_NOTE_FROM = " FROM auth a JOIN notes n ON n.id = a.note_id JOIN users o ON o.id = n.user_id"

AUTH_NOTE_SUMMARY_SELECT = """
    SELECT n.id, n.user_id, n.type, n.title, SUBSTR(n.content, 1, 240) AS content,
      n.pinned, n.color, n.version, n.created_at, n.updated_at, o.username AS owner_username,
      a.permission AS permission,
      a.eff_pinned AS eff_pinned,
      CASE WHEN a.permission = 'owner' THEN (SELECT COUNT(*) FROM note_shares x WHERE x.note_id = n.id)
           ELSE 0 END AS share_count,
      (SELECT COUNT(*) FROM shopping_items i WHERE i.note_id = n.id AND i.status = 'to_buy') AS to_buy_count,
      (SELECT COUNT(*) FROM shopping_items i WHERE i.note_id = n.id AND i.status = 'bought') AS bought_count
""" + AUTH_NOTE_FROM


def build_list_notes_sql(scope, *, ntype="all", with_q=False, with_cursor=False, count_only=False):
    """Build the authorized list/search query for `scope` (shared with tests for EXPLAIN QUERY PLAN)."""
    conds = []
    if ntype == "todo":
        conds.append("n.type IN ('todo', 'shopping')")
    elif ntype != "all":
        conds.append("n.type = :type")
    if with_q:
        conds.append(
            "(cf_contains(n.title, :q) OR cf_contains(n.content, :q) "
            "OR cf_contains(o.username, :q) OR " + ITEM_SEARCH_EXISTS + ")"
        )
    if with_cursor and not count_only:
        conds.append(
            "(a.eff_pinned < :cur_pinned OR (a.eff_pinned = :cur_pinned "
            "AND (n.updated_at < :cur_upd OR (n.updated_at = :cur_upd AND n.id < :cur_id))))"
        )
    where_sql = (" WHERE " + " AND ".join(conds)) if conds else ""
    cte = AUTH_CTE_BY_SCOPE[scope]
    if count_only:
        return cte + " SELECT COUNT(*)" + AUTH_NOTE_FROM + where_sql
    offset_sql = "" if with_cursor else " OFFSET :offset"
    return (
        cte + AUTH_NOTE_SUMMARY_SELECT + where_sql
        + " ORDER BY eff_pinned DESC, n.updated_at DESC, n.id DESC LIMIT :limit_plus" + offset_sql
    )


def parse_client_ip(raw):
    """Parse an IPv4/IPv6 literal, rejecting IPv6 %scope_id zone suffixes (fail2ban log-injection safe)."""
    if not isinstance(raw, str) or not raw or len(raw) > 64 or "%" in raw:
        return "-"
    try:
        addr = ip_address(raw)
    except ValueError:
        return "-"
    if getattr(addr, "scope_id", None) is not None:
        return "-"
    return str(addr)


def has_control_chars(s):
    """True if s contains Unicode control (Cc) or format (Cf) characters (\\n, \\x00, \\u200b, RTL overrides...)."""
    return any(unicodedata.category(ch) in ("Cc", "Cf") for ch in s)


def norm_cmp(s):
    """Canonical NFC + casefold key for matching items, group names and search queries."""
    return unicodedata.normalize("NFC", s).casefold()


SEARCH_SEM = threading.Semaphore(2)


def rl_ip_key(ip):
    """Rate-limit key for a client address: IPv4 as-is, IPv6 collapsed to its /64 network."""
    try:
        addr = ip_address(ip)
    except ValueError:
        return ip
    if addr.version == 6:
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ip_network(f"{addr}/64", strict=False))
    return str(addr)


def merge_group_key(target_gk, incoming_gk, valid_keys):
    """Group of a merged row: keep the target's group unless it is the default and incoming is specific."""
    t = target_gk if target_gk in valid_keys else "other"
    inc = incoming_gk if incoming_gk in valid_keys else "other"
    return inc if (t == "other" and inc != "other") else t


def plan_merge(cands, quantity):
    """Pick the duplicate row (same text, same column) that an incoming quantity merges into.

    cands: candidate rows in display order; quantity: incoming quantity string ('' means implicit 1).
    Returns (row, merged_num, merged_qty) or None (incompatible units / non-numeric -> keep separate).
    Callers must check merged_num <= MAX_QTY_NUM and len(merged_qty) <= MAX_QTY_LEN.
    """
    if quantity != "":
        in_q = Q.parse_qty(quantity)
        if in_q is None:
            return None
        parsed = [(cand, Q.parse_qty(cand["quantity"])) for cand in cands]
        in_unorm = Q.norm_unit(in_q.unit)
        for cand, ex_q in parsed:
            if ex_q is not None and Q.norm_unit(ex_q.unit) == in_unorm:
                m_sum = Q.add_qty(ex_q.num, in_q.num)
                m_unit = ex_q.unit or in_q.unit
                m_sep = (ex_q.sep if ex_q.unit else in_q.sep) if m_unit else ""
                return cand, m_sum, Q.format_qty(m_sum, m_unit, comma=(ex_q.comma or in_q.comma), sep=m_sep)
        if in_q.unit == "":
            for cand, ex_q in parsed:
                if ex_q is not None:
                    m_sum = Q.add_qty(ex_q.num, in_q.num)
                    return cand, m_sum, Q.format_qty(m_sum, ex_q.unit, comma=(ex_q.comma or in_q.comma), sep=ex_q.sep)
        for cand, _ex_q in parsed:
            if cand["quantity"] == "":
                m_sum = Q.add_qty(Decimal("1"), in_q.num)
                return cand, m_sum, Q.format_qty(m_sum, in_q.unit, comma=in_q.comma, sep=in_q.sep)
        return None
    for cand in cands:
        if cand["quantity"] == "":
            return cand, Decimal("2"), "2"
        ex_q = Q.parse_qty(cand["quantity"])
        if ex_q is not None:
            m_sum = Q.add_qty(ex_q.num, Decimal("1"))
            return cand, m_sum, Q.format_qty(m_sum, ex_q.unit, comma=ex_q.comma, sep=ex_q.sep)
    return None


def resolve_static(public_dir, subpath):
    """Map a request path to a real file strictly inside public_dir, or None."""
    try:
        root = os.path.realpath(public_dir, strict=True)
    except (OSError, ValueError):
        return None
    if not os.path.isdir(root):
        return None
    if re.search(r"[\x00\\:]", subpath):
        return None
    segments = [s for s in subpath.split("/") if s]
    if any(s.startswith(".") or s.endswith((".", " ")) for s in segments):
        return None
    root_cmp = os.path.normcase(root) + os.sep

    def try_file(segs):
        candidate = os.path.join(root, *segs)
        try:
            real = os.path.realpath(candidate, strict=True)
        except (OSError, ValueError):
            return None
        if not os.path.normcase(real).startswith(root_cmp):
            return None
        return real if os.path.isfile(real) else None

    if not segments:
        return try_file(["index.html"])
    return try_file(segments)


def create_app(config=None):
    cfg = {
        "DB_PATH": os.environ.get("NOTES_DB") or os.environ.get("DB_PATH") or DEFAULT_DB_PATH,
        "PUBLIC_DIR": os.environ.get("NOTES_PUBLIC_DIR") or DEFAULT_PUBLIC_DIR,
        "COOKIE_SECURE": _env_flag("COOKIE_SECURE"),
        "TRUST_PROXY": _env_flag("TRUST_PROXY"),
        "RATE_LIMIT_MAX": 15,
        "RATE_LIMIT_WINDOW": 15 * 60,
        "RATE_LIMIT_USER_MAX": 30,
        "AUTH_RATE_MAX": None,
        "MAX_SESSIONS_PER_USER": MAX_SESSIONS_PER_USER,
        "SEARCH_RATE_MAX": 60,
        "SEARCH_RATE_WINDOW": 60,
        "SEARCH_TIMEOUT_S": SEARCH_TIMEOUT_S,
    }
    cfg.update(config or {})
    if cfg["AUTH_RATE_MAX"] is None:
        cfg["AUTH_RATE_MAX"] = max(60, int(cfg["RATE_LIMIT_MAX"]))

    app = Flask(__name__, static_folder=None)
    app.config.update(MAX_CONTENT_LENGTH=MAX_BODY_BYTES, JSON_AS_ASCII=False)
    app.json.ensure_ascii = False
    app.json.sort_keys = False
    if cfg["TRUST_PROXY"]:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_prefix=1)

    db_path = cfg["DB_PATH"]
    public_dir = cfg["PUBLIC_DIR"]
    limiter = SlidingWindowLimiter(cfg["RATE_LIMIT_MAX"], cfg["RATE_LIMIT_WINDOW"])
    user_limiter = SlidingWindowLimiter(cfg["RATE_LIMIT_USER_MAX"], cfg["RATE_LIMIT_WINDOW"])
    auth_limiter = SlidingWindowLimiter(cfg["AUTH_RATE_MAX"], cfg["RATE_LIMIT_WINDOW"])
    search_limiter = SlidingWindowLimiter(cfg["SEARCH_RATE_MAX"], cfg["SEARCH_RATE_WINDOW"])
    init_db(db_path)

    cleanup_state = {"last": 0.0}
    cleanup_lock = threading.Lock()

    def cleanup_sessions(force=False):
        now = time.monotonic()
        with cleanup_lock:
            if not force and now - cleanup_state["last"] < 3600:
                return
            cleanup_state["last"] = now
        db = connect(db_path)
        try:
            db.execute("DELETE FROM sessions WHERE expires_at <= ?", (U.now_iso(),))
        finally:
            db.close()
        limiter.prune()
        user_limiter.prune()
        auth_limiter.prune()
        search_limiter.prune()

    cleanup_sessions(force=True)

    def _log_exception(exc_info):
        # A crafted path must never look like a fail2ban event.
        log.error("EXCEPTION method=%s path=%s", request.method,
                  re.sub(r"[^A-Za-z0-9/_.-]", "?", request.path)[:80], exc_info=exc_info)

    app.log_exception = _log_exception

    # ------------------------------------------------------------ request plumbing

    def get_db():
        if "db" not in g:
            g.db = connect(db_path)
        return g.db

    @app.teardown_appcontext
    def _close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def client_ip():
        return parse_client_ip(request.remote_addr or "")

    def is_secure():
        return bool(cfg["COOKIE_SECURE"] or request.is_secure)

    def _check_no_surrogates(root):
        # Iterative walk: arbitrarily deep JSON must never overflow the Python stack (500).
        stack = [root]
        while stack:
            val = stack.pop()
            if isinstance(val, str):
                try:
                    val.encode("utf-8")
                except UnicodeEncodeError:
                    raise validation_error("Строка содержит недопустимые символы Unicode") from None
            elif isinstance(val, dict):
                for k, v in val.items():
                    stack.append(k)
                    stack.append(v)
            elif isinstance(val, list):
                stack.extend(val)

    def parse_json():
        raw = request.get_data(cache=True)  # raises 413 above MAX_CONTENT_LENGTH
        if not raw.strip():
            return {}
        try:
            text = raw.decode("utf-8")

            def _no_constants(name):
                raise ValueError(name)
            body = json.loads(text, parse_constant=_no_constants)
        except (ValueError, RecursionError):
            raise ApiError(400, "Некорректный JSON", "INVALID_JSON") from None
        if not isinstance(body, dict):
            raise ApiError(400, "Тело запроса должно быть JSON-объектом", "INVALID_JSON")
        _check_no_surrogates(body)
        return body

    def parse_id(raw):
        if not isinstance(raw, str) or not ID_RE.fullmatch(raw) or int(raw) > 2 ** 53:
            raise validation_error("Некорректный идентификатор")
        return int(raw)

    def opt_note_id(body):
        if "noteId" not in body or body["noteId"] is None:
            return None
        v = body["noteId"]
        if isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 2 ** 53:
            return v
        if isinstance(v, str) and ID_RE.fullmatch(v) and int(v) <= 2 ** 53:
            return int(v)
        raise validation_error("Некорректный идентификатор")

    def opt_group_key(body):
        if "groupKey" not in body:
            return None
        v = body["groupKey"]
        if not isinstance(v, str):
            raise validation_error("Недопустимая группа")
        return v

    def opt_str(body, key, label, max_len, min_len=0, strip=False, no_control=False, nfc=False):
        if key not in body:
            return None
        v = body[key]
        if not isinstance(v, str):
            raise validation_error(f"Поле «{label}» должно быть строкой")
        try:
            v.encode("utf-8")
        except UnicodeEncodeError:
            raise validation_error(f"Поле «{label}» содержит недопустимые символы Unicode") from None
        if nfc:
            v = unicodedata.normalize("NFC", v)
        if no_control and has_control_chars(v):
            raise validation_error(f"Поле «{label}» содержит управляющие или невидимые символы")
        if strip:
            v = v.strip()
        if not (min_len <= len(v) <= max_len):
            if min_len:
                raise validation_error(f"Поле «{label}» должно содержать от {min_len} до {max_len} символов")
            raise validation_error(f"Поле «{label}» не должно превышать {max_len} символов")
        return v

    def opt_expected_version(body):
        if "expectedVersion" not in body:
            return None
        v = body["expectedVersion"]
        if isinstance(v, bool) or not isinstance(v, int) or v < 1 or v > 2 ** 53:
            raise validation_error("Поле «expectedVersion» должно быть положительным целым числом")
        return v

    def opt_bool(body, key, label):
        if key not in body:
            return None
        if not isinstance(body[key], bool):
            raise validation_error(f"Поле «{label}» должно быть true или false")
        return body[key]

    def opt_enum(body, key, allowed, label):
        if key not in body:
            return None
        v = body[key]
        if not isinstance(v, str) or v not in allowed:
            raise validation_error(f"Недопустимое значение поля «{label}»")
        return v

    def opt_position(body):
        if "position" not in body:
            return None
        v = body["position"]
        if (isinstance(v, bool) or not isinstance(v, (int, float))
                or (isinstance(v, float) and not math.isfinite(v)) or abs(v) > 1e15):
            raise validation_error("Поле «position» должно быть конечным числом")
        return float(v)

    # ------------------------------------------------------------ sessions

    def read_session_token(all_cookies=False):
        if all_cookies:
            names = (COOKIE_SECURE_NAME, COOKIE_PLAIN_NAME)
        elif cfg["COOKIE_SECURE"]:
            names = (COOKIE_SECURE_NAME,)
        else:
            names = (COOKIE_SECURE_NAME,) if request.is_secure else (COOKIE_PLAIN_NAME,)
        for name in names:
            tok = request.cookies.get(name)
            if tok and TOKEN_RE.fullmatch(tok):
                yield tok

    def load_user():
        if "user" in g:
            return g.user
        g.user = None
        now = U.now_iso()
        for tok in read_session_token():
            row = get_db().execute(
                "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id "
                "WHERE s.token_hash = ? AND s.expires_at > ? AND s.session_gen = u.session_gen",
                (hash_token(tok), now)).fetchone()
            if row is not None:
                g.user = dict(row)
                g.session_token = tok
                break
        return g.user

    def new_session(db, user_row, *, in_tx=False):
        def _create():
            live = db.execute("SELECT session_gen FROM users WHERE id = ?", (user_row["id"],)).fetchone()
            if live is None or live["session_gen"] != user_row["session_gen"]:
                raise ApiError(401, "Состояние учётной записи изменилось — войдите заново", "INVALID_CREDENTIALS")
            token = secrets.token_urlsafe(32)
            now = datetime.now(timezone.utc)
            now_s = U.now_iso()
            db.execute("DELETE FROM sessions WHERE user_id = ? AND expires_at <= ?", (user_row["id"], now_s))
            db.execute(
                "INSERT INTO sessions (user_id, session_gen, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
                (user_row["id"], user_row["session_gen"], hash_token(token),
                 (now + timedelta(seconds=SESSION_TTL)).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                 now_s))
            max_sess = int(cfg["MAX_SESSIONS_PER_USER"])
            if max_sess > 0:
                db.execute(
                    "DELETE FROM sessions WHERE user_id = ? AND id NOT IN ("
                    "SELECT id FROM sessions WHERE user_id = ? ORDER BY id DESC LIMIT ?)",
                    (user_row["id"], user_row["id"], max_sess))
            return token

        if in_tx:
            return _create()
        with transaction(db):
            return _create()

    def set_session_cookie(resp, token):
        if is_secure():
            resp.set_cookie(COOKIE_SECURE_NAME, token, max_age=SESSION_TTL, path="/",
                            secure=True, httponly=True, samesite="Lax")
            resp.delete_cookie(COOKIE_PLAIN_NAME, path="/", httponly=True, samesite="Lax")
        else:
            resp.set_cookie(COOKIE_PLAIN_NAME, token, max_age=SESSION_TTL, path="/",
                            httponly=True, samesite="Lax")

    def clear_session_cookies(resp):
        resp.delete_cookie(COOKIE_SECURE_NAME, path="/", secure=True, httponly=True, samesite="Lax")
        resp.delete_cookie(COOKIE_PLAIN_NAME, path="/", secure=is_secure(), httponly=True, samesite="Lax")

    def login_required(active=True):
        def deco(fn):
            @wraps(fn)
            def wrapper(*args, **kwargs):
                user = load_user()
                if user is None:
                    raise ApiError(401, "Требуется вход в систему", "UNAUTHORIZED")
                if active and user["must_change_password"]:
                    raise ApiError(403, "Необходимо сменить временный пароль", "PASSWORD_CHANGE_REQUIRED")
                return fn(*args, **kwargs)
            return wrapper
        return deco

    def rate_limited(retry_after=1, *, raw=None):
        extra = {"_retry_after": max(1, int(retry_after))}
        if raw is not None:
            extra["_raw"] = raw
        return ApiError(429, "Слишком много попыток, попробуйте позже", "RATE_LIMITED", extra)

    # ------------------------------------------------------------ hooks & errors

    @app.before_request
    def _before():
        cleanup_sessions()
        path = request.path
        if (path == "/api" or path.startswith("/api/")) and request.method in MUTATING:
            if request.headers.get("X-Requested-With") != "notes-webapp":
                raise ApiError(403, "CSRF check failed", "CSRF_ERROR")

    @app.after_request
    def _headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = CSP
        p = request.path
        if p == "/api" or p.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def error_response(status, message, code, extra=None):
        payload = {"error": message, "code": code}
        if extra:
            payload.update(extra)
        resp = jsonify(payload)
        resp.status_code = status
        return resp

    @app.errorhandler(ApiError)
    def _api_error(e):
        if e.extra and e.extra.get("_raw") is not None:
            resp = jsonify(e.extra["_raw"])
            resp.status_code = e.status
        else:
            resp = error_response(e.status, e.message, e.code)
        if e.extra and e.extra.get("_retry_after") is not None:
            resp.headers["Retry-After"] = str(e.extra["_retry_after"])
        return resp

    @app.errorhandler(U.UserError)
    def _user_error(e):
        resp = error_response(e.status, e.message, e.code)
        if getattr(e, "retry_after", None) is not None:
            resp.headers["Retry-After"] = str(e.retry_after)
        return resp

    @app.errorhandler(Q.QtyPrecisionError)
    def _qty_precision_error(_e):
        return error_response(400, "Слишком точное значение количества", "VALIDATION_ERROR")

    @app.errorhandler(sqlite3.OperationalError)
    def _db_error(e):
        msg = str(e).lower()
        if "locked" in msg or "busy" in msg:
            log.warning("DB_BUSY method=%s path=%s", request.method,
                        re.sub(r"[^A-Za-z0-9/_.-]", "?", request.path)[:80])
            return error_response(503, "База данных временно занята, повторите запрос", "DB_BUSY")
        app.log_exception((type(e), e, e.__traceback__))
        return error_response(500, "Внутренняя ошибка сервера", "INTERNAL_ERROR")

    @app.errorhandler(HTTPException)
    def _http_error(e):
        msg, code = HTTP_MESSAGES.get(e.code, (e.name, re.sub(r"[^A-Z]+", "_", e.name.upper()).strip("_")))
        resp = error_response(e.code or 500, msg, code)
        if e.code == 405 and getattr(e, "valid_methods", None):
            resp.headers["Allow"] = ", ".join(e.valid_methods)
        if e.code == 413:
            resp.headers["Connection"] = "close"
        return resp

    @app.errorhandler(Exception)
    def _unhandled(e):
        app.log_exception((type(e), e, e.__traceback__))
        return error_response(500, "Внутренняя ошибка сервера", "INTERNAL_ERROR")

    # ------------------------------------------------------------ auth API

    @app.post("/api/auth/register")
    def register():
        raise ApiError(403, "Создание пользователей доступно только администратору сервера",
                       "REGISTRATION_DISABLED")

    def user_rl_key(username):
        return f"login-user:{username.casefold()}" if U.valid_username(username) else None

    def consume_auth_budget(ip_bucket, username, *, raw=None):
        """Enforce total auth-request budget (valid + invalid) per IP and per account before scrypt."""
        u_bucket = f"auth-user:{username.casefold()}" if (isinstance(username, str) and U.valid_username(username)) else None
        if u_bucket is not None:
            u_wait = auth_limiter.retry_after(u_bucket)
            if u_wait:
                raise rate_limited(u_wait, raw=raw)
        ip_wait = auth_limiter.hit(ip_bucket)
        if ip_wait:
            raise rate_limited(ip_wait, raw=raw)
        if u_bucket is not None:
            u_wait = auth_limiter.hit(u_bucket)
            if u_wait:
                raise rate_limited(u_wait, raw=raw)

    @app.post("/api/auth/login")
    def login():
        ip = client_ip()
        ip_norm = rl_ip_key(ip)
        key = f"login:{ip_norm}"
        try:
            with limiter.attempt(key):
                body = parse_json()
                username, password = body.get("username"), body.get("password")
                if not isinstance(username, str) or not isinstance(password, str):
                    limiter.record(key)
                    raise validation_error("Укажите имя пользователя и пароль")
                ukey = user_rl_key(username)
                with (user_limiter.attempt(ukey) if ukey is not None else contextlib.nullcontext()):
                    consume_auth_budget(f"auth-ip:{ip_norm}", username)
                    row = None
                    if U.valid_username(username) and 0 < len(password) <= 128 and len(password.encode("utf-8")) <= 512:
                        row = U.find_user(get_db(), username)
                    else:
                        password = ""
                    if not U.verify_password(row["password_hash"] if row else None, password):
                        limiter.record(key)
                        if ukey is not None:
                            user_limiter.record(ukey)
                        log.warning("LOGIN_FAIL ip=%s user=%s", ip, U.safe(username))
                        raise ApiError(401, "Неверное имя пользователя или пароль", "INVALID_CREDENTIALS")
                    db = get_db()
                    token = new_session(db, row)
        except RateLimitedError as e:
            raise rate_limited(e.retry_after) from None
        log.info("LOGIN_OK ip=%s user=%s", ip, U.safe(row["username"]))
        resp = jsonify({"user": U.user_json(row)})
        set_session_cookie(resp, token)
        return resp

    @app.post("/api/auth/logout")
    def logout():
        user = load_user()
        tokens = list(read_session_token(all_cookies=True))
        if tokens:
            db = get_db()
            for tok in tokens:
                db.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(tok),))
        if user:
            log.info("LOGOUT ip=%s user=%s", client_ip(), U.safe(user["username"]))
        resp = jsonify({"ok": True})
        clear_session_cookies(resp)
        return resp

    @app.get("/api/auth/me")
    @login_required(active=False)
    def me():
        return {"user": U.user_json(g.user)}

    @app.post("/api/auth/change-password")
    @login_required(active=False)
    def change_password():
        ip = client_ip()
        ip_norm = rl_ip_key(ip)
        key = f"login:{ip_norm}"
        user = g.user
        ukey = user_rl_key(user["username"])
        try:
            with limiter.attempt(key), (user_limiter.attempt(ukey) if ukey is not None else contextlib.nullcontext()):
                body = parse_json()
                cur_pw, new_pw = body.get("currentPassword"), body.get("newPassword")
                if not isinstance(cur_pw, str) or not isinstance(new_pw, str):
                    raise validation_error("Укажите текущий и новый пароль")
                # Validate newPassword rules BEFORE spending scrypt work on verify_password.
                if not U.valid_password(new_pw):
                    raise validation_error("Новый пароль должен содержать от 8 до 128 символов")
                if new_pw == cur_pw:
                    raise validation_error("Новый пароль должен отличаться от текущего")
                if new_pw.lower() == user["username"].lower():
                    raise validation_error("Пароль не должен совпадать с именем пользователя")
                consume_auth_budget(f"auth-ip:{ip_norm}", user["username"])
                if len(cur_pw) > 128 or not U.verify_password(user["password_hash"], cur_pw):
                    limiter.record(key)
                    if ukey is not None:
                        user_limiter.record(ukey)
                    log.warning("PW_FAIL ip=%s user=%s", ip, U.safe(user["username"]))
                    raise ApiError(401, "Текущий пароль указан неверно", "INVALID_CREDENTIALS")
                pw_hash = U.hash_password(new_pw)
                db = get_db()
                with transaction(db):
                    cur = db.execute(
                        "UPDATE users SET password_hash = ?, must_change_password = 0, "
                        "session_gen = session_gen + 1 WHERE id = ? AND session_gen = ?",
                        (pw_hash, user["id"], user["session_gen"]))
                    if cur.rowcount != 1:
                        raise ApiError(409, "Состояние учётной записи изменилось — войдите заново", "SESSION_CONFLICT")
                    db.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
                    row = U.get_user(db, user["id"])
                    token = new_session(db, row, in_tx=True)
        except RateLimitedError as e:
            raise rate_limited(e.retry_after) from None
        log.info("PW_CHANGED ip=%s user=%s", ip, U.safe(row["username"]))
        resp = jsonify({"user": U.user_json(row)})
        set_session_cookie(resp, token)
        return resp

    # ------------------------------------------------------------ contacts API

    def contacts_list(db, uid):
        rows = db.execute("SELECT contact_username, created_at FROM user_contacts WHERE owner_user_id = ? "
                          "ORDER BY LOWER(contact_username) ASC, id ASC", (uid,)).fetchall()
        return [{"username": r["contact_username"], "createdAt": r["created_at"]} for r in rows]

    def check_other_username(username):
        if not U.valid_username(username):
            raise validation_error(U.USERNAME_ERR)
        if username.lower() == g.user["username"].lower():
            raise validation_error("Нельзя указать самого себя")

    @app.get("/api/contacts")
    @login_required()
    def get_contacts():
        return {"contacts": contacts_list(get_db(), g.user["id"])}

    @app.post("/api/contacts")
    @login_required()
    def add_contact():
        body = parse_json()
        username = body.get("username")
        check_other_username(username)
        db = get_db()
        uid = g.user["id"]
        with transaction(db):
            existing = db.execute("SELECT contact_username, created_at FROM user_contacts "
                                  "WHERE owner_user_id = ? AND contact_username = ?", (uid, username)).fetchone()
            created = existing is None
            if created:
                count = db.execute("SELECT COUNT(*) FROM user_contacts WHERE owner_user_id = ?", (uid,)).fetchone()[0]
                if count >= MAX_CONTACTS:
                    raise ApiError(400, "Достигнут лимит списка пользователей", "LIMIT_EXCEEDED")
                db.execute("INSERT OR IGNORE INTO user_contacts (owner_user_id, contact_username, created_at) "
                           "VALUES (?, ?, ?)", (uid, username, U.now_iso()))
                existing = db.execute("SELECT contact_username, created_at FROM user_contacts "
                                      "WHERE owner_user_id = ? AND contact_username = ?", (uid, username)).fetchone()
            contacts = contacts_list(db, uid)
        contact = {"username": existing["contact_username"], "createdAt": existing["created_at"]}
        return {"contact": contact, "contacts": contacts}, 201 if created else 200

    @app.delete("/api/contacts/<username>")
    @login_required()
    def delete_contact(username):
        if not U.valid_username(username):
            raise validation_error("Некорректное имя пользователя")
        db = get_db()
        uid = g.user["id"]
        with transaction(db):
            db.execute("DELETE FROM user_contacts WHERE owner_user_id = ? AND contact_username = ?", (uid, username))
            contacts = contacts_list(db, uid)
        return {"ok": True, "contacts": contacts}

    # ------------------------------------------------------------ notes helpers

    NOTE_FROM = """
        FROM notes n
        JOIN users o ON o.id = n.user_id
        LEFT JOIN note_shares s ON s.note_id = n.id AND s.target_user_id = :uid AND n.user_id != :uid
    """

    NOTE_SELECT = """
        SELECT n.*, o.username AS owner_username,
          CASE WHEN n.user_id = :uid THEN 'owner' ELSE s.permission END AS permission,
          CASE WHEN n.user_id = :uid THEN n.pinned ELSE s.pinned END AS eff_pinned,
          CASE WHEN n.user_id = :uid THEN (SELECT COUNT(*) FROM note_shares x WHERE x.note_id = n.id)
               ELSE 0 END AS share_count,
          (SELECT COUNT(*) FROM shopping_items i WHERE i.note_id = n.id AND i.status = 'to_buy') AS to_buy_count,
          (SELECT COUNT(*) FROM shopping_items i WHERE i.note_id = n.id AND i.status = 'bought') AS bought_count
    """ + NOTE_FROM

    def item_json(r, valid_group_keys=None):
        gk = r["group_key"] if r["group_key"] else G.DEFAULT_GROUP_KEY
        if valid_group_keys is not None:
            if gk not in valid_group_keys:
                gk = G.DEFAULT_GROUP_KEY
        elif gk not in G.BUILTIN_KEYS and G.parse_custom_key(gk) is None:
            gk = G.DEFAULT_GROUP_KEY
        return {"id": r["id"], "noteId": r["note_id"], "text": r["text"], "quantity": r["quantity"],
                "status": r["status"], "position": r["position"], "groupKey": gk,
                "version": int(r["version"]), "createdAt": r["created_at"], "updatedAt": r["updated_at"]}

    def canonical_note_type(raw):
        return "todo" if raw == "shopping" else raw

    def summary_json(r):
        is_owner = r["permission"] == "owner"
        return {
            "id": r["id"], "type": canonical_note_type(r["type"]), "title": r["title"], "content": r["content"],
            "pinned": bool(r["eff_pinned"]), "color": r["color"], "version": int(r["version"]),
            "ownerUsername": r["owner_username"], "isOwner": is_owner, "permission": r["permission"],
            "shareCount": int(r["share_count"] or 0) if is_owner else 0,
            "stats": {"toBuyCount": int(r["to_buy_count"] or 0), "boughtCount": int(r["bought_count"] or 0)},
            "createdAt": r["created_at"], "updatedAt": r["updated_at"],
        }

    def shares_list(db, note_id):
        rows = db.execute("SELECT target_username, permission, created_at FROM note_shares WHERE note_id = ? "
                          "ORDER BY LOWER(target_username) ASC, id ASC", (note_id,)).fetchall()
        return [{"username": r["target_username"], "permission": r["permission"], "createdAt": r["created_at"]}
                for r in rows]

    def access_row(db, note_id):
        """Note row with the caller's permission, or 404 if the caller has no access."""
        row = db.execute(NOTE_SELECT + " WHERE n.id = :nid AND (n.user_id = :uid OR s.id IS NOT NULL)",
                         {"uid": g.user["id"], "nid": note_id}).fetchone()
        if row is None:
            raise not_found("Заметка не найдена")
        return row

    def require_write(row):
        if row["permission"] not in ("owner", "write"):
            raise forbidden("Доступ только для чтения")

    def require_owner(row):
        if row["permission"] != "owner":
            raise forbidden("Действие доступно только владельцу заметки")

    def require_todo(row):
        if canonical_note_type(row["type"]) != "todo":
            raise ApiError(400, "Заметка не является списком ToDo", "NOT_TODO_LIST")

    def note_detail(db, note_id):
        row = access_row(db, note_id)
        data = summary_json(row)
        if canonical_note_type(row["type"]) == "todo":
            groups, recent, valid_keys = G.groups_payload(db, g.user["id"], note_id)
            data["items"] = [item_json(i, valid_keys) for i in db.execute(
                "SELECT * FROM shopping_items WHERE note_id = ? ORDER BY position ASC, id ASC", (note_id,))]
            data["groups"] = groups
            data["recentGroupKeys"] = recent
        else:
            data["items"] = []
            data["groups"] = []
            data["recentGroupKeys"] = []
        data["shares"] = shares_list(db, note_id) if row["permission"] == "owner" else []
        return data

    def max_position(db, note_id, status):
        return db.execute("SELECT COALESCE(MAX(position), 0) FROM shopping_items WHERE note_id = ? AND status = ?",
                          (note_id, status)).fetchone()[0]

    def touch(db, note_id, now):
        db.execute("UPDATE notes SET updated_at = ? WHERE id = ?", (now, note_id))

    # ------------------------------------------------------------ groups API

    @app.get("/api/groups")
    @login_required()
    def list_groups():
        db = get_db()
        nid = parse_id(request.args.get("noteId")) if "noteId" in request.args else None
        db.execute("BEGIN")
        try:
            if nid is not None:
                access_row(db, nid)
            groups, recent, _ = G.groups_payload(db, g.user["id"], nid)
        finally:
            if db.in_transaction:
                db.rollback()
        return {"groups": groups, "recentGroupKeys": recent}

    @app.post("/api/groups")
    @login_required()
    def create_group():
        body = parse_json()
        name_raw = body.get("name")
        if not isinstance(name_raw, str):
            raise validation_error("Укажите название группы")
        # NFC + reject control/format chars + collapse whitespace BEFORE length & uniqueness checks.
        name = unicodedata.normalize("NFC", name_raw)
        if has_control_chars(name):
            raise validation_error("Название группы содержит управляющие или невидимые символы")
        name = re.sub(r"\s+", " ", name).strip()
        if not 1 <= len(name) <= 48:
            raise validation_error("Название группы должно содержать от 1 до 48 символов")
        nid = opt_note_id(body)
        uid = g.user["id"]
        db = get_db()
        name_cf = name.casefold()
        try:
            with transaction(db):
                if nid is not None:
                    access_row(db, nid)
                if name_cf in G.BUILTIN_NAMES_CF:
                    raise ApiError(409, "Такая группа уже существует", "GROUP_EXISTS")
                existing_rows = db.execute(
                    "SELECT name, color FROM custom_groups WHERE user_id = ?", (uid,)).fetchall()
                if any(norm_cmp(r["name"]) == name_cf for r in existing_rows):
                    raise ApiError(409, "Такая группа уже существует", "GROUP_EXISTS")
                if len(existing_rows) >= G.MAX_CUSTOM_GROUPS:
                    raise ApiError(400, "Достигнут лимит пользовательских групп", "LIMIT_EXCEEDED")
                color = G.pick_custom_color(r["color"] for r in existing_rows)
                now = U.now_iso()
                gid = db.execute(
                    "INSERT INTO custom_groups (user_id, name, color, created_at) VALUES (?, ?, ?, ?)",
                    (uid, name, color, now)).lastrowid
                G.record_recent_group(db, uid, G.custom_key(gid), now)
                grp_row = db.execute("SELECT * FROM custom_groups WHERE id = ?", (gid,)).fetchone()
                groups, recent, _ = G.groups_payload(db, uid, nid)
        except sqlite3.IntegrityError:
            raise ApiError(409, "Такая группа уже существует", "GROUP_EXISTS") from None
        return {"group": G.custom_group_json(grp_row, uid), "groups": groups, "recentGroupKeys": recent}, 201

    @app.delete("/api/groups/<group_id>")
    @login_required()
    def delete_group(group_id):
        gid = parse_id(group_id)
        nid = None
        if "noteId" in request.args:
            nid = parse_id(request.args.get("noteId"))
        uid = g.user["id"]
        db = get_db()
        with transaction(db):
            if nid is not None:
                access_row(db, nid)
            row = db.execute("SELECT id FROM custom_groups WHERE id = ? AND user_id = ?", (gid, uid)).fetchone()
            if row is None:
                raise not_found("Группа не найдена")
            gkey = G.custom_key(gid)
            # Rewrite items only on notes the caller may still write (owner or active write share);
            # foreign/read-only notes keep the dangling key, which item_json renders as 'other'.
            affected = [r[0] for r in db.execute(
                "SELECT DISTINCT note_id FROM shopping_items WHERE group_key = ? AND note_id IN ("
                "SELECT id FROM notes WHERE user_id = ? "
                "UNION SELECT note_id FROM note_shares WHERE target_user_id = ? AND permission = 'write')",
                (gkey, uid, uid)).fetchall()]
            now = U.now_iso()
            for anid in affected:
                db.execute("UPDATE shopping_items SET group_key = ?, version = version + 1, updated_at = ? "
                           "WHERE note_id = ? AND group_key = ?", (G.DEFAULT_GROUP_KEY, now, anid, gkey))
                touch(db, anid, now)
            db.execute("DELETE FROM user_recent_groups WHERE group_key = ?", (gkey,))
            db.execute("DELETE FROM custom_groups WHERE id = ? AND user_id = ?", (gid, uid))
            groups, recent, _ = G.groups_payload(db, uid, nid)
        return {"ok": True, "groups": groups, "recentGroupKeys": recent}

    # ------------------------------------------------------------ notes API

    @app.get("/api/notes")
    @login_required()
    def list_notes():
        ntype_raw = request.args.get("type", "all")
        scope = request.args.get("scope", "all")
        q_raw = request.args.get("q", "")
        limit_raw = request.args.get("limit")
        offset_raw = request.args.get("offset")
        cursor_raw = request.args.get("cursor")
        if ntype_raw not in LIST_TYPE_FILTERS:
            raise validation_error("Недопустимый тип заметок")
        ntype = LIST_TYPE_FILTERS[ntype_raw]
        if scope not in ("all", "mine", "shared"):
            raise validation_error("Недопустимая область поиска")
        if len(q_raw) > 200:
            raise validation_error("Поисковый запрос слишком длинный")
        try:
            q_raw.encode("utf-8")
        except UnicodeEncodeError:
            raise validation_error("Поисковый запрос содержит недопустимые символы Unicode") from None
        if limit_raw is None:
            limit = 100
        else:
            if not re.fullmatch(r"\d{1,4}", limit_raw) or not (1 <= int(limit_raw) <= 200):
                raise validation_error("Параметр limit должен быть целым числом от 1 до 200")
            limit = int(limit_raw)
        if cursor_raw is not None and offset_raw is not None:
            raise validation_error("Нельзя указывать cursor и offset одновременно")
        if offset_raw is None:
            offset = 0
        else:
            if not re.fullmatch(r"\d{1,7}", offset_raw) or int(offset_raw) > 1_000_000:
                raise validation_error("Параметр offset должен быть неотрицательным целым числом")
            offset = int(offset_raw)
        cur = None
        if cursor_raw is not None:
            if not isinstance(cursor_raw, str) or not (1 <= len(cursor_raw) <= 100) or has_control_chars(cursor_raw):
                raise validation_error("Некорректный параметр cursor")
            try:
                cursor_raw.encode("utf-8")
            except UnicodeEncodeError:
                raise validation_error("Некорректный параметр cursor") from None
            parts = cursor_raw.split("|")
            if (len(parts) != 3 or parts[0] not in ("0", "1")
                    or not re.fullmatch(r"[0-9T:\-.+Z ]{1,64}", parts[1])):
                raise validation_error("Некорректный параметр cursor")
            if not ID_RE.fullmatch(parts[2]) or int(parts[2]) > 2 ** 53:
                raise validation_error("Некорректный параметр cursor")
            cur = (int(parts[0]), parts[1], int(parts[2]))

        q = norm_cmp(q_raw.strip())
        uid = g.user["id"]
        params = {"uid": uid}
        if ntype not in ("all", "todo"):
            params["type"] = ntype
        if q:
            wait = search_limiter.hit(f"search:{uid}")
            if wait:
                raise rate_limited(wait)
            params["q"] = q
        page_params = {**params, "limit_plus": limit + 1}
        if cur is not None:
            page_params["cur_pinned"], page_params["cur_upd"], page_params["cur_id"] = cur
        else:
            page_params["offset"] = offset
        page_sql = build_list_notes_sql(scope, ntype=ntype, with_q=bool(q), with_cursor=(cur is not None))
        db = get_db()
        if q:
            if not SEARCH_SEM.acquire(blocking=False):
                raise ApiError(
                    503,
                    "Поиск временно перегружен — повторите через пару секунд",
                    "SEARCH_BUSY",
                    {"_retry_after": 2},
                )
            deadline = time.monotonic() + float(cfg["SEARCH_TIMEOUT_S"])
            db.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 10000)
            try:
                rows = db.execute(page_sql, page_params).fetchall()
            except sqlite3.OperationalError as e:
                if "interrupted" in str(e).lower():
                    raise ApiError(
                        503,
                        "Поиск занял слишком много времени — уточните запрос",
                        "SEARCH_BUSY",
                        {"_retry_after": 2},
                    ) from None
                raise
            finally:
                db.set_progress_handler(None, 0)
                SEARCH_SEM.release()
            has_more = len(rows) > limit
            rows = rows[:limit]
            total = (offset + len(rows)) if (not has_more and cur is None and (offset == 0 or len(rows) > 0)) else None
        else:
            count_sql = build_list_notes_sql(scope, ntype=ntype, with_q=False, count_only=True)
            db.execute("BEGIN")
            try:
                total = int(db.execute(count_sql, params).fetchone()[0])
                rows = db.execute(page_sql, page_params).fetchall()
            finally:
                if db.in_transaction:
                    db.rollback()
            has_more = len(rows) > limit
            rows = rows[:limit]
        next_cursor = (f"{1 if rows[-1]['eff_pinned'] else 0}|{rows[-1]['updated_at']}|{int(rows[-1]['id'])}"
                       if (has_more and rows) else None)
        return {"notes": [summary_json(r) for r in rows], "hasMore": has_more,
                "total": total, "nextCursor": next_cursor}

    @app.post("/api/notes")
    @login_required()
    def create_note():
        body = parse_json()
        ntype_raw = body.get("type")
        if not isinstance(ntype_raw, str) or ntype_raw not in NOTE_TYPE_ALIASES:
            raise validation_error("Недопустимый тип заметки")
        ntype = NOTE_TYPE_ALIASES[ntype_raw]
        title = opt_str(body, "title", "Заголовок", 200, strip=True) or ""
        content = opt_str(body, "content", "Текст", 100000) or ""
        pinned = opt_bool(body, "pinned", "Закреплено") or False
        color = opt_enum(body, "color", COLORS, "Цвет") or "default"
        db = get_db()
        uid = g.user["id"]
        with transaction(db):
            if db.execute("SELECT COUNT(*) FROM notes WHERE user_id = ?", (uid,)).fetchone()[0] >= MAX_NOTES_PER_USER:
                raise ApiError(400, "Достигнут лимит количества заметок", "LIMIT_EXCEEDED")
            now = U.now_iso()
            nid = db.execute("INSERT INTO notes (user_id, type, title, content, pinned, color, created_at, updated_at) "
                             "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                             (uid, ntype, title, content, 1 if pinned else 0, color, now, now)).lastrowid
            detail = note_detail(db, nid)
        return {"note": detail}, 201

    @app.get("/api/notes/<note_id>")
    @login_required()
    def get_note(note_id):
        nid = parse_id(note_id)
        db = get_db()
        db.execute("BEGIN")
        try:
            detail = note_detail(db, nid)
        finally:
            if db.in_transaction:
                db.rollback()
        return {"note": detail}

    @app.patch("/api/notes/<note_id>")
    @login_required()
    def patch_note(note_id):
        nid = parse_id(note_id)
        body = parse_json()
        title = opt_str(body, "title", "Заголовок", 200, strip=True)
        content = opt_str(body, "content", "Текст", 100000)
        pinned = opt_bool(body, "pinned", "Закреплено")
        color = opt_enum(body, "color", COLORS, "Цвет")
        expected_version = opt_expected_version(body)
        db = get_db()
        with transaction(db):
            row = access_row(db, nid)
            is_owner = row["permission"] == "owner"
            if title is not None or content is not None or color is not None:
                require_write(row)
                if expected_version is not None and int(row["version"]) != expected_version:
                    raise ApiError(409, "Заметка была изменена — обновите данные", "VERSION_CONFLICT")
                db.execute("UPDATE notes SET title = ?, content = ?, color = ?, version = version + 1, "
                           "updated_at = ? WHERE id = ?",
                           (row["title"] if title is None else title,
                            row["content"] if content is None else content,
                            row["color"] if color is None else color, U.now_iso(), nid))
            if pinned is not None:
                if is_owner:
                    db.execute("UPDATE notes SET pinned = ? WHERE id = ?", (1 if pinned else 0, nid))
                else:
                    db.execute("UPDATE note_shares SET pinned = ?, updated_at = ? WHERE note_id = ? AND target_user_id = ?",
                               (1 if pinned else 0, U.now_iso(), nid, g.user["id"]))
            detail = note_detail(db, nid)
        return {"note": detail}

    @app.delete("/api/notes/<note_id>")
    @login_required()
    def delete_note(note_id):
        nid = parse_id(note_id)
        db = get_db()
        with transaction(db):
            require_owner(access_row(db, nid))
            db.execute("DELETE FROM notes WHERE id = ? AND user_id = ?", (nid, g.user["id"]))
        return {"ok": True}

    # ------------------------------------------------------------ items API

    @app.post("/api/notes/<note_id>/items")
    @login_required()
    def create_item(note_id):
        nid = parse_id(note_id)
        body = parse_json()
        db = get_db()
        with transaction(db):
            row = access_row(db, nid)
            require_write(row)
            require_todo(row)
            text = opt_str(body, "text", "Пункт", 300, min_len=1, strip=True, no_control=True, nfc=True)
            if text is None:
                raise validation_error("Поле «Пункт» обязательно")
            quantity = opt_str(body, "quantity", "Количество", 64, strip=True, no_control=True) or ""
            if quantity and Q.classify_non_positive_qty(quantity) is not None:
                raise validation_error("Количество должно быть больше 0")
            status_raw = opt_enum(body, "status", ITEM_STATUS_ALIASES, "Статус")
            status = ITEM_STATUS_ALIASES[status_raw] if status_raw is not None else "to_buy"
            raw_group_key = opt_group_key(body)
            group_key_provided = raw_group_key is not None
            req_group_key = raw_group_key if group_key_provided else G.DEFAULT_GROUP_KEY
            _, _, valid_keys = G.groups_payload(db, g.user["id"], nid)
            if req_group_key not in valid_keys:
                raise validation_error("Недопустимая группа")

            folded = norm_cmp(text)
            cands = [
                cand for cand in db.execute(
                    "SELECT * FROM shopping_items WHERE note_id = ? AND status = ? ORDER BY position ASC, id ASC",
                    (nid, status)).fetchall()
                if norm_cmp(cand["text"]) == folded
            ]
            merge_target = plan_merge(cands, quantity)  # (cand_row, merged_num, merged_qty) or None

            now = U.now_iso()
            if merge_target is not None:
                target_row, m_sum, m_qty = merge_target
                if m_sum > Q.MAX_QTY_NUM or len(m_qty) > Q.MAX_QTY_LEN:
                    raise validation_error("Слишком большое значение количества")
                existing_gk = target_row["group_key"] if target_row["group_key"] in valid_keys else G.DEFAULT_GROUP_KEY
                final_group_key = (req_group_key
                                   if (group_key_provided and req_group_key != G.DEFAULT_GROUP_KEY)
                                   else existing_gk)
                iid = target_row["id"]
                db.execute("UPDATE shopping_items SET quantity = ?, group_key = ?, version = version + 1, updated_at = ? "
                           "WHERE id = ? AND note_id = ?", (m_qty, final_group_key, now, iid, nid))
                merged = True
                http_status = 200
            else:
                if db.execute("SELECT COUNT(*) FROM shopping_items WHERE note_id = ?", (nid,)).fetchone()[0] >= MAX_ITEMS_PER_NOTE:
                    raise ApiError(400, "Достигнут лимит позиций в списке", "LIMIT_EXCEEDED")
                final_group_key = req_group_key
                pos = max_position(db, nid, status) + POSITION_STEP
                iid = db.execute(
                    "INSERT INTO shopping_items (note_id, text, quantity, status, position, group_key, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (nid, text, quantity, status, pos, final_group_key, now, now)).lastrowid
                merged = False
                http_status = 201
            if group_key_provided or final_group_key != G.DEFAULT_GROUP_KEY:
                G.record_recent_group(db, g.user["id"], final_group_key, now)
            touch(db, nid, now)
            groups, recent, valid_keys = G.groups_payload(db, g.user["id"], nid)
            item = db.execute("SELECT * FROM shopping_items WHERE id = ? AND note_id = ?", (iid, nid)).fetchone()
            items = [item_json(i, valid_keys) for i in db.execute(
                "SELECT * FROM shopping_items WHERE note_id = ? ORDER BY position ASC, id ASC", (nid,))]
        return {"item": item_json(item, valid_keys), "items": items, "merged": merged,
                "groups": groups, "recentGroupKeys": recent}, http_status

    @app.patch("/api/notes/<note_id>/items/<item_id>")
    @login_required()
    def patch_item(note_id, item_id):
        nid, iid = parse_id(note_id), parse_id(item_id)
        body = parse_json()
        db = get_db()
        with transaction(db):
            row = access_row(db, nid)
            require_write(row)
            require_todo(row)
            text = opt_str(body, "text", "Пункт", 300, min_len=1, strip=True, no_control=True, nfc=True)
            quantity = opt_str(body, "quantity", "Количество", 64, strip=True, no_control=True)
            status_raw = opt_enum(body, "status", ITEM_STATUS_ALIASES, "Статус")
            status = ITEM_STATUS_ALIASES[status_raw] if status_raw is not None else None
            position = opt_position(body)
            group_key = opt_group_key(body)
            expected_version = opt_expected_version(body)
            cur = db.execute("SELECT * FROM shopping_items WHERE id = ? AND note_id = ?", (iid, nid)).fetchone()
            if cur is None:
                raise not_found("Позиция не найдена")
            if expected_version is not None and int(cur["version"]) != expected_version:
                raise ApiError(409, "Пункт уже изменился — данные обновлены", "VERSION_CONFLICT")
            _, _, valid_keys = G.groups_payload(db, g.user["id"], nid)
            if group_key is not None and group_key not in valid_keys:
                raise validation_error("Недопустимая группа")
            cur_group = cur["group_key"] if cur["group_key"] in valid_keys else G.DEFAULT_GROUP_KEY
            eff_group = cur_group if group_key is None else group_key

            def merged_row_group(target_row):
                t_gk = target_row["group_key"] if target_row["group_key"] in valid_keys else G.DEFAULT_GROUP_KEY
                if group_key is not None:
                    return eff_group
                if t_gk == G.DEFAULT_GROUP_KEY and eff_group != G.DEFAULT_GROUP_KEY:
                    return eff_group
                return t_gk

            eff_text = cur["text"] if text is None else text
            eff_qty = cur["quantity"] if quantity is None else quantity
            new_status = status or cur["status"]
            new_pos = position
            if new_pos is None:
                new_pos = (max_position(db, nid, new_status) + POSITION_STEP
                           if new_status != cur["status"] else cur["position"])

            old_q = Q.parse_qty(cur["quantity"])
            new_q = Q.parse_qty(eff_qty)
            now = U.now_iso()
            result_id = iid
            remainder_item_id = None

            def text_cands(target_status):
                rows = db.execute(
                    "SELECT * FROM shopping_items WHERE note_id = ? AND status = ? AND id != ? "
                    "ORDER BY position ASC, id ASC", (nid, target_status, iid)).fetchall()
                folded = norm_cmp(eff_text)
                return [cand for cand in rows if norm_cmp(cand["text"]) == folded]

            def deduct_cands(target_status, eff_unit, eff_sep):
                """Mirror plan_merge priority tiers for case2 deduction: exact unit, unitless->unit, then '' (=1)."""
                unit_norm = Q.norm_unit(eff_unit)
                tier1, tier2, tier3 = [], [], []
                for cand in text_cands(target_status):
                    if cand["quantity"] == "":
                        tier3.append((cand, Q.ParsedQty(num=Decimal("1"), unit=eff_unit, comma=False, sep=eff_sep)))
                        continue
                    pq = Q.parse_qty(cand["quantity"])
                    if pq is None:
                        continue
                    if Q.norm_unit(pq.unit) == unit_norm:
                        tier1.append((cand, pq))
                    elif unit_norm == "":
                        tier2.append((cand, pq))
                return tier1 + tier2 + tier3

            np = Q.classify_non_positive_qty(quantity) if quantity is not None else None
            if np is not None:
                kind, zero_unit = np
                if kind == "negative" or not (cur["status"] == "bought" and new_status == "bought"):
                    raise validation_error("Количество должно быть больше 0")
                if old_q is not None:
                    if zero_unit != "" and Q.norm_unit(zero_unit) != Q.norm_unit(old_q.unit):
                        raise validation_error("Несовместимая единица измерения")
                elif zero_unit != "":
                    raise validation_error("Несовместимая единица измерения")
                mt_ret = plan_merge(text_cands("to_buy"), cur["quantity"]) if (old_q is not None or cur["quantity"] == "") else None
                if mt_ret is not None:
                    left_row, rem_sum, rem_qty = mt_ret
                    if rem_sum > Q.MAX_QTY_NUM or len(rem_qty) > Q.MAX_QTY_LEN:
                        raise validation_error("Слишком большое значение количества")
                    db.execute("UPDATE shopping_items SET quantity = ?, group_key = ?, version = version + 1, updated_at = ? "
                               "WHERE id = ? AND note_id = ?", (rem_qty, merged_row_group(left_row), now, left_row["id"], nid))
                    db.execute("DELETE FROM shopping_items WHERE id = ? AND note_id = ?", (iid, nid))
                    result_id = left_row["id"]
                    remainder_item_id = left_row["id"]
                else:
                    ret_pos = position if position is not None else (max_position(db, nid, "to_buy") + POSITION_STEP)
                    db.execute("UPDATE shopping_items SET text = ?, quantity = ?, status = 'to_buy', "
                               "position = ?, group_key = ?, version = version + 1, updated_at = ? WHERE id = ? AND note_id = ?",
                               (eff_text, cur["quantity"], ret_pos, eff_group, now, iid, nid))
                    result_id = iid
                    remainder_item_id = iid
                if group_key is not None:
                    G.record_recent_group(db, g.user["id"], eff_group, now)
                touch(db, nid, now)
                groups, recent, valid_keys = G.groups_payload(db, g.user["id"], nid)
                item = db.execute("SELECT * FROM shopping_items WHERE id = ? AND note_id = ?", (result_id, nid)).fetchone()
                items = [item_json(i, valid_keys) for i in db.execute(
                    "SELECT * FROM shopping_items WHERE note_id = ? ORDER BY position ASC, id ASC", (nid,))]
                return {"item": item_json(item, valid_keys), "items": items, "remainderItemId": remainder_item_id,
                        "groups": groups, "recentGroupKeys": recent}

            # Inherit original unit/separator when moving to_buy -> bought with a bare number (e.g. "2 кг" + "2" or "3").
            if (cur["status"] == "to_buy" and new_status == "bought" and quantity is not None
                    and old_q is not None and new_q is not None and new_q.unit == "" and old_q.unit != ""):
                inh_qty = Q.format_qty(new_q.num, old_q.unit, comma=(old_q.comma or new_q.comma), sep=old_q.sep)
                if len(inh_qty) > Q.MAX_QTY_LEN:
                    raise validation_error("Поле «Количество» не должно превышать 64 символов")
                eff_qty = inh_qty
                new_q = Q.parse_qty(eff_qty)

            units_edit_ok = (
                old_q is not None and new_q is not None
                and (new_q.unit == "" or Q.norm_unit(new_q.unit) == Q.norm_unit(old_q.unit))
            )
            case1 = new_status == "bought" and quantity is not None and units_edit_ok and new_q.num < old_q.num
            case2_old_q = old_q
            if (case2_old_q is None and cur["status"] == "bought" and new_status == "bought"
                    and cur["quantity"] == "" and quantity is not None and new_q is not None):
                case2_old_q = Q.ParsedQty(num=Decimal("1"), unit="", comma=False, sep="")
            case2_units_ok = (
                case2_old_q is not None and new_q is not None
                and (old_q is None or new_q.unit == "" or Q.norm_unit(new_q.unit) == Q.norm_unit(old_q.unit))
            )
            case2 = (cur["status"] == "bought" and new_status == "bought" and quantity is not None
                     and case2_units_ok and new_q.num > case2_old_q.num)

            if case1:
                diff = Q.sub_qty(old_q.num, new_q.num)
                eff_unit = old_q.unit if new_q.unit == "" else new_q.unit
                eff_sep = (old_q.sep if new_q.unit == "" else new_q.sep) if eff_unit else ""
                use_comma = old_q.comma or new_q.comma
                bought_qty = Q.format_qty(new_q.num, eff_unit, comma=use_comma, sep=eff_sep)
                if len(bought_qty) > Q.MAX_QTY_LEN:
                    raise validation_error("Поле «Количество» не должно превышать 64 символов")
                diff_qty = Q.format_qty(diff, eff_unit, comma=use_comma, sep=eff_sep)
                if len(diff_qty) > Q.MAX_QTY_LEN:
                    raise validation_error("Поле «Количество» не должно превышать 64 символов")
                mt_left = plan_merge(text_cands("to_buy"), diff_qty)
                left_row = mt_left[0] if mt_left is not None else None
                if cur["status"] == "to_buy":
                    mt_dst = plan_merge(text_cands("bought"), bought_qty)
                    dst_row = None
                    merge_dst_qty = None
                    if mt_dst is not None:
                        cand_row, m_sum, cand_qty = mt_dst
                        if m_sum <= Q.MAX_QTY_NUM and len(cand_qty) <= Q.MAX_QTY_LEN:
                            dst_row = cand_row
                            merge_dst_qty = cand_qty
                    if left_row is None:
                        # Keep iid in-place in to_buy so the remaining item does not jump to the bottom.
                        if merge_dst_qty is not None:
                            db.execute("UPDATE shopping_items SET text = ?, quantity = ?, group_key = ?, version = version + 1, "
                                       "updated_at = ? WHERE id = ? AND note_id = ?",
                                       (eff_text, diff_qty, eff_group, now, iid, nid))
                            db.execute("UPDATE shopping_items SET quantity = ?, group_key = ?, version = version + 1, updated_at = ? "
                                       "WHERE id = ? AND note_id = ?",
                                       (merge_dst_qty, merged_row_group(dst_row), now, dst_row["id"], nid))
                            result_id = dst_row["id"]
                        else:
                            if db.execute("SELECT COUNT(*) FROM shopping_items WHERE note_id = ?",
                                          (nid,)).fetchone()[0] >= MAX_ITEMS_PER_NOTE:
                                raise ApiError(400, "Достигнут лимит позиций в списке", "LIMIT_EXCEEDED")
                            db.execute("UPDATE shopping_items SET text = ?, quantity = ?, group_key = ?, version = version + 1, "
                                       "updated_at = ? WHERE id = ? AND note_id = ?",
                                       (eff_text, diff_qty, eff_group, now, iid, nid))
                            result_id = db.execute(
                                "INSERT INTO shopping_items (note_id, text, quantity, status, position, group_key, created_at, updated_at) "
                                "VALUES (?, ?, ?, 'bought', ?, ?, ?, ?)",
                                (nid, eff_text, bought_qty, new_pos, eff_group, now, now)).lastrowid
                        remainder_item_id = iid
                    else:
                        _, rem_sum, rem_qty = mt_left
                        if rem_sum > Q.MAX_QTY_NUM or len(rem_qty) > Q.MAX_QTY_LEN:
                            raise validation_error("Слишком большое значение количества")
                        db.execute("UPDATE shopping_items SET quantity = ?, group_key = ?, version = version + 1, updated_at = ? "
                                   "WHERE id = ? AND note_id = ?", (rem_qty, merged_row_group(left_row), now, left_row["id"], nid))
                        remainder_item_id = left_row["id"]
                        if merge_dst_qty is not None:
                            db.execute("UPDATE shopping_items SET quantity = ?, group_key = ?, version = version + 1, updated_at = ? "
                                       "WHERE id = ? AND note_id = ?",
                                       (merge_dst_qty, merged_row_group(dst_row), now, dst_row["id"], nid))
                            db.execute("DELETE FROM shopping_items WHERE id = ? AND note_id = ?", (iid, nid))
                            result_id = dst_row["id"]
                        else:
                            db.execute("UPDATE shopping_items SET text = ?, quantity = ?, status = 'bought', "
                                       "position = ?, group_key = ?, version = version + 1, updated_at = ? WHERE id = ? AND note_id = ?",
                                       (eff_text, bought_qty, new_pos, eff_group, now, iid, nid))
                            result_id = iid
                else:
                    if left_row is not None:
                        _, rem_sum, rem_qty = mt_left
                        if rem_sum > Q.MAX_QTY_NUM or len(rem_qty) > Q.MAX_QTY_LEN:
                            raise validation_error("Слишком большое значение количества")
                        db.execute("UPDATE shopping_items SET quantity = ?, group_key = ?, version = version + 1, updated_at = ? "
                                   "WHERE id = ? AND note_id = ?", (rem_qty, merged_row_group(left_row), now, left_row["id"], nid))
                        remainder_item_id = left_row["id"]
                    else:
                        if db.execute("SELECT COUNT(*) FROM shopping_items WHERE note_id = ?",
                                      (nid,)).fetchone()[0] >= MAX_ITEMS_PER_NOTE:
                            raise ApiError(400, "Достигнут лимит позиций в списке", "LIMIT_EXCEEDED")
                        rem_pos = max_position(db, nid, "to_buy") + POSITION_STEP
                        remainder_item_id = db.execute(
                            "INSERT INTO shopping_items (note_id, text, quantity, status, position, group_key, created_at, updated_at) "
                            "VALUES (?, ?, ?, 'to_buy', ?, ?, ?, ?)",
                            (nid, eff_text, diff_qty, rem_pos, eff_group, now, now)).lastrowid
                    db.execute("UPDATE shopping_items SET text = ?, quantity = ?, status = ?, position = ?, "
                               "group_key = ?, version = version + 1, updated_at = ? WHERE id = ? AND note_id = ?",
                               (eff_text, bought_qty, new_status, new_pos, eff_group, now, iid, nid))
            elif case2:
                extra = Q.sub_qty(new_q.num, case2_old_q.num)
                eff_unit = case2_old_q.unit if new_q.unit == "" else new_q.unit
                eff_sep = (case2_old_q.sep if new_q.unit == "" else new_q.sep) if eff_unit else ""
                use_comma = case2_old_q.comma or new_q.comma
                bought_qty = Q.format_qty(new_q.num, eff_unit, comma=use_comma, sep=eff_sep)
                if len(bought_qty) > Q.MAX_QTY_LEN:
                    raise validation_error("Поле «Количество» не должно превышать 64 символов")
                eff_qty = bought_qty
                matches = deduct_cands("to_buy", eff_unit, eff_sep)
                if matches:
                    remaining_extra = extra
                    for left_row, left_q in matches:
                        if remaining_extra <= 0:
                            break
                        if left_q.num > remaining_extra:
                            rem_unit = left_q.unit or eff_unit
                            rem_sep = (left_q.sep if left_q.unit else eff_sep) if rem_unit else ""
                            rem_qty = Q.format_qty(Q.sub_qty(left_q.num, remaining_extra), rem_unit,
                                                   comma=(left_q.comma or use_comma), sep=rem_sep)
                            if len(rem_qty) > Q.MAX_QTY_LEN:
                                raise validation_error("Поле «Количество» не должно превышать 64 символов")
                            db.execute("UPDATE shopping_items SET quantity = ?, version = version + 1, updated_at = ? "
                                       "WHERE id = ? AND note_id = ?", (rem_qty, now, left_row["id"], nid))
                            remainder_item_id = left_row["id"]
                            remaining_extra = Decimal(0)
                        else:
                            db.execute("DELETE FROM shopping_items WHERE id = ? AND note_id = ?", (left_row["id"], nid))
                            remaining_extra = Q.sub_qty(remaining_extra, left_q.num)
                db.execute("UPDATE shopping_items SET text = ?, quantity = ?, status = ?, position = ?, "
                           "group_key = ?, version = version + 1, updated_at = ? WHERE id = ? AND note_id = ?",
                           (eff_text, eff_qty, new_status, new_pos, eff_group, now, iid, nid))
            elif new_status != cur["status"]:
                cands = text_cands(new_status)
                try:
                    mt = plan_merge(cands, eff_qty)
                except Q.QtyPrecisionError:
                    mt = None
                merged = False
                if mt is not None:
                    dst_row, m_sum, m_qty = mt
                    if m_sum <= Q.MAX_QTY_NUM and len(m_qty) <= Q.MAX_QTY_LEN:
                        db.execute("UPDATE shopping_items SET quantity = ?, group_key = ?, version = version + 1, updated_at = ? "
                                   "WHERE id = ? AND note_id = ?",
                                   (m_qty, merged_row_group(dst_row), now, dst_row["id"], nid))
                        db.execute("DELETE FROM shopping_items WHERE id = ? AND note_id = ?", (iid, nid))
                        result_id = dst_row["id"]
                        merged = True
                if not merged:
                    db.execute("UPDATE shopping_items SET text = ?, quantity = ?, status = ?, position = ?, "
                               "group_key = ?, version = version + 1, updated_at = ? WHERE id = ? AND note_id = ?",
                               (eff_text, eff_qty, new_status, new_pos, eff_group, now, iid, nid))
            else:
                db.execute("UPDATE shopping_items SET text = ?, quantity = ?, status = ?, position = ?, "
                           "group_key = ?, version = version + 1, updated_at = ? WHERE id = ? AND note_id = ?",
                           (eff_text, eff_qty, new_status, new_pos, eff_group, now, iid, nid))

            if group_key is not None:
                G.record_recent_group(db, g.user["id"], eff_group, now)
            touch(db, nid, now)
            groups, recent, valid_keys = G.groups_payload(db, g.user["id"], nid)
            item = db.execute("SELECT * FROM shopping_items WHERE id = ? AND note_id = ?", (result_id, nid)).fetchone()
            items = [item_json(i, valid_keys) for i in db.execute(
                "SELECT * FROM shopping_items WHERE note_id = ? ORDER BY position ASC, id ASC", (nid,))]
        return {"item": item_json(item, valid_keys), "items": items, "remainderItemId": remainder_item_id,
                "groups": groups, "recentGroupKeys": recent}

    def opt_expected_pairs(body, key):
        if key not in body or body[key] is None:
            return None
        raw = body[key]
        if not isinstance(raw, list) or len(raw) > MAX_ITEMS_PER_NOTE:
            raise validation_error(f"Поле «{key}» имеет неверный формат")
        pairs = []
        seen = set()
        for entry in raw:
            if (not isinstance(entry, list) or len(entry) != 2
                    or isinstance(entry[0], bool) or not isinstance(entry[0], int) or not (1 <= entry[0] <= 2 ** 53)
                    or isinstance(entry[1], bool) or not isinstance(entry[1], int) or not (1 <= entry[1] <= 2 ** 53)
                    or entry[0] in seen):
                raise validation_error(f"Поле «{key}» имеет неверный формат")
            seen.add(entry[0])
            pairs.append((entry[0], entry[1]))
        return pairs

    @app.delete("/api/notes/<note_id>/items/<item_id>")
    @login_required()
    def delete_item(note_id, item_id):
        nid, iid = parse_id(note_id), parse_id(item_id)
        expected_version = None
        qv = request.args.get("expectedVersion")
        if qv is not None:
            if not ID_RE.fullmatch(qv) or int(qv) > 2 ** 53:
                raise validation_error("Поле «expectedVersion» должно быть положительным целым числом")
            expected_version = int(qv)
        elif request.get_data(cache=True).strip():
            expected_version = opt_expected_version(parse_json())
        db = get_db()
        with transaction(db):
            row = access_row(db, nid)
            require_write(row)
            require_todo(row)
            cur = db.execute("SELECT version FROM shopping_items WHERE id = ? AND note_id = ?", (iid, nid)).fetchone()
            if cur is None:
                raise not_found("Позиция не найдена")
            if expected_version is not None and int(cur["version"]) != expected_version:
                raise ApiError(409, "Пункт уже изменился — данные обновлены", "VERSION_CONFLICT")
            db.execute("DELETE FROM shopping_items WHERE id = ? AND note_id = ?", (iid, nid))
            touch(db, nid, U.now_iso())
        return {"ok": True}

    @app.post("/api/notes/<note_id>/items/bulk")
    @login_required()
    def bulk_items(note_id):
        nid = parse_id(note_id)
        body = parse_json()
        expected_items = opt_expected_pairs(body, "expectedItems")
        db = get_db()
        with transaction(db):
            row = access_row(db, nid)
            require_write(row)
            require_todo(row)
            action_raw = body.get("action")
            if not isinstance(action_raw, str) or action_raw not in BULK_ACTION_ALIASES:
                raise validation_error("Недопустимое действие")
            action = BULK_ACTION_ALIASES[action_raw]
            now = U.now_iso()
            _, _, valid_keys = G.groups_payload(db, g.user["id"], nid)
            src = "to_buy" if action == "move_all_to_bought" else "bought"
            src_rows = db.execute(
                "SELECT * FROM shopping_items WHERE note_id = ? AND status = ? ORDER BY position ASC, id ASC",
                (nid, src)).fetchall()
            if expected_items is not None:
                actual_pairs = [(int(r["id"]), int(r["version"])) for r in src_rows]
                if actual_pairs != expected_items:
                    raise ApiError(409, "Список изменился — данные обновлены", "VERSION_CONFLICT")
            if action == "clear_bought":
                db.execute("DELETE FROM shopping_items WHERE note_id = ? AND status = 'bought'", (nid,))
            else:
                dst = "to_buy" if src == "bought" else "bought"
                pos = max_position(db, nid, dst)
                dst_rows = [dict(r) for r in db.execute(
                    "SELECT * FROM shopping_items WHERE note_id = ? AND status = ? ORDER BY position ASC, id ASC",
                    (nid, dst)).fetchall()]
                for it in src_rows:
                    folded = norm_cmp(it["text"])
                    cands = [r for r in dst_rows if norm_cmp(r["text"]) == folded]
                    try:
                        mt = plan_merge(cands, it["quantity"])
                    except Q.QtyPrecisionError:
                        mt = None
                    if mt is not None:
                        target_row, m_sum, m_qty = mt
                        if m_sum <= Q.MAX_QTY_NUM and len(m_qty) <= Q.MAX_QTY_LEN:
                            new_gk = merge_group_key(target_row["group_key"], it["group_key"], valid_keys)
                            db.execute(
                                "UPDATE shopping_items SET quantity = ?, group_key = ?, version = version + 1, "
                                "updated_at = ? WHERE id = ? AND note_id = ?",
                                (m_qty, new_gk, now, target_row["id"], nid))
                            db.execute("DELETE FROM shopping_items WHERE id = ? AND note_id = ?", (it["id"], nid))
                            target_row["quantity"] = m_qty
                            target_row["group_key"] = new_gk
                            continue
                    pos += POSITION_STEP
                    db.execute("UPDATE shopping_items SET status = ?, position = ?, version = version + 1, "
                               "updated_at = ? WHERE id = ? AND note_id = ?", (dst, pos, now, it["id"], nid))
                    moved = dict(it)
                    moved["status"] = dst
                    moved["position"] = pos
                    dst_rows.append(moved)
            touch(db, nid, now)
            _, _, valid_keys = G.groups_payload(db, g.user["id"], nid)
            items = [item_json(i, valid_keys) for i in db.execute(
                "SELECT * FROM shopping_items WHERE note_id = ? ORDER BY position ASC, id ASC", (nid,))]
        return {"items": items}

    @app.post("/api/notes/<note_id>/items/reorder")
    @login_required()
    def reorder_items(note_id):
        nid = parse_id(note_id)
        body = parse_json()
        expected_order = opt_expected_pairs(body, "expectedOrder")
        db = get_db()
        with transaction(db):
            row = access_row(db, nid)
            require_write(row)
            require_todo(row)
            status_raw = opt_enum(body, "status", ITEM_STATUS_ALIASES, "Статус")
            if status_raw is None:
                raise validation_error("Укажите колонку списка")
            status = ITEM_STATUS_ALIASES[status_raw]
            item_ids = body.get("itemIds")
            if (not isinstance(item_ids, list)
                    or not (1 <= len(item_ids) <= MAX_ITEMS_PER_NOTE)
                    or any(isinstance(x, bool) or not isinstance(x, int) or x < 1 or x > 2 ** 53 for x in item_ids)
                    or len(set(item_ids)) != len(item_ids)):
                raise validation_error("Поле «itemIds» должно быть непустым списком уникальных идентификаторов")

            col_rows = db.execute(
                "SELECT * FROM shopping_items WHERE note_id = ? AND status = ? ORDER BY position ASC, id ASC",
                (nid, status)).fetchall()
            col_by_id = {int(r["id"]): r for r in col_rows}
            if any(iid not in col_by_id for iid in item_ids):
                raise ApiError(409, "Список изменился — данные обновлены", "REORDER_CONFLICT")

            target_set = set(item_ids)
            if expected_order is not None:
                actual_subset = [(int(r["id"]), int(r["version"])) for r in col_rows if int(r["id"]) in target_set]
                if actual_subset != expected_order:
                    raise ApiError(409, "Список изменился — данные обновлены", "REORDER_CONFLICT")
            it = iter(item_ids)
            new_order_ids = [next(it) if int(r["id"]) in target_set else int(r["id"]) for r in col_rows]
            old_order_ids = [int(r["id"]) for r in col_rows]

            if new_order_ids != old_order_ids:
                now = U.now_iso()
                for idx, iid in enumerate(new_order_ids):
                    new_pos = float((idx + 1) * POSITION_STEP)
                    if abs(float(col_by_id[iid]["position"]) - new_pos) > 1e-6:
                        db.execute(
                            "UPDATE shopping_items SET position = ?, version = version + 1, updated_at = ? "
                            "WHERE id = ? AND note_id = ?",
                            (new_pos, now, iid, nid))
                touch(db, nid, now)

            _, _, valid_keys = G.groups_payload(db, g.user["id"], nid)
            items = [item_json(i, valid_keys) for i in db.execute(
                "SELECT * FROM shopping_items WHERE note_id = ? ORDER BY position ASC, id ASC", (nid,))]
        return {"ok": True, "items": items}, 200

    # ------------------------------------------------------------ sharing API

    @app.get("/api/notes/<note_id>/shares")
    @login_required()
    def get_shares(note_id):
        nid = parse_id(note_id)
        db = get_db()
        db.execute("BEGIN")
        try:
            require_owner(access_row(db, nid))
            shares = shares_list(db, nid)
        finally:
            if db.in_transaction:
                db.rollback()
        return {"shares": shares}

    @app.post("/api/notes/<note_id>/shares")
    @login_required()
    def add_share(note_id):
        nid = parse_id(note_id)
        body = parse_json()
        db = get_db()
        with transaction(db):
            require_owner(access_row(db, nid))
            username = body.get("username")
            check_other_username(username)
            permission = body.get("permission")
            if not isinstance(permission, str) or permission not in PERMISSIONS:
                raise validation_error("Недопустимый уровень доступа")
            target = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            target_id = target["id"] if target else None
            target_name = username.lower()
            exists = db.execute("SELECT 1 FROM note_shares WHERE note_id = ? AND target_username = ?",
                                (nid, target_name)).fetchone()
            if not exists and db.execute("SELECT COUNT(*) FROM note_shares WHERE note_id = ?",
                                         (nid,)).fetchone()[0] >= MAX_SHARES_PER_NOTE:
                raise ApiError(400, "Достигнут лимит получателей заметки", "LIMIT_EXCEEDED")
            now = U.now_iso()
            db.execute(
                "INSERT INTO note_shares (note_id, target_username, target_user_id, permission, pinned, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, 0, ?, ?) "
                "ON CONFLICT(note_id, target_username) DO UPDATE SET permission = excluded.permission, "
                "target_user_id = excluded.target_user_id, target_username = excluded.target_username, "
                "updated_at = excluded.updated_at",
                (nid, target_name, target_id, permission, now, now))
            if db.execute("SELECT COUNT(*) FROM user_contacts WHERE owner_user_id = ?",
                          (g.user["id"],)).fetchone()[0] < MAX_CONTACTS:
                db.execute("INSERT OR IGNORE INTO user_contacts (owner_user_id, contact_username, created_at) "
                           "VALUES (?, ?, ?)", (g.user["id"], target_name, now))
            shares = shares_list(db, nid)
        log.info("SHARE note=%s by=%s to=%s perm=%s", nid, U.safe(g.user["username"]), U.safe(username), permission)
        return {"shares": shares}

    @app.delete("/api/notes/<note_id>/shares/<username>")
    @login_required()
    def delete_share(note_id, username):
        nid = parse_id(note_id)
        db = get_db()
        with transaction(db):
            require_owner(access_row(db, nid))
            if not U.valid_username(username):
                raise validation_error("Некорректное имя пользователя")
            db.execute("DELETE FROM note_shares WHERE note_id = ? AND target_username = ?", (nid, username))
            shares = shares_list(db, nid)
        return {"shares": shares}

    # ------------------------------------------------------------ static SPA

    @app.get("/")
    @app.get("/<path:subpath>")
    def static_files(subpath=""):
        if subpath == "api" or subpath.startswith("api/"):
            raise not_found("Маршрут не найден")
        real = resolve_static(public_dir, subpath)
        if real is None:
            raise not_found()
        ext = os.path.splitext(real)[1].lower()
        mime = MIME.get(ext, "application/octet-stream")
        revalidate = ext in NO_CACHE_EXTS
        immutable = (not revalidate) and ext in IMMUTABLE_EXTS and bool(request.args.get("v"))
        max_age = 0 if revalidate else (31536000 if immutable else 300)
        resp = send_file(real, mimetype=mime, conditional=True, max_age=max_age)
        resp.headers["Content-Type"] = mime  # werkzeug would append a second charset to text types
        if revalidate:
            resp.headers["Cache-Control"] = "no-cache"
        elif immutable:
            resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return resp

    app.config["NOTES"] = cfg
    return app
