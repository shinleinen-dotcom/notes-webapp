"""User account primitives shared by the web app, the loopback internal API and the CLI."""
import contextlib
import re
import secrets
import sqlite3
import threading
from datetime import datetime, timezone

from werkzeug.security import check_password_hash, generate_password_hash

from db import transaction

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")
USERNAME_ERR = "Имя пользователя: 3–32 символа (начинается с латинской буквы или цифры; далее латиница, цифры, «_», «.», «-»)"
# Cap concurrent scrypt derivations to 2 (~64 MiB peak RAM) so Gunicorn threads stay responsive and under MemoryMax.
SCRYPT_SEM = threading.BoundedSemaphore(2)
SCRYPT_TIMEOUT = 1.5
# Precomputed so that unknown usernames cost the same scrypt work as real ones.
DUMMY_HASH = generate_password_hash(secrets.token_hex(16), method="scrypt")


class UserError(Exception):
    def __init__(self, status, message, code, retry_after=None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code
        self.retry_after = retry_after


@contextlib.contextmanager
def _scrypt_slot():
    if not SCRYPT_SEM.acquire(timeout=SCRYPT_TIMEOUT):
        raise UserError(503, "Сервер временно занят — повторите через пару секунд", "AUTH_BUSY", retry_after=2)
    try:
        yield
    finally:
        SCRYPT_SEM.release()


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def new_session_gen():
    """Random start value: a deleted user's session never matches a new user who got the same id."""
    return secrets.randbits(62)


def safe(s):
    """Log-safe representation of user-controlled text (cannot forge fail2ban events)."""
    return re.sub(r"[^A-Za-z0-9_.@-]", "?", s if isinstance(s, str) else "")[:40]


def valid_username(username):
    return isinstance(username, str) and USERNAME_RE.fullmatch(username) is not None


def valid_password(password):
    if not isinstance(password, str) or not (8 <= len(password) <= 128):
        return False
    try:
        return len(password.encode("utf-8")) <= 512
    except UnicodeEncodeError:
        return False


def hash_password(password):
    with _scrypt_slot():
        return generate_password_hash(password, method="scrypt")


def verify_password(stored_hash, password):
    """Constant-work check; unknown users (stored_hash=None) are checked against DUMMY_HASH."""
    if not isinstance(password, str):
        password = ""
    try:
        password.encode("utf-8")
    except UnicodeEncodeError:
        password = ""
    try:
        with _scrypt_slot():
            ok = check_password_hash(stored_hash or DUMMY_HASH, password)
    except (ValueError, TypeError):
        ok = False
    return ok and stored_hash is not None


def user_json(row):
    return {
        "id": row["id"],
        "username": row["username"],
        "mustChangePassword": bool(row["must_change_password"]),
        "createdAt": row["created_at"],
    }


def get_user(db, user_id):
    return db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def find_user(db, username):
    return db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def list_users(db):
    return db.execute("SELECT * FROM users ORDER BY LOWER(username)").fetchall()


def create_user(db, username, password):
    if not valid_username(username):
        raise UserError(400, USERNAME_ERR, "VALIDATION_ERROR")
    if not valid_password(password):
        raise UserError(400, "Пароль должен содержать от 8 до 128 символов", "VALIDATION_ERROR")
    pw_hash = hash_password(password)
    try:
        with transaction(db):
            if find_user(db, username) is not None:
                raise UserError(409, "Имя пользователя уже занято", "USERNAME_TAKEN")
            cur = db.execute(
                "INSERT INTO users (username, password_hash, must_change_password, session_gen, created_at) "
                "VALUES (?, ?, 1, ?, ?)",
                (username, pw_hash, new_session_gen(), now_iso()))
            uid = cur.lastrowid
            # Shares created before this account existed become active immediately.
            db.execute(
                "UPDATE note_shares SET target_user_id = ?, target_username = ? "
                "WHERE target_username = ? AND target_user_id IS NULL",
                (uid, username.lower(), username))
    except sqlite3.IntegrityError:
        raise UserError(409, "Имя пользователя уже занято", "USERNAME_TAKEN") from None
    return get_user(db, uid)


def reset_password(db, user_id, password):
    if not valid_password(password):
        raise UserError(400, "Пароль должен содержать от 8 до 128 символов", "VALIDATION_ERROR")
    pw_hash = hash_password(password)
    with transaction(db):
        cur = db.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 1, session_gen = session_gen + 1 "
            "WHERE id = ?", (pw_hash, user_id))
        if cur.rowcount == 0:
            raise UserError(404, "Пользователь не найден", "NOT_FOUND")
        db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    return get_user(db, user_id)


def delete_user(db, user_id):
    with transaction(db):
        gids = [r["id"] for r in db.execute("SELECT id FROM custom_groups WHERE user_id = ?", (user_id,)).fetchall()]
        now = now_iso()
        for gid in gids:
            gkey = f"custom:{gid}"
            note_ids = [r[0] for r in db.execute(
                "SELECT DISTINCT note_id FROM shopping_items WHERE group_key = ?", (gkey,)).fetchall()]
            db.execute("UPDATE shopping_items SET group_key = 'other', version = version + 1, updated_at = ? "
                       "WHERE group_key = ?", (now, gkey))
            for nid in note_ids:
                db.execute("UPDATE notes SET updated_at = ? WHERE id = ?", (now, nid))
            db.execute("DELETE FROM user_recent_groups WHERE group_key = ?", (gkey,))
        cur = db.execute("DELETE FROM users WHERE id = ?", (user_id,))
        if cur.rowcount == 0:
            raise UserError(404, "Пользователь не найден", "NOT_FOUND")
