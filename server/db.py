"""SQLite schema, connection helpers and concurrency-safe migrations for notes-webapp."""
import contextlib
import functools
import os
import sqlite3
import unicodedata

from groups import BUILTIN_NAMES_BY_KEY

SCHEMA_VERSION = 3

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    must_change_password INTEGER NOT NULL DEFAULT 1,
    session_gen INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_gen INTEGER NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notes (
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
CREATE TABLE IF NOT EXISTS shopping_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    note_id INTEGER NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
    text TEXT NOT NULL,
    quantity TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK(status IN ('to_buy','bought')),
    position REAL NOT NULL DEFAULT 0,
    group_key TEXT NOT NULL DEFAULT 'other',
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS custom_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL COLLATE NOCASE,
    color TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(user_id, name)
);
CREATE TABLE IF NOT EXISTS user_recent_groups (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_key TEXT NOT NULL,
    used_seq INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (user_id, group_key)
);
CREATE TABLE IF NOT EXISTS user_contacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    contact_username TEXT NOT NULL COLLATE NOCASE,
    created_at TEXT NOT NULL,
    UNIQUE(owner_user_id, contact_username)
);
CREATE TABLE IF NOT EXISTS note_shares (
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
CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_notes_user_pinned_updated ON notes(user_id, pinned, updated_at);
CREATE INDEX IF NOT EXISTS idx_items_note_status_position ON shopping_items(note_id, status, position);
CREATE INDEX IF NOT EXISTS idx_shares_target_user ON note_shares(target_user_id);
CREATE INDEX IF NOT EXISTS idx_shares_target_username ON note_shares(target_username);
CREATE INDEX IF NOT EXISTS idx_custom_groups_user ON custom_groups(user_id);
CREATE INDEX IF NOT EXISTS idx_recent_groups_user_seq ON user_recent_groups(user_id, used_seq DESC);
"""


@functools.lru_cache(maxsize=64)
def _fold_needle(needle):
    s = str(needle)
    return s.lower() if s.isascii() else unicodedata.normalize("NFC", s).casefold()


def _cf_contains(hay, needle):
    if not needle:
        return 1
    if not hay:
        return 0
    s = str(hay)
    h = s.lower() if s.isascii() else unicodedata.normalize("NFC", s).casefold()
    return 1 if _fold_needle(needle) in h else 0


def _builtin_group_name(group_key):
    return BUILTIN_NAMES_BY_KEY.get(group_key, "")


def connect(db_path):
    """Open a connection in autocommit mode; transactions are explicit (see transaction())."""
    db = sqlite3.connect(db_path, timeout=5, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA busy_timeout = 5000")
    db.create_function("cf_contains", 2, _cf_contains, deterministic=True)
    db.create_function("builtin_group_name", 1, _builtin_group_name, deterministic=True)
    return db


def _migrate(db):
    """Concurrency-safe, idempotent schema migration gated by PRAGMA user_version."""
    if db.execute("PRAGMA user_version").fetchone()[0] >= SCHEMA_VERSION:
        return
    # PRAGMA foreign_keys must be toggled outside an active transaction.
    db.execute("PRAGMA foreign_keys = OFF")
    try:
        with transaction(db):
            # Re-check inside BEGIN IMMEDIATE so concurrent startups never race.
            if db.execute("PRAGMA user_version").fetchone()[0] >= SCHEMA_VERSION:
                return

            row = db.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'notes'").fetchone()
            note_cols = {r["name"] for r in db.execute("PRAGMA table_info(notes)")}
            if row is not None and "'todo'" not in (row["sql"] or ""):
                seq_table = db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'"
                ).fetchone()
                old_seq = None
                if seq_table is not None:
                    srow = db.execute("SELECT seq FROM sqlite_sequence WHERE name = 'notes'").fetchone()
                    if srow is not None:
                        old_seq = srow["seq"]

                db.execute("""
                    CREATE TABLE notes_new (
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
                    )
                """)
                ver_expr = "version" if "version" in note_cols else "1"
                db.execute(f"""
                    INSERT INTO notes_new (id, user_id, type, title, content, pinned, color, version, created_at, updated_at)
                    SELECT id, user_id,
                           CASE WHEN type = 'shopping' THEN 'todo' ELSE type END,
                           title, content, pinned, color, {ver_expr}, created_at, updated_at
                    FROM notes
                """)
                db.execute("DROP TABLE notes")
                db.execute("ALTER TABLE notes_new RENAME TO notes")
                db.execute("CREATE INDEX IF NOT EXISTS idx_notes_user_pinned_updated ON notes(user_id, pinned, updated_at)")
                if old_seq is not None:
                    cur_seq = db.execute("SELECT seq FROM sqlite_sequence WHERE name = 'notes'").fetchone()
                    if cur_seq is None:
                        db.execute("INSERT INTO sqlite_sequence (name, seq) VALUES ('notes', ?)", (old_seq,))
                    elif cur_seq["seq"] < old_seq:
                        db.execute("UPDATE sqlite_sequence SET seq = ? WHERE name = 'notes'", (old_seq,))
            elif "version" not in note_cols:
                db.execute("ALTER TABLE notes ADD COLUMN version INTEGER NOT NULL DEFAULT 1")

            db.execute("UPDATE notes SET type = 'todo' WHERE type = 'shopping'")

            item_cols = {r["name"] for r in db.execute("PRAGMA table_info(shopping_items)")}
            if "version" not in item_cols:
                db.execute("ALTER TABLE shopping_items ADD COLUMN version INTEGER NOT NULL DEFAULT 1")
            if "group_key" not in item_cols:
                db.execute("ALTER TABLE shopping_items ADD COLUMN group_key TEXT NOT NULL DEFAULT 'other'")

            fk_issues = db.execute("PRAGMA foreign_key_check").fetchall()
            if fk_issues:
                raise RuntimeError(f"FK check failed after migration: {len(fk_issues)} violation(s)")

            db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    finally:
        db.execute("PRAGMA foreign_keys = ON")


def init_db(db_path):
    if db_path != ":memory:":
        parent = os.path.dirname(os.path.abspath(db_path))
        os.makedirs(parent, exist_ok=True)
    db = connect(db_path)
    try:
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript(SCHEMA)
        _migrate(db)
    finally:
        db.close()


@contextlib.contextmanager
def transaction(db):
    """BEGIN IMMEDIATE ... COMMIT, rolling back on any exception (including COMMIT failure)."""
    db.execute("BEGIN IMMEDIATE")
    try:
        yield db
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
