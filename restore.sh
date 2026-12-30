#!/bin/bash
# Safely restores a notes-webapp SQLite database from a backup file.
# Usage: sudo bash restore.sh [--keep-sessions] [--yes] BACKUP_FILE
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

usage() {
    cat <<'EOF'
Usage: sudo bash restore.sh [--keep-sessions] [--yes] BACKUP_FILE

Safely restores the notes-webapp database:
  1. Snapshots BACKUP_FILE once via SQLite Backup API into a root-only staging file,
     verifies PRAGMA integrity_check and schema, and revokes old sessions (unless --keep-sessions).
  2. Stops notes-webapp and verifies it is stopped.
  3. Saves and verifies a safety copy of the current database to /var/backups/notes-webapp/.
  4. Streams the verified staged snapshot to `notesapp` to replace notes.db atomically
     (zero privileged path operations inside DB_DIR).
  5. Restarts notes-webapp and checks health; automatically rolls back on any failure.
EOF
}

KEEP_SESSIONS=0
ASSUME_YES=0
BACKUP_SRC=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --keep-sessions) KEEP_SESSIONS=1; shift ;;
        --yes) ASSUME_YES=1; shift ;;
        --)
            shift
            if [ "$#" -ne 1 ]; then
                echo "error: expected exactly one BACKUP_FILE" >&2
                usage >&2
                exit 2
            fi
            [ -z "$BACKUP_SRC" ] || { echo "error: multiple backup files given" >&2; exit 2; }
            BACKUP_SRC="$1"; shift ;;
        -*)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2 ;;
        *)
            [ -z "$BACKUP_SRC" ] || { echo "error: multiple backup files given" >&2; exit 2; }
            BACKUP_SRC="$1"; shift ;;
    esac
done

if [ -z "$BACKUP_SRC" ]; then
    echo "error: BACKUP_FILE is required" >&2
    usage >&2
    exit 2
fi
case "$BACKUP_SRC" in
    -*) echo "error: backup path must not start with '-'" >&2; exit 2 ;;
    */) echo "error: backup path must be a file, not a directory" >&2; exit 2 ;;
esac

[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
[ ! -L "$BACKUP_SRC" ] && [ -f "$BACKUP_SRC" ] || { echo "error: backup file not found or is a symlink: $BACKUP_SRC" >&2; exit 1; }
id notesapp >/dev/null 2>&1 || { echo "error: system user 'notesapp' not found" >&2; exit 1; }

# Serialize in a root-only lock directory against install.sh, uninstall.sh and backup.sh.
install -d -m 0700 -o root -g root /run/notes-webapp
exec 9>/run/notes-webapp/ops.lock
flock -w 60 9 || { echo "error: another notes-webapp maintenance operation is in progress" >&2; exit 1; }

SRC=$(cd "$(dirname "$0")" && pwd)
ENVFILE_DIR=""
if [ -f /opt/notes-webapp/server/envfile.py ]; then
    ENVFILE_DIR=/opt/notes-webapp/server
elif [ -f "$SRC/server/envfile.py" ]; then
    ENVFILE_DIR="$SRC/server"
fi

NOTES_ENV=/etc/notes-webapp/notes.env
ENV_NOTES_DB=""
ENV_PORT="8081"
if [ -f "$NOTES_ENV" ]; then
    [ -n "$ENVFILE_DIR" ] || { echo "error: cannot parse $NOTES_ENV (envfile.py not found)" >&2; exit 1; }
    ENV_OUT=$(/usr/bin/python3 -I -c '
import sys
sys.path.insert(0, sys.argv[1])
import envfile
d = envfile.parse_env_file(sys.argv[2], strict=True)
print(d.get("NOTES_DB") or d.get("DB_PATH") or "")
print(d.get("NOTES_PORT") or "8081")
' "$ENVFILE_DIR" "$NOTES_ENV")
    ENV_NOTES_DB=$(printf '%s\n' "$ENV_OUT" | sed -n '1p')
    ENV_PORT=$(printf '%s\n' "$ENV_OUT" | sed -n '2p')
fi
DB_PATH=${NOTES_DB:-${ENV_NOTES_DB:-/var/lib/notes-webapp/notes.db}}
case "$DB_PATH" in
    /*) ;;
    *) echo "error: database path must be absolute: $DB_PATH" >&2; exit 1 ;;
esac

# Capture BACKUP_SRC ONCE into a root-only 0700 staging file via SQLite Backup API
# (handles WAL if present on source, eliminates TOCTOU between validation and install),
# verify integrity_check & schema, and revoke sessions inside that staged copy.
STAGE_DIR=$(mktemp -d /tmp/notes-restore-stage.XXXXXX)
chmod 0700 "$STAGE_DIR"
STAGED_DB="$STAGE_DIR/staged.db"
WAS_ACTIVE=0
DB_REPLACED=0
SAFETY_BACKUP=""
ROLLBACK_ACTIVE=0

stream_install_db_as_notesapp() {
    local src_file="$1"
    local dst_file="$2"
    runuser -u notesapp -- /usr/bin/python3 -I -c '
import os, sys, tempfile
dst_path = sys.argv[1]
dst_dir = os.path.dirname(dst_path)
tmp_path = None
try:
    fd, tmp_path = tempfile.mkstemp(prefix=".restore.", suffix=".tmp", dir=dst_dir)
    try:
        os.fchmod(fd, 0o600)
        total = 0
        with os.fdopen(fd, "wb") as df:
            fd = -1
            while True:
                chunk = sys.stdin.buffer.read(65536)
                if not chunk:
                    break
                df.write(chunk)
                total += len(chunk)
            df.flush()
            os.fsync(df.fileno())
        if total == 0:
            raise SystemExit("error: empty restore stream")
    finally:
        if fd >= 0:
            os.close(fd)
    os.replace(tmp_path, dst_path)
    tmp_path = None
    for suf in ("-wal", "-shm", "-journal"):
        p = dst_path + suf
        if os.path.lexists(p):
            os.unlink(p)
finally:
    if tmp_path is not None:
        try: os.unlink(tmp_path)
        except OSError: pass
' "$dst_file" < "$src_file"
}

is_service_stopped() {
    local state
    state=$(systemctl show -p ActiveState --value "$1" 2>/dev/null || true)
    [ "$state" = "inactive" ] || [ "$state" = "failed" ]
}

on_exit() {
    local rc=$?
    trap - EXIT INT TERM
    if [ "$ROLLBACK_ACTIVE" -eq 1 ]; then
        echo "restore failed (exit $rc) - rolling back to previous state..." >&2
        if command -v systemctl >/dev/null 2>&1 && ! is_service_stopped notes-webapp; then
            systemctl stop notes-webapp >/dev/null 2>&1 || true
        fi
        if [ "$DB_REPLACED" -eq 1 ] && [ -n "$SAFETY_BACKUP" ] && [ -f "$SAFETY_BACKUP" ]; then
            if ! command -v systemctl >/dev/null 2>&1 || is_service_stopped notes-webapp; then
                stream_install_db_as_notesapp "$SAFETY_BACKUP" "$DB_PATH" || echo "warning: failed to restore safety backup $SAFETY_BACKUP" >&2
            else
                echo "warning: notes-webapp could not be confirmed stopped during rollback; safety backup kept at $SAFETY_BACKUP" >&2
            fi
        fi
        if [ "$WAS_ACTIVE" -eq 1 ] && command -v systemctl >/dev/null 2>&1; then
            systemctl start notes-webapp >/dev/null 2>&1 || echo "warning: could not restart notes-webapp during rollback" >&2
        fi
    fi
    rm -rf "$STAGE_DIR"
    exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

/usr/bin/python3 -I -c '
import os, sqlite3, sys
from pathlib import Path
src, dst, staged, keep_sessions = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
if os.path.realpath(src) == os.path.realpath(dst) or os.path.abspath(src) == os.path.abspath(dst):
    raise SystemExit("error: backup file is the live database itself")
uri = Path(src).resolve().as_uri() + "?mode=ro"
scon = sqlite3.connect(uri, uri=True, timeout=10)
dcon = sqlite3.connect(staged, timeout=10)
try:
    scon.backup(dcon)
    dcon.commit()
    res = dcon.execute("PRAGMA integrity_check").fetchone()
    if not res or res[0] != "ok":
        raise SystemExit(f"error: backup integrity_check failed: {res}")
    tables = {r[0] for r in dcon.execute("SELECT name FROM sqlite_master WHERE type = \x27table\x27")}
    if not {"users", "notes"}.issubset(tables):
        raise SystemExit("error: backup does not look like a notes-webapp database (missing users/notes tables)")
    if not keep_sessions:
        dcon.execute("PRAGMA journal_mode = DELETE")
        dcon.execute("DELETE FROM sessions")
        dcon.commit()
finally:
    dcon.close()
    scon.close()
os.chmod(staged, 0o600)
' "$BACKUP_SRC" "$DB_PATH" "$STAGED_DB" "$KEEP_SESSIONS"

if [ "$ASSUME_YES" -ne 1 ]; then
    if [ ! -t 0 ]; then
        echo "error: restore requires confirmation or --yes in non-interactive mode" >&2
        exit 2
    fi
    echo "This will stop notes-webapp and replace $DB_PATH with verified snapshot from $BACKUP_SRC."
    printf "Type RESTORE to confirm: "
    IFS= read -r CONFIRM
    if [ "$CONFIRM" != "RESTORE" ]; then
        echo "aborted"
        exit 1
    fi
fi

ROLLBACK_ACTIVE=1
if command -v systemctl >/dev/null 2>&1 && ! is_service_stopped notes-webapp; then
    WAS_ACTIVE=1
    systemctl stop notes-webapp
    if ! is_service_stopped notes-webapp; then
        echo "error: failed to confirm notes-webapp stopped" >&2
        exit 1
    fi
fi

# Save and verify a safety copy of the existing DB before replacing it.
if [ -f "$DB_PATH" ]; then
    if [ ! -d /var/backups/notes-webapp ]; then
        install -d -m 0700 -o root -g root /var/backups/notes-webapp
    fi
    SAFETY_BACKUP="/var/backups/notes-webapp/notes-pre-restore-$(date +%Y-%m-%d_%H%M%S)-$$.db"
    /usr/bin/python3 -I -c '
import os, sqlite3, subprocess, sys, tempfile
from pathlib import Path
db_path, out_path = sys.argv[1], sys.argv[2]
child_code = """
import sqlite3, sys
src = sqlite3.connect(sys.argv[1], timeout=15)
dst = sqlite3.connect(":memory:")
try:
    src.backup(dst)
    data = dst.serialize()
finally:
    dst.close()
    src.close()
if not data:
    raise RuntimeError("empty SQLite backup stream")
sys.stdout.buffer.write(data)
sys.stdout.buffer.flush()
"""
fd, tmp = tempfile.mkstemp(prefix=".pre-restore.", suffix=".tmp", dir=os.path.dirname(out_path))
try:
    os.fchmod(fd, 0o600)
    os.fchown(fd, 0, 0)
    proc = subprocess.Popen(
        ["runuser", "-u", "notesapp", "--", "/usr/bin/python3", "-I", "-c", child_code, db_path],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    total = 0
    with os.fdopen(fd, "wb") as fh:
        fd = -1
        for chunk in iter(lambda: proc.stdout.read(65536), b""):
            fh.write(chunk)
            total += len(chunk)
        fh.flush()
        os.fsync(fh.fileno())
    err = proc.stderr.read().decode("utf-8", "replace").strip()
    if proc.wait() != 0 or total == 0:
        msg = err or "empty stream"
        raise SystemExit(f"error: safety backup failed: {msg}")
    chk = sqlite3.connect(Path(tmp).resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
    try:
        res = chk.execute("PRAGMA integrity_check").fetchone()
        if not res or res[0] != "ok":
            raise SystemExit(f"error: safety backup integrity_check failed: {res}")
    finally:
        chk.close()
    os.link(tmp, out_path)
    os.unlink(tmp)
    tmp = None
finally:
    if fd >= 0:
        os.close(fd)
    if tmp is not None:
        try: os.unlink(tmp)
        except OSError: pass
' "$DB_PATH" "$SAFETY_BACKUP"
    echo "safety backup of previous DB saved and verified: $SAFETY_BACKUP"
fi

DB_DIR=$(dirname "$DB_PATH")
[ -d "$DB_DIR" ] || install -d -m 0700 -o notesapp -g notesapp "$DB_DIR"
DB_REPLACED=1
stream_install_db_as_notesapp "$STAGED_DB" "$DB_PATH"

if [ "$WAS_ACTIVE" -eq 1 ] || { command -v systemctl >/dev/null 2>&1 && systemctl is-enabled --quiet notes-webapp 2>/dev/null; }; then
    systemctl start notes-webapp
    ok=0
    for i in $(seq 1 30); do
        svc_state=$(systemctl show -p ActiveState --value notes-webapp 2>/dev/null || true)
        if [ "$svc_state" = "active" ]; then
            probe_ok=$(/usr/bin/python3 -I -c '
import json, sys, urllib.error, urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
tok = "A" * 43
req = urllib.request.Request(
    f"http://127.0.0.1:{sys.argv[1]}/api/auth/me",
    headers={"Cookie": f"__Host-notes_sid={tok}; notes_sid={tok}", "Accept": "application/json"},
)
try:
    with opener.open(req, timeout=2):
        print(0)
except urllib.error.HTTPError as e:
    try:
        body = e.read(4096).decode("utf-8", "replace")
    finally:
        e.close()
    if e.code == 401:
        try:
            data = json.loads(body)
            print(1 if isinstance(data, dict) and data.get("code") == "UNAUTHORIZED" else 0)
        except ValueError:
            print(0)
    else:
        print(0)
except Exception:
    print(0)
' "$ENV_PORT" 2>/dev/null || echo 0)
            if [ "$probe_ok" = 1 ]; then ok=1; break; fi
        fi
        sleep 1
    done
    [ "$ok" = 1 ] || { echo "error: notes-webapp did not become ready after restore; rolling back..." >&2; exit 1; }
fi

ROLLBACK_ACTIVE=0
if [ "$KEEP_SESSIONS" -eq 1 ]; then
    echo "database restored from $BACKUP_SRC (existing sessions kept)."
else
    echo "database restored from $BACKUP_SRC (previous sessions revoked; users must log in again)."
fi
