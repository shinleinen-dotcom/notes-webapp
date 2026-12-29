#!/bin/bash
# Creates a consistent online SQLite backup of notes-webapp (no sqlite3 CLI required).
# Usage: sudo bash backup.sh [--force] [OUTPUT_PATH]
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

usage() {
    cat <<'EOF'
Usage: sudo bash backup.sh [--force] [OUTPUT_PATH]

Creates a consistent online backup of the notes-webapp SQLite database using
Python's sqlite3 backup + serialize API (zero privileged writes inside the
unprivileged DB directory) and verifies the published copy with PRAGMA integrity_check.

Default output: /var/backups/notes-webapp/notes-YYYY-MM-DD_HHMMSS-<pid>.db
EOF
}

FORCE=0
OUT_PATH=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --force)
            FORCE=1
            shift
            ;;
        --)
            shift
            if [ "$#" -gt 1 ]; then
                echo "error: too many arguments" >&2
                usage >&2
                exit 2
            fi
            if [ "$#" -eq 1 ]; then
                [ -z "$OUT_PATH" ] || { echo "error: multiple output paths given" >&2; exit 2; }
                OUT_PATH="$1"
                shift
            fi
            ;;
        -*)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
        *)
            [ -z "$OUT_PATH" ] || { echo "error: multiple output paths given" >&2; exit 2; }
            OUT_PATH="$1"
            shift
            ;;
    esac
done

if [ -n "$OUT_PATH" ]; then
    case "$OUT_PATH" in
        -*) echo "error: output path must not start with '-'" >&2; exit 2 ;;
        */) echo "error: output path must be a file, not a directory" >&2; exit 2 ;;
    esac
fi

[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }

# Acquire shared lock in a root-only directory so backup does not overlap with restore/upgrade/uninstall.
install -d -m 0700 -o root -g root /run/notes-webapp
exec 9>/run/notes-webapp/ops.lock
flock -s -w 60 9 || { echo "error: another notes-webapp maintenance operation is in progress" >&2; exit 1; }

if [ -n "$OUT_PATH" ]; then
    if [ -d "$OUT_PATH" ]; then
        echo "error: destination is a directory: $OUT_PATH" >&2
        exit 2
    fi
    if [ -e "$OUT_PATH" ] && [ "$FORCE" -ne 1 ]; then
        echo "error: destination already exists: $OUT_PATH (use --force to overwrite)" >&2
        exit 1
    fi
fi

NOTES_ENV=/etc/notes-webapp/notes.env
ENV_NOTES_DB=""
if [ -f "$NOTES_ENV" ] && [ -f /opt/notes-webapp/server/envfile.py ]; then
    ENV_NOTES_DB=$(/usr/bin/python3 -I -c '
import sys
sys.path.insert(0, "/opt/notes-webapp/server")
import envfile
d = envfile.parse_env_file(sys.argv[1], strict=True)
print(d.get("NOTES_DB") or d.get("DB_PATH") or "")
' "$NOTES_ENV")
fi
DB_PATH=${NOTES_DB:-${ENV_NOTES_DB:-/var/lib/notes-webapp/notes.db}}

case "$DB_PATH" in
    /*) ;;
    *) echo "error: database path must be absolute: $DB_PATH" >&2; exit 1 ;;
esac
if [ ! -f "$DB_PATH" ]; then
    echo "error: database file not found: $DB_PATH" >&2
    exit 1
fi
id notesapp >/dev/null 2>&1 || { echo "error: system user 'notesapp' not found" >&2; exit 1; }

if [ -z "$OUT_PATH" ]; then
    if [ ! -d /var/backups/notes-webapp ]; then
        install -d -m 0700 -o root -g root /var/backups/notes-webapp
    fi
    OUT_PATH="/var/backups/notes-webapp/notes-$(date +%Y-%m-%d_%H%M%S)-$$.db"
fi

# Stream a consistent SQLite snapshot from `notesapp` over a pipe directly into a
# root-owned 0600 temp file (never create/chown files inside DB_DIR), verify
# PRAGMA integrity_check on the root-owned copy, then publish atomically.
/usr/bin/python3 -I -c '
import errno, os, sqlite3, subprocess, sys, tempfile
from pathlib import Path

db_path, out_path, force = sys.argv[1], sys.argv[2], sys.argv[3] == "1"

# Refuse overwriting the live DB (either configured or realpath) or its WAL/SHM sidecars, even with --force.
db_abs = os.path.abspath(db_path)
db_real = os.path.realpath(db_path)
out_abs = os.path.abspath(out_path)
out_parent_real = os.path.realpath(os.path.dirname(out_abs))
out_real = os.path.join(out_parent_real, os.path.basename(out_abs))
forbidden = set()
for base in (db_abs, db_real):
    forbidden.update({base, base + "-wal", base + "-shm", base + "-journal"})
if out_abs in forbidden or out_real in forbidden:
    raise SystemExit(f"error: refusing to write backup over live database path: {out_path}")

# Create missing parent dirs without altering permissions of any existing directory (e.g. /tmp).
out_dir = os.path.dirname(out_abs)
if not os.path.isdir(out_dir):
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
if not force and os.path.lexists(out_abs):
    raise SystemExit(f"error: destination already exists: {out_path} (use --force to overwrite)")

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

tmp_path = None
try:
    fd, tmp_path = tempfile.mkstemp(prefix=".notes-bak.", suffix=".tmp", dir=out_dir)
    try:
        os.fchmod(fd, 0o600)
        os.fchown(fd, 0, 0)
        proc = subprocess.Popen(
            ["runuser", "-u", "notesapp", "--", "/usr/bin/python3", "-I", "-c", child_code, db_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        total = 0
        with os.fdopen(fd, "wb") as out_fh:
            fd = -1
            assert proc.stdout is not None
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                out_fh.write(chunk)
                total += len(chunk)
            out_fh.flush()
            os.fsync(out_fh.fileno())
        err_bytes = proc.stderr.read() if proc.stderr else b""
        rc = proc.wait()
        if rc != 0:
            msg = err_bytes.decode("utf-8", "replace").strip() or f"backup worker exited {rc}"
            raise SystemExit(f"error: {msg}")
        if total == 0:
            raise SystemExit("error: backup produced 0 bytes")
    finally:
        if fd >= 0:
            os.close(fd)

    # Verify the exact root-owned file before publishing it.
    uri = Path(tmp_path).resolve().as_uri() + "?mode=ro"
    chk = sqlite3.connect(uri, uri=True, timeout=10)
    try:
        res = chk.execute("PRAGMA integrity_check").fetchone()
        if not res or res[0] != "ok":
            raise SystemExit(f"error: integrity_check failed on backup: {res}")
    finally:
        chk.close()

    if force:
        os.replace(tmp_path, out_abs)
        tmp_path = None
    else:
        try:
            os.link(tmp_path, out_abs)
        except FileExistsError:
            raise SystemExit(f"error: destination already exists: {out_path} (use --force to overwrite)") from None
        except OSError as exc:
            raise SystemExit(
                f"error: destination filesystem does not support atomic non-overwriting publish ({exc}); "
                "use a local Linux filesystem or pass --force explicitly"
            ) from None
        os.unlink(tmp_path)
        tmp_path = None
finally:
    if tmp_path is not None:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
' "$DB_PATH" "$OUT_PATH" "$FORCE"

SIZE=$(wc -c < "$OUT_PATH" | tr -d ' ')
echo "backup created and verified (integrity_check=ok): $OUT_PATH ($SIZE bytes)"
