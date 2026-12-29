#!/bin/bash
# Removes notes-webapp installed by install.sh.
# Usage: sudo bash uninstall.sh [--keep-data | --purge-data] [--restore-caddy] [--yes]
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

usage() {
    cat <<'EOF'
Usage: sudo bash uninstall.sh [OPTIONS]

Options:
  --keep-data       Keep database, backups and /etc/notes-webapp/notes.env (default)
  --purge-data      Delete database, backups, config and (if created by install.sh) user 'notesapp'
  --restore-caddy   Restore /etc/caddy/Caddyfile (if managed by notes-webapp) and remove managed ufw rules
  --yes             Skip confirmation prompts
  -h, --help        Show this help

System packages (python3-flask, gunicorn, caddy, fail2ban) are NOT removed.
EOF
}

DATA_MODE=""
RESTORE_CADDY=0
ASSUME_YES=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --keep-data)
            [ "$DATA_MODE" != "purge" ] || { echo "error: --keep-data and --purge-data are mutually exclusive" >&2; exit 2; }
            DATA_MODE="keep"
            shift
            ;;
        --purge-data)
            [ "$DATA_MODE" != "keep" ] || { echo "error: --keep-data and --purge-data are mutually exclusive" >&2; exit 2; }
            DATA_MODE="purge"
            shift
            ;;
        --restore-caddy)
            RESTORE_CADDY=1
            shift
            ;;
        --yes)
            ASSUME_YES=1
            shift
            ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done
[ -n "$DATA_MODE" ] || DATA_MODE="keep"

[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }

# Serialize in a root-only lock directory against install.sh, restore.sh and backup.sh.
install -d -m 0700 -o root -g root /run/notes-webapp
exec 9>/run/notes-webapp/ops.lock
flock -w 60 9 || { echo "error: another notes-webapp maintenance operation is in progress" >&2; exit 1; }

SRC=$(cd "$(dirname "$0")" && pwd)
ENVFILE_DIR=""
if [ -f "$SRC/server/envfile.py" ]; then
    ENVFILE_DIR="$SRC/server"
elif [ -f /opt/notes-webapp/server/envfile.py ]; then
    ENVFILE_DIR=/opt/notes-webapp/server
fi

NOTES_ENV=/etc/notes-webapp/notes.env
CUSTOM_DB=""
ENV_PARSE_WARN=0
if [ -f "$NOTES_ENV" ]; then
    if [ -n "$ENVFILE_DIR" ]; then
        if CONFIGURED_DB=$(/usr/bin/python3 -I -c '
import sys
sys.path.insert(0, sys.argv[1])
import envfile
d = envfile.parse_env_file(sys.argv[2], strict=True)
print(d.get("NOTES_DB") or d.get("DB_PATH") or "")
' "$ENVFILE_DIR" "$NOTES_ENV"); then
            if [ -n "$CONFIGURED_DB" ]; then
                case "$CONFIGURED_DB" in
                    /var/lib/notes-webapp/*) ;;
                    *) CUSTOM_DB="$CONFIGURED_DB" ;;
                esac
            fi
        else
            ENV_PARSE_WARN=1
        fi
    else
        ENV_PARSE_WARN=1
    fi
fi

MANAGED_UFW_FILE=/etc/notes-webapp/.managed-ufw
CREATED_USER_MARKER=/etc/notes-webapp/.created-user
CREATED_USER_BY_US=0
[ -f "$CREATED_USER_MARKER" ] && CREATED_USER_BY_US=1
MANAGED_UFW_PORTS=()
if [ -f "$MANAGED_UFW_FILE" ]; then
    while IFS= read -r p; do
        [ -n "$p" ] && MANAGED_UFW_PORTS+=("$p")
    done < "$MANAGED_UFW_FILE"
fi

if [ "$DATA_MODE" = "purge" ] && [ "$ASSUME_YES" -ne 1 ]; then
    if [ ! -t 0 ]; then
        echo "error: --purge-data requires confirmation or --yes in non-interactive mode" >&2
        exit 2
    fi
    echo "WARNING: This will permanently DELETE:"
    echo "  - /var/lib/notes-webapp"
    echo "  - /var/backups/notes-webapp"
    echo "  - /etc/notes-webapp"
    [ "$CREATED_USER_BY_US" -eq 1 ] && echo "  - system user 'notesapp'"
    [ -n "$CUSTOM_DB" ] && echo "  (custom DB outside /var/lib/notes-webapp will NOT be deleted: $CUSTOM_DB)"
    printf "Type DELETE to confirm: "
    IFS= read -r CONFIRM
    if [ "$CONFIRM" != "DELETE" ]; then
        echo "aborted"
        exit 1
    fi
elif [ "$ASSUME_YES" -ne 1 ] && [ -t 0 ]; then
    printf "Uninstall notes-webapp service and /opt/notes-webapp? Data will be kept. [y/N]: "
    IFS= read -r ANS
    case "$ANS" in
        y|Y|yes|YES) ;;
        *) echo "aborted"; exit 1 ;;
    esac
fi

# Pre-validate Caddy restore plan BEFORE stopping/removing the application so a bad backup never leaves a broken proxy.
CADDYFILE=/etc/caddy/Caddyfile
CADDY_BAK=/etc/caddy/Caddyfile.notes-webapp.bak
MARKER="# Managed by notes-webapp install.sh"
IS_OUR_CADDY=0
if [ -f "$CADDYFILE" ] && [ ! -L "$CADDYFILE" ]; then
    FIRST_LINE=$(head -n 1 "$CADDYFILE" 2>/dev/null || true)
    [ "$FIRST_LINE" = "$MARKER" ] && IS_OUR_CADDY=1
fi
DO_CADDY=0
if [ "$IS_OUR_CADDY" -eq 1 ]; then
    DO_CADDY="$RESTORE_CADDY"
    if [ "$DO_CADDY" -eq 0 ] && [ "$ASSUME_YES" -eq 0 ] && [ -t 0 ]; then
        if [ -f "$CADDY_BAK" ] && [ ! -L "$CADDY_BAK" ]; then
            printf "Restore previous Caddyfile from %s? [Y/n]: " "$CADDY_BAK"
        else
            printf "Disable notes-webapp Caddyfile (move to %s.removed)? [y/N]: " "$CADDYFILE"
        fi
        IFS= read -r CANS
        case "$CANS" in
            n|N|no|NO) DO_CADDY=0 ;;
            y|Y|yes|YES) DO_CADDY=1 ;;
            "") [ -f "$CADDY_BAK" ] && DO_CADDY=1 || DO_CADDY=0 ;;
            *) DO_CADDY=0 ;;
        esac
    fi
    if [ "$DO_CADDY" -eq 1 ] && [ -f "$CADDY_BAK" ] && [ ! -L "$CADDY_BAK" ]; then
        if command -v caddy >/dev/null 2>&1 && ! caddy validate --config "$CADDY_BAK" --adapter caddyfile >/dev/null 2>&1; then
            echo "error: backup Caddyfile failed validation ($CADDY_BAK); aborting before removing application" >&2
            exit 1
        fi
    fi
fi

is_service_stopped() {
    local state
    state=$(systemctl show -p ActiveState --value "$1" 2>/dev/null || true)
    [ "$state" = "inactive" ] || [ "$state" = "failed" ]
}

# Stop and verify systemd units are actually stopped before touching files or DB.
if command -v systemctl >/dev/null 2>&1; then
    if ! is_service_stopped notes-webapp; then
        systemctl stop notes-webapp
        if ! is_service_stopped notes-webapp; then
            echo "error: failed to confirm notes-webapp stopped; aborting uninstall" >&2
            exit 1
        fi
    fi
    if systemctl is-enabled --quiet notes-webapp 2>/dev/null; then
        systemctl disable notes-webapp >/dev/null 2>&1 || true
    fi
    if systemctl list-unit-files notes-backup.timer >/dev/null 2>&1; then
        systemctl disable --now notes-backup.timer >/dev/null 2>&1 || true
    fi
    if ! is_service_stopped notes-backup.service; then
        systemctl stop notes-backup.service
        if ! is_service_stopped notes-backup.service; then
            echo "error: failed to confirm notes-backup.service stopped; aborting uninstall" >&2
            exit 1
        fi
    fi
fi
rm -f /etc/systemd/system/notes-webapp.service /etc/systemd/system/notes-backup.service /etc/systemd/system/notes-backup.timer
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    systemctl reset-failed notes-webapp notes-backup >/dev/null 2>&1 || true
fi

# Remove application files and CLIs.
rm -rf /opt/notes-webapp /usr/local/sbin/notes-admin /usr/local/sbin/notes-backup /etc/notes-webapp/examples

# Remove fail2ban rules if present.
F2B_CHANGED=0
for f in /etc/fail2ban/filter.d/notes-webapp.conf /etc/fail2ban/jail.d/notes-webapp.local; do
    if [ -f "$f" ]; then
        rm -f "$f"
        F2B_CHANGED=1
    fi
done
if [ "$F2B_CHANGED" = 1 ] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet fail2ban; then
    if ! systemctl reload fail2ban >/dev/null 2>&1; then
        systemctl restart fail2ban || echo "warning: fail2ban restart failed; check 'systemctl status fail2ban'" >&2
    fi
fi

# Apply pre-validated Caddyfile restoration if selected.
if [ "$IS_OUR_CADDY" -eq 1 ]; then
    if [ "$DO_CADDY" -eq 1 ]; then
        if [ -f "$CADDY_BAK" ] && [ ! -L "$CADDY_BAK" ]; then
            CADDY_PREV_TMP=$(mktemp /tmp/notes.Caddyfile.prev.XXXXXX)
            cp -a "$CADDYFILE" "$CADDY_PREV_TMP"
            cp -a "$CADDY_BAK" "$CADDYFILE"
            if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet caddy; then
                if systemctl restart caddy; then
                    rm -f "$CADDY_BAK" "$CADDY_PREV_TMP"
                    echo "restored $CADDYFILE from backup"
                else
                    cp -a "$CADDY_PREV_TMP" "$CADDYFILE" || true
                    rm -f "$CADDY_PREV_TMP"
                    echo "error: 'systemctl restart caddy' failed after restoring $CADDY_BAK; previous file kept" >&2
                    exit 1
                fi
            else
                rm -f "$CADDY_BAK" "$CADDY_PREV_TMP"
                echo "restored $CADDYFILE from backup"
            fi
        else
            mv -f "$CADDYFILE" "${CADDYFILE}.removed"
            if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet caddy; then
                systemctl stop caddy || echo "warning: could not stop caddy service" >&2
            fi
            echo "moved $CADDYFILE to ${CADDYFILE}.removed"
        fi
        if [ "${#MANAGED_UFW_PORTS[@]}" -gt 0 ] && command -v ufw >/dev/null 2>&1; then
            UFW_REMOVED=()
            UFW_FAILED=()
            for p in "${MANAGED_UFW_PORTS[@]}"; do
                if ufw delete allow "$p" >/dev/null 2>&1; then
                    UFW_REMOVED+=("$p")
                else
                    UFW_FAILED+=("$p")
                fi
            done
            if [ "${#UFW_FAILED[@]}" -eq 0 ]; then
                rm -f "$MANAGED_UFW_FILE"
            else
                printf '%s\n' "${UFW_FAILED[@]}" > "$MANAGED_UFW_FILE"
                chmod 0600 "$MANAGED_UFW_FILE"
                echo "warning: could not remove ufw rules: ${UFW_FAILED[*]}" >&2
            fi
            [ "${#UFW_REMOVED[@]}" -gt 0 ] && echo "removed ufw rules added by notes-webapp: ${UFW_REMOVED[*]}"
        fi
    else
        echo "note: $CADDYFILE is still managed by notes-webapp (re-run with --restore-caddy or edit manually)"
        [ "${#MANAGED_UFW_PORTS[@]}" -gt 0 ] && echo "note: ufw rules opened by notes-webapp remain active: ${MANAGED_UFW_PORTS[*]}"
    fi
elif [ -L "$CADDYFILE" ]; then
    echo "note: $CADDYFILE is a symlink and was left untouched"
elif [ -f "$CADDYFILE" ]; then
    echo "note: $CADDYFILE was not managed by notes-webapp and was left untouched"
fi

if [ "$DATA_MODE" = "purge" ]; then
    rm -rf /var/lib/notes-webapp /var/lib/notes-backup /var/backups/notes-webapp
    USER_DELETED_OK=1
    if [ "$CREATED_USER_BY_US" -eq 1 ]; then
        if id notesapp >/dev/null 2>&1; then
            if ! userdel notesapp; then
                USER_DELETED_OK=0
                echo "warning: could not delete system user 'notesapp' (keeping $CREATED_USER_MARKER for retry)" >&2
            fi
        fi
    elif id notesapp >/dev/null 2>&1; then
        echo "note: system user 'notesapp' was not created by install.sh and was left intact"
    fi
    if [ "$USER_DELETED_OK" -eq 1 ]; then
        rm -rf /etc/notes-webapp
    else
        rm -f /etc/notes-webapp/notes.env /etc/notes-webapp/.managed-ufw
    fi
    if [ "$ENV_PARSE_WARN" -eq 1 ]; then
        echo "notes-webapp removed. WARNING: could not parse previous $NOTES_ENV; verify any custom DB path manually."
    elif [ -n "$CUSTOM_DB" ]; then
        echo "notes-webapp removed. WARNING: custom database outside /var/lib/notes-webapp was NOT deleted: $CUSTOM_DB"
    else
        echo "notes-webapp and all its data have been removed."
    fi
else
    echo "notes-webapp removed. Data and config preserved in /var/lib/notes-webapp, /var/backups/notes-webapp and /etc/notes-webapp/notes.env"
fi
echo "note: apt packages (python3-flask, gunicorn, python3-cryptography, caddy, fail2ban) were not removed."
