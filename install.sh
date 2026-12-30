#!/bin/bash
# Standalone installer/updater for notes-webapp on Ubuntu 24.04+ / Debian 13+ (systemd).
# Usage: sudo bash install.sh [OPTIONS]
# Uses only system apt packages (python3-flask, gunicorn, optionally caddy / fail2ban).
# Requires python3 to be present on the host.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

usage() {
    cat <<'EOF'
Usage: sudo bash install.sh [OPTIONS]

Modes (optional — auto-detected or asked interactively):
  --mode caddy|proxy|local   Web server / HTTPS mode
  --upgrade                  Upgrade existing installation keeping config and DB
  -y, --yes                  Zero-prompt express install/upgrade using smart defaults

Options:
  --domain DOMAIN            Domain for Caddy auto-HTTPS (implies --mode caddy)
  --ip IP                    Server IPv4/IPv6 for Caddy HTTPS on port 443 only (implies --mode caddy)
  --email EMAIL              Optional ACME account contact email (requires --domain)
  --no-http                  Disable Caddy port 80 & ACME HTTP-01 (use HTTPS port 443 / TLS-ALPN-01 only)
  --open-firewall            Allow required Caddy port(s) in active ufw (default in caddy mode)
  --no-firewall              Do not modify ufw rules (only print reminder if needed)
  --subpath /PATH            Mount behind a subpath (e.g. /notes); '/' or omitted means site root
  --port PORT                Localhost port for Gunicorn (1024-65535; default: auto from 8081)
  --cookie-secure 0|1        Override COOKIE_SECURE (default: 1 for caddy/proxy, 0 for local)
  --with-fail2ban            Install and configure fail2ban (ignored in local mode)
  --admin-user USERNAME      First user login if DB has no users (default in -y mode: admin)
  --admin-password-stdin     Read first user password from stdin (requires --admin-user)
  --skip-user                Do not create the first user during install
  --non-interactive          Fail instead of prompting when required options are missing;
                             does not auto-create 'admin' unless --admin-user or -y is passed
  -h, --help                 Show this help

Examples:
  sudo bash install.sh                                       # interactive (defaults on Enter)
  sudo bash install.sh -y --domain notes.example.com         # unattended domain HTTPS install
  sudo bash install.sh -y                                    # unattended auto-detect install/upgrade
  sudo bash install.sh --domain notes.example.com --no-http  # domain HTTPS on port 443 only
  sudo bash install.sh --mode proxy --subpath /notes         # behind existing Nginx/Caddy
  sudo bash install.sh --mode local                          # local HTTP only (127.0.0.1:8081)
  sudo bash install.sh --upgrade                             # upgrade keeping settings and DB
EOF
}

require_value() {
    local flag="$1"
    local val="${2-}"
    if [ -z "$val" ]; then
        echo "error: $flag requires a value" >&2
        exit 2
    fi
    case "$val" in
        -*) echo "error: invalid value for $flag: $val" >&2; exit 2 ;;
    esac
}

MODE=""
DO_UPGRADE=0
EXPRESS_YES=0
DOMAIN=""
SERVER_IP=""
ACME_EMAIL=""
NO_HTTP=0
FW_ACTION=""
SUBPATH=""
SUBPATH_SET=0
PORT=""
PORT_EXPLICIT=0
COOKIE_SECURE_OPT=""
WITH_FAIL2BAN=0
ADMIN_USER=""
ADMIN_PW_STDIN=0
SKIP_USER=0
NON_INTERACTIVE=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        -y|--yes) EXPRESS_YES=1; shift ;;
        --mode)
            [ "$#" -ge 2 ] || { echo "error: --mode requires a value" >&2; exit 2; }
            require_value --mode "$2"
            [ -z "$MODE" ] || { echo "error: --mode specified more than once" >&2; exit 2; }
            MODE="$2"; shift 2 ;;
        --upgrade)
            DO_UPGRADE=1; shift ;;
        --domain)
            [ "$#" -ge 2 ] || { echo "error: --domain requires a value" >&2; exit 2; }
            require_value --domain "$2"
            [ -z "$DOMAIN" ] || { echo "error: --domain specified more than once" >&2; exit 2; }
            DOMAIN="$2"; shift 2 ;;
        --ip)
            [ "$#" -ge 2 ] || { echo "error: --ip requires a value" >&2; exit 2; }
            require_value --ip "$2"
            [ -z "$SERVER_IP" ] || { echo "error: --ip specified more than once" >&2; exit 2; }
            SERVER_IP="$2"; shift 2 ;;
        --email)
            [ "$#" -ge 2 ] || { echo "error: --email requires a value" >&2; exit 2; }
            require_value --email "$2"
            [ -z "$ACME_EMAIL" ] || { echo "error: --email specified more than once" >&2; exit 2; }
            ACME_EMAIL="$2"; shift 2 ;;
        --no-http) NO_HTTP=1; shift ;;
        --open-firewall)
            [ "$FW_ACTION" != "no" ] || { echo "error: --open-firewall and --no-firewall are mutually exclusive" >&2; exit 2; }
            FW_ACTION="open"; shift ;;
        --no-firewall)
            [ "$FW_ACTION" != "open" ] || { echo "error: --open-firewall and --no-firewall are mutually exclusive" >&2; exit 2; }
            FW_ACTION="no"; shift ;;
        --subpath)
            [ "$#" -ge 2 ] || { echo "error: --subpath requires a value" >&2; exit 2; }
            require_value --subpath "$2"
            [ "$SUBPATH_SET" -eq 0 ] || { echo "error: --subpath specified more than once" >&2; exit 2; }
            SUBPATH="$2"; SUBPATH_SET=1; shift 2 ;;
        --port)
            [ "$#" -ge 2 ] || { echo "error: --port requires a value" >&2; exit 2; }
            require_value --port "$2"
            [ -z "$PORT" ] || { echo "error: --port specified more than once" >&2; exit 2; }
            PORT="$2"; PORT_EXPLICIT=1; shift 2 ;;
        --cookie-secure)
            [ "$#" -ge 2 ] || { echo "error: --cookie-secure requires a value" >&2; exit 2; }
            require_value --cookie-secure "$2"
            [ -z "$COOKIE_SECURE_OPT" ] || { echo "error: --cookie-secure specified more than once" >&2; exit 2; }
            COOKIE_SECURE_OPT="$2"; shift 2 ;;
        --with-fail2ban) WITH_FAIL2BAN=1; shift ;;
        --admin-user)
            [ "$#" -ge 2 ] || { echo "error: --admin-user requires a value" >&2; exit 2; }
            require_value --admin-user "$2"
            [ -z "$ADMIN_USER" ] || { echo "error: --admin-user specified more than once" >&2; exit 2; }
            ADMIN_USER="$2"; shift 2 ;;
        --admin-password-stdin) ADMIN_PW_STDIN=1; shift ;;
        --skip-user) SKIP_USER=1; shift ;;
        --non-interactive) NON_INTERACTIVE=1; shift ;;
        *)
            echo "error: unknown option: $1" >&2
            usage >&2
            exit 2 ;;
    esac
done

# Normalize `--subpath /` to root (empty string).
if [ "$SUBPATH_SET" -eq 1 ] && [ "$SUBPATH" = "/" ]; then
    SUBPATH=""
fi

# --- Up-front argument validation (before root check / apt / prompts)
if [ "$DO_UPGRADE" -eq 1 ] && [ -n "$MODE" ]; then
    echo "error: --upgrade and --mode are mutually exclusive" >&2; exit 2
fi
if [ -n "$MODE" ]; then
    case "$MODE" in
        caddy|proxy|local) ;;
        *) echo "error: --mode must be one of: caddy, proxy, local" >&2; exit 2 ;;
    esac
fi
if [ "$DO_UPGRADE" -eq 1 ]; then
    if [ -n "$DOMAIN" ] || [ -n "$SERVER_IP" ] || [ -n "$ACME_EMAIL" ] || [ "$NO_HTTP" -eq 1 ] || [ -n "$FW_ACTION" ] || [ "$SUBPATH_SET" -eq 1 ] || [ -n "$PORT" ] || [ -n "$COOKIE_SECURE_OPT" ]; then
        echo "error: --upgrade preserves existing settings; use --mode to change web server/port/subpath options" >&2
        exit 2
    fi
fi
if [ -n "$DOMAIN" ] && [ -n "$SERVER_IP" ]; then
    echo "error: --domain and --ip are mutually exclusive" >&2; exit 2
fi
if [ -n "$MODE" ] && [ "$MODE" != "caddy" ]; then
    if [ -n "$DOMAIN" ] || [ -n "$SERVER_IP" ] || [ -n "$ACME_EMAIL" ] || [ "$NO_HTTP" -eq 1 ] || [ -n "$FW_ACTION" ]; then
        echo "error: --domain, --ip, --email, --no-http and firewall flags are only valid with --mode caddy" >&2; exit 2
    fi
fi
if [ -n "$ACME_EMAIL" ] && [ -z "$DOMAIN" ]; then
    echo "error: --email requires --domain" >&2; exit 2
fi
# Passing --domain or --ip implies --mode caddy so users don't have to type both.
if [ -z "$MODE" ] && [ "$DO_UPGRADE" -eq 0 ] && { [ -n "$DOMAIN" ] || [ -n "$SERVER_IP" ]; }; then
    MODE="caddy"
fi
if [ "$MODE" = "local" ] && [ -n "$SUBPATH" ]; then
    echo "error: --subpath is not applicable in --mode local" >&2; exit 2
fi
if [ -n "$COOKIE_SECURE_OPT" ] && [ "$COOKIE_SECURE_OPT" != "0" ] && [ "$COOKIE_SECURE_OPT" != "1" ]; then
    echo "error: --cookie-secure must be 0 or 1" >&2; exit 2
fi
if [ "$ADMIN_PW_STDIN" -eq 1 ] && [ -z "$ADMIN_USER" ]; then
    echo "error: --admin-password-stdin requires --admin-user" >&2; exit 2
fi
if [ "$SKIP_USER" -eq 1 ] && [ -n "$ADMIN_USER" ]; then
    echo "error: --skip-user and --admin-user are mutually exclusive" >&2; exit 2
fi

PY_BIN=$(command -v python3 || true)
[ -n "$PY_BIN" ] || { echo "error: python3 is required before running install.sh" >&2; exit 1; }

validate_value() {
    "$PY_BIN" -I -c '
import ipaddress, re, sys
kind, val = sys.argv[1], sys.argv[2]
if kind == "port":
    ok = val.isascii() and val.isdigit() and 1 <= len(val) <= 5 and 1024 <= int(val) <= 65535
elif kind == "username":
    ok = bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,31}", val))
elif kind == "domain":
    if len(val) > 253 or "." not in val or not re.fullmatch(r"[A-Za-z0-9.-]+", val):
        ok = False
    else:
        try:
            ipaddress.ip_address(val)
            ok = False  # bare IP must use --ip
        except ValueError:
            labels = val.split(".")
            ok = all(1 <= len(lb) <= 63 and lb[0] != "-" and lb[-1] != "-" for lb in labels)
elif kind == "ip":
    if "%" in val or not val.isascii():
        ok = False
    else:
        try:
            ipaddress.ip_address(val)
            ok = True
        except ValueError:
            ok = False
elif kind == "email":
    ok = len(val) <= 254 and bool(re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", val))
elif kind == "subpath":
    ok = (
        bool(re.fullmatch(r"/[A-Za-z0-9][A-Za-z0-9_-]*(?:/[A-Za-z0-9][A-Za-z0-9_-]*)*", val))
        and val != "/api"
        and not val.startswith("/api/")
    )
else:
    ok = False
sys.exit(0 if ok else 1)
' "$1" "$2"
}

[ -z "$PORT" ] || validate_value port "$PORT" || { echo "error: invalid --port (must be ASCII integer 1024-65535)" >&2; exit 2; }
[ -z "$ADMIN_USER" ] || validate_value username "$ADMIN_USER" || { echo "error: invalid --admin-user (3-32 chars, starts with A-Za-z0-9, allowed _ . -)" >&2; exit 2; }
[ -z "$DOMAIN" ] || validate_value domain "$DOMAIN" || { echo "error: invalid --domain (use FQDN without http://, port or path; for IP use --ip)" >&2; exit 2; }
[ -z "$SERVER_IP" ] || validate_value ip "$SERVER_IP" || { echo "error: invalid --ip address (IPv4 or IPv6 without zone/scope)" >&2; exit 2; }
[ -z "$ACME_EMAIL" ] || validate_value email "$ACME_EMAIL" || { echo "error: invalid --email address" >&2; exit 2; }
if [ -n "$SUBPATH" ]; then
    validate_value subpath "$SUBPATH" || { echo "error: invalid --subpath (example: /notes; no trailing slash, not /api)" >&2; exit 2; }
fi

ADMIN_PW=""
if [ "$ADMIN_PW_STDIN" -eq 1 ]; then
    IFS= read -r ADMIN_PW || true
    ADMIN_PW="${ADMIN_PW%$'\r'}"
    printf '%s\n' "$ADMIN_PW" | "$PY_BIN" -I -c '
import sys
pw = sys.stdin.readline().rstrip("\r\n")
try:
    b = pw.encode("utf-8")
except UnicodeEncodeError:
    sys.exit(1)
sys.exit(0 if 8 <= len(pw) <= 128 and len(b) <= 512 else 1)
' || { echo "error: password from stdin must be 8-128 characters" >&2; exit 2; }
fi

[ "$(id -u)" -eq 0 ] || { echo "error: run with sudo" >&2; exit 1; }

SRC=$(cd "$(dirname "$0")" && pwd)
for req in server/app.py server/backup.py server/envfile.py server/manage.py public/index.html deploy/notes-admin deploy/notes-backup deploy/notes-backup.service.template deploy/notes-backup.timer deploy/backup.env.template deploy/notes-webapp.service.template deploy/notes.env.template; do
    [ -f "$SRC/$req" ] || { echo "error: missing $req in $SRC" >&2; exit 1; }
done
if [ -n "$(find "$SRC/public" "$SRC/server" "$SRC/deploy" -type l -print -quit)" ]; then
    echo "error: refusing to install: symlinks found under public/, server/ or deploy/" >&2
    exit 1
fi
[ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 || {
    echo "error: systemd is required to run notes-webapp as a service" >&2
    exit 1
}

# Serialize in a root-only lock directory against concurrent install.sh / uninstall.sh / restore.sh / backup.sh runs.
install -d -m 0700 -o root -g root /run/notes-webapp
exec 9>/run/notes-webapp/ops.lock
flock -w 60 9 || { echo "error: another notes-webapp maintenance operation is in progress" >&2; exit 1; }

ENV_FILE=/etc/notes-webapp/notes.env
EXISTING_INSTALL=0
[ -f "$ENV_FILE" ] && EXISTING_INSTALL=1

read_existing_env() {
    "$PY_BIN" -I -c '
import sys
sys.path.insert(0, sys.argv[1])
import envfile
print(envfile.parse_env_file(sys.argv[2], strict=True).get(sys.argv[3], sys.argv[4]))
' "$SRC/server" "$ENV_FILE" "$1" "$2"
}

read_existing_db() {
    if [ "$EXISTING_INSTALL" -eq 0 ]; then
        echo "/var/lib/notes-webapp/notes.db"
        return 0
    fi
    "$PY_BIN" -I -c '
import sys
sys.path.insert(0, sys.argv[1])
import envfile
d = envfile.parse_env_file(sys.argv[2], strict=True)
print(d.get("NOTES_DB") or d.get("DB_PATH") or "/var/lib/notes-webapp/notes.db")
' "$SRC/server" "$ENV_FILE"
}

is_service_stopped() {
    local state
    state=$(systemctl show -p ActiveState --value "$1" 2>/dev/null || true)
    [ "$state" = "inactive" ] || [ "$state" = "failed" ]
}

IS_TTY=0
[ -t 0 ] && [ "$NON_INTERACTIVE" -eq 0 ] && [ "$EXPRESS_YES" -eq 0 ] && IS_TTY=1

CADDYFILE=/etc/caddy/Caddyfile
CADDY_BAK_PERM=/etc/caddy/Caddyfile.notes-webapp.bak
CADDY_MARKER="# Managed by notes-webapp install.sh"

is_our_caddyfile() {
    [ -f "$CADDYFILE" ] && [ ! -L "$CADDYFILE" ] || return 1
    local first
    first=$(head -n 1 "$CADDYFILE" 2>/dev/null || true)
    [ "$first" = "$CADDY_MARKER" ]
}

is_caddyfile_manageable() {
    if [ -L "$CADDYFILE" ]; then
        return 1
    fi
    if [ ! -f "$CADDYFILE" ] || [ ! -s "$CADDYFILE" ]; then
        return 0
    fi
    if is_our_caddyfile; then
        return 0
    fi
    "$PY_BIN" -I -c '
import sys
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
    lines = [" ".join(ln.strip().split()) for ln in fh if ln.strip() and not ln.strip().startswith("#")]
# Only treat exact stock Ubuntu default (:80 block with root * /usr/share/caddy and file_server) as safe to replace.
ok = (
    len(lines) == 4
    and lines[0] == ":80 {"
    and lines[3] == "}"
    and set(lines[1:3]) == {"root * /usr/share/caddy", "file_server"}
)
sys.exit(0 if ok else 1)
' "$CADDYFILE"
}

port_in_use() {
    "$PY_BIN" -I -c '
import socket, sys
port = int(sys.argv[1])
for fam, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    try:
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(0.4)
        try:
            if s.connect_ex((host, port)) == 0:
                sys.exit(0)
        finally:
            s.close()
    except OSError:
        pass
sys.exit(1)
' "$1"
}

detect_existing_proxy() {
    if [ -e "$CADDYFILE" ] && ! is_caddyfile_manageable; then
        return 0
    fi
    for svc in nginx apache2 httpd haproxy traefik; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            return 0
        fi
    done
    # Also detect non-systemd / container listeners on 443 (unless it is our own managed Caddy).
    if ! is_our_caddyfile && port_in_use 443; then
        return 0
    fi
    return 1
}

detect_local_ip() {
    # Prints "<ip> <global|private>" using kernel routing table only (no packets sent).
    "$PY_BIN" -I -c '
import ipaddress, socket
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("192.0.2.1", 80))
    ip = s.getsockname()[0]
    s.close()
    obj = ipaddress.ip_address(ip)
    if not obj.is_loopback and not obj.is_link_local and not obj.is_unspecified:
        kind = "global" if obj.is_global else "private"
        print(f"{ip} {kind}")
except Exception:
    pass
' 2>/dev/null || true
}

# --- Resolve install/upgrade mode
if [ "$DO_UPGRADE" -eq 0 ] && [ -z "$MODE" ]; then
    if [ "$EXISTING_INSTALL" -eq 1 ]; then
        if [ "$IS_TTY" -eq 1 ]; then
            printf "Existing notes-webapp installation found. Upgrade keeping settings and DB? [Y/n]: "
            IFS= read -r ANS
            case "$ANS" in
                n|N|no|NO)
                    echo "Run again with --mode caddy|proxy|local to reconfigure."
                    exit 0
                    ;;
                *) DO_UPGRADE=1 ;;
            esac
        else
            echo "Existing installation detected; performing upgrade (preserving notes.env and DB)."
            DO_UPGRADE=1
        fi
    else
        HAS_EXISTING_PROXY=0
        detect_existing_proxy && HAS_EXISTING_PROXY=1
        if [ "$EXPRESS_YES" -eq 1 ]; then
            if [ "$HAS_EXISTING_PROXY" -eq 1 ]; then
                MODE="proxy"
                echo "Auto-detected existing web server/listener -> using --mode proxy (existing sites untouched)."
            else
                IP_INFO=$(detect_local_ip)
                AUTO_IP=${IP_INFO%% *}
                AUTO_KIND=${IP_INFO#* }
                if [ -n "$AUTO_IP" ] && [ "$AUTO_KIND" = "global" ]; then
                    MODE="caddy"
                    SERVER_IP="$AUTO_IP"
                    echo "Express install -> using --mode caddy --ip $SERVER_IP (HTTPS on port 443)."
                else
                    MODE="local"
                    if [ -n "$AUTO_IP" ]; then
                        echo "Express install -> detected private/NAT IP ($AUTO_IP); using --mode local. Pass --domain or --ip <public-ip> for public HTTPS."
                    else
                        echo "Express install -> no public IP found; using --mode local."
                    fi
                fi
            fi
        elif [ "$IS_TTY" -eq 0 ]; then
            echo "error: specify --mode caddy|proxy|local, --domain DOMAIN, --ip IP, or -y for auto-detect" >&2
            exit 2
        else
            DEF_CHOICE=1
            [ "$HAS_EXISTING_PROXY" -eq 1 ] && DEF_CHOICE=2
            echo "Select web server / HTTPS mode:"
            if [ "$DEF_CHOICE" -eq 1 ]; then
                echo "  1) Caddy automatic HTTPS (domain or IP) [default]"
                echo "  2) Behind an existing reverse proxy (Nginx/Caddy)"
            else
                echo "  1) Caddy automatic HTTPS (domain or IP)"
                echo "  2) Behind an existing reverse proxy (Nginx/Caddy, detected) [default]"
            fi
            echo "  3) Local HTTP only (127.0.0.1)"
            while [ -z "$MODE" ]; do
                printf "Choice [%s]: " "$DEF_CHOICE"
                IFS= read -r CHOICE
                CHOICE="${CHOICE:-$DEF_CHOICE}"
                case "$CHOICE" in
                    1) MODE="caddy" ;;
                    2) MODE="proxy" ;;
                    3) MODE="local" ;;
                    *) echo "Please enter 1, 2 or 3." ;;
                esac
            done
        fi
    fi
fi

if [ "$DO_UPGRADE" -eq 1 ]; then
    [ "$EXISTING_INSTALL" -eq 1 ] || { echo "error: --upgrade requested, but $ENV_FILE not found" >&2; exit 1; }
    MODE=$(read_existing_env NOTES_MODE local)
    case "$MODE" in caddy|proxy|local) ;; *) MODE="local" ;; esac
    PORT=$(read_existing_env NOTES_PORT 8081)
    validate_value port "$PORT" || PORT=8081
    COOKIE_SECURE=$(read_existing_env COOKIE_SECURE 0)
    [ "$COOKIE_SECURE" = "1" ] || COOKIE_SECURE=0
    TRUST_PROXY=$(read_existing_env TRUST_PROXY 0)
    [ "$TRUST_PROXY" = "1" ] || TRUST_PROXY=0
    SUBPATH=$(read_existing_env NOTES_SUBPATH "")
    [ -z "$SUBPATH" ] || validate_value subpath "$SUBPATH" || SUBPATH=""
    EFFECTIVE_DB=$(read_existing_db)
else
    EFFECTIVE_DB=$(read_existing_db)
    if [ -z "$PORT" ]; then
        OLD_SAVED_PORT=""
        [ "$EXISTING_INSTALL" -eq 1 ] && OLD_SAVED_PORT=$(read_existing_env NOTES_PORT "")
        if [ -n "$OLD_SAVED_PORT" ] && validate_value port "$OLD_SAVED_PORT"; then
            PORT="$OLD_SAVED_PORT"
        else
            for cand in $(seq 8081 8099); do
                if ! port_in_use "$cand"; then
                    PORT="$cand"
                    break
                fi
            done
            [ -n "$PORT" ] || { echo "error: ports 8081-8099 are all in use; specify a free port with --port" >&2; exit 1; }
        fi
    fi
    if [ "$MODE" = "caddy" ]; then
        TRUST_PROXY=1
        COOKIE_SECURE="${COOKIE_SECURE_OPT:-1}"
        if [ -z "$DOMAIN" ] && [ -z "$SERVER_IP" ]; then
            IP_INFO=$(detect_local_ip)
            AUTO_IP=${IP_INFO%% *}
            AUTO_KIND=${IP_INFO#* }
            if [ "$EXPRESS_YES" -eq 1 ] && [ -n "$AUTO_IP" ] && [ "$AUTO_KIND" = "global" ]; then
                SERVER_IP="$AUTO_IP"
            elif [ "$IS_TTY" -eq 1 ]; then
                while [ -z "$DOMAIN" ] && [ -z "$SERVER_IP" ]; do
                    if [ -n "$AUTO_IP" ]; then
                        if [ "$AUTO_KIND" = "private" ]; then
                            printf "Domain (e.g. notes.example.com) or public IP [Enter = %s (private/LAN)]: " "$AUTO_IP"
                        else
                            printf "Domain (e.g. notes.example.com) or IP [Enter = %s]: " "$AUTO_IP"
                        fi
                    else
                        printf "Domain (e.g. notes.example.com) or server IP: "
                    fi
                    IFS= read -r TARGET_IN
                    TARGET_IN="${TARGET_IN:-$AUTO_IP}"
                    if [ -n "$TARGET_IN" ] && validate_value ip "$TARGET_IN"; then
                        SERVER_IP="$TARGET_IN"
                    elif [ -n "$TARGET_IN" ] && validate_value domain "$TARGET_IN"; then
                        DOMAIN="$TARGET_IN"
                    else
                        echo "Enter a valid domain name (without http://) or IPv4/IPv6 address (without %zone)."
                    fi
                done
            else
                echo "error: --mode caddy requires --domain DOMAIN or --ip IP" >&2
                exit 2
            fi
        fi
        # Bare IP uses self-signed tls internal (no Let's Encrypt HTTP-01), so disable port 80 by default.
        [ -n "$SERVER_IP" ] && NO_HTTP=1
    elif [ "$MODE" = "proxy" ]; then
        TRUST_PROXY=1
        COOKIE_SECURE="${COOKIE_SECURE_OPT:-1}"
    else
        TRUST_PROXY=0
        COOKIE_SECURE="${COOKIE_SECURE_OPT:-0}"
    fi
fi

# Post-resolution flag consistency & absolute DB path checks.
if [ "$DO_UPGRADE" -eq 0 ]; then
    if [ "$MODE" != "caddy" ] && { [ "$NO_HTTP" -eq 1 ] || [ -n "$FW_ACTION" ]; }; then
        echo "error: --no-http, --open-firewall and --no-firewall are only valid in caddy mode" >&2
        exit 2
    fi
    if [ "$MODE" = "local" ] && [ -n "$SUBPATH" ]; then
        echo "error: --subpath is not applicable in local mode" >&2
        exit 2
    fi
fi
case "$EFFECTIVE_DB" in
    /*) ;;
    *) echo "error: configured NOTES_DB/DB_PATH must be an absolute path: $EFFECTIVE_DB" >&2; exit 1 ;;
esac
EFFECTIVE_DB_DIR=$(dirname "$EFFECTIVE_DB")
if printf '%s' "$EFFECTIVE_DB_DIR" | grep -Eq '[[:space:]]'; then
    echo "error: database directory path must not contain whitespace: $EFFECTIVE_DB_DIR" >&2
    exit 1
fi
if [ -L /etc/notes-webapp/backup.env ]; then
    echo "error: /etc/notes-webapp/backup.env must not be a symlink" >&2
    exit 1
fi

# Check Caddyfile ownership and port 443 collision BEFORE mutating host state.
CONFIGURE_CADDY=0
DISABLE_OLD_CADDY=0
if [ "$DO_UPGRADE" -eq 0 ] && [ "$MODE" = "caddy" ]; then
    if ! is_caddyfile_manageable; then
        echo "error: existing $CADDYFILE is a symlink or contains custom configuration not managed by notes-webapp." >&2
        echo "Refusing to overwrite it. Use --mode proxy instead and include /etc/notes-webapp/examples/caddy-*.caddy." >&2
        exit 1
    fi
    if ! is_our_caddyfile && port_in_use 443; then
        echo "error: port 443 is already in use by another process; use --mode proxy instead of --mode caddy" >&2
        exit 1
    fi
    CONFIGURE_CADDY=1
elif [ "$DO_UPGRADE" -eq 0 ] && [ "$MODE" != "caddy" ] && is_our_caddyfile; then
    # Switching away from managed Caddy mode: disable/restore our managed Caddyfile so the old proxy does not keep exposing local backend.
    DISABLE_OLD_CADDY=1
fi

# Check Gunicorn localhost port collision on explicit --port or port change.
OLD_PORT=""
[ "$EXISTING_INSTALL" -eq 1 ] && OLD_PORT=$(read_existing_env NOTES_PORT "")
if [ "$OLD_PORT" != "$PORT" ] || ! systemctl is-active --quiet notes-webapp; then
    if port_in_use "$PORT"; then
        echo "error: 127.0.0.1:$PORT is already in use by another service; pick another port with --port" >&2
        exit 1
    fi
fi

# --- Install system packages (apt only, no pip/venv)
export DEBIAN_FRONTEND=noninteractive
apt_wait() {
    for i in $(seq 1 120); do
        pgrep -x 'apt|apt-get|dpkg' >/dev/null || pgrep -f '/usr/bin/unattended-upgrade( |$)' >/dev/null || return 0
        [ "$i" = 1 ] && echo "waiting for another apt/dpkg run to finish..."
        sleep 5
    done
    echo "apt is still busy after 10 min" >&2
    return 1
}

command -v apt-get >/dev/null 2>&1 || {
    echo "error: apt-get not found; install python3-flask (Werkzeug >= 2.3) and gunicorn manually for your distro" >&2
    exit 1
}

PKGS=(python3-flask gunicorn python3-cryptography)
if [ "$CONFIGURE_CADDY" -eq 1 ] && ! command -v caddy >/dev/null 2>&1; then
    PKGS+=(caddy)
fi
if [ "$WITH_FAIL2BAN" -eq 1 ] && [ "$MODE" != "local" ] && ! [ -d /etc/fail2ban/filter.d ]; then
    PKGS+=(fail2ban)
fi

apt_wait
APT="apt-get -o DPkg::Lock::Timeout=600"
$APT update -qq >/dev/null 2>&1 || true

# Pre-apt check: refuse Debian 12 / distros whose python3-werkzeug candidate is < 2.3 (lacks scrypt)
# BEFORE installing any packages onto the host.
if command -v apt-cache >/dev/null 2>&1; then
    WZ_CAND=$(apt-cache policy python3-werkzeug 2>/dev/null | awk '/Candidate:/ {print $2; exit}' || true)
    if [ -n "$WZ_CAND" ] && [ "$WZ_CAND" != "(none)" ]; then
        if ! "$PY_BIN" -I -c '
import re, sys
v = sys.argv[1]
if ":" in v:
    v = v.split(":", 1)[1]
m = re.match(r"(\d+)\.(\d+)", v)
ok = bool(m) and (int(m.group(1)), int(m.group(2))) >= (2, 3)
sys.exit(0 if ok else 1)
' "$WZ_CAND"; then
            echo "error: apt candidate python3-werkzeug ($WZ_CAND) is older than 2.3 and lacks scrypt support." >&2
            echo "Supported systems with stock apt packages: Ubuntu 24.04+ and Debian 13+ (Debian 12 ships Werkzeug 2.2.2)." >&2
            exit 1
        fi
    fi
fi

$APT install -y -qq "${PKGS[@]}" >/dev/null

GUNICORN_BIN=$(command -v gunicorn || true)
[ -n "$GUNICORN_BIN" ] || { echo "error: gunicorn binary not found after apt install" >&2; exit 1; }

# Verify Werkzeug scrypt support BEFORE mutating any host files/services (catches Debian 12 Werkzeug 2.2.2).
if ! "$PY_BIN" -I -c '
import werkzeug
from werkzeug.security import generate_password_hash
generate_password_hash("compat-check-1", method="scrypt")
' 2>/dev/null; then
    echo "error: installed python3-werkzeug does not support scrypt password hashing (Werkzeug >= 2.3 is required)." >&2
    echo "Supported systems with stock apt packages: Ubuntu 24.04+ and Debian 13+ (Debian 12 ships Werkzeug 2.2.2)." >&2
    exit 1
fi

# Pre-render and validate candidate Caddyfile in a temp file BEFORE stopping service or swapping code.
CADDY_TMP=""
cleanup_early() {
    [ -n "$CADDY_TMP" ] && rm -f "$CADDY_TMP" || true
}
trap cleanup_early EXIT
if [ "$CONFIGURE_CADDY" -eq 1 ]; then
    CADDY_TMP=$(mktemp /tmp/notes.Caddyfile.stage.XXXXXX)
    chmod 0644 "$CADDY_TMP"
    "$PY_BIN" -I -c '
import ipaddress, sys
out, domain, server_ip, email, subpath, port, no_http = sys.argv[1:8]
lines = ["# Managed by notes-webapp install.sh"]
globals_opts = [
    "\tadmin off",
    "\tservers {",
    "\t\tprotocols h1 h2",
    "\t}",
]
if email:
    globals_opts.insert(0, f"\temail {email}")
if no_http == "1":
    globals_opts.append("\tauto_https disable_redirects")
lines += ["{", *globals_opts, "}", ""]
if domain:
    site = domain
    tls_lines = []
    if no_http == "1":
        tls_lines = [
            "\ttls {",
            "\t\tissuer acme {",
            "\t\t\tdisable_http_challenge",
            "\t\t}",
            "\t}",
        ]
else:
    ip_obj = ipaddress.ip_address(server_ip)
    host = f"[{ip_obj}]" if ip_obj.version == 6 else str(ip_obj)
    site = f"https://{host}"
    tls_lines = ["\ttls internal"]
lines.append(f"{site} {{")
lines.extend(tls_lines)
lines.append("\tencode gzip")
lines.append("\theader {")
if domain:
    lines.append("\t\tStrict-Transport-Security \"max-age=31536000\"")
lines.append("\t\t-Server")
lines.append("\t}")
if subpath:
    lines.append(f"\tredir {subpath} {subpath}/ 308")
    lines.append(f"\thandle {subpath}/* {{")
    lines.append(f"\t\turi strip_prefix {subpath}")
    lines.append(f"\t\treverse_proxy 127.0.0.1:{port} {{")
    lines.append(f"\t\t\theader_up X-Forwarded-Prefix {subpath}")
    lines.append("\t\t\theader_down -Via")
    lines.append("\t\t}")
    lines.append("\t}")
else:
    lines.append(f"\treverse_proxy 127.0.0.1:{port} {{")
    lines.append("\t\theader_up -X-Forwarded-Prefix")
    lines.append("\t\theader_down -Via")
    lines.append("\t}")
lines.append("}")
with open(out, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(lines) + "\n")
' "$CADDY_TMP" "$DOMAIN" "$SERVER_IP" "$ACME_EMAIL" "$SUBPATH" "$PORT" "$NO_HTTP"
    caddy validate --config "$CADDY_TMP" --adapter caddyfile >/dev/null || {
        echo "error: generated Caddyfile failed 'caddy validate'; no host changes were made" >&2
        exit 1
    }
fi

CREATED_USER_NOW=0
if ! id notesapp >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin notesapp
    CREATED_USER_NOW=1
fi

# Remember whether service was running/enabled; pause it briefly during pre-upgrade backup so snapshot == pre-migration state.
WAS_ACTIVE=0
WAS_ENABLED=0
if systemctl is-active --quiet notes-webapp; then
    WAS_ACTIVE=1
fi
if systemctl is-enabled --quiet notes-webapp 2>/dev/null; then
    WAS_ENABLED=1
fi

# --- Rollback state (armed before stopping service / taking snapshot / swapping files)
ROLLBACK_ACTIVE=1
SWAPPED_SERVER=0
SWAPPED_PUBLIC=0
HAD_SERVER=0
HAD_PUBLIC=0
ENV_MODIFIED=0
ENV_HAD_FILE=0
ENV_BAK=""
UNIT_MODIFIED=0
UNIT_HAD_FILE=0
UNIT_BAK=""
ADMIN_CLI_MODIFIED=0
ADMIN_CLI_HAD_FILE=0
ADMIN_CLI_BAK=""
BACKUP_CLI_MODIFIED=0
BACKUP_CLI_HAD_FILE=0
BACKUP_CLI_BAK=""
BACKUP_UNIT_MODIFIED=0
BACKUP_UNIT_HAD_SVC=0
BACKUP_UNIT_HAD_TMR=0
BACKUP_SVC_BAK=""
BACKUP_TMR_BAK=""
BACKUP_ENV_CREATED=0
MANAGED_UFW_MODIFIED=0
MANAGED_UFW_HAD_FILE=0
MANAGED_UFW_BAK=""
UFW_TMP=""
HAD_DB=0
CADDY_MODIFIED=0
CADDY_HAD_FILE=0
CADDY_BAK_TMP=""
CADDY_CREATED_BAK_PERM=0
CADDY_WAS_ACTIVE=0
systemctl is-active --quiet caddy 2>/dev/null && CADDY_WAS_ACTIVE=1
F2B_MODIFIED=0
F2B_HAD_FILTER=0
F2B_HAD_JAIL=0
F2B_FILTER_BAK=""
F2B_JAIL_BAK=""
DB_MAY_BE_MIGRATED=0
SERVICE_TOUCHED=0
BACKUP_FILE=""
UFW_OPENED=()
UFW_TRACKED_NEW=()
UNIT_FILE=/etc/systemd/system/notes-webapp.service
ADMIN_CLI_FILE=/usr/local/sbin/notes-admin
BACKUP_CLI_FILE=/usr/local/sbin/notes-backup
BACKUP_SVC_FILE=/etc/systemd/system/notes-backup.service
BACKUP_TMR_FILE=/etc/systemd/system/notes-backup.timer
BACKUP_ENV_FILE=/etc/notes-webapp/backup.env
F2B_FILTER=/etc/fail2ban/filter.d/notes-webapp.conf
F2B_JAIL=/etc/fail2ban/jail.d/notes-webapp.local

cleanup_temp_backups() {
    [ -n "$CADDY_TMP" ] && rm -f "$CADDY_TMP" || true
    [ -n "$ENV_BAK" ] && rm -f "$ENV_BAK" || true
    [ -n "$UNIT_BAK" ] && rm -f "$UNIT_BAK" || true
    [ -n "$ADMIN_CLI_BAK" ] && rm -f "$ADMIN_CLI_BAK" || true
    [ -n "$BACKUP_CLI_BAK" ] && rm -f "$BACKUP_CLI_BAK" || true
    [ -n "$BACKUP_SVC_BAK" ] && rm -f "$BACKUP_SVC_BAK" || true
    [ -n "$BACKUP_TMR_BAK" ] && rm -f "$BACKUP_TMR_BAK" || true
    [ -n "$MANAGED_UFW_BAK" ] && rm -f "$MANAGED_UFW_BAK" || true
    [ -n "$UFW_TMP" ] && rm -f "$UFW_TMP" || true
    [ -n "$CADDY_BAK_TMP" ] && rm -f "$CADDY_BAK_TMP" || true
    [ -n "$F2B_FILTER_BAK" ] && rm -f "$F2B_FILTER_BAK" || true
    [ -n "$F2B_JAIL_BAK" ] && rm -f "$F2B_JAIL_BAK" || true
}

restore_db_from_backup() {
    [ -n "$BACKUP_FILE" ] && [ -f "$BACKUP_FILE" ] || return 0
    # Stream verified root-owned backup to `notesapp` so root performs zero path ops inside DB_DIR.
    runuser -u notesapp -- "$PY_BIN" -I -c '
import os, sys, tempfile
dst_path = sys.argv[1]
dst_dir = os.path.dirname(dst_path)
tmp_path = None
try:
    fd, tmp_path = tempfile.mkstemp(prefix=".rollback.", suffix=".tmp", dir=dst_dir)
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
            raise SystemExit("empty rollback stream")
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
' "$EFFECTIVE_DB" < "$BACKUP_FILE"
}

on_exit() {
    local rc=$?
    local rb_err=0
    trap - EXIT INT TERM
    if [ "$ROLLBACK_ACTIVE" -eq 1 ]; then
        echo "install failed (exit $rc) - rolling back changes..." >&2
        if [ "$SERVICE_TOUCHED" -eq 1 ] || [ "$DB_MAY_BE_MIGRATED" -eq 1 ]; then
            systemctl stop notes-webapp >/dev/null 2>&1 || rb_err=1
        fi
        if [ "${#UFW_TRACKED_NEW[@]}" -gt 0 ] && command -v ufw >/dev/null 2>&1; then
            for p in "${UFW_TRACKED_NEW[@]}"; do
                ufw delete allow "$p" >/dev/null 2>&1 || rb_err=1
            done
        fi
        if [ "$MANAGED_UFW_MODIFIED" -eq 1 ]; then
            if [ "$MANAGED_UFW_HAD_FILE" -eq 1 ] && [ -n "$MANAGED_UFW_BAK" ] && [ -f "$MANAGED_UFW_BAK" ]; then
                cp -a "$MANAGED_UFW_BAK" /etc/notes-webapp/.managed-ufw || rb_err=1
            else
                rm -f /etc/notes-webapp/.managed-ufw || rb_err=1
            fi
        fi
        if [ "$CADDY_MODIFIED" -eq 1 ]; then
            if [ "$CADDY_HAD_FILE" -eq 1 ] && [ -n "$CADDY_BAK_TMP" ] && [ -f "$CADDY_BAK_TMP" ]; then
                cp -a "$CADDY_BAK_TMP" "$CADDYFILE" || rb_err=1
                if [ "$CADDY_WAS_ACTIVE" -eq 1 ]; then
                    caddy validate --config "$CADDYFILE" --adapter caddyfile >/dev/null 2>&1 && systemctl restart caddy >/dev/null 2>&1 || rb_err=1
                fi
            elif [ "$CADDY_HAD_FILE" -eq 0 ]; then
                rm -f "$CADDYFILE" || rb_err=1
                systemctl stop caddy >/dev/null 2>&1 || true
            fi
            [ "$CADDY_CREATED_BAK_PERM" -eq 1 ] && rm -f "$CADDY_BAK_PERM" || true
        fi
        if [ "$F2B_MODIFIED" -eq 1 ]; then
            if [ "$F2B_HAD_FILTER" -eq 1 ] && [ -n "$F2B_FILTER_BAK" ] && [ -f "$F2B_FILTER_BAK" ]; then
                cp -a "$F2B_FILTER_BAK" "$F2B_FILTER" || rb_err=1
            else
                rm -f "$F2B_FILTER" || rb_err=1
            fi
            if [ "$F2B_HAD_JAIL" -eq 1 ] && [ -n "$F2B_JAIL_BAK" ] && [ -f "$F2B_JAIL_BAK" ]; then
                cp -a "$F2B_JAIL_BAK" "$F2B_JAIL" || rb_err=1
            else
                rm -f "$F2B_JAIL" || rb_err=1
            fi
            systemctl restart fail2ban >/dev/null 2>&1 || true
        fi
        if [ "$ADMIN_CLI_MODIFIED" -eq 1 ]; then
            if [ "$ADMIN_CLI_HAD_FILE" -eq 1 ] && [ -n "$ADMIN_CLI_BAK" ] && [ -f "$ADMIN_CLI_BAK" ]; then
                cp -a "$ADMIN_CLI_BAK" "$ADMIN_CLI_FILE" || rb_err=1
            else
                rm -f "$ADMIN_CLI_FILE" || rb_err=1
            fi
        fi
        if [ "$BACKUP_CLI_MODIFIED" -eq 1 ]; then
            if [ "$BACKUP_CLI_HAD_FILE" -eq 1 ] && [ -n "$BACKUP_CLI_BAK" ] && [ -f "$BACKUP_CLI_BAK" ]; then
                cp -a "$BACKUP_CLI_BAK" "$BACKUP_CLI_FILE" || rb_err=1
            else
                rm -f "$BACKUP_CLI_FILE" || rb_err=1
            fi
        fi
        if [ "$BACKUP_UNIT_MODIFIED" -eq 1 ]; then
            if [ "$BACKUP_UNIT_HAD_SVC" -eq 1 ] && [ -n "$BACKUP_SVC_BAK" ] && [ -f "$BACKUP_SVC_BAK" ]; then
                cp -a "$BACKUP_SVC_BAK" "$BACKUP_SVC_FILE" || rb_err=1
            else
                rm -f "$BACKUP_SVC_FILE" || rb_err=1
            fi
            if [ "$BACKUP_UNIT_HAD_TMR" -eq 1 ] && [ -n "$BACKUP_TMR_BAK" ] && [ -f "$BACKUP_TMR_BAK" ]; then
                cp -a "$BACKUP_TMR_BAK" "$BACKUP_TMR_FILE" || rb_err=1
            else
                rm -f "$BACKUP_TMR_FILE" || rb_err=1
            fi
            systemctl daemon-reload >/dev/null 2>&1 || rb_err=1
        fi
        if [ "$BACKUP_ENV_CREATED" -eq 1 ]; then
            rm -f "$BACKUP_ENV_FILE" || rb_err=1
        fi
        if [ "$ENV_MODIFIED" -eq 1 ]; then
            if [ "$ENV_HAD_FILE" -eq 1 ] && [ -n "$ENV_BAK" ] && [ -f "$ENV_BAK" ]; then
                cp -a "$ENV_BAK" "$ENV_FILE" || rb_err=1
            elif [ "$ENV_HAD_FILE" -eq 0 ]; then
                rm -f "$ENV_FILE" || rb_err=1
            fi
        fi
        if [ "$UNIT_MODIFIED" -eq 1 ]; then
            if [ "$UNIT_HAD_FILE" -eq 1 ] && [ -n "$UNIT_BAK" ] && [ -f "$UNIT_BAK" ]; then
                cp -a "$UNIT_BAK" "$UNIT_FILE" || rb_err=1
                [ "$WAS_ENABLED" -eq 0 ] && systemctl disable notes-webapp >/dev/null 2>&1 || true
            elif [ "$UNIT_HAD_FILE" -eq 0 ]; then
                systemctl disable notes-webapp >/dev/null 2>&1 || true
                rm -f "$UNIT_FILE" || rb_err=1
            fi
            systemctl daemon-reload >/dev/null 2>&1 || rb_err=1
        fi
        if [ "$SWAPPED_PUBLIC" -eq 1 ]; then
            if [ "$HAD_PUBLIC" -eq 1 ] && [ -d /opt/notes-webapp/public.old ]; then
                rm -rf /opt/notes-webapp/public.failed
                [ -d /opt/notes-webapp/public ] && mv /opt/notes-webapp/public /opt/notes-webapp/public.failed || true
                mv /opt/notes-webapp/public.old /opt/notes-webapp/public || rb_err=1
                rm -rf /opt/notes-webapp/public.failed
            elif [ "$HAD_PUBLIC" -eq 0 ]; then
                rm -rf /opt/notes-webapp/public || rb_err=1
            fi
        fi
        if [ "$SWAPPED_SERVER" -eq 1 ]; then
            if [ "$HAD_SERVER" -eq 1 ] && [ -d /opt/notes-webapp/server.old ]; then
                rm -rf /opt/notes-webapp/server.failed
                [ -d /opt/notes-webapp/server ] && mv /opt/notes-webapp/server /opt/notes-webapp/server.failed || true
                mv /opt/notes-webapp/server.old /opt/notes-webapp/server || rb_err=1
                rm -rf /opt/notes-webapp/server.failed
            elif [ "$HAD_SERVER" -eq 0 ]; then
                rm -rf /opt/notes-webapp/server || rb_err=1
            fi
        fi
        if [ "$DB_MAY_BE_MIGRATED" -eq 1 ]; then
            if ! is_service_stopped notes-webapp; then
                echo "warning: notes-webapp is not confirmed stopped; skipping automatic DB rollback" >&2
                [ -n "$BACKUP_FILE" ] && echo "  pre-upgrade backup kept at $BACKUP_FILE" >&2
                rb_err=1
            elif [ "$HAD_DB" -eq 1 ] && [ -n "$BACKUP_FILE" ] && [ -f "$BACKUP_FILE" ]; then
                restore_db_from_backup || rb_err=1
            elif [ "$HAD_DB" -eq 0 ] && [ -f "$EFFECTIVE_DB" ]; then
                runuser -u notesapp -- rm -f "$EFFECTIVE_DB" "${EFFECTIVE_DB}-wal" "${EFFECTIVE_DB}-shm" "${EFFECTIVE_DB}-journal" || rb_err=1
            fi
        fi
        if [ "$WAS_ACTIVE" -eq 1 ]; then
            systemctl restart notes-webapp >/dev/null 2>&1 || rb_err=1
        fi
        rm -rf /opt/notes-webapp/server.new /opt/notes-webapp/public.new
        if [ "$rb_err" -ne 0 ]; then
            echo "warning: rollback encountered errors; temporary backup files preserved for manual recovery." >&2
            [ -n "$BACKUP_FILE" ] && echo "  DB backup: $BACKUP_FILE" >&2
            exit "$rc"
        fi
    fi
    cleanup_temp_backups
    exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# --- Pre-upgrade DB snapshot (streamed over pipe from notesapp -> root-owned 0600 file; zero root ops in DB_DIR)
if [ "$WAS_ACTIVE" -eq 1 ]; then
    systemctl stop notes-webapp
    if ! is_service_stopped notes-webapp; then
        echo "error: failed to confirm notes-webapp stopped before upgrade backup" >&2
        exit 1
    fi
fi

if [ -f "$EFFECTIVE_DB" ]; then
    HAD_DB=1
    if [ ! -d /var/backups/notes-webapp ]; then
        install -d -m 0700 -o root -g root /var/backups/notes-webapp
    fi
    BACKUP_FILE="/var/backups/notes-webapp/notes-pre-upgrade-$(date +%Y-%m-%d_%H%M%S)-$$.db"
    "$PY_BIN" -I -c '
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
tmp_path = None
try:
    fd, tmp_path = tempfile.mkstemp(prefix=".pre-upgrade.", suffix=".tmp", dir=os.path.dirname(out_path))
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
            assert proc.stdout is not None
            for chunk in iter(lambda: proc.stdout.read(65536), b""):
                fh.write(chunk)
                total += len(chunk)
            fh.flush()
            os.fsync(fh.fileno())
        err = proc.stderr.read().decode("utf-8", "replace").strip() if proc.stderr else ""
        if proc.wait() != 0 or total == 0:
            msg = err or "empty stream"
            raise SystemExit(f"error: pre-upgrade backup failed: {msg}")
    finally:
        if fd >= 0:
            os.close(fd)
    uri = Path(tmp_path).resolve().as_uri() + "?mode=ro"
    chk = sqlite3.connect(uri, uri=True, timeout=10)
    try:
        res = chk.execute("PRAGMA integrity_check").fetchone()
        if not res or res[0] != "ok":
            raise SystemExit(f"error: pre-upgrade backup integrity_check failed: {res}")
    finally:
        chk.close()
    os.link(tmp_path, out_path)
    os.unlink(tmp_path)
    tmp_path = None
finally:
    if tmp_path is not None:
        try: os.unlink(tmp_path)
        except OSError: pass
' "$EFFECTIVE_DB" "$BACKUP_FILE"
    echo "pre-upgrade backup saved: $BACKUP_FILE"
fi

# --- Stage & swap code (root-owned, read-only for the service)
install -d -m 0755 /opt/notes-webapp
rm -rf /opt/notes-webapp/server.new /opt/notes-webapp/server.old /opt/notes-webapp/public.new /opt/notes-webapp/public.old

install -d -m 0755 /opt/notes-webapp/server.new
install -m 0644 "$SRC"/server/*.py /opt/notes-webapp/server.new/
sed -i 's/\r$//' /opt/notes-webapp/server.new/*.py

cp -r --no-preserve=mode,ownership "$SRC/public" /opt/notes-webapp/public.new
find /opt/notes-webapp/public.new -type d -exec chmod 0755 {} +
find /opt/notes-webapp/public.new -type f -exec chmod 0644 {} +

SWAPPED_SERVER=1
if [ -d /opt/notes-webapp/server ]; then
    HAD_SERVER=1
    mv /opt/notes-webapp/server /opt/notes-webapp/server.old
fi
mv /opt/notes-webapp/server.new /opt/notes-webapp/server

SWAPPED_PUBLIC=1
if [ -d /opt/notes-webapp/public ]; then
    HAD_PUBLIC=1
    mv /opt/notes-webapp/public /opt/notes-webapp/public.old
fi
mv /opt/notes-webapp/public.new /opt/notes-webapp/public

# --- Settings (/etc/notes-webapp/notes.env)
install -d -m 0750 -o root -g notesapp /etc/notes-webapp
if [ "$CREATED_USER_NOW" -eq 1 ]; then
    printf 'notesapp\n' > /etc/notes-webapp/.created-user
    chmod 0600 /etc/notes-webapp/.created-user
fi
if [ -f "$ENV_FILE" ]; then
    ENV_HAD_FILE=1
    ENV_BAK=$(mktemp /etc/notes-webapp/.notes.env.bak.XXXXXX)
    cp -a "$ENV_FILE" "$ENV_BAK"
fi
ENV_MODIFIED=1
if [ "$DO_UPGRADE" -eq 1 ]; then
    "$PY_BIN" -I /opt/notes-webapp/server/envfile.py set \
        --env-file "$ENV_FILE" \
        --template "$SRC/deploy/notes.env.template" \
        --owner root --group notesapp --mode 0640 \
        --keep-nonempty NOTES_DB --keep-nonempty NOTES_PUBLIC_DIR \
        --keep-nonempty COOKIE_SECURE --keep-nonempty TRUST_PROXY \
        --keep-nonempty NOTES_PORT --keep-nonempty NOTES_MODE \
        "NOTES_DB=$EFFECTIVE_DB" \
        "NOTES_PUBLIC_DIR=/opt/notes-webapp/public" \
        "COOKIE_SECURE=$COOKIE_SECURE" \
        "TRUST_PROXY=$TRUST_PROXY" \
        "NOTES_PORT=$PORT" \
        "NOTES_MODE=$MODE"
else
    "$PY_BIN" -I /opt/notes-webapp/server/envfile.py set \
        --env-file "$ENV_FILE" \
        --template "$SRC/deploy/notes.env.template" \
        --owner root --group notesapp --mode 0640 \
        --keep-nonempty NOTES_DB \
        "NOTES_DB=$EFFECTIVE_DB" \
        "NOTES_PUBLIC_DIR=/opt/notes-webapp/public" \
        "COOKIE_SECURE=$COOKIE_SECURE" \
        "TRUST_PROXY=$TRUST_PROXY" \
        "NOTES_PORT=$PORT" \
        "NOTES_MODE=$MODE" \
        "NOTES_SUBPATH=$SUBPATH"
fi

# --- Render systemd unit, admin CLI and reverse-proxy examples
render_template() {
    "$PY_BIN" -I -c '
import os, sys, tempfile
src, dst = sys.argv[1], sys.argv[2]
with open(src, "r", encoding="utf-8", newline="") as fh:
    text = fh.read().replace("\r\n", "\n").replace("\r", "\n")
for pair in sys.argv[3:]:
    k, v = pair.split("=", 1)
    text = text.replace(k, v)
dst_dir = os.path.dirname(os.path.abspath(dst))
fd, tmp = tempfile.mkstemp(prefix=".tpl.", suffix=".tmp", dir=dst_dir)
try:
    os.fchmod(fd, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fd = -1
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, dst)
    tmp = None
finally:
    if fd >= 0:
        os.close(fd)
    if tmp is not None:
        try: os.unlink(tmp)
        except OSError: pass
' "$@"
}

if [ -f "$UNIT_FILE" ]; then
    UNIT_HAD_FILE=1
    UNIT_BAK=$(mktemp /tmp/notes-webapp.service.bak.XXXXXX)
    cp -a "$UNIT_FILE" "$UNIT_BAK"
fi
UNIT_MODIFIED=1
if [ "$MODE" = "local" ]; then
    FORWARDED_ARG="--forwarded-allow-ips="
else
    FORWARDED_ARG="--forwarded-allow-ips 127.0.0.1,::1"
fi
EXTRA_RW_PATHS=""
if [ "$EFFECTIVE_DB_DIR" != "/var/lib/notes-webapp" ]; then
    EXTRA_RW_PATHS="ReadWritePaths=${EFFECTIVE_DB_DIR}"$'\n'
fi
render_template "$SRC/deploy/notes-webapp.service.template" "$UNIT_FILE" \
    "@GUNICORN_BIN@=$GUNICORN_BIN" \
    "@PORT@=$PORT" \
    "@FORWARDED_ARG@=$FORWARDED_ARG" \
    "@EXTRA_RW_PATHS@=$EXTRA_RW_PATHS"
chmod 0644 "$UNIT_FILE"

if [ -f "$ADMIN_CLI_FILE" ]; then
    ADMIN_CLI_HAD_FILE=1
    ADMIN_CLI_BAK=$(mktemp /tmp/notes-admin.bak.XXXXXX)
    cp -a "$ADMIN_CLI_FILE" "$ADMIN_CLI_BAK"
fi
ADMIN_CLI_MODIFIED=1
install -m 0755 "$SRC/deploy/notes-admin" "$ADMIN_CLI_FILE"
sed -i 's/\r$//' "$ADMIN_CLI_FILE"

# Encrypted S3/R2 backup CLI, systemd unit/timer and 0600 root:root config template (never overwrites existing secrets).
if [ -f "$BACKUP_CLI_FILE" ]; then
    BACKUP_CLI_HAD_FILE=1
    BACKUP_CLI_BAK=$(mktemp /tmp/notes-backup.bak.XXXXXX)
    cp -a "$BACKUP_CLI_FILE" "$BACKUP_CLI_BAK"
fi
BACKUP_CLI_MODIFIED=1
install -m 0755 "$SRC/deploy/notes-backup" "$BACKUP_CLI_FILE"
sed -i 's/\r$//' "$BACKUP_CLI_FILE"

if [ -f "$BACKUP_SVC_FILE" ]; then
    BACKUP_UNIT_HAD_SVC=1
    BACKUP_SVC_BAK=$(mktemp /tmp/notes-backup.service.bak.XXXXXX)
    cp -a "$BACKUP_SVC_FILE" "$BACKUP_SVC_BAK"
fi
if [ -f "$BACKUP_TMR_FILE" ]; then
    BACKUP_UNIT_HAD_TMR=1
    BACKUP_TMR_BAK=$(mktemp /tmp/notes-backup.timer.bak.XXXXXX)
    cp -a "$BACKUP_TMR_FILE" "$BACKUP_TMR_BAK"
fi
BACKUP_UNIT_MODIFIED=1
render_template "$SRC/deploy/notes-backup.service.template" "$BACKUP_SVC_FILE" \
    "@EXTRA_RW_PATHS@=$EXTRA_RW_PATHS"
chmod 0644 "$BACKUP_SVC_FILE"
install -m 0644 "$SRC/deploy/notes-backup.timer" "$BACKUP_TMR_FILE"
sed -i 's/\r$//' "$BACKUP_TMR_FILE"
if [ ! -e "$BACKUP_ENV_FILE" ] && [ ! -L "$BACKUP_ENV_FILE" ]; then
    install -m 0600 -o root -g root "$SRC/deploy/backup.env.template" "$BACKUP_ENV_FILE"
    sed -i 's/\r$//' "$BACKUP_ENV_FILE"
    BACKUP_ENV_CREATED=1
elif [ -L "$BACKUP_ENV_FILE" ]; then
    echo "error: $BACKUP_ENV_FILE must not be a symlink" >&2
    exit 1
else
    "$PY_BIN" -I -c '
import sys
sys.path.insert(0, "/opt/notes-webapp/server")
import envfile
envfile.enforce_perms(sys.argv[1], mode=0o600, owner="root", group="root")
' "$BACKUP_ENV_FILE"
fi

EXAMPLES_DIR=/etc/notes-webapp/examples
EXAMPLES_SUBPATH="${SUBPATH:-/notes}"
install -d -m 0755 -o root -g root "$EXAMPLES_DIR"
for ex in caddy-domain.caddy caddy-subpath.caddy nginx-domain.conf nginx-subpath.conf; do
    if [ -f "$SRC/deploy/examples/$ex" ]; then
        render_template "$SRC/deploy/examples/$ex" "$EXAMPLES_DIR/$ex" \
            "@PORT@=$PORT" "@SUBPATH@=$EXAMPLES_SUBPATH"
        chmod 0644 "$EXAMPLES_DIR/$ex"
    fi
done

# --- Caddy deployment (or disable previous managed Caddyfile on mode switch away from caddy)
if [ "$CONFIGURE_CADDY" -eq 1 ]; then
    if [ -f "$CADDYFILE" ]; then
        CADDY_HAD_FILE=1
        CADDY_BAK_TMP=$(mktemp /tmp/notes.Caddyfile.bak.XXXXXX)
        cp -a "$CADDYFILE" "$CADDY_BAK_TMP"
        if ! is_our_caddyfile && [ ! -f "$CADDY_BAK_PERM" ]; then
            cp -a "$CADDYFILE" "$CADDY_BAK_PERM"
            CADDY_CREATED_BAK_PERM=1
        fi
    fi
    CADDY_MODIFIED=1
    # Atomic publish (never follows symlinks).
    "$PY_BIN" -I -c '
import os, shutil, sys, tempfile
src, dst = sys.argv[1], sys.argv[2]
if os.path.islink(dst):
    raise SystemExit("refusing to write symlinked Caddyfile")
fd, tmp = tempfile.mkstemp(prefix=".Caddyfile.", suffix=".tmp", dir=os.path.dirname(dst))
try:
    os.fchmod(fd, 0o644)
    with open(src, "rb") as sf, os.fdopen(fd, "wb") as df:
        fd = -1
        shutil.copyfileobj(sf, df)
        df.flush()
        os.fsync(df.fileno())
    os.replace(tmp, dst)
    tmp = None
finally:
    if fd >= 0:
        os.close(fd)
    if tmp is not None:
        try: os.unlink(tmp)
        except OSError: pass
' "$CADDY_TMP" "$CADDYFILE"
elif [ "$DISABLE_OLD_CADDY" -eq 1 ]; then
    CADDY_HAD_FILE=1
    CADDY_BAK_TMP=$(mktemp /tmp/notes.Caddyfile.bak.XXXXXX)
    cp -a "$CADDYFILE" "$CADDY_BAK_TMP"
    CADDY_MODIFIED=1
    if [ -f "$CADDY_BAK_PERM" ] && [ ! -L "$CADDY_BAK_PERM" ] && caddy validate --config "$CADDY_BAK_PERM" --adapter caddyfile >/dev/null 2>&1; then
        cp -a "$CADDY_BAK_PERM" "$CADDYFILE"
        systemctl is-active --quiet caddy 2>/dev/null && systemctl restart caddy || true
        echo "restored previous Caddyfile when switching from caddy to $MODE mode"
    else
        cp -a "$CADDYFILE" "${CADDYFILE}.disabled"
        rm -f "$CADDYFILE"
        systemctl is-active --quiet caddy 2>/dev/null && systemctl stop caddy || true
        echo "disabled previous notes-webapp Caddyfile (${CADDYFILE}.disabled) when switching to $MODE mode"
    fi
fi

# --- Optional fail2ban (skipped in local mode; remove stale jail when switching to local)
F2B_ENABLED=0
if [ "$MODE" = "local" ] && { [ -f "$F2B_FILTER" ] || [ -f "$F2B_JAIL" ]; }; then
    if [ -f "$F2B_FILTER" ]; then
        F2B_HAD_FILTER=1
        F2B_FILTER_BAK=$(mktemp /tmp/notes.f2b-filter.bak.XXXXXX)
        cp -a "$F2B_FILTER" "$F2B_FILTER_BAK"
    fi
    if [ -f "$F2B_JAIL" ]; then
        F2B_HAD_JAIL=1
        F2B_JAIL_BAK=$(mktemp /tmp/notes.f2b-jail.bak.XXXXXX)
        cp -a "$F2B_JAIL" "$F2B_JAIL_BAK"
    fi
    F2B_MODIFIED=1
    rm -f "$F2B_FILTER" "$F2B_JAIL"
    if systemctl is-active --quiet fail2ban 2>/dev/null; then
        systemctl restart fail2ban || true
    fi
elif [ "$MODE" != "local" ] && [ -d /etc/fail2ban/filter.d ] && [ -d /etc/fail2ban/jail.d ]; then
    if [ -f "$F2B_FILTER" ]; then
        F2B_HAD_FILTER=1
        F2B_FILTER_BAK=$(mktemp /tmp/notes.f2b-filter.bak.XXXXXX)
        cp -a "$F2B_FILTER" "$F2B_FILTER_BAK"
    fi
    if [ -f "$F2B_JAIL" ]; then
        F2B_HAD_JAIL=1
        F2B_JAIL_BAK=$(mktemp /tmp/notes.f2b-jail.bak.XXXXXX)
        cp -a "$F2B_JAIL" "$F2B_JAIL_BAK"
    fi
    F2B_MODIFIED=1
    install -m 0644 "$SRC/deploy/fail2ban-filter-notes.conf" "$F2B_FILTER"
    sed -i 's/\r$//' "$F2B_FILTER"
    F2B_PORTS="80,443"
    [ "$CONFIGURE_CADDY" -eq 1 ] && [ "$NO_HTTP" -eq 1 ] && F2B_PORTS="443"
    render_template "$SRC/deploy/fail2ban-jail-notes.local.template" "$F2B_JAIL" "@F2B_PORTS@=$F2B_PORTS"
    chmod 0644 "$F2B_JAIL"
    if command -v fail2ban-client >/dev/null 2>&1; then
        fail2ban-client -t >/dev/null
    fi
    F2B_ENABLED=1
fi

# --- Start and verify notes-webapp service
systemctl daemon-reload
systemctl enable notes-webapp >/dev/null 2>&1
SERVICE_TOUCHED=1
DB_MAY_BE_MIGRATED=1
systemctl restart notes-webapp

ok=0
for i in $(seq 1 30); do
    svc_state=$(systemctl show -p ActiveState --value notes-webapp 2>/dev/null || true)
    if [ "$svc_state" = "active" ]; then
        probe_ok=$("$PY_BIN" -I -c '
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
' "$PORT" 2>/dev/null || echo 0)
        if [ "$probe_ok" = 1 ]; then
            ok=1
            break
        fi
    fi
    sleep 1
done
[ "$ok" = 1 ] || { echo "error: notes-webapp did not become ready on 127.0.0.1:$PORT; check: journalctl -u notes-webapp -n 50" >&2; exit 1; }
[ -f "$EFFECTIVE_DB" ] || { echo "error: expected database file was not initialized at $EFFECTIVE_DB" >&2; exit 1; }

# --- Optional ufw firewall configuration (only if ufw is already active; never enables an inactive ufw)
UFW_MISSING=()
UFW_DENY_WARN=()
UFW_ACTIVE=0
if [ "$CONFIGURE_CADDY" -eq 1 ] && command -v ufw >/dev/null 2>&1; then
    UFW_STATUS=$(ufw status 2>/dev/null || true)
    if printf '%s\n' "$UFW_STATUS" | grep -q '^Status: active'; then
        UFW_ACTIVE=1
        UFW_IPV6=0
        if [ -f /etc/default/ufw ] && grep -Eq '^IPV6=yes' /etc/default/ufw; then
            UFW_IPV6=1
        fi
        REQ_PORTS=(443/tcp)
        [ "$NO_HTTP" -eq 0 ] && REQ_PORTS=(80/tcp 443/tcp)
        UFW_BRAND_NEW=()
        for p in "${REQ_PORTS[@]}"; do
            pnum="${p%/tcp}"
            if printf '%s\n' "$UFW_STATUS" | grep -Eq "^${pnum}(/tcp)?([[:space:]]+\(v6\))?[[:space:]]+(DENY|REJECT)"; then
                UFW_DENY_WARN+=("$p")
            fi
            v4_ok=0
            v6_ok=1
            printf '%s\n' "$UFW_STATUS" | grep -Eq "^(${pnum}(/tcp)?|Nginx Full|Apache Full)[[:space:]]+ALLOW([[:space:]]+IN)?[[:space:]]+Anywhere([[:space:]]|$)" && v4_ok=1
            if [ "$UFW_IPV6" -eq 1 ]; then
                v6_ok=0
                printf '%s\n' "$UFW_STATUS" | grep -Eq "^(${pnum}(/tcp)?|Nginx Full|Apache Full)[[:space:]]+\(v6\)[[:space:]]+ALLOW([[:space:]]+IN)?[[:space:]]+Anywhere" && v6_ok=1
            fi
            if [ "$v4_ok" -eq 0 ] || [ "$v6_ok" -eq 0 ]; then
                UFW_MISSING+=("$p")
                # Only mark as newly owned by us if neither IPv4 nor IPv6 allow existed before (never delete pre-existing v4/v6 rules).
                if [ "$v4_ok" -eq 0 ] && { [ "$UFW_IPV6" -eq 0 ] || [ "$v6_ok" -eq 0 ]; }; then
                    UFW_BRAND_NEW+=("$p")
                fi
            fi
        done
        if [ "${#UFW_MISSING[@]}" -gt 0 ]; then
            if [ "$FW_ACTION" != "no" ]; then
                STILL_MISSING=()
                for p in "${UFW_MISSING[@]}"; do
                    if ufw allow "$p" comment "notes-webapp" >/dev/null; then
                        UFW_OPENED+=("$p")
                        for bn in "${UFW_BRAND_NEW[@]}"; do
                            [ "$bn" = "$p" ] && UFW_TRACKED_NEW+=("$p")
                        done
                    else
                        STILL_MISSING+=("$p")
                    fi
                done
                UFW_MISSING=("${STILL_MISSING[@]}")
            fi
        fi
    fi
fi

if [ "$CONFIGURE_CADDY" -eq 1 ]; then
    caddy validate --config "$CADDYFILE" --adapter caddyfile >/dev/null
    systemctl enable caddy >/dev/null 2>&1
    # Caddy uses `admin off`, so restart (not reload via localhost:2019).
    systemctl restart caddy
    systemctl is-active --quiet caddy || { echo "error: caddy failed to start; see journalctl -u caddy -n 50" >&2; exit 1; }
fi
if [ "$F2B_ENABLED" -eq 1 ]; then
    systemctl enable fail2ban >/dev/null 2>&1 || true
    systemctl restart fail2ban
    systemctl is-active --quiet fail2ban || { echo "error: fail2ban failed to start; see journalctl -u fail2ban -n 50" >&2; exit 1; }
fi

# --- Persist managed UFW metadata BEFORE disarming rollback so uninstall never loses track
if [ "${#UFW_TRACKED_NEW[@]}" -gt 0 ]; then
    MANAGED_UFW_FILE=/etc/notes-webapp/.managed-ufw
    if [ -f "$MANAGED_UFW_FILE" ]; then
        MANAGED_UFW_HAD_FILE=1
        MANAGED_UFW_BAK=$(mktemp /tmp/notes.managed-ufw.bak.XXXXXX)
        cp -a "$MANAGED_UFW_FILE" "$MANAGED_UFW_BAK"
    fi
    MANAGED_UFW_MODIFIED=1
    UFW_TMP=$(mktemp /etc/notes-webapp/.managed-ufw.tmp.XXXXXX)
    chmod 0600 "$UFW_TMP"
    [ -f "$MANAGED_UFW_FILE" ] && cat "$MANAGED_UFW_FILE" > "$UFW_TMP"
    for p in "${UFW_TRACKED_NEW[@]}"; do
        grep -Fxq "$p" "$UFW_TMP" || printf '%s\n' "$p" >> "$UFW_TMP"
    done
    mv -f "$UFW_TMP" "$MANAGED_UFW_FILE"
    UFW_TMP=""
fi

# --- Everything validated: disarm rollback and clean up staging backups
ROLLBACK_ACTIVE=0
if [ "$DISABLE_OLD_CADDY" -eq 1 ] && [ -f "$CADDY_BAK_PERM" ] && [ -f "$CADDYFILE" ]; then
    rm -f "$CADDY_BAK_PERM"
fi
rm -rf /opt/notes-webapp/server.old /opt/notes-webapp/public.old
cleanup_temp_backups

# --- Create first user if DB is empty
USER_COUNT=$(/usr/local/sbin/notes-admin list | wc -l | tr -d ' ')
CREATED_USER_OUT=""
if [ "$USER_COUNT" -eq 0 ] && [ "$SKIP_USER" -eq 0 ]; then
    if [ -n "$ADMIN_USER" ]; then
        if [ "$ADMIN_PW_STDIN" -eq 1 ]; then
            CREATED_USER_OUT=$(printf '%s\n' "$ADMIN_PW" | /usr/local/sbin/notes-admin create-user "$ADMIN_USER" --password-stdin)
            unset ADMIN_PW
        else
            CREATED_USER_OUT=$(/usr/local/sbin/notes-admin create-user "$ADMIN_USER" --gen-password)
        fi
    elif [ "$EXPRESS_YES" -eq 1 ]; then
        CREATED_USER_OUT=$(/usr/local/sbin/notes-admin create-user admin --gen-password)
    elif [ "$IS_TTY" -eq 1 ]; then
        while true; do
            printf "First user login [admin] (or '-' to skip): "
            IFS= read -r U_NAME
            U_NAME="${U_NAME:-admin}"
            if [ "$U_NAME" = "-" ]; then
                break
            fi
            if validate_value username "$U_NAME"; then
                CREATED_USER_OUT=$(/usr/local/sbin/notes-admin create-user "$U_NAME" --gen-password)
                break
            fi
            echo "Invalid username (3-32 chars, starts with A-Za-z0-9, allowed _ . -)."
        done
    fi
fi

# --- Summary
echo ""
echo "notes-webapp installed successfully (mode: $MODE, backend: http://127.0.0.1:$PORT)."
[ -n "$BACKUP_FILE" ] && echo "Pre-upgrade DB backup: $BACKUP_FILE"
if [ "$DO_UPGRADE" -eq 1 ] && is_our_caddyfile; then
    if ! grep -Fq "admin off" "$CADDYFILE" || ! grep -Fq "protocols h1 h2" "$CADDYFILE"; then
        echo ""
        echo "WARNING: --upgrade kept your existing managed $CADDYFILE without Caddy hardening (admin off / protocols h1 h2)."
        echo "         Apply the hardened Caddyfile now by running:"
        echo "           sudo bash \"$SRC/install.sh\" --domain <YOUR_DOMAIN>   # or --ip <YOUR_IP>"
    fi
fi
if [ "$CONFIGURE_CADDY" -eq 1 ]; then
    if [ -n "$DOMAIN" ]; then
        echo "Configured URL: https://${DOMAIN}${SUBPATH}/"
        if [ "$NO_HTTP" -eq 1 ]; then
            echo "Note: Caddy obtains the Let's Encrypt certificate asynchronously via TLS-ALPN-01 (TCP port 443 only)."
        else
            echo "Note: Caddy obtains the Let's Encrypt certificate asynchronously (ensure DNS A/AAAA and TCP ports 80 & 443)."
        fi
        echo "      Check certificate status with: journalctl -u caddy -n 50 --no-pager"
    else
        HOST_DISP="$SERVER_IP"
        case "$SERVER_IP" in *:*) HOST_DISP="[$SERVER_IP]" ;; esac
        echo "Configured URL: https://${HOST_DISP}${SUBPATH}/"
        echo "Note: bare IP uses Caddy self-signed CA (tls internal) on TCP port 443 only (port 80 disabled)."
        echo "      Browsers will warn until you accept the cert or install Caddy's root CA:"
        echo "      /var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt"
    fi
    if [ "${#UFW_OPENED[@]}" -gt 0 ]; then
        echo "Firewall (ufw): opened ${UFW_OPENED[*]}"
    elif [ "$UFW_ACTIVE" -eq 1 ] && [ "${#UFW_MISSING[@]}" -gt 0 ]; then
        echo "Firewall (ufw) is active; allow port(s) manually (or re-run without --no-firewall):"
        for p in "${UFW_MISSING[@]}"; do
            echo "  sudo ufw allow $p"
        done
    fi
    if [ "${#UFW_DENY_WARN[@]}" -gt 0 ]; then
        echo "WARNING: existing ufw DENY/REJECT rule detected for ${UFW_DENY_WARN[*]}; check rule order with 'sudo ufw status numbered'."
    fi
elif [ "$MODE" = "proxy" ]; then
    echo "Ready-to-use reverse-proxy examples: $EXAMPLES_DIR/"
    echo "Configure your Nginx or Caddy to proxy to http://127.0.0.1:$PORT (TRUST_PROXY=1, COOKIE_SECURE=$COOKIE_SECURE)."
elif [ "$MODE" = "local" ]; then
    echo "Local URL: http://127.0.0.1:$PORT/"
    echo "From another machine via SSH tunnel: ssh -L ${PORT}:127.0.0.1:${PORT} <user>@<server>"
fi
if [ -n "$CREATED_USER_OUT" ]; then
    echo ""
    echo "First user created (save the temporary password; change it at first login):"
    echo "  $CREATED_USER_OUT"
elif [ "$USER_COUNT" -eq 0 ]; then
    echo ""
    echo "Create your first user:"
    echo "  sudo notes-admin create-user <username> --gen-password"
fi
echo ""
echo "Useful commands:"
echo "  sudo notes-admin list"
echo "  sudo notes-admin create-user <username> --gen-password"
echo "  sudo notes-admin reset-password <username> --gen-password"
echo "  sudo notes-admin delete-user <username>"
echo "  sudo bash \"$SRC/backup.sh\""
echo "  sudo bash \"$SRC/restore.sh\" <backup.db>"
echo "  sudo notes-backup init-key   # optional encrypted S3/R2 auto-backup (see /etc/notes-webapp/backup.env)"
echo "  journalctl -u notes-webapp -f"
