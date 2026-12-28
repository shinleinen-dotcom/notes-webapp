"""notes-webapp admin CLI (on Linux run as `sudo notes-admin ...`).

  list                                        list users
  create-user USERNAME [--password-stdin | --gen-password]
                                              create a user (must change password on first login)
  reset-password USERNAME [--password-stdin | --gen-password]
                                              set a temporary password, revoke all sessions
  delete-user USERNAME [--yes]                delete a user and all of their notes

Without --password-stdin / --gen-password the password is asked twice via getpass.
--gen-password prints the generated temporary password once.
"""
import getpass
import os
import secrets
import string
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import users as U  # noqa: E402
from app import DEFAULT_DB_PATH  # noqa: E402
from db import connect, init_db  # noqa: E402

PW_ALPHABET = string.ascii_letters + string.digits


def gen_password(n=16):
    return "".join(secrets.choice(PW_ALPHABET) for _ in range(n))


def read_password(opts):
    if "--gen-password" in opts:
        return gen_password(), True
    if "--password-stdin" in opts:
        line = sys.stdin.readline()
        return line.rstrip("\r\n"), False
    p1 = getpass.getpass("Временный пароль: ")
    p2 = getpass.getpass("Повторите пароль: ")
    if p1 != p2:
        raise SystemExit("Пароли не совпадают")
    return p1, False


CMD_FLAGS = {
    "list": set(),
    "create-user": {"--password-stdin", "--gen-password"},
    "reset-password": {"--password-stdin", "--gen-password"},
    "delete-user": {"--yes"},
}


def main(argv):
    if not argv or argv[0] not in CMD_FLAGS:
        print(__doc__)
        return 2
    cmd = argv[0]
    allowed = CMD_FLAGS[cmd]
    opts = set()
    rest = []
    for tok in argv[1:]:
        if tok.startswith("-"):
            if tok not in allowed or tok in opts:
                print(__doc__)
                return 2
            opts.add(tok)
        else:
            rest.append(tok)
    if {"--password-stdin", "--gen-password"} <= opts:
        print(__doc__)
        return 2
    if cmd == "list":
        if rest:
            print(__doc__)
            return 2
    else:
        if len(rest) != 1:
            print(__doc__)
            return 2
        if not U.valid_username(rest[0]):
            print("bad username (3-32 chars, must start with A-Z a-z 0-9; allowed: A-Z a-z 0-9 _ . -)",
                  file=sys.stderr)
            return 1

    db_path = os.environ.get("NOTES_DB") or os.environ.get("DB_PATH") or DEFAULT_DB_PATH
    init_db(db_path)
    db = connect(db_path)
    try:
        if cmd == "list":
            for u in U.list_users(db):
                print(f"{u['id']:<6} {u['username']:<32} must_change={u['must_change_password']} created={u['created_at']}")
            return 0
        username = rest[0]
        try:
            if cmd == "create-user":
                password, generated = read_password(opts)
                row = U.create_user(db, username, password)
                print(f"created user {row['username']} (id={row['id']}); password change required at first login")
            elif cmd == "reset-password":
                row = U.find_user(db, username)
                if row is None:
                    print("no such user", file=sys.stderr)
                    return 1
                password, generated = read_password(opts)
                U.reset_password(db, row["id"], password)
                print(f"password reset for {row['username']}; all sessions revoked")
            else:
                row = U.find_user(db, username)
                if row is None:
                    print("no such user", file=sys.stderr)
                    return 1
                if "--yes" not in opts:
                    answer = input(f"Delete user {row['username']} and ALL their notes? Type the username: ")
                    if answer != row["username"]:
                        print("aborted")
                        return 1
                U.delete_user(db, row["id"])
                print(f"deleted user {row['username']}")
                return 0
        except U.UserError as e:
            print(f"error: {e.message} ({e.code})", file=sys.stderr)
            return 1
        if generated:
            print(f"temporary password: {password}")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
