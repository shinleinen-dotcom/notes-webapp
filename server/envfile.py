"""Systemd EnvironmentFile parser and atomic writer (stdlib-only).

Matches systemd EnvironmentFile quoting/continuation semantics and modifies
permissions only via O_NOFOLLOW file descriptors (never follows symlinks).
"""
import argparse
import os
import re
import stat
import sys
import tempfile

KEY_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _unescape_double_quoted(s):
    """Unescape \\, \", \$ and \` inside double quotes; keep other \\x (like \\n, \\t) literal like systemd."""
    out = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n and s[i + 1] in ("\\", '"', "$", "`"):
            out.append(s[i + 1])
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _unescape_unquoted(s):
    out = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            out.append(s[i + 1])
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _logical_lines(text, *, strict=False):
    """Join physical lines that end with an unescaped backslash continuation."""
    raw_lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out = []
    buf = []
    for line in raw_lines:
        if not buf:
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", ";")):
                out.append(line)
                continue
        bs = len(line) - len(line.rstrip("\\"))
        if bs % 2 == 1:
            if strict:
                raise ValueError("Unsupported trailing backslash line continuation in EnvironmentFile")
            buf.append(line[:-1])
        else:
            if buf:
                buf.append(line)
                out.append("".join(buf))
                buf = []
            else:
                out.append(line)
    if buf:
        out.append("".join(buf))
    return out


def parse_env_value(raw, *, strict=False):
    """Parse a single-line systemd EnvironmentFile value; reject unclosed multiline quotes."""
    val = raw.strip()
    if not val:
        return ""
    if val[0] == '"':
        if len(val) < 2 or val[-1] != '"' or (len(val[:-1]) - len(val[:-1].rstrip("\\"))) % 2 == 1:
            raise ValueError("unclosed double-quoted value in env file (multiline quotes unsupported)")
        return _unescape_double_quoted(val[1:-1])
    if val[0] == "'":
        if len(val) < 2 or val[-1] != "'":
            raise ValueError("unclosed single-quoted value in env file (multiline quotes unsupported)")
        return val[1:-1]
    if strict and ("\\" in val or '"' in val or "'" in val):
        raise ValueError("Unsupported unquoted backslash or quote in EnvironmentFile value")
    return _unescape_unquoted(val)


def parse_env_text(text, *, strict=False):
    """Parse EnvironmentFile text into {KEY: effective_value} (last definition wins)."""
    env = {}
    for line in _logical_lines(text, strict=strict):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")) or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        if KEY_NAME_RE.fullmatch(k):
            env[k] = parse_env_value(v, strict=strict)
    return env


def parse_env_file(path, *, strict=False):
    """Read and parse a systemd EnvironmentFile into {KEY: effective_value}."""
    with open(path, "r", encoding="utf-8", newline="") as fh:
        return parse_env_text(fh.read(), strict=strict)


def _validate_plain_value(name, value):
    if not isinstance(value, str) or any(c in value for c in ("\n", "\r", "\x00")):
        raise ValueError(f"unsafe value for {name}")


def _format_env_value(name, value):
    """Format a value so systemd EnvironmentFile and parse_env_value read it identically."""
    _validate_plain_value(name, value)
    if value == "":
        return ""
    needs_quote = (
        any(ch.isspace() for ch in value)
        or any(ch in value for ch in ("\\", '"', "'", "#", ";"))
    )
    if needs_quote:
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def update_env_text(text, updates, keep_if_nonempty=()):
    """Update or append KEY=VALUE lines literally (safe for &, \\, |, $).

    Returns (new_text, changed, effective_env).
    """
    keep_set = set(keep_if_nonempty)
    has_cr = "\r" in text
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    effective = parse_env_text(normalized)

    desired = {}
    for k, v in updates.items():
        if not KEY_NAME_RE.fullmatch(k):
            raise ValueError(f"invalid env key: {k!r}")
        if k in keep_set and effective.get(k, "") != "":
            continue
        desired[k] = _format_env_value(k, v)

    desired_effective = {k: parse_env_value(v) for k, v in desired.items()}
    need_write = has_cr or any(effective.get(k) != v for k, v in desired_effective.items())
    if not need_write:
        return text, False, effective

    lines = _logical_lines(normalized)
    if lines and lines[-1] == "":
        lines.pop()

    key_indices = {k: [] for k in desired}
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")) or "=" not in line:
            continue
        k = line.split("=", 1)[0].strip()
        if k in key_indices:
            key_indices[k].append(idx)

    drop_indices = set()
    replace_map = {}
    append_lines = []
    for k, formatted in desired.items():
        idxs = key_indices[k]
        if idxs:
            drop_indices.update(idxs[:-1])
            replace_map[idxs[-1]] = f"{k}={formatted}"
        else:
            append_lines.append(f"{k}={formatted}")

    new_lines = []
    for idx, line in enumerate(lines):
        if idx in drop_indices:
            continue
        new_lines.append(replace_map.get(idx, line))
    new_lines.extend(append_lines)

    new_text = "\n".join(new_lines) + ("\n" if new_lines else "")
    return new_text, (new_text != text), parse_env_text(new_text)


def _resolve_owner_group(owner, group):
    if os.name != "posix" or (not owner and not group):
        return None, None
    import grp
    import pwd

    uid = pwd.getpwnam(owner).pw_uid if owner else -1
    gid = grp.getgrnam(group).gr_gid if group else -1
    return uid, gid


def enforce_perms_fd(fd, mode=0o640, owner=None, group=None):
    """Apply owner/group/mode directly to an open regular-file descriptor."""
    if os.name != "posix":
        return
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("refusing to chmod/chown non-regular file")
    uid, gid = _resolve_owner_group(owner, group)
    if uid is not None:
        os.fchown(fd, uid, gid)
    os.fchmod(fd, mode)


def enforce_perms(path, mode=0o640, owner=None, group=None):
    """Apply owner/group/mode without following symlinks."""
    if os.name != "posix":
        return
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        enforce_perms_fd(fd, mode=mode, owner=owner, group=group)
    finally:
        os.close(fd)


def atomic_write_text(path, text, mode=0o640, owner=None, group=None):
    """Write text via a 0600 temp file in the target dir, set owner/mode on fd, then os.replace."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    old_umask = os.umask(0o027) if os.name == "posix" else None
    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".env.", suffix=".tmp", dir=parent)
        try:
            enforce_perms_fd(fd, mode=mode, owner=owner, group=group)
            fh = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
        except BaseException:
            os.close(fd)
            raise
        with fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if old_umask is not None:
            os.umask(old_umask)
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def write_env_file(env_path, updates, template_path=None, keep_if_nonempty=(),
                   mode=0o640, owner=None, group=None):
    """Create or atomically update env_path using optional template for first creation."""
    if not os.path.lexists(env_path):
        if template_path is not None:
            with open(template_path, "r", encoding="utf-8", newline="") as fh:
                base = fh.read()
        else:
            base = ""
        new_text, _, eff = update_env_text(base, updates)
        atomic_write_text(env_path, new_text, mode=mode, owner=owner, group=group)
        return True, eff

    if os.path.islink(env_path):
        raise ValueError(f"refusing to edit symlinked env file: {env_path}")

    with open(env_path, "r", encoding="utf-8", newline="") as fh:
        raw = fh.read()
    new_text, changed, eff = update_env_text(raw, updates, keep_if_nonempty=keep_if_nonempty)
    if changed:
        atomic_write_text(env_path, new_text, mode=mode, owner=owner, group=group)
    else:
        enforce_perms(env_path, mode=mode, owner=owner, group=group)
    return changed, eff


def _parse_kv_pairs(items):
    pairs = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"expected KEY=VALUE, got {item!r}")
        k, v = item.split("=", 1)
        if not KEY_NAME_RE.fullmatch(k):
            raise ValueError(f"invalid env key: {k!r}")
        pairs[k] = v
    return pairs


def main(argv=None):
    ap = argparse.ArgumentParser(prog="envfile.py")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_get = sub.add_parser("get")
    p_get.add_argument("--env-file", required=True)
    p_get.add_argument("--key", required=True)
    p_get.add_argument("--default", default="")
    p_get.add_argument("--strict", action="store_true")

    p_set = sub.add_parser("set")
    p_set.add_argument("--env-file", required=True)
    p_set.add_argument("--template")
    p_set.add_argument("--owner", default=None)
    p_set.add_argument("--group", default=None)
    p_set.add_argument("--mode", default="0640")
    p_set.add_argument("--keep-nonempty", action="append", default=[])
    p_set.add_argument("pairs", nargs="*")

    args = ap.parse_args(argv)
    if args.cmd == "get":
        if not KEY_NAME_RE.fullmatch(args.key):
            print(f"error: invalid env key {args.key!r}", file=sys.stderr)
            return 2
        if not os.path.isfile(args.env_file):
            print(args.default)
            return 0
        eff = parse_env_file(args.env_file, strict=args.strict)
        print(eff.get(args.key, args.default))
        return 0

    try:
        updates = _parse_kv_pairs(args.pairs)
        mode = int(args.mode, 8)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    write_env_file(
        args.env_file,
        updates,
        template_path=args.template,
        keep_if_nonempty=args.keep_nonempty,
        mode=mode,
        owner=args.owner,
        group=args.group,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
