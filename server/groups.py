"""Built-in and user-defined ToDo item groups, distinct custom colors and recent-5 tracking."""
import colorsys
import re

DEFAULT_GROUP_KEY = "other"
RECENT_LIMIT = 5
MAX_CUSTOM_GROUPS = 100
CUSTOM_KEY_RE = re.compile(r"^custom:([1-9][0-9]{0,15})$")

BUILTIN_GROUPS = (
    ("vegetables", "Овощи и зелень", "#16a34a"),
    ("fruits", "Фрукты и ягоды", "#e11d48"),
    ("dairy", "Молочка и яйца", "#0284c7"),
    ("bakery", "Хлеб и выпечка", "#d97706"),
    ("meat", "Мясо и птица", "#dc2626"),
    ("deli", "Гастрономия", "#c2410c"),
    ("fish", "Рыба и морепродукты", "#0891b2"),
    ("grocery", "Бакалея", "#ca8a04"),
    ("drinks", "Напитки", "#4f46e5"),
    ("sweets", "Сладости и снеки", "#db2777"),
    ("frozen", "Заморозка", "#06b6d4"),
    ("household", "Бытовая химия и дом", "#7c3aed"),
    ("hygiene", "Гигиена и аптека", "#0d9488"),
    ("pets", "Зоотовары", "#b45309"),
    ("hardware", "Хозтовары и ремонт", "#475569"),
    ("other", "Прочее", "#64748b"),
)

BUILTIN_BY_KEY = {k: (k, n, c) for k, n, c in BUILTIN_GROUPS}
BUILTIN_NAMES_BY_KEY = {k: n for k, n, _ in BUILTIN_GROUPS}
BUILTIN_KEYS = frozenset(BUILTIN_BY_KEY)
BUILTIN_NAMES_CF = frozenset(n.casefold() for _, n, _ in BUILTIN_GROUPS)
DEFAULT_RECENT_PAD = ("vegetables", "fruits", "dairy", "bakery", "meat", "grocery", "other")

CUSTOM_PALETTE = (
    "#8b5cf6", "#ec4899", "#f97316", "#10b981",
    "#3b82f6", "#eab308", "#14b8a6", "#f43f5e",
    "#6366f1", "#84cc16", "#d946ef", "#0ea5e9",
    "#f59e0b", "#22c55e", "#a855f7", "#ef4444",
)


def custom_key(gid):
    return f"custom:{int(gid)}"


def parse_custom_key(key):
    """Return positive integer custom group id for 'custom:<id>', or None."""
    if not isinstance(key, str):
        return None
    m = CUSTOM_KEY_RE.fullmatch(key)
    if m is None:
        return None
    gid = int(m.group(1))
    return gid if gid <= 2 ** 53 else None


def _hsl_hex(hue_deg, sat, light):
    r, g, b = colorsys.hls_to_rgb((hue_deg % 360) / 360.0, light, sat)
    ri = min(255, max(0, round(r * 255)))
    gi = min(255, max(0, round(g * 255)))
    bi = min(255, max(0, round(b * 255)))
    return f"#{ri:02x}{gi:02x}{bi:02x}"


def pick_custom_color(used_colors):
    """Pick a distinct vibrant hex color not currently used by this user's custom groups."""
    used = {c.lower() for c in used_colors if isinstance(c, str)}
    for color in CUSTOM_PALETTE:
        if color.lower() not in used:
            return color.lower()
    for light in (0.48, 0.42, 0.54):
        for i in range(201):
            hue = int((i * 137.508) % 360)
            cand = _hsl_hex(hue, 0.72, light)
            if cand not in used:
                return cand
    return "#6366f1"


def builtin_group_json(key, name, color):
    return {"key": key, "name": name, "color": color, "builtin": True, "isOwner": False}


def custom_group_json(row, caller_uid):
    return {
        "key": custom_key(row["id"]),
        "name": row["name"],
        "color": row["color"],
        "builtin": False,
        "isOwner": int(row["user_id"]) == int(caller_uid),
    }


def record_recent_group(db, uid, group_key, now):
    """Upsert MRU sequence number for (user_id, group_key) inside an active transaction."""
    next_seq = db.execute(
        "SELECT COALESCE(MAX(used_seq), 0) + 1 FROM user_recent_groups WHERE user_id = ?",
        (uid,)).fetchone()[0]
    db.execute(
        "INSERT INTO user_recent_groups (user_id, group_key, used_seq, updated_at) "
        "VALUES (?, ?, ?, ?) "
        "ON CONFLICT(user_id, group_key) DO UPDATE SET used_seq = excluded.used_seq, updated_at = excluded.updated_at",
        (uid, group_key, next_seq, now))


def groups_payload(db, uid, note_id=None):
    """Return (groups, recent_group_keys, valid_keys) scoped to caller and optional note."""
    groups = [builtin_group_json(k, n, c) for k, n, c in BUILTIN_GROUPS]

    own_rows = db.execute(
        "SELECT id, user_id, name, color FROM custom_groups WHERE user_id = ?", (uid,)).fetchall()
    own_rows.sort(key=lambda r: (r["name"].casefold(), int(r["id"])))
    own_ids = set()
    for r in own_rows:
        own_ids.add(int(r["id"]))
        groups.append(custom_group_json(r, uid))

    if note_id is not None:
        ref_rows = db.execute(
            "SELECT DISTINCT group_key FROM shopping_items WHERE note_id = ? AND group_key LIKE 'custom:%'",
            (note_id,)).fetchall()
        extra_ids = sorted({
            gid for r in ref_rows
            for gid in (parse_custom_key(r["group_key"]),)
            if gid is not None and gid not in own_ids
        })
        if extra_ids:
            placeholders = ",".join("?" for _ in extra_ids)
            extra_rows = db.execute(
                f"SELECT id, user_id, name, color FROM custom_groups WHERE id IN ({placeholders})",
                tuple(extra_ids)).fetchall()
            extra_rows.sort(key=lambda r: (r["name"].casefold(), int(r["id"])))
            for r in extra_rows:
                groups.append(custom_group_json(r, uid))

    valid_keys = {g["key"] for g in groups}

    recent = []
    seen = set()
    for r in db.execute(
        "SELECT group_key FROM user_recent_groups WHERE user_id = ? ORDER BY used_seq DESC", (uid,)
    ).fetchall():
        k = r["group_key"]
        if k in valid_keys and k not in seen:
            seen.add(k)
            recent.append(k)
            if len(recent) >= RECENT_LIMIT:
                break

    if len(recent) < RECENT_LIMIT and note_id is not None:
        for r in db.execute(
            "SELECT group_key FROM shopping_items WHERE note_id = ? "
            "GROUP BY group_key ORDER BY MAX(updated_at) DESC, MAX(id) DESC", (note_id,)
        ).fetchall():
            k = r["group_key"]
            if k in valid_keys and k not in seen:
                seen.add(k)
                recent.append(k)
                if len(recent) >= RECENT_LIMIT:
                    break

    if len(recent) < RECENT_LIMIT:
        for k in DEFAULT_RECENT_PAD:
            if k in valid_keys and k not in seen:
                seen.add(k)
                recent.append(k)
                if len(recent) >= RECENT_LIMIT:
                    break

    return groups, recent, valid_keys
