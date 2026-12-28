"""Exact Decimal parsing, formatting and unit matching for ToDo list item quantities."""
import re
from dataclasses import dataclass
from decimal import Context, Decimal, DivisionByZero, Inexact, InvalidOperation, Overflow

MAX_QTY_NUM = Decimal("1000000000")
MAX_QTY_LEN = 64
# 200 digits of precision is far above anything two <=64-char operands can need (<= ~75 digits);
# the Inexact trap additionally guarantees that add/sub/normalize never silently round.
EXACT_CTX = Context(prec=200, traps=[InvalidOperation, DivisionByZero, Overflow, Inexact])


class QtyPrecisionError(ValueError):
    """Raised instead of silently rounding a quantity computation."""

QTY_RE = re.compile(r"^\s*(\d+(?:[.,]\d+)?)(\s*)(.*?)\s*$")
SIGNED_QTY_RE = re.compile(r"^\s*([+-]?\d+(?:[.,]\d+)?)(\s*)(.*?)\s*$")
UNIT_RE = re.compile(r"^[A-Za-zА-Яа-яЁё%°][A-Za-zА-Яа-яЁё0-9\s._/-]*$")
# Avoid misparsing pack expressions ("2x1.5", "2х500") or scientific notation ("1e9", "1e-5") as unit.
PACK_EXPR_RE = re.compile(r"^[xXхХ]\s*\d")
SCI_EXPR_RE = re.compile(r"^[eE][+-]?\d")


@dataclass(frozen=True)
class ParsedQty:
    num: Decimal
    unit: str
    comma: bool
    sep: str


def norm_unit(unit):
    """Case-insensitive, trailing-dot-stripped, whitespace-collapsed unit key."""
    return " ".join(unit.lower().strip().rstrip(".").strip().split())


def parse_qty(raw):
    """Parse strictly positive numeric quantity (with optional unit) or return None."""
    if not isinstance(raw, str):
        return None
    m = QTY_RE.match(raw)
    if m is None:
        return None
    num_str, raw_sep, unit = m.group(1), m.group(2), m.group(3)
    if unit:
        if PACK_EXPR_RE.match(unit) or (not raw_sep and SCI_EXPR_RE.match(unit)) or UNIT_RE.fullmatch(unit) is None:
            return None
    try:
        num = Decimal(num_str.replace(",", "."))
    except InvalidOperation:
        return None
    if not num.is_finite() or num <= 0 or num > MAX_QTY_NUM:
        return None
    sep = (" " if raw_sep else "") if unit else ""
    return ParsedQty(num=num, unit=unit, comma=("," in num_str), sep=sep)


def classify_non_positive_qty(raw):
    """If raw is a numeric quantity <= 0, return ('zero'|'negative', unit); else None."""
    if not isinstance(raw, str):
        return None
    m = SIGNED_QTY_RE.match(raw)
    if m is None:
        return None
    num_str, raw_sep, unit = m.group(1), m.group(2), m.group(3)
    if unit:
        if PACK_EXPR_RE.match(unit) or (not raw_sep and SCI_EXPR_RE.match(unit)) or UNIT_RE.fullmatch(unit) is None:
            return None
    try:
        num = Decimal(num_str.replace(",", "."))
    except InvalidOperation:
        return None
    if not num.is_finite():
        return None
    if num == 0:
        return ("zero", unit)
    if num < 0:
        return ("negative", unit)
    return None


def add_qty(a, b):
    try:
        return EXACT_CTX.add(a, b)
    except Inexact:
        raise QtyPrecisionError("inexact quantity sum") from None


def sub_qty(a, b):
    try:
        return EXACT_CTX.subtract(a, b)
    except Inexact:
        raise QtyPrecisionError("inexact quantity difference") from None


def format_qty(num, unit="", *, comma=False, sep=" "):
    """Format positive Decimal without scientific notation or trailing fractional zeros."""
    try:
        norm = EXACT_CTX.normalize(num)
    except Inexact:
        raise QtyPrecisionError("inexact quantity") from None
    if norm == 0:
        num_s = "0"
    else:
        num_s = format(norm, "f")
    if comma and "." in num_s:
        num_s = num_s.replace(".", ",")
    if not unit:
        return num_s
    return f"{num_s}{sep}{unit}"
