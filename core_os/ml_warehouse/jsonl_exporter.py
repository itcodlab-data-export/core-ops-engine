"""Streaming JSONL dataset exporter with a mandatory zero-PII pass on every record.

Each record is checked before its line is written: only the table's fixed fields, and no value
that looks like an email, phone number, secret, URL or raw text (long or multi-line strings).
The first finding raises MlPiiLeakError naming table, field and rule; nothing after it is
written, and the caller discards the partial file (write to a temp path, rename on success).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import IO, Iterable, Mapping

from .anonymizer import TABLES, MlPiiLeakError

MAX_TEXT = 64
_HASH_FIELDS = frozenset({"entity_hash", "sender_hash", "reviewer_hash"})
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("email", re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")),
    ("url", re.compile(r"(?i)https?://|www\.")),
    ("secret", re.compile(r"-----BEGIN|\bgh[pousr]_[A-Za-z0-9]{20,}|\bAKIA[0-9A-Z]{16}\b|\bsk-[A-Za-z0-9_\-]{16,}|"
                          r"\beyJ[A-Za-z0-9_\-]{10,}\.|(?i:bearer)\s+[A-Za-z0-9._\-]{12,}")),
)


_PHONE = re.compile(r"(?<![0-9A-Za-z])\+?\d[\d\s().\-]{6,}\d(?![0-9A-Za-z])")


def _has_phone(text: str) -> bool:
    """10+ digits in one number-like run (an ISO date has only 8)."""
    return any(sum(c.isdigit() for c in m.group(0)) >= 10 for m in _PHONE.finditer(text))


@dataclass(frozen=True)
class ExportReport:
    table: str
    rows: int


def assert_pii_free(table: str, record: Mapping[str, object]) -> None:
    if table not in TABLES:
        raise MlPiiLeakError(f"{table}: unknown table")
    extra = set(record) - TABLES[table]
    if extra:
        raise MlPiiLeakError(f"{table}.{sorted(extra)[0]}: field not allowed")
    missing = TABLES[table] - set(record)
    if missing:
        raise MlPiiLeakError(f"{table}.{sorted(missing)[0]}: field missing")
    for key, value in record.items():
        if key in _HASH_FIELDS:
            if not (isinstance(value, str) and _HEX64.match(value)):
                raise MlPiiLeakError(f"{table}.{key}: must be a 64-hex hash")
            continue
        if isinstance(value, int) and not isinstance(value, bool) and abs(value) >= 10**9:
            raise MlPiiLeakError(f"{table}.{key}: phone")  # a 10+ digit integer looks like a number
        if value is None or isinstance(value, (bool, int, float)):
            continue
        if not isinstance(value, str):
            raise MlPiiLeakError(f"{table}.{key}: only flat scalar values")
        if len(value) > MAX_TEXT or "\n" in value or "\r" in value:
            raise MlPiiLeakError(f"{table}.{key}: raw_text")
        if _has_phone(value):
            raise MlPiiLeakError(f"{table}.{key}: phone")
        for rule, pat in _RULES:
            if pat.search(value):
                raise MlPiiLeakError(f"{table}.{key}: {rule}")


def export_jsonl(table: str, records: Iterable[Mapping[str, object]], out: IO[str]) -> ExportReport:
    rows = 0
    for rec in records:
        assert_pii_free(table, rec)
        out.write(json.dumps(dict(rec), sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")
        rows += 1
    return ExportReport(table, rows)
