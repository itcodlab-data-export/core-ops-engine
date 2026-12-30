"""Feed 6: opt-out entries, newest first, one page at a time.

suppression_version only grows, so paging by it never repeats or skips an entry when new ones arrive. The
stored contact HMAC is hashed again before it leaves: a row can be recognised, not matched to a person.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
from typing import Any, Iterable, Mapping

from ..db import Database
from .errors import InvalidInput

LABEL = re.compile(r"[A-Za-z][A-Za-z0-9_.\-]{0,63}")  # no "@", no leading digit or "+": not an address or a phone
SCOPES = ("global", "tenant")


def encode_cursor(version: int, row_id: int) -> str:
    return base64.urlsafe_b64encode(f"{version}.{row_id}".encode()).decode().rstrip("=")


def decode_cursor(cursor: str | None) -> tuple[int, int] | None:
    if cursor is None:
        return None
    try:
        text = base64.b64decode(cursor + "=" * (-len(cursor) % 4), altchars=b"-_", validate=True).decode("ascii")
    except (binascii.Error, ValueError):
        raise InvalidInput("CURSOR_INVALID") from None
    if not re.fullmatch(r"\d{1,18}\.\d{1,18}", text):
        raise InvalidInput("CURSOR_INVALID")
    version, row_id = text.split(".")
    return int(version), int(row_id)


def mask(contact_key: str) -> str:
    return "c_" + hashlib.sha256(f"control-ui-v1|{contact_key}".encode()).hexdigest()[:16]


def label(text: str) -> str:
    return text if LABEL.fullmatch(text) else "HIDDEN"


def global_rows(db: Database, before: tuple[int, int] | None, limit: int) -> tuple[list[dict[str, Any]], int, int]:
    version, row_id = before or (None, None)
    with db.session() as conn:
        rows = conn.execute(
            "SELECT suppression_id AS row_id, suppression_version, contact_hmac AS contact_key, reason, source, created_at "
            "FROM global_suppression WHERE %(v)s::bigint IS NULL OR (suppression_version, suppression_id) < (%(v)s, %(i)s) "
            "ORDER BY suppression_version DESC, suppression_id DESC LIMIT %(n)s",
            {"v": version, "i": row_id, "n": limit}).fetchall()
        head = conn.execute("SELECT (SELECT version FROM suppression_version_counter WHERE id = 1) AS version, "
                            "(SELECT count(*) FROM global_suppression) AS total").fetchone()
    return rows, int(head["version"]), int(head["total"])


def page(scope: str, rows: Iterable[Mapping[str, Any]], limit: int, version: int | None, total: int | None) -> dict[str, Any]:
    found = list(rows)
    shown = found[:limit]
    more = len(found) > limit
    return {"scope": scope, "suppression_version": version, "total": total, "entries": [
        {"contact_ref": mask(r["contact_key"]), "suppression_version": r["suppression_version"],
         "reason": label(r["reason"]), "source": label(r["source"]), "created_at": r["created_at"]} for r in shown],
        "next_cursor": encode_cursor(shown[-1]["suppression_version"], shown[-1]["row_id"]) if more else None}
