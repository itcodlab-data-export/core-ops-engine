"""Safe references and cursors."""
from __future__ import annotations

import base64
import hashlib
import json
import re

from .errors import ConflictError

_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.\-]{0,127}")


def safe_ref(value: str) -> str:
    """An outside id that is not an opaque reference (it may hold an address) is shown as a hash."""
    return value if _REF.fullmatch(value) else "h:" + hashlib.sha256(value.encode()).hexdigest()[:32]


def encode_cursor(position: dict[str, object]) -> str:
    return base64.urlsafe_b64encode(json.dumps(position, sort_keys=True).encode()).decode()


def decode_cursor(cursor: str) -> dict[str, object]:
    try:
        data = json.loads(base64.urlsafe_b64decode(cursor.encode()))
        ok = (isinstance(data, dict) and set(data) == {"d", "l", "q"}
              and all(type(data[k]) is int and 0 <= data[k] < 2 ** 63 for k in ("d", "l"))
              and isinstance(data["q"], str) and len(data["q"]) <= 256 and "\0" not in data["q"])
    except (ValueError, UnicodeError):
        ok = False
    if not ok:
        raise ConflictError("CURSOR_INVALID")
    return data
