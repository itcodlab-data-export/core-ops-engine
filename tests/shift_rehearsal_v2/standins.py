"""Stand-ins for the policy modules of PR #24, with the same interface. Used only until the real ones are merged."""
from __future__ import annotations

import base64
import hashlib
import json
import re
from collections import namedtuple
from datetime import timedelta
from enum import Enum
from types import SimpleNamespace

from core_os.errors import CoreOSError


class PolicyError(CoreOSError):
    pass


R2 = ("R2_ACCOUNT_ID", "R2_BUCKET", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY")
DRIVE = ("GDRIVE_SERVICE_ACCOUNT_JSON", *(f"GDRIVE_SLOT_{n}_FILE_ID" for n in range(1, 5)))


def select(env):
    r2, drive = ([bool(env.get(n)) for n in names] for names in (R2, DRIVE))
    if not all(drive) or any(r2) != all(r2):
        raise PolicyError("partly configured")
    return SimpleNamespace(mode="R2_DRIVE_DUAL" if all(r2) else "DRIVE_ONLY_4SLOT", prune_allowed=all(r2),
                           drive=SimpleNamespace(guaranteed=144, longest=192))


class Reason(str, Enum):
    ROOT_KEY_LOST = "ROOT_KEY_LOST"
    REHEARSAL = "REHEARSAL"


def authorize(env, reason, trail, now):
    base64.b64decode(env["BACKUP_MASTER_KEY"], validate=True)
    if any(n.startswith("ROOT_MASTER_KEY") for n in env):
        raise CoreOSError("a root key is loaded: use the normal restore")
    with open(trail, "a", encoding="utf-8") as out:
        out.write(json.dumps({"reason": reason.value}) + "\n")
    return SimpleNamespace(allows=lambda at: now <= at < now + timedelta(minutes=60))


Metrics = namedtuple("Metrics", "backup_age_hours slots_used db_mb cu_percent days_since_commit")


class AlertPiiLeakError(CoreOSError):
    pass


def build_line(m):
    ok = all(isinstance(v, (int, float)) for v in m) and m.backup_age_hours <= 48 and m.db_mb < 750
    show = [v if isinstance(v, (int, float)) and v < 999_999 else "n/a" for v in m]
    return "{} | backup {} h | slots {}/4 | DB {}/1000 MB | CU {}% | idle {} d".format("OK" if ok else "CHECK", *show)


def assert_numeric_line(text):
    if not re.fullmatch(r"(OK|CHECK)( \| (backup|slots|DB|CU|idle) [\d./na]+( ?(h|MB|%|d))?)+", text):
        raise AlertPiiLeakError("alert blocked")
    return text


def canonical(value):
    return (json.dumps(value, sort_keys=True) + "\n").encode()


def drill_output(result):
    return canonical({k: v for k, v in result.items() if k != "duration_ms"})


def build_manifest(files):
    return canonical({"files": [{"path": n, "sha256": hashlib.sha256(d).hexdigest()} for n, d in sorted(files.items())]})


MODULES = {
    "mode_selector": SimpleNamespace(select=select),
    "break_glass_audit": SimpleNamespace(authorize=authorize, Reason=Reason),
    "digest_builder": SimpleNamespace(Metrics=Metrics, build=build_line, assert_numeric_line=assert_numeric_line),
    "manifest_builder": SimpleNamespace(canonical=canonical, drill_output=drill_output, build=build_manifest),
}
