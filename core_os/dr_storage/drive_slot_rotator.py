"""Four rotating Drive slots.

A service account has no storage quota of its own, so it cannot create files; it can update files that the
owner created and shared with it. Each slot is one such file holding one complete backup set. The next slot
is an unused one, else the oldest, so the order wraps 1 > 2 > 3 > 4 > 1 and the newest set is never replaced.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Mapping

from .errors import StorageConfigError, StorageError, StorageIntegrityError
from .google_auth import ServiceAccount
from .wire import HttpCall, Request, call, require

SERVICE = "drive"
SLOT_ENV = tuple(f"GDRIVE_SLOT_{n}_FILE_ID" for n in range(1, 5))
API = "https://www.googleapis.com/drive/v3/files/"
UPLOAD = "https://www.googleapis.com/upload/drive/v3/files/"
FIELDS = "id,size,sha256Checksum,trashed,appProperties"
WRITTEN = "core_os_written_at"


@dataclass(frozen=True)
class Slot:
    number: int  # 1..4
    written_at: datetime | None
    size: int
    sha256: str | None


def choose_slot(slots: list[Slot]) -> Slot:
    """Unused slots first by number, then the oldest. Same state, same answer."""
    if [s.number for s in slots] != [1, 2, 3, 4]:
        raise StorageError("exactly four slots are required")
    unused = [s for s in slots if s.written_at is None]
    return unused[0] if unused else min(slots, key=lambda s: (s.written_at, s.number))


class DriveSlotRotator:
    def __init__(self, account: ServiceAccount, file_ids: list[str], http: HttpCall,
                 now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> None:
        if len(file_ids) != 4 or len(set(file_ids)) != 4 or not all(
                re.fullmatch(r"[A-Za-z0-9_-]{10,100}", i) for i in file_ids):
            raise StorageConfigError("four different, valid slot file IDs are required")
        self._account, self._ids, self._http, self._now = account, list(file_ids), http, now

    def __repr__(self) -> str:
        return "DriveSlotRotator([REDACTED])"

    @classmethod
    def from_env(cls, env: Mapping[str, str], http: HttpCall,
                 now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> "DriveSlotRotator":
        raw, *ids = require(env, "GDRIVE_SERVICE_ACCOUNT_JSON", *SLOT_ENV)
        return cls(ServiceAccount(raw, http, now), ids, http, now)

    def _call(self, method: str, url: str, body: bytes = b"", **headers: str):
        named = {k.replace("_", "-"): v for k, v in headers.items()}
        return call(self._http, SERVICE, Request(
            method, url, {**named, "authorization": f"Bearer {self._account.token()}"}, body))

    def slot(self, number: int) -> Slot:
        url = f"{API}{self._ids[number - 1]}?fields={FIELDS}&supportsAllDrives=true"
        try:
            data = json.loads(self._call("GET", url).body)
            stamp = (data.get("appProperties") or {}).get(WRITTEN)
            written = datetime.fromisoformat(stamp) if stamp else None
            if written is not None and written.tzinfo is None:
                raise ValueError
            slot = Slot(number, written, int(data.get("size", 0)), data.get("sha256Checksum"))
        except (ValueError, TypeError, AttributeError):
            raise StorageIntegrityError(f"slot-{number} has unreadable metadata") from None
        if data.get("trashed"):
            raise StorageError(f"slot-{number} is in the Drive trash")
        return slot

    def slots(self) -> list[Slot]:
        return [self.slot(n) for n in range(1, 5)]

    def upload(self, data: bytes) -> Slot:
        """Replace the chosen slot, then check size and SHA-256 as Drive reports them."""
        target = choose_slot(self.slots())
        stamp = self._now().astimezone(timezone.utc).isoformat(timespec="seconds")
        start = self._call("PATCH", f"{UPLOAD}{self._ids[target.number - 1]}?uploadType=resumable&supportsAllDrives=true",
                           json.dumps({"appProperties": {WRITTEN: stamp}}).encode(),
                           content_type="application/json; charset=UTF-8",
                           x_upload_content_type="application/octet-stream", x_upload_content_length=str(len(data)))
        session = start.header("location") or ""
        if not session.startswith("https://www.googleapis.com/upload/drive/"):
            raise StorageError("drive sent an unexpected upload address")
        self._call("PUT", session, data, content_type="application/octet-stream")
        stored = self.slot(target.number)
        if (stored.size, stored.sha256) != (len(data), hashlib.sha256(data).hexdigest()):
            raise StorageIntegrityError(f"slot-{target.number} does not hold the uploaded bytes")
        return stored

    def newest(self) -> Slot:
        used = [s for s in self.slots() if s.written_at is not None]
        if not used:
            raise StorageError("no Drive slot has been written yet")
        return max(used, key=lambda s: s.written_at)

    def download(self, number: int) -> bytes:
        slot = self.slot(number)
        data = self._call("GET", f"{API}{self._ids[number - 1]}?alt=media&supportsAllDrives=true").body
        if hashlib.sha256(data).hexdigest() != slot.sha256:
            raise StorageIntegrityError(f"slot-{number} download does not match its checksum")
        return data
