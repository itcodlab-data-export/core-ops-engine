"""X20 cold archive: move old message and event bodies to encrypted storage, keep every row.

Nothing is deleted. A body older than 90 days is sealed, uploaded, read back, opened and compared; only then
is that one JSON column replaced by a small pointer. Only the two tables named here can be touched, so leads,
audit tables and global_suppression are out of reach. Suppression sync events keep their bodies as well.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta
from typing import Any, Protocol

from ..db import Database
from ..errors import StaleWorkerError
from .errors import StorageError, StorageIntegrityError
from .offload import Store, put_verified

COLD_AFTER = timedelta(days=90)
MIN_BODY_BYTES = 512  # smaller bodies cost less than the pointer saves; pointers are smaller too
OBJECT = re.compile(r"cold/(mbc_jobs|transactional_outbox)/\d{8}T\d{6}Z-[0-9a-f]{16}\.bundle")

SELECT = {
    "mbc_jobs": """
        SELECT job_id AS id, fencing_token AS token, payload_json::text AS body FROM mbc_jobs
        WHERE state IN ('CONFIRMED','DENIED','ABORTED') AND updated_at < %s
          AND octet_length(payload_json::text) >= %s ORDER BY job_id LIMIT %s""",
    "transactional_outbox": """
        SELECT outbox_id AS id, 0 AS token, payload_json::text AS body FROM transactional_outbox
        WHERE status = 'PROCESSED' AND topic <> 'eac.suppress' AND processed_at < %s
          AND octet_length(payload_json::text) >= %s ORDER BY outbox_id LIMIT %s""",
}
# Swap a body only if the row is still exactly what was read.
SWAP = {
    "mbc_jobs": """
        UPDATE mbc_jobs SET payload_json = %(new)s::jsonb
        WHERE job_id = %(id)s AND fencing_token = %(token)s AND payload_json = %(old)s::jsonb
          AND state IN ('CONFIRMED','DENIED','ABORTED')""",
    "transactional_outbox": """
        UPDATE transactional_outbox SET payload_json = %(new)s::jsonb
        WHERE outbox_id = %(id)s AND payload_json = %(old)s::jsonb AND status = 'PROCESSED'""",
}


class Cipher(Protocol):
    def seal(self, plaintext: bytes, aad: bytes) -> bytes: ...
    def open(self, sealed: bytes, aad: bytes) -> bytes: ...


def _pointer(name: str) -> str:
    return json.dumps({"cold_archive": name})


def _swap(db: Database, table: str, records: list[dict[str, Any]], name: str, restore: bool) -> int:
    """All rows or none: one changed row rolls the whole batch back."""
    with db.session() as conn:
        for rec in records:
            old, new = (_pointer(name), rec["body"]) if restore else (rec["body"], _pointer(name))
            done = conn.execute(SWAP[table], {"id": rec["id"], "token": rec["token"], "old": old, "new": new})
            if done.rowcount != 1:
                raise StaleWorkerError(f"{table}:{rec['id']}", rec["token"])
    return len(records)


def archive_batch(db: Database, store: Store, cipher: Cipher, table: str, now: datetime, limit: int = 500) -> int:
    """Archive then prune one batch. Returns the number of bodies moved; 0 means nothing is left."""
    if table not in SELECT:
        raise StorageError("table is not eligible for cold archive")
    with db.session() as conn:
        records = conn.execute(SELECT[table], (now - COLD_AFTER, MIN_BODY_BYTES, limit)).fetchall()
    if not records:
        return 0
    plain = json.dumps(records, sort_keys=True, separators=(",", ":")).encode()
    name = f"cold/{table}/{now:%Y%m%dT%H%M%SZ}-{hashlib.sha256(plain).hexdigest()[:16]}.bundle"
    put_verified(store, name, cipher.seal(plain, name.encode()))
    if cipher.open(store.get(name), name.encode()) != plain:
        raise StorageIntegrityError("cold archive does not open to the original data")
    return _swap(db, table, records, name, restore=False)


def restore_batch(db: Database, store: Store, cipher: Cipher, name: str) -> int:
    """Put the bodies of one archive object back. The object itself stays in storage."""
    match = OBJECT.fullmatch(name)
    if not match:
        raise StorageError("not a cold archive object")
    return _swap(db, match[1], json.loads(cipher.open(store.get(name), name.encode())), name, restore=True)
