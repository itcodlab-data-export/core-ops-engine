"""HTTP-level fakes of R2, Google Drive and ntfy, plus sample backups. All keys are random or made up."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from functools import cache
from urllib.parse import parse_qs, unquote, urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from core_os.dr_storage import drive_slot_rotator, google_auth
from core_os.dr_storage.offload import MemoryStore
from core_os.dr_storage.wire import TIMEOUT_S, Request, Response

NOW = datetime(2026, 12, 31, 2, 0, 0, tzinfo=timezone.utc)
R2_ENV = {"R2_ACCOUNT_ID": "0" * 32, "R2_BUCKET": "test-bucket", "R2_ACCESS_KEY_ID": "test-id",
          "R2_SECRET_ACCESS_KEY": "test-r2-secret"}
TOPIC = "https://ntfy.example/test-topic"


def b64key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


def key_env(**extra: str) -> dict[str, str]:
    return {"BACKUP_MASTER_KEY": b64key(), "ROOT_MASTER_KEY_V1": b64key(), **extra}


@cache
def service_account_json() -> str:
    pem = rsa.generate_private_key(65537, 2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return json.dumps({"client_email": "robot@test.invalid", "private_key": pem.decode()})


def drive_env() -> dict[str, str]:
    return {"GDRIVE_SERVICE_ACCOUNT_JSON": service_account_json(),
            **{f"GDRIVE_SLOT_{n}_FILE_ID": f"slot-file-{n:03d}" for n in range(1, 5)}}


class Recorder:
    """Base for fakes: records each request and checks the fixed timeout."""

    def __init__(self) -> None:
        self.requests: list[Request] = []
        self.force: int | None = None

    def __call__(self, request: Request, timeout_s: float) -> Response:
        assert timeout_s == TIMEOUT_S == 15.0
        self.requests.append(request)
        return Response(self.force) if self.force else self.handle(request)

    def handle(self, request: Request) -> Response:
        return Response(200)


class FakeR2(Recorder):
    def __init__(self, page: int = 2) -> None:
        super().__init__()
        self.objects: dict[str, bytes] = {}
        self.page = page

    def handle(self, request: Request) -> Response:
        assert request.headers["authorization"].startswith("AWS4-HMAC-SHA256 Credential=test-id/")
        assert request.headers["x-amz-content-sha256"] == hashlib.sha256(request.body).hexdigest()
        url = urlsplit(request.url)
        _, bucket, *rest = unquote(url.path).split("/", 2)
        assert bucket == "test-bucket"
        if not rest:
            return self._list(parse_qs(url.query))
        key = rest[0]
        if request.method == "PUT":
            assert request.headers["if-none-match"] == "*"
            if key in self.objects:
                return Response(412)
            self.objects[key] = request.body
            return Response(200)
        if request.method == "DELETE":
            self.objects.pop(key, None)
            return Response(204)
        return Response(200, self.objects[key]) if key in self.objects else Response(404)

    def _list(self, query: dict) -> Response:
        keys = sorted(k for k in self.objects if k.startswith(query.get("prefix", [""])[0]))
        at = int(query.get("continuation-token", ["0"])[0])
        more = at + self.page < len(keys)
        body = "".join(f"<Contents><Key>{k}</Key></Contents>" for k in keys[at:at + self.page])
        token = f"<NextContinuationToken>{at + self.page}</NextContinuationToken>" if more else ""
        return Response(200, (f'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>'
                              f"{str(more).lower()}</IsTruncated>{body}{token}</ListBucketResult>").encode())


class FakeDrive(Recorder):
    def __init__(self) -> None:
        super().__init__()
        self.files = {f"slot-file-{n:03d}": {"data": b"", "props": {}, "trashed": False} for n in range(1, 5)}
        self.corrupt = False
        self.session = drive_slot_rotator.UPLOAD + "session"
        self.pending: tuple[str, dict] | None = None

    def handle(self, request: Request) -> Response:
        if request.url == google_auth.TOKEN_URL:
            return Response(200, b'{"access_token":"test-token","expires_in":3600}')
        assert request.headers["authorization"] == "Bearer test-token"
        if request.url == self.session:
            file_id, props = self.pending
            data = request.body[:-1] if self.corrupt else request.body
            self.files[file_id].update(data=data, props=props)
            return Response(200)
        file_id = re.search(r"/files/([^?]+)", request.url)[1]
        if request.method == "PATCH":
            self.pending = (file_id, json.loads(request.body)["appProperties"])
            return Response(200, headers={"Location": self.session})
        file = self.files[file_id]
        if "alt=media" in request.url:
            return Response(200, file["data"])
        return Response(200, json.dumps({
            "id": file_id, "size": str(len(file["data"])), "trashed": file["trashed"], "appProperties": file["props"],
            "sha256Checksum": hashlib.sha256(file["data"]).hexdigest()}).encode())


def toolkit():
    """The real core_os.backup_vault once CORE-023 Part A is merged; until then a stand-in with the same interface."""
    try:
        from core_os import backup_vault as backups
        from core_os.backup_vault.archive import Item
    except ImportError:
        from . import toolkit_standin
        return toolkit_standin, toolkit_standin.Item
    return backups, Item


def backup_set(env: dict[str, str], when: datetime = NOW, streams: tuple[str, ...] = ("AMB", "BDB", "HBC")) -> MemoryStore:
    kit, item = toolkit()
    store = MemoryStore()
    sources = {kit.Stream(s): (lambda: [item("note.txt", b"sample")]) for s in streams}
    kit.BackupRunner(kit.StreamCipher.from_env(env), store, sources, now=lambda: when).run_all()
    return store


def fake_names(days: list[float], now: datetime = NOW) -> list[str]:
    """Finished backups of every stream at the given ages in days."""
    out = []
    for i, age in enumerate(days):
        stamp = f"{now - timedelta(days=age):%Y%m%dT%H%M%SZ}-{i:08x}"
        out += [f"{s}/{stamp}.{k}" for s in ("AMB", "BDB", "HBC") for k in ("bundle", "manifest.json")]
    return out
