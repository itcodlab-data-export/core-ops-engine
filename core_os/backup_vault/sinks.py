"""Where sealed bundles go. Sinks see ciphertext and manifests only, and never overwrite.

R2 and Drive take a ready client from the caller (boto3 S3 client, googleapiclient Drive v3 service),
so this package needs no network import, no extra dependency and no hard-coded address.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol

from .archive import check_name
from .crypto import BackupError


class Sink(Protocol):
    def put(self, name: str, data: bytes) -> None: ...
    def get(self, name: str) -> bytes: ...
    def names(self, prefix: str) -> list[str]: ...


class LocalSink:
    def __init__(self, root: Path | str) -> None:
        self._root = Path(root)

    def put(self, name: str, data: bytes) -> None:
        target = self._root / check_name(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        partial = target.with_name(target.name + ".partial")
        with open(partial, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        try:
            os.link(partial, target)  # atomic, and fails if the name is taken
        except FileExistsError:
            raise BackupError("object already exists") from None
        finally:
            partial.unlink()

    def get(self, name: str) -> bytes:
        try:
            return (self._root / check_name(name)).read_bytes()
        except FileNotFoundError:
            raise BackupError("object not found") from None

    def names(self, prefix: str) -> list[str]:
        found = (p.relative_to(self._root).as_posix() for p in self._root.rglob("*") if p.is_file())
        return sorted(n for n in found if n.startswith(prefix) and not n.endswith(".partial"))


class R2Sink:
    """Any S3-compatible client: put_object, get_object, list_objects_v2."""

    def __init__(self, client: Any, bucket: str) -> None:
        self._client, self._bucket = client, bucket

    def put(self, name: str, data: bytes) -> None:
        self._client.put_object(Bucket=self._bucket, Key=check_name(name), Body=data, IfNoneMatch="*")

    def get(self, name: str) -> bytes:
        return self._client.get_object(Bucket=self._bucket, Key=check_name(name))["Body"].read()

    def names(self, prefix: str) -> list[str]:
        found, extra = [], {}
        while True:
            page = self._client.list_objects_v2(Bucket=self._bucket, Prefix=prefix, **extra)
            found += [o["Key"] for o in page.get("Contents", [])]
            if not page.get("IsTruncated"):
                return sorted(found)
            extra = {"ContinuationToken": page["NextContinuationToken"]}


class DriveSink:
    """Drive v3 service plus a function that wraps bytes as an upload body (MediaIoBaseUpload)."""

    def __init__(self, service: Any, folder_id: str, media: Callable[[bytes], Any]) -> None:
        self._service, self._folder, self._media = service, folder_id, media

    def _files(self) -> list[dict]:
        found, token = [], None
        while True:
            page = self._service.files().list(q=f"'{self._folder}' in parents and trashed = false",
                                              fields="nextPageToken, files(id, name)", pageToken=token).execute()
            found += page.get("files", [])
            token = page.get("nextPageToken")
            if not token:
                return found

    def put(self, name: str, data: bytes) -> None:
        if check_name(name) in self.names(name):
            raise BackupError("object already exists")
        self._service.files().create(body={"name": name, "parents": [self._folder]}, media_body=self._media(data),
                                     fields="id").execute()

    def get(self, name: str) -> bytes:
        ids = [f["id"] for f in self._files() if f["name"] == name]
        if len(ids) != 1:
            raise BackupError("object not found, or its name is not unique")
        return self._service.files().get_media(fileId=ids[0]).execute()

    def names(self, prefix: str) -> list[str]:
        return sorted(f["name"] for f in self._files() if f["name"].startswith(prefix))


def sink_from_env(env: Mapping[str, str] | None = None, *, client: Any = None,
                  media: Callable[[bytes], Any] | None = None) -> Sink:
    """BACKUP_SINK = local | r2 | drive, plus BACKUP_LOCAL_DIR / BACKUP_R2_BUCKET / BACKUP_DRIVE_FOLDER_ID."""
    env = os.environ if env is None else env
    kind = env.get("BACKUP_SINK", "")
    variable = {"local": "BACKUP_LOCAL_DIR", "r2": "BACKUP_R2_BUCKET", "drive": "BACKUP_DRIVE_FOLDER_ID"}.get(kind)
    if variable is None:
        raise BackupError("BACKUP_SINK must be local, r2 or drive")
    target = env.get(variable)
    if not target:
        raise BackupError(f"{variable} not configured")
    if kind == "local":
        return LocalSink(target)
    if client is None or (kind == "drive" and media is None):
        raise BackupError(f"the {kind} sink needs a client from the caller")
    return R2Sink(client, target) if kind == "r2" else DriveSink(client, target, media)
