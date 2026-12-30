"""R2 and Drive run against in-process fakes of the client calls they use; no live account is touched."""
from __future__ import annotations

import io

import pytest

from core_os.backup_vault import BackupRunner, Stream, drill_all
from core_os.backup_vault.crypto import BackupError
from core_os.backup_vault.sinks import DriveSink, LocalSink, R2Sink, sink_from_env

from .support import make_runner


class FakeS3:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}

    def put_object(self, *, Bucket, Key, Body, IfNoneMatch):
        assert IfNoneMatch == "*"
        if (Bucket, Key) in self.objects:
            raise RuntimeError("PreconditionFailed")
        self.objects[Bucket, Key] = Body

    def get_object(self, *, Bucket, Key):
        return {"Body": io.BytesIO(self.objects[Bucket, Key])}

    def list_objects_v2(self, *, Bucket, Prefix, ContinuationToken="0"):
        keys = sorted(k for b, k in self.objects if b == Bucket and k.startswith(Prefix))
        at = int(ContinuationToken)  # one key per page, to exercise paging
        return {"Contents": [{"Key": k} for k in keys[at:at + 1]], "IsTruncated": at + 1 < len(keys),
                "NextContinuationToken": str(at + 1)}


class Call:
    def __init__(self, value) -> None:
        self.execute = lambda: value


class FakeDrive:
    def __init__(self) -> None:
        self.stored: list[tuple[str, bytes]] = []

    def files(self):
        return self

    def create(self, *, body, media_body, fields):
        assert body["parents"] == ["folder-x"]
        self.stored.append((body["name"], media_body))
        return Call({"id": str(len(self.stored) - 1)})

    def list(self, *, q, fields, pageToken):
        assert "'folder-x' in parents" in q
        at = int(pageToken or 0)
        page = {"files": [{"id": str(at), "name": self.stored[at][0]}] if at < len(self.stored) else []}
        if at + 1 < len(self.stored):
            page["nextPageToken"] = str(at + 1)
        return Call(page)

    def get_media(self, *, fileId):
        return Call(self.stored[int(fileId)][1])


@pytest.fixture(params=["local", "r2", "drive"])
def sink(request, tmp_path):
    return {"local": lambda: LocalSink(tmp_path / "s"), "r2": lambda: R2Sink(FakeS3(), "bucket-x"),
            "drive": lambda: DriveSink(FakeDrive(), "folder-x", bytes)}[request.param]()


def test_every_sink_stores_all_streams_and_passes_the_drill(sink):
    runner, cipher = make_runner(sink)
    assert isinstance(runner, BackupRunner) and all(r.ok for r in runner.run_all().values())
    results = drill_all(cipher, sink)
    assert set(results) == set(Stream) and all(r.passed for r in results.values())


def test_sinks_never_overwrite(sink):
    sink.put("AMB/x", b"1")
    with pytest.raises((BackupError, RuntimeError)):
        sink.put("AMB/x", b"2")
    assert sink.get("AMB/x") == b"1" and sink.names("AMB/") == ["AMB/x"] and sink.names("BDB/") == []


def test_sinks_refuse_path_escape(sink):
    with pytest.raises(BackupError, match="unsafe"):
        sink.put("../x", b"1")


def test_missing_objects_and_ambiguous_drive_names_fail(tmp_path):
    with pytest.raises(BackupError, match="not found"):
        LocalSink(tmp_path).get("AMB/x")
    drive = FakeDrive()
    drive.stored = [("AMB/x", b"1"), ("AMB/x", b"2")]
    with pytest.raises(BackupError, match="not unique"):
        DriveSink(drive, "folder-x", bytes).get("AMB/x")


def test_sink_from_env(tmp_path):
    assert isinstance(sink_from_env({"BACKUP_SINK": "local", "BACKUP_LOCAL_DIR": str(tmp_path)}), LocalSink)
    r2 = {"BACKUP_SINK": "r2", "BACKUP_R2_BUCKET": "b"}
    drive = {"BACKUP_SINK": "drive", "BACKUP_DRIVE_FOLDER_ID": "f"}
    assert isinstance(sink_from_env(r2, client=FakeS3()), R2Sink)
    assert isinstance(sink_from_env(drive, client=FakeDrive(), media=bytes), DriveSink)
    for bad in ({}, {"BACKUP_SINK": "ftp"}, {"BACKUP_SINK": "local"}, r2, drive):
        with pytest.raises(BackupError):
            sink_from_env(bad)
