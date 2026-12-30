from __future__ import annotations

import json
from datetime import timedelta

import pytest

from core_os.dr_storage import backup_job, dr_verifier, wire
from core_os.dr_storage.drive_slot_rotator import DriveSlotRotator
from core_os.dr_storage.errors import StorageConfigError, StorageError, StorageIntegrityError
from core_os.dr_storage.offload import MemoryStore, newest_age_hours, pack_set, unpack_set, upload_set
from core_os.dr_storage.r2_s3_transport import R2Transport

from .support import NOW, R2_ENV, FakeDrive, FakeR2, backup_set, drive_env, fake_names, key_env, toolkit

KIT, ITEM = toolkit()


def verify(store, env, now=NOW, **extra):
    return dr_verifier.verify(KIT, store, env, now, **extra)


def sources():
    return {s: (lambda: [ITEM("a", b"1")]) for s in KIT.Stream}


class Cloud:
    """R2 and Drive behind one HTTP function."""

    def __init__(self) -> None:
        self.r2, self.drive = FakeR2(), FakeDrive()

    def __call__(self, request, timeout_s):
        return (self.r2 if "r2.cloudflarestorage.com" in request.url else self.drive)(request, timeout_s)


def run_job(cloud, env, srcs=None):
    targets, _ = backup_job.destinations({**R2_ENV, **drive_env()}, cloud, NOW)
    return backup_job.run(KIT.BackupRunner, KIT.StreamCipher.from_env(env), srcs or sources(), targets, NOW)


def test_backup_reaches_both_destinations_and_both_can_be_recovered():
    cloud, env = Cloud(), key_env()
    result = run_job(cloud, env)
    assert result["ok"] and result["stored"] == {"r2": {"objects": 6, "expired": 0}, "drive": {"slot": 1}}
    puts = [r.url for r in cloud.r2.requests if r.method == "PUT"]
    assert [u.endswith(".manifest.json") for u in puts] == [False] * 3 + [True] * 3
    drive = DriveSlotRotator.from_env(drive_env(), cloud)
    for store in (R2Transport.from_env(R2_ENV, cloud), unpack_set(drive.download(drive.newest().number))):
        assert verify(store, env)["passed"]


def test_one_destination_failing_does_not_stop_the_other():
    cloud, env = Cloud(), key_env()
    cloud.r2.force = 403
    result = run_job(cloud, env)
    assert not result["ok"] and result["stored"] == {"r2": "FAILED: r2 answered HTTP 403", "drive": {"slot": 1}}


def test_partial_backup_never_replaces_a_drive_slot():
    cloud = Cloud()
    partial = {s: f for s, f in sources().items() if s.value != "BDB"}
    result = run_job(cloud, key_env(), partial)
    assert not result["ok"] and result["stored"]["drive"].startswith("FAILED")
    assert all(f["data"] == b"" for f in cloud.drive.files.values())
    assert {n[:3] for n in cloud.r2.objects} == {"AMB", "HBC"}


def test_destination_settings_fail_closed():
    with pytest.raises(StorageConfigError, match="no backup destination"):
        backup_job.destinations({}, Cloud(), NOW)
    with pytest.raises(StorageConfigError, match="R2_BUCKET"):
        backup_job.destinations({**R2_ENV, "R2_BUCKET": ""}, Cloud(), NOW)
    with pytest.raises(StorageConfigError, match="GDRIVE_SLOT_1"):
        backup_job.destinations({"GDRIVE_SLOT_2_FILE_ID": "slot-file-002"}, Cloud(), NOW)


def test_upload_can_be_retried_but_a_different_object_is_an_error():
    store, files = R2Transport.from_env(R2_ENV, FakeR2()), backup_set(key_env()).files
    assert upload_set(store, files) == upload_set(store, files) == 6
    with pytest.raises(StorageIntegrityError):
        upload_set(store, {n: d + b"x" for n, d in files.items()})


def test_slot_container_round_trip_and_rejects_damage():
    files = backup_set(key_env()).files
    packed = pack_set(files)
    assert packed == pack_set(dict(reversed(files.items()))) and unpack_set(packed).files == files
    for bad in (b"junk", packed[:700]):
        with pytest.raises(StorageError):
            unpack_set(bad)


def test_empty_slot_file_is_not_recoverable():
    env = key_env()
    try:
        store = unpack_set(b"")
    except StorageError:
        store = MemoryStore()
    assert not verify(store, env)["passed"]


def test_age_is_the_slowest_stream():
    names = fake_names([0, 1])
    assert newest_age_hours(names, NOW) == 0
    assert newest_age_hours([n for n in names if not (n.startswith("HBC") and n.split("-")[1][:8] == "00000000")], NOW) == 24
    assert newest_age_hours([n for n in names if not n.startswith("HBC")], NOW) is None
    assert newest_age_hours([n for n in names if n.endswith(".bundle")], NOW) is None


@pytest.mark.parametrize("hours,passed", [(0, True), (48, True), (48.01, False), (500, False), (-1, False)])
def test_freshness_limit_is_48_hours(hours, passed):
    env = key_env()
    report = verify(backup_set(env), env, NOW + timedelta(hours=hours))
    assert report["passed"] is passed and report["key_separation"] == "PASS"
    if not passed:
        assert all(s["error"] for s in report["streams"].values())


@pytest.mark.parametrize("gone", ["AMB", "BDB", "HBC"])
def test_every_stream_is_required(gone):
    env = key_env()
    report = verify(backup_set(env, streams=tuple(s for s in ("AMB", "BDB", "HBC") if s != gone)), env)
    assert not report["passed"] and [n for n, s in report["streams"].items() if not s["ok"]] == [gone]


def test_tampered_bundle_fails():
    env = key_env()
    store = backup_set(env)
    name = next(n for n in store.files if n.startswith("BDB") and n.endswith(".bundle"))
    store.files[name] = store.files[name][:-1] + bytes([store.files[name][-1] ^ 1])
    report = verify(store, env)
    assert not report["passed"] and not report["streams"]["BDB"]["ok"] and report["streams"]["AMB"]["ok"]


def test_break_glass_opens_backups_after_the_root_key_is_lost():
    env = key_env()
    store = backup_set(env)
    lost = {"BACKUP_MASTER_KEY": env["BACKUP_MASTER_KEY"]}
    refused = verify(store, lost)
    assert not refused["passed"] and refused["key_separation"] == "FAIL" and refused["streams"] == {}
    opened = verify(store, lost, break_glass=True)
    assert opened["passed"] and opened["key_separation"] == "NOT_PROVEN_ROOT_KEY_LOST"


def test_break_glass_does_not_excuse_a_shared_key_or_a_wrong_key():
    env = key_env()
    store = backup_set(env)
    shared = {**env, "ROOT_MASTER_KEY_V1": env["BACKUP_MASTER_KEY"]}
    assert verify(store, shared, break_glass=True)["key_separation"] == "FAIL"
    assert not verify(store, key_env(), break_glass=True)["passed"]


@pytest.mark.parametrize("shape", ["folder", "slot"])
def test_command_line_works_offline(tmp_path, monkeypatch, capsys, shape):
    from datetime import datetime, timezone
    env = key_env()
    files = backup_set(env, datetime.now(timezone.utc)).files
    where = tmp_path / "saved"
    if shape == "slot":
        where.write_bytes(pack_set(files))
    else:
        for name, data in files.items():
            (where / name).parent.mkdir(parents=True, exist_ok=True)
            (where / name).write_bytes(data)
    monkeypatch.setattr(dr_verifier, "load_toolkit", lambda: KIT)
    monkeypatch.setenv("BACKUP_MASTER_KEY", env["BACKUP_MASTER_KEY"])
    assert dr_verifier.main(["--from", str(where)]) == 1
    assert dr_verifier.main(["--from", str(where), "--break-glass"]) == 0
    out = capsys.readouterr()
    assert json.loads(out.out[out.out.index('{\n  "break_glass": true'):])["passed"]
    assert env["BACKUP_MASTER_KEY"] not in out.out + out.err
    assert dr_verifier.main(["--from", str(tmp_path / "nope")]) == 2


def test_jobs_report_missing_settings(monkeypatch, capsys):
    monkeypatch.setattr(backup_job, "load_toolkit", lambda: KIT)
    monkeypatch.setattr(KIT.StreamCipher, "from_env", classmethod(lambda cls: None))
    monkeypatch.delenv("CORE_OS_DSN", raising=False)
    assert backup_job.main([]) == 2
    assert "CORE_OS_DSN" in capsys.readouterr().err


def test_network_client_is_loaded_or_refused_clearly(monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules, "core_os.dr_storage.stdlib_http", None)
    with pytest.raises(StorageConfigError, match="not activated"):
        wire.load_http()


def test_memory_store_does_not_overwrite():
    store = MemoryStore({"a": b"1"})
    with pytest.raises(StorageError):
        store.put("a", b"2")
    with pytest.raises(StorageError):
        store.get("b")
