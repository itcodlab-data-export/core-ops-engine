from __future__ import annotations

import json

import pytest

from core_os.backup_vault import restore_drill
from core_os.backup_vault import Stream, StreamCipher, drill_all, manifest, run_drill

from .support import MemorySink, env, make_runner, sample_sources


@pytest.fixture()
def stored():
    sink = MemorySink()
    runner, cipher = make_runner(sink)
    return sink, cipher, runner.run_all()


def test_all_streams_back_up_and_drill_pass(stored, tmp_path):
    sink, cipher, reports = stored
    assert all(r.ok for r in reports.values())
    results = drill_all(cipher, sink, workdir=tmp_path)
    assert {s: (r.passed, r.items, r.rows) for s, r in results.items()} == {
        Stream.AMB: (True, 1, 0), Stream.BDB: (True, 1, 2), Stream.HBC: (True, 2, 2)}
    assert all(set(r.steps.values()) == {"PASS"} and r.error is None for r in results.values())
    assert json.loads(json.dumps(results[Stream.BDB].to_dict()))["stream"] == "BDB"
    assert list(tmp_path.iterdir()) == []


def test_sink_never_sees_plaintext_or_item_names(stored):
    blob = b"".join(stored[0].objects.values())
    assert b"private-marker-text" not in blob and b"notes/a.md" not in blob


def test_one_failing_stream_does_not_stop_the_others_or_leak_details():
    def broken():
        raise RuntimeError("driver text with private details")
    runner, _ = make_runner(MemorySink(), sources={**sample_sources(), Stream.BDB: broken})
    reports = runner.run_all()
    assert [reports[s].ok for s in Stream] == [True, False, True]
    assert reports[Stream.BDB].error == "RuntimeError"


def test_stream_without_source_is_a_reported_failure():
    runner, _ = make_runner(MemorySink(), sources={})
    assert not any(r.ok for r in runner.run_all().values())


def test_bad_upload_is_caught_and_leaves_no_manifest():
    class Lossy(MemorySink):
        def put(self, name, data):
            super().put(name, data[:-1])
    sink = Lossy()
    runner, cipher = make_runner(sink)
    report = runner.run(Stream.AMB)
    assert not report.ok and "size mismatch" in report.error
    assert not any(n.endswith(".manifest.json") for n in sink.objects)
    assert run_drill(cipher, sink, Stream.AMB).error == "no finished backup found"


@pytest.mark.parametrize("stream", list(Stream))
@pytest.mark.parametrize("damage", ["flip", "truncate"])
@pytest.mark.parametrize("which", [".bundle", ".manifest.json"])
def test_damaged_backup_fails_before_decrypt_and_is_wiped(stored, tmp_path, stream, damage, which):
    sink, cipher, reports = stored
    name = next(n for n in sink.names(stream.value) if n.endswith(which))
    data = sink.objects[name]
    middle = len(data) // 2
    sink.objects[name] = data[:-1] if damage == "truncate" else (
        data[:middle] + bytes([data[middle] ^ 1]) + data[middle + 1:])
    result = run_drill(cipher, sink, stream, reports[stream].backup_id, workdir=tmp_path)
    assert not result.passed and result.error
    assert result.steps["verify_manifest"] == "FAIL" and result.steps["decrypt"] == "NOT_RUN"
    assert result.steps["wipe"] == "PASS" and list(tmp_path.iterdir()) == []


def test_forged_manifest_with_recomputed_hash_fails_at_decrypt(stored):
    sink, cipher, reports = stored
    bundle, name = manifest.object_names(Stream.BDB, reports[Stream.BDB].backup_id)
    header = {k: json.loads(sink.objects[name])[k] for k in manifest.HEADER_FIELDS}
    sink.objects[name] = manifest.build({**header, "row_count": 999}, sink.objects[bundle])
    result = run_drill(cipher, sink, Stream.BDB)
    assert not result.passed and result.steps["verify_manifest"] == "PASS" and result.steps["decrypt"] == "FAIL"


def test_wrong_key_fails_at_decrypt(stored):
    result = run_drill(StreamCipher.from_env(env()), stored[0], Stream.HBC)
    assert not result.passed and result.steps["decrypt"] == "FAIL"


def test_truthful_checksum_but_lying_row_total_fails(monkeypatch):
    real = manifest.make_header
    monkeypatch.setattr(manifest, "make_header", lambda s, b, c, i, r, x: real(s, b, c, i, r + 1, x))
    sink = MemorySink()
    runner, cipher = make_runner(sink)
    assert runner.run(Stream.BDB).ok
    result = run_drill(cipher, sink, Stream.BDB)
    assert not result.passed and result.steps["validate"] == "FAIL"


def test_failed_wipe_fails_the_drill(stored, monkeypatch):
    def refuse(folder):
        restore_drill.shutil.rmtree(folder)
        raise PermissionError
    monkeypatch.setattr(restore_drill, "wipe", refuse)
    result = run_drill(stored[1], stored[0], Stream.AMB)
    assert not result.passed and result.steps["wipe"] == "FAIL" and "not wiped" in result.error


def test_wipe_overwrites_contents_before_deleting(tmp_path, monkeypatch):
    folder = tmp_path / "w"
    folder.mkdir()
    (folder / "f").write_bytes(b"secret" * 300_000)
    seen = []
    monkeypatch.setattr(restore_drill.shutil, "rmtree", lambda p: seen.append((p / "f").read_bytes()))
    restore_drill.wipe(folder)
    assert seen == [bytes(1_800_000)]


def test_latest_finished_backup_is_chosen_and_bad_id_reported(stored):
    sink, cipher, _ = stored
    sink.objects["AMB/20990101T000000Z-00000000.bundle"] = b"unfinished"
    assert run_drill(cipher, sink, Stream.AMB).passed
    assert run_drill(cipher, sink, Stream.AMB, "../../x").error == "bad backup_id"
