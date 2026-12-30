"""X20 on real PostgreSQL: archive first, prune second, and nothing but old bodies ever changes."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

from core_os.dr_storage import cold_archive, retention_archiver as ret
from core_os.dr_storage.errors import StorageError, StorageIntegrityError
from core_os.dr_storage.offload import MemoryStore
from core_os.errors import CoreOSError, StaleWorkerError
from tests.helpers import make_job

from .support import NOW, fake_names, key_env, toolkit

BIG = {"message": {"text": "tab\t \u20b9 \"quote\" \\ " + "x" * 600}, "n": 1.50}


@pytest.fixture()
def cipher():
    return toolkit()[0].StreamCipher.from_env(key_env())


@pytest.fixture()
def seeded(db):
    """old finished / old active / new finished jobs, and the same mix of events."""
    ages = {1: ("CONFIRMED", 91), 2: ("HELD", 200), 3: ("CONFIRMED", 89), 4: ("DENIED", 400), 5: ("UNKNOWN", 400)}
    for n in ages:
        make_job(db, n)
    with db.session() as conn:
        for n, (state, days) in ages.items():
            conn.execute("UPDATE mbc_jobs SET state=%s, updated_at=%s, payload_json=%s WHERE job_id=%s AND fencing_token=0",
                         (state, NOW - timedelta(days=days), json.dumps(BIG), f"job-{n}"))
        for n, (topic, status, days) in enumerate([("note", "PROCESSED", 91), ("note", "PENDING", 91), ("note", "DLQ", 91),
                                                   ("note", "PROCESSED", 5), ("eac.suppress", "PROCESSED", 400)]):
            conn.execute("INSERT INTO transactional_outbox (event_id, topic, payload_json, status, processed_at) "
                         "VALUES (%s,%s,%s,%s,%s)", (f"e{n}", topic, json.dumps(BIG), status, NOW - timedelta(days=days)))
        conn.execute("INSERT INTO global_suppression (contact_hmac, reason, source, suppression_version, created_at) "
                     "VALUES ('h', 'opt-out', 'test', 1, %s)", (NOW - timedelta(days=2000),))
        conn.execute("INSERT INTO policy_decisions (job_id, decision, rule_triggered, jurisdiction, decided_at) "
                     "VALUES ('job-1', 'ALLOW', 'r', 'US', %s)", (NOW - timedelta(days=2000),))
    return db


def snapshot(db) -> dict:
    with db.session() as conn:
        tables = [r["t"] for r in conn.execute("SELECT tablename AS t FROM pg_tables WHERE schemaname='public'")]
        return {t: conn.execute(f"SELECT * FROM {t} t ORDER BY t::text").fetchall() for t in tables}


def test_only_old_finished_bodies_move_and_they_come_back(seeded, cipher):
    before, store = snapshot(seeded), MemoryStore()
    assert ret.archive_cold_bodies(seeded, store, cipher, NOW) == {"mbc_jobs": 2, "transactional_outbox": 1}
    after = snapshot(seeded)
    moved = {r["job_id"] for r in after["mbc_jobs"] if "cold_archive" in r["payload_json"]}
    assert moved == {"job-1", "job-4"}
    assert [r["event_id"] for r in after["transactional_outbox"] if "cold_archive" in r["payload_json"]] == ["e0"]
    # Every table keeps every row, and every column except the moved bodies is unchanged.
    for table in before:
        strip = lambda rows: sorted(str({k: v for k, v in r.items() if k != "payload_json"}) for r in rows)
        assert strip(before[table]) == strip(after[table])
    for table in ("global_suppression", "policy_decisions", "raw_leads_intake", "idempotency_keys"):
        assert before[table] == after[table]
    assert before["global_suppression"] and before["policy_decisions"] and before["raw_leads_intake"]
    assert b"xxxxx" not in b"".join(store.files.values())
    for name in store.files:
        cold_archive.restore_batch(seeded, store, cipher, name)
    assert snapshot(seeded) == before


def test_second_run_moves_nothing(seeded, cipher):
    store = MemoryStore()
    ret.archive_cold_bodies(seeded, store, cipher, NOW)
    assert ret.archive_cold_bodies(seeded, store, cipher, NOW) == {"mbc_jobs": 0, "transactional_outbox": 0}
    assert len(store.files) == 2


def test_small_batches_cover_everything(seeded, cipher):
    assert ret.archive_cold_bodies(seeded, MemoryStore(), cipher, NOW, batch=1) == {"mbc_jobs": 2, "transactional_outbox": 1}


class Broken(MemoryStore):
    def __init__(self, mode):
        super().__init__()
        self.mode = mode

    def put(self, name, data):
        if self.mode == "refuse":
            raise StorageError("down")
        super().put(name, data)

    def get(self, name):
        data = super().get(name)
        return data[:-1] if self.mode == "corrupt" else data


@pytest.mark.parametrize("mode", ["refuse", "corrupt"])
def test_nothing_is_pruned_unless_the_archive_is_proven(seeded, cipher, mode):
    before = snapshot(seeded)
    with pytest.raises(StorageError):
        ret.archive_cold_bodies(seeded, Broken(mode), cipher, NOW)
    assert snapshot(seeded) == before


def test_archive_that_opens_to_other_data_blocks_the_prune(seeded, cipher):
    class Liar:
        seal = staticmethod(cipher.seal)

        @staticmethod
        def open(sealed, aad):
            return b"[]"
    before = snapshot(seeded)
    with pytest.raises(StorageIntegrityError):
        cold_archive.archive_batch(seeded, MemoryStore(), Liar, "mbc_jobs", NOW)
    assert snapshot(seeded) == before


@pytest.mark.parametrize("change", ["fencing_token = fencing_token + 1", "payload_json = '{\"new\": 1}'"])
def test_a_row_changed_during_upload_rolls_the_whole_batch_back(seeded, cipher, change):
    class Racing(MemoryStore):
        def put(self, name, data):
            super().put(name, data)
            with seeded.session() as conn:
                conn.execute(f"UPDATE mbc_jobs SET {change} WHERE job_id = 'job-4' AND fencing_token = 0")
    with pytest.raises(StaleWorkerError):
        cold_archive.archive_batch(seeded, Racing(), cipher, "mbc_jobs", NOW)
    with seeded.session() as conn:
        rows = conn.execute("SELECT payload_json AS p FROM mbc_jobs").fetchall()
    assert not any("cold_archive" in r["p"] for r in rows)


@pytest.mark.parametrize("table", ["global_suppression", "raw_leads_intake", "policy_decisions", "execution_ledger"])
def test_protected_tables_are_not_eligible(db, cipher, table):
    assert table not in cold_archive.SELECT and table not in cold_archive.SWAP
    with pytest.raises(StorageError, match="not eligible"):
        cold_archive.archive_batch(db, MemoryStore(), cipher, table, NOW)
    with pytest.raises(StorageError, match="not a cold archive"):
        cold_archive.restore_batch(db, MemoryStore(), cipher, f"cold/{table}/20261231T020000Z-{'0' * 16}.bundle")


def test_module_has_no_delete_statement():
    text = " ".join([*cold_archive.SELECT.values(), *cold_archive.SWAP.values()]).upper()
    assert "DELETE" not in text and "TRUNCATE" not in text and "DROP" not in text


def test_moved_archive_object_cannot_be_opened_under_another_name(seeded, cipher):
    store = MemoryStore()
    cold_archive.archive_batch(seeded, store, cipher, "mbc_jobs", NOW)
    (name, data), = store.files.items()
    other = name[:-23] + "0" * 16 + ".bundle"
    store.files[other] = data
    with pytest.raises(CoreOSError):
        cold_archive.restore_batch(seeded, store, cipher, other)


@pytest.mark.parametrize("mb,alert,percent", [(0, False, 0), (749.9, False, 74.99), (750, True, 75), (1000, True, 100)])
def test_disk_alert_starts_at_750_mb(mb, alert, percent):
    usage = ret.DiskUsage(mb)
    assert usage.alert is alert and usage.percent == pytest.approx(percent)


def test_disk_usage_reads_the_real_database(db):
    assert 1 < ret.disk_usage(db).used_mb < 750


def test_retention_drops_only_backups_past_30_days():
    names = fake_names([0, 2, 10, 29.9, 30.1, 60])
    extra = ["cold/mbc_jobs/20200101T000000Z-" + "0" * 16 + ".bundle", "readme.txt"]
    expired = ret.expired_backups(names + extra, NOW)
    assert len(expired) == 12 and set(expired) == set(fake_names([0, 2, 10, 29.9, 30.1, 60])[24:])
    assert all(n.endswith(".manifest.json") for n in expired[:6])


def test_retention_always_keeps_four_finished_backups():
    assert ret.expired_backups(fake_names([1, 40, 50, 60]), NOW) == []
    assert {n.split("-")[1][:8] for n in ret.expired_backups(fake_names([1, 40, 50, 60, 70]), NOW)} == {"00000004"}


@pytest.mark.parametrize("days", [[], [3, 40, 50, 60, 70, 80], [-1, 40, 50, 60, 70]])
def test_retention_stops_when_backups_are_missing_stale_or_future_dated(days):
    with pytest.raises(StorageError, match="refusing"):
        ret.expired_backups(fake_names(days), NOW)


def test_one_stalled_stream_stops_retention_for_all():
    names = [n for n in fake_names([0, 40, 50, 60, 70, 80]) if not (n.startswith("BDB/") and n.split("-")[1][:8] == "00000000")]
    with pytest.raises(StorageError, match="refusing"):
        ret.expired_backups(names, NOW)


def test_enforce_retention_deletes_from_the_store():
    from core_os.dr_storage.r2_s3_transport import R2Transport

    from .support import R2_ENV, FakeR2
    http = FakeR2()
    http.objects = {n: b"" for n in fake_names([0, 1, 2, 3, 31])} | {"cold/x": b""}
    assert ret.enforce_retention(R2Transport.from_env(R2_ENV, http), NOW) == 6
    assert set(http.objects) == set(fake_names([0, 1, 2, 3])) | {"cold/x"}
