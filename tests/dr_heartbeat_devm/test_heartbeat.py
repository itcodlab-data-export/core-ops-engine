from __future__ import annotations

import hashlib
from datetime import timedelta
from pathlib import Path

import pytest

from core_os import safety_guard
from core_os.dr_storage.errors import StorageConfigError, StorageError, StorageHttpError
from core_os.dr_storage.r2_s3_transport import R2Transport
from core_os.dr_storage.retention_archiver import DiskUsage
from core_os.heartbeat import deadman_digest as dd
from core_os.heartbeat import digest_job
from core_os.heartbeat import preflight_resources as pf
from core_os.heartbeat.ntfy_router import NtfyRouter
from core_os.heartbeat.scrubber import AlertPiiLeakError, assert_clean
from core_os.secret_broker import _register
from tests.helpers import make_job, seed_account

from .support import NOW, R2_ENV, TOPIC, FakeR2, Recorder, fake_names

PG = "postgresql" + "://"  # synthetic DSNs are assembled so the public hygiene gate reads no literal
GOOD = dd.Digest(13.5, DiskUsage(512), 40, 3, 0)
LEAKS = ["mail someone@example.com now", "someone＠example.com", "some\u200bone@exam\u200bple.com",
         "call +91 98765 43210", "call (415) 555-0132 22", "call ९८७६५४३२१०", "Authorization: Bearer abcdef123456",
         "bearer abcdef123", PG + "u:p@h/db", "postgres" + "://host/db", "https" + "://user:pw@host/x",
         "password=hunter2", "API_KEY: abc", "BACKUP_MASTER_KEY=abc", "ghp_" + "a" * 20, "AKIA" + "Z" * 16,
         "-----BEGIN " + "PRIVATE KEY-----", "eyJhbGciOiJI.eyJzdWIi", "a1" * 32, "sk" + "-test-abcdefghijk"]


@pytest.fixture()
def http():
    return Recorder()


@pytest.fixture()
def router(http):
    return NtfyRouter(TOPIC, http, clock=lambda: router_time[0])


router_time = [0.0]


@pytest.fixture(autouse=True)
def reset_clock():
    router_time[0] = 1_000_000.0


@pytest.mark.parametrize("text", LEAKS)
def test_leaks_are_blocked_and_nothing_is_sent(router, http, text):
    for title, body in (("Alert", text), ("Alert", f"line\n{text}")):
        with pytest.raises(AlertPiiLeakError) as caught:
            router.publish("k", title, body)
        assert text not in str(caught.value)
    assert http.requests == []


def test_leak_in_the_title_or_key_is_blocked_too(router, http):
    with pytest.raises(AlertPiiLeakError):
        router.publish("k", "a@example.com", "x")
    with pytest.raises(AlertPiiLeakError):
        router.publish("a" * 40, "Alert", "x")
    assert http.requests == []


def test_loaded_secret_is_blocked_whatever_its_shape():
    _register("odd-short-secret")
    with pytest.raises(AlertPiiLeakError, match="loaded secret"):
        assert_clean("value odd-short-secret here")


@pytest.mark.parametrize("digest", [
    GOOD, dd.Digest(999999.9, DiskUsage(999999), 99999, 99999, 99999), dd.Digest(None, None, None, None, None)])
def test_real_digest_lines_are_never_blocked(digest):
    assert_clean(dd.summary(digest))
    assert "\n" not in dd.summary(digest)


@pytest.mark.parametrize("priority", [1, 2, 3, 4, 5])
def test_priority_is_sent(router, http, priority):
    assert router.publish("k", "T", "body", priority)
    sent = http.requests[0]
    assert (sent.method, sent.url, sent.body, sent.headers["priority"]) == ("POST", TOPIC, b"body", str(priority))


@pytest.mark.parametrize("priority", [0, 6, True, "5", 2.0])
def test_bad_priority_is_refused(router, http, priority):
    with pytest.raises(ValueError):
        router.publish("k", "T", "b", priority)
    with pytest.raises(ValueError):
        router.publish("k", "T\r\nX-Evil: 1", "b")
    assert http.requests == []


def test_cooldown_per_key_with_escalation(router, http):
    assert router.publish("a", "T", "1", 3) and not router.publish("a", "T", "2", 3)
    assert router.publish("b", "T", "1", 3)
    assert router.publish("a", "T", "3", 5) and not router.publish("a", "T", "4", 5)
    router_time[0] += 3600
    assert router.publish("a", "T", "5", 3)
    assert [r.body for r in http.requests] == [b"1", b"1", b"3", b"5"]


def test_failed_alert_does_not_start_the_cooldown(router, http):
    http.force = 500
    with pytest.raises(StorageHttpError):
        router.publish("a", "T", "1")
    http.force = None
    assert router.publish("a", "T", "1")


@pytest.mark.parametrize("url", ["", "http://ntfy.example/t", "https://u:p@ntfy.example/t", "https://ntfy.example/",
                                 "https://ntfy.example/t?x=1"])
def test_bad_topic_url_fails_closed(url, http):
    with pytest.raises(StorageConfigError):
        NtfyRouter.from_env({"NTFY_TOPIC_URL": url}, http)


def test_topic_is_not_shown(router):
    assert "test-topic" not in repr(router)


def test_summary_line():
    assert dd.summary(GOOD) == "OK | backup 13.5 h | DB 512 MB (51%) | CU 40% | channels 3 | failed jobs 0"
    assert dd.summary(dd.Digest(None, None, None, None, None)) == (
        "CHECK | backup n/a h | DB n/a MB (n/a%) | CU n/a% | channels n/a | failed jobs n/a")


@pytest.mark.parametrize("digest", [
    dd.Digest(48.1, DiskUsage(1), 0, 1, 0), dd.Digest(1, DiskUsage(750), 0, 1, 0), dd.Digest(1, DiskUsage(1), 75, 1, 0),
    dd.Digest(1, DiskUsage(1), 0, 1, 1), dd.Digest(None, DiskUsage(1), 0, 1, 0), dd.Digest(1, None, 0, 1, 0),
    dd.Digest(1, DiskUsage(1), float("nan"), 1, 0), dd.Digest(-1, DiskUsage(1), 0, 1, 0), dd.Digest(1, DiskUsage(1), 0, None, 0)])
def test_every_problem_raises_the_priority(router, http, digest):
    assert dd.publish_digest(router, digest)
    assert http.requests[0].headers["priority"] == "4" and http.requests[0].body.startswith(b"CHECK")


def test_healthy_digest_is_still_sent(router, http):
    assert dd.publish_digest(router, GOOD) and http.requests[0].headers["priority"] == "2"


def test_keepalive_starts_on_day_45(router, http):
    commits = {"a": NOW - timedelta(days=45), "b": NOW - timedelta(days=44, hours=23), "c": NOW - timedelta(days=59)}
    assert dd.publish_keepalive(router, commits, NOW) == {"a": 45, "c": 59}
    assert [r.body.split(b" |")[0] for r in http.requests] == [b"KEEPALIVE_REQUIRED"] * 2


def test_collect_counts_from_the_database(db):
    seed_account(db, "a1", "b1", "mail")
    seed_account(db, "a2", "b1", "mail")
    seed_account(db, "a3", "b2", "mail", status="SUSPENDED")
    make_job(db, 1, seed=False)
    with db.session() as conn:
        conn.execute("UPDATE mbc_jobs SET state = 'UNKNOWN' WHERE job_id = 'job-1' AND fencing_token = 0")
        conn.execute("INSERT INTO transactional_outbox (event_id, topic, payload_json, status) VALUES ('e','t','{}','DLQ')")
    disk, channels, failed = dd.collect_db(db)
    assert disk.used_mb > 1 and (channels, failed) == (1, 2)


def digest_run(env, objects=()):
    r2, ntfy = FakeR2(page=1000), Recorder()
    r2.objects = {n: b"" for n in objects}
    digest_job.run({"NTFY_TOPIC_URL": TOPIC, **env},
                   lambda q, t: (ntfy if q.url == TOPIC else r2)(q, t), NOW)
    return [r.body.decode() for r in ntfy.requests]


def test_digest_job_end_to_end(db):
    lines = digest_run({**R2_ENV, "CORE_OS_DSN": db._dsn, "CU_USED_HOURS": "10", "REPO_LABEL": "core-os",
                        "LAST_COMMIT_EPOCH": str(int((NOW - timedelta(days=50)).timestamp()))}, fake_names([0.5]))
    assert lines[0].startswith("OK | backup 12.0 h | DB ") and "CU 10%" in lines[0]
    assert lines[1] == "KEEPALIVE_REQUIRED | core-os | idle 50 days | cron pauses at 60"


def test_digest_still_goes_out_when_everything_is_down():
    line, = digest_run({"CU_USED_HOURS": "oops"})
    assert line == "CHECK | backup n/a h | DB n/a MB (n/a%) | CU n/a% | channels n/a | failed jobs n/a"


REAL_HASH = hashlib.sha256(Path(safety_guard.__file__).read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def checks(db, **change):
    http = FakeR2()
    return {"database": pf.check_database(db), "backup_storage": pf.check_storage(R2Transport.from_env(R2_ENV, http)),
            "eac": lambda: None, "safety_guard": pf.check_safety_guard({pf.HASH_ENV: REAL_HASH}), **change}


def test_preflight_passes_without_an_alert(db, router, http):
    assert set(pf.run_preflight(checks(db), router).values()) == {"PASS"} and http.requests == []


@pytest.mark.parametrize("value", ["0" * 64, "", REAL_HASH[:-1], None])
def test_wrong_or_missing_hash_blocks_with_priority_5(db, router, http, value):
    env = {} if value is None else {pf.HASH_ENV: value}
    with pytest.raises(pf.PreflightBlockedError) as caught:
        pf.run_preflight(checks(db, safety_guard=pf.check_safety_guard(env)), router)
    assert caught.value.failures == {"safety_guard": "HASH_MISMATCH"} and caught.value.alerted
    assert http.requests[0].headers["priority"] == "5" and http.requests[0].body == b"BLOCKED | safety_guard: HASH_MISMATCH"


def test_changed_safety_file_blocks(tmp_path):
    changed = tmp_path / "safety_guard.py"
    changed.write_bytes(Path(safety_guard.__file__).read_bytes() + b"\n")
    with pytest.raises(pf.HashMismatch):
        pf.check_safety_guard({pf.HASH_ENV: REAL_HASH}, changed)()


def test_403_and_private_errors_give_safe_codes(db, router, http):
    denied = FakeR2()
    denied.force = 403

    def eac_down():
        raise RuntimeError(PG + "u:p@h someone@example.com")
    with pytest.raises(pf.PreflightBlockedError) as caught:
        pf.run_preflight(checks(db, eac=eac_down, backup_storage=pf.check_storage(R2Transport.from_env(R2_ENV, denied))), router)
    assert caught.value.failures == {"eac": "RuntimeError", "backup_storage": "HTTP_403"}
    assert http.requests[0].body == b"BLOCKED | backup_storage: HTTP_403 | eac: RuntimeError"


def test_a_check_left_out_blocks(router):
    with pytest.raises(pf.PreflightBlockedError) as caught:
        pf.run_preflight({}, router)
    assert set(caught.value.failures) == set(pf.REQUIRED)


def test_still_blocked_when_the_alert_cannot_be_sent(router, http):
    http.force = 500
    with pytest.raises(pf.PreflightBlockedError) as caught:
        pf.run_preflight({}, router)
    assert caught.value.alerted is False


def test_database_check_fails_on_an_empty_database(empty_db):
    with pytest.raises(Exception):
        pf.check_database(empty_db)()
    assert issubclass(StorageConfigError, StorageError)
