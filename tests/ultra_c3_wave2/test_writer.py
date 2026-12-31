from __future__ import annotations

import json

import pytest

from core_os.kv_cache_writer import writer_client as w
from core_os.kv_cache_writer.snapshot_schema import KV_KEYS

from .samples import DATA, KV_ID, LEAKS, NOW, snap, stamp

SECRET_ERROR = "https://api.example/?token=very-private"


class FakeKV:
    """`fail` lists the calls that raise, e.g. {"put1", "get3"}; `lose` puts answer OK but store nothing."""

    def __init__(self, fail=(), lose=0, lands_then_fails=()):
        self.data, self.ttl, self.calls = {}, {}, []
        self.fail, self.lose, self.lands = set(fail), lose, set(lands_then_fails)

    def _call(self, kind):
        self.calls.append(kind)
        name = f"{kind}{self.calls.count(kind)}"
        if name in self.fail or f"{kind}*" in self.fail:
            raise ConnectionError(SECRET_ERROR)
        return name

    def get(self, key):
        self._call("get")
        return self.data.get(key)

    def put(self, key, value, expiration_ttl_s):
        name = self._call("put")
        if self.lose:
            self.lose -= 1
            return
        self.data[key], self.ttl[key] = value, expiration_ttl_s
        if name in self.lands:
            raise TimeoutError(SECRET_ERROR)


def make(store=None, namespace=KV_ID, **kw):
    letters, naps = [], []
    kw = {"now": lambda: NOW, "sleep": naps.append, **kw}
    store = FakeKV() if store is None else store
    return w.CacheWriter(store, namespace, letters.append, **kw), store, letters, naps


@pytest.mark.parametrize("route", KV_KEYS)
def test_publish_writes_once_and_verifies(route):
    writer, kv, letters, naps = make()
    result = writer.publish(snap(route))
    assert (result.status, result.ok, result.attempts, result.connected) == ("WRITTEN", True, 1, True)
    assert kv.calls == ["get", "put", "get"]
    assert kv.data == {"ui:" + route: snap(route).encode()}
    assert kv.ttl == {"ui:" + route: 120}
    assert letters == naps == []


def test_same_snapshot_again_writes_nothing():
    writer, kv, *_ = make()
    writer.publish(snap())
    assert writer.publish(snap()).status == "UNCHANGED"
    assert kv.calls.count("put") == 1


def test_expired_entry_is_written_again_after_kv_dropped_it():
    writer, kv, *_ = make()
    writer.publish(snap())
    kv.data.clear()
    assert writer.publish(snap()).status == "WRITTEN"


@pytest.mark.parametrize(("second", "reason"), [
    (dict(generation=4), "STALE_GENERATION"), (dict(generation=1, age_s=0), "STALE_GENERATION"),
    (dict(generation=5, age_s=9), "GENERATION_CONFLICT"), (dict(generation=5, neon={}), "GENERATION_CONFLICT"),
    (dict(generation=6, age_s=11), "STALE_TIMESTAMP"),
])
@pytest.mark.parametrize("restarted", [False, True])
def test_out_of_order_snapshot_never_replaces_a_newer_one(second, reason, restarted):
    writer, kv, letters, _ = make()
    writer.publish(snap())
    before = dict(kv.data)
    if restarted:  # a new process knows only what KV holds
        writer, *_ = make(kv)
    result = writer.publish(snap(**second))
    assert (result.status, result.reason, result.ok) == ("REJECTED", reason, False)
    assert kv.data == before and letters == []


def test_old_snapshot_is_refused_even_if_kv_is_empty_again():
    writer, kv, *_ = make()
    writer.publish(snap(generation=5))
    kv.data.clear()
    assert writer.publish(snap(generation=4)).reason == "STALE_GENERATION"
    assert kv.data == {}


@pytest.mark.parametrize("next_one", [dict(generation=6), dict(generation=6, age_s=5), dict(generation=2**53 - 1, age_s=0)])
def test_newer_snapshot_replaces_the_old_one(next_one):
    writer, kv, *_ = make()
    writer.publish(snap())
    assert writer.publish(snap(**next_one)).status == "WRITTEN"
    assert kv.data["ui:overview"] == snap(**next_one).encode()


def test_routes_have_separate_generations():
    writer, *_ = make()
    assert writer.publish(snap("overview", 9)).ok and writer.publish(snap("ops", 1)).ok


@pytest.mark.parametrize("junk", [b"{broken", b"{}", b"\xff"])
def test_corrupt_entry_is_replaced(junk):
    writer, kv, *_ = make()
    kv.data["ui:overview"] = junk
    assert writer.publish(snap()).status == "WRITTEN"


@pytest.mark.parametrize(("namespace", "reason"), [
    (None, "KV_NAMESPACE_ID_MISSING"), ("", "KV_NAMESPACE_ID_MISSING"), ("REPLACE_ME", "KV_NAMESPACE_ID_INVALID"),
    ("0" * 32, "KV_NAMESPACE_ID_INVALID"), (KV_ID[:-1], "KV_NAMESPACE_ID_INVALID"), (KV_ID + "0", "KV_NAMESPACE_ID_INVALID"),
    (KV_ID.upper(), "KV_NAMESPACE_ID_INVALID"), (KV_ID + "\n", "KV_NAMESPACE_ID_INVALID"), (123, "KV_NAMESPACE_ID_INVALID"),
])
def test_without_a_valid_namespace_nothing_is_contacted(namespace, reason):
    writer, kv, letters, _ = make(namespace=namespace)
    result = writer.publish(snap())
    assert (result.status, result.reason, result.connected, result.ok) == ("NOT_CONFIGURED", reason, False, False)
    assert writer.status() == {"connected": False, "error": "not_configured", "reason": reason}
    assert kv.calls == [] and letters == []


def test_missing_store_is_not_configured():
    writer = w.CacheWriter(None, KV_ID, [].append)
    assert writer.publish(snap()).reason == "KV_STORE_MISSING"
    assert make()[0].status() == {"connected": True, "error": None, "reason": None}


@pytest.mark.parametrize("rule", LEAKS)
def test_sensitive_data_never_reaches_the_store(rule):
    writer, kv, letters, _ = make()
    result = writer.publish(snap("ops", backups=[{"note": LEAKS[rule]}]))
    assert result.status == "BLOCKED" and rule in result.reason
    assert LEAKS[rule] not in repr(result)
    assert kv.calls == [] and letters == []


def test_data_changed_after_construction_is_still_scrubbed():
    data = json.loads(json.dumps(DATA["ops"]))
    writer, kv, *_ = make()
    late = type(snap())("ops", 5, stamp(), 120, data)
    data["backups"].append({"note": LEAKS["email"]})
    assert writer.publish(late).status == "BLOCKED"
    data["backups"] = ["x" * 70000]
    assert writer.publish(late).reason == "TOO_LARGE"
    assert kv.calls == []


@pytest.mark.parametrize(("age", "reason"), [(-61, "GENERATED_IN_FUTURE"), (120, "ALREADY_EXPIRED"), (9999, "ALREADY_EXPIRED")])
def test_wrong_time_is_refused(age, reason):
    writer, kv, *_ = make()
    assert writer.publish(snap(age_s=age)).reason == reason
    assert kv.calls == []


@pytest.mark.parametrize("age", [-60, 119])
def test_time_limits_are_inclusive(age):
    assert make()[0].publish(snap(age_s=age)).ok


@pytest.mark.parametrize(("fail", "attempts"), [
    ({"get1"}, 2), ({"put1"}, 2), ({"get2"}, 2), ({"put1", "put2"}, 3), ({"get1", "put1"}, 3),
])
def test_short_failure_is_retried(fail, attempts):
    writer, kv, letters, naps = make(FakeKV(fail))
    result = writer.publish(snap())
    assert (result.status, result.attempts) == ("WRITTEN", attempts)
    assert naps == [0.5, 1.0][:attempts - 1] and letters == []
    assert kv.data["ui:overview"] == snap().encode()


def test_write_that_landed_before_its_error_is_not_repeated():
    writer, kv, *_ = make(FakeKV(lands_then_fails={"put1"}))
    assert writer.publish(snap()).status == "WRITTEN"
    assert kv.calls.count("put") == 1


@pytest.mark.parametrize(("store", "reason"), [
    (FakeKV({"get*"}), "READ_FAILED"), (FakeKV({"put*"}), "WRITE_FAILED"), (FakeKV(lose=99), "VERIFY_FAILED"),
])
@pytest.mark.parametrize("limit", [1, 3, 5])
def test_lasting_failure_stops_and_is_dead_lettered(store, reason, limit):
    store.calls.clear()
    writer, kv, letters, naps = make(store, max_attempts=limit)
    result = writer.publish(snap())
    assert (result.status, result.reason, result.attempts, result.dead_lettered) == ("FAILED", reason, limit, True)
    assert max(kv.calls.count("get"), kv.calls.count("put")) <= 2 * limit and len(naps) == limit - 1
    assert kv.calls.count("put") <= limit
    [letter] = letters
    assert (letter.route, letter.generation_id, letter.reason, letter.at_utc) == ("overview", 5, reason, stamp())
    assert letter.digest == snap().digest()
    assert "very-private" not in repr(result) + repr(letter)


def test_unreadable_store_is_never_written_blind():
    writer, kv, *_ = make(FakeKV({"get*"}))
    writer.publish(snap())
    assert "put" not in kv.calls


def test_broken_dead_letter_sink_is_reported():
    def sink(_):
        raise OSError("disk full")
    writer = w.CacheWriter(FakeKV({"put*"}), KV_ID, sink, now=lambda: NOW, sleep=lambda s: None)
    result = writer.publish(snap())
    assert (result.status, result.dead_lettered) == ("FAILED", False)


@pytest.mark.parametrize("limit", [0, -1, 6])
def test_retry_limit_is_bounded(limit):
    with pytest.raises(ValueError):
        make(max_attempts=limit)
