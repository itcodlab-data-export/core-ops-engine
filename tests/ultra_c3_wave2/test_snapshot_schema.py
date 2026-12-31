from __future__ import annotations

import json

import pytest

from core_os.kv_cache_writer import snapshot_schema as s
from core_os.kv_cache_writer.errors import SnapshotError

from .samples import DATA, snap, stamp

ROUTES = list(s.KV_KEYS)


def code(call, *args, **kwargs) -> str:
    with pytest.raises(SnapshotError) as err:
        call(*args, **kwargs)
    return err.value.code


@pytest.mark.parametrize("route", ROUTES)
def test_round_trip_and_envelope(route):
    raw = snap(route).encode()
    doc = json.loads(raw)
    assert set(doc) == {"schema_version", "route", "generation_id", "generated_at_utc", "ttl_seconds", "data", "digest"}
    assert (doc["schema_version"], doc["data"], len(doc["digest"])) == (1, DATA[route], 64)
    assert s.decode(raw) == snap(route)
    assert snap(route).key == "ui:" + route


def test_encoding_is_deterministic_and_ignores_key_order():
    turned = s.Snapshot("ops", 5, stamp(-10), 120, dict(reversed(DATA["ops"].items())))
    assert turned.encode() == snap("ops").encode() == snap("ops").encode()


@pytest.mark.parametrize(("change", "expected"), [
    ({"route": "approvals"}, "ROUTE_UNKNOWN"), ({"route": ["overview"]}, "ROUTE_UNKNOWN"), ({"route": None}, "ROUTE_UNKNOWN"),
    ({"generation_id": 0}, "GENERATION_INVALID"), ({"generation_id": -1}, "GENERATION_INVALID"),
    ({"generation_id": True}, "GENERATION_INVALID"), ({"generation_id": "5"}, "GENERATION_INVALID"),
    ({"generation_id": 1.0}, "GENERATION_INVALID"), ({"generation_id": 2**53}, "GENERATION_INVALID"),
    ({"ttl_seconds": 59}, "TTL_OUT_OF_RANGE"), ({"ttl_seconds": 601}, "TTL_OUT_OF_RANGE"),
    ({"ttl_seconds": None}, "TTL_OUT_OF_RANGE"),
    ({"schema_version": 2}, "SCHEMA_VERSION_UNSUPPORTED"), ({"schema_version": "1"}, "SCHEMA_VERSION_UNSUPPORTED"),
    ({"schema_version": True}, "SCHEMA_VERSION_UNSUPPORTED"),
    ({"generated_at_utc": "2030-01-02"}, "GENERATED_AT_INVALID"),
    ({"generated_at_utc": "2030-01-02T03:04:05+05:30"}, "GENERATED_AT_INVALID"),
    ({"generated_at_utc": "2030-02-30T00:00:00Z"}, "GENERATED_AT_INVALID"),
    ({"generated_at_utc": "2030-01-02T03:04:05Z\n"}, "GENERATED_AT_INVALID"),
    ({"generated_at_utc": None}, "GENERATED_AT_INVALID"),
    ({"data": None}, "FIELDS_MISMATCH"), ({"data": {}}, "FIELDS_MISMATCH"), ({"data": DATA["ops"]}, "FIELDS_MISMATCH"),
    ({"data": {**DATA["overview"], "extra": 1}}, "FIELDS_MISMATCH"),
    ({"data": {**DATA["overview"], "neon": []}}, "FIELD_TYPE"),
])
def test_bad_snapshot_is_refused(change, expected):
    good = {"route": "overview", "generation_id": 5, "generated_at_utc": stamp(), "ttl_seconds": 120, "data": DATA["overview"]}
    assert code(s.Snapshot, **{**good, **change}) == expected


@pytest.mark.parametrize("ttl", [60, 600])
def test_ttl_limits_are_inclusive(ttl):
    assert snap(ttl=ttl).ttl_seconds == ttl


@pytest.mark.parametrize(("value", "expected"), [
    (float("nan"), "VALUE_TYPE"), (float("inf"), "VALUE_TYPE"), (b"x", "VALUE_TYPE"), ({1, 2}, "VALUE_TYPE"),
    ((1, 2), "VALUE_TYPE"), ({1: "x"}, "KEY_TYPE"), ("\ud800", "TEXT_INVALID"),
])
def test_value_json_cannot_carry_is_refused(value, expected):
    assert code(snap, neon={"x": value}) == expected


def test_nesting_is_limited():
    deep: dict = {}
    for _ in range(50):
        deep = {"d": deep}
    assert code(snap, neon=deep) == "TOO_DEEP"


def test_size_limit_is_exact_and_counts_bytes_not_letters():
    room = s.MAX_BYTES - len(snap(neon={"x": ""}).encode())
    assert len(snap(neon={"x": "a" * room}).encode()) == 65536
    assert code(snap, neon={"x": "a" * (room + 1)}) == "TOO_LARGE"
    assert code(snap, neon={"x": "\u0928" * (room // 3 + 1)}) == "TOO_LARGE"


@pytest.mark.parametrize(("field", "value"), [
    ("generation_id", 6), ("ttl_seconds", 600), ("generated_at_utc", stamp(99)), ("data", {**DATA["overview"], "neon": {}}),
    ("digest", "0" * 64), ("digest", None),
])
def test_any_changed_field_breaks_the_digest(field, value):
    doc = {**json.loads(snap().encode()), field: value}
    assert code(s.decode, json.dumps(doc).encode()) == "DIGEST_MISMATCH"


@pytest.mark.parametrize(("raw", "expected"), [
    (b"", "NOT_JSON"), (b"{", "NOT_JSON"), (b"\xff\xfe\x00", "NOT_JSON"), (b"[" * 9000, "NOT_JSON"), (b"[]", "ENVELOPE_MISMATCH"),
    (b"{}", "ENVELOPE_MISMATCH"), (b"null", "ENVELOPE_MISMATCH"), (b" " * 65537, "TOO_LARGE"),
])
def test_garbage_is_not_a_snapshot(raw, expected):
    assert code(s.decode, raw) == expected


def test_error_text_never_holds_a_value():
    with pytest.raises(SnapshotError) as err:
        snap(neon={"private-name": {"x": b"private-value"}})
    assert "private" not in str(err.value)
