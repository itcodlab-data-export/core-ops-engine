from __future__ import annotations

import copy
from datetime import timedelta

import pytest

from core_os.kv_cache_writer import invalidation_planner as ip
from core_os.kv_cache_writer.errors import ManifestError

from .samples import KEY, NOW, snap, stamp


def states(**current):
    return {a.route: a.state for a in ip.plan(current, NOW)}


@pytest.mark.parametrize(("age", "state"), [
    (0, "FRESH"), (89, "FRESH"), (90, "DUE"), (119, "DUE"), (120, "EXPIRED"), (5000, "EXPIRED"),
])
def test_state_by_age(age, state):
    assert states(overview=snap(age_s=age)) == {"overview": state, "gates": "MISSING", "ops": "MISSING"}


def test_plan_is_deterministic_ordered_and_names_the_next_generation():
    current = {"ops": snap("ops", 7, age_s=0), "overview": None}
    actions = ip.plan(current, NOW)
    assert actions == ip.plan(dict(reversed(current.items())), NOW)
    assert [(a.route, a.state, a.min_generation) for a in actions] == [
        ("overview", "MISSING", 1), ("gates", "MISSING", 1), ("ops", "FRESH", 8)]
    assert actions[2].refresh_at_utc == stamp(90)


@pytest.mark.parametrize("bad", [
    lambda: ip.plan({"approvals": None}, NOW), lambda: ip.plan({"ops": snap("gates")}, NOW),
    lambda: ip.plan({}, NOW.replace(tzinfo=None)), lambda: ip.plan({}, NOW, lead_fraction=0),
    lambda: ip.plan({}, NOW, lead_fraction=1),
])
def test_bad_input(bad):
    with pytest.raises(ValueError):
        bad()


def signed(sequence=3, now=NOW, key=KEY):
    return ip.sign_manifest(ip.plan({"ops": snap("ops", age_s=0)}, NOW), sequence, now, key)


def test_manifest_lists_only_needed_routes_and_has_no_address():
    manifest = signed()
    assert manifest == signed()
    assert [a["route"] for a in manifest["actions"]] == ["overview", "gates"]
    assert manifest["transport"] == "internal"
    assert "://" not in str(manifest) and "/revalidate" not in str(manifest)
    assert ip.verify_manifest(manifest, KEY, NOW, last_sequence=2) == manifest["actions"]


@pytest.mark.parametrize(("path", "value"), [
    (("sequence",), 4), (("transport",), "public"), (("version",), 2), (("expires_at_utc",), stamp(9999)),
    (("issued_at_utc",), stamp(1)), (("actions",), []), (("actions", 0, "route"), "ops"),
    (("actions", 0, "min_generation"), 99), (("signature",), "0" * 64), (("signature",), None), (("signature",), "\u0928"),
    (("actions", 0, "route"), {1}),
])
def test_tampering_is_caught(path, value):
    manifest = copy.deepcopy(signed())
    at = manifest
    for step in path[:-1]:
        at = at[step]
    at[path[-1]] = value
    with pytest.raises(ManifestError):
        ip.verify_manifest(manifest, KEY, NOW, 0)


@pytest.mark.parametrize("manifest", [None, [], {}, {"signature": "x"}, {**signed(), "extra": 1}])
def test_wrong_shape(manifest):
    with pytest.raises(ManifestError, match="wrong fields"):
        ip.verify_manifest(manifest, KEY, NOW, 0)


@pytest.mark.parametrize(("at", "last", "ok"), [
    (0, 2, True), (119, 2, True), (120, 2, False), (-60, 2, True), (-61, 2, False), (0, 3, False), (0, 4, False),
])
def test_time_window_and_replay(at, last, ok):
    now = NOW + timedelta(seconds=at)
    if ok:
        assert ip.verify_manifest(signed(), KEY, now, last)
    else:
        with pytest.raises(ManifestError):
            ip.verify_manifest(signed(), KEY, now, last)


@pytest.mark.parametrize("key", [b"", b"k" * 31, "k" * 32, None])
def test_weak_key_is_refused(key):
    with pytest.raises(ManifestError, match="signing key"):
        signed(key=key)


def test_other_key_does_not_verify():
    with pytest.raises(ManifestError, match="bad signature"):
        ip.verify_manifest(signed(key=b"z" * 32), KEY, NOW, 0)


@pytest.mark.parametrize("sequence", [0, -1, True, "1", 1.0])
def test_bad_sequence(sequence):
    with pytest.raises(ManifestError):
        signed(sequence=sequence)
