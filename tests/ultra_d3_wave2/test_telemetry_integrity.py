"""Wave 2: telemetry integrity guard (freshness, checksum, completeness) and 75/85/95 levels."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core_os.quota_governor_v2.telemetry_integrity import (FIELDS, FUTURE_TOLERANCE_MS, MAX_AGE_MS, Snapshot,
                                                           check, guard, level_for, seal)

NOW = 10_000_000
BATCH = 20


def snaps(ratio=0.10, at=NOW - 1_000, **override):
    out = {}
    for source, (used_key, budget_key) in FIELDS.items():
        r = override.get(source, ratio)
        out[source] = seal(source, at, {used_key: r * 1_000, budget_key: 1_000})
    return out


def test_fresh_complete_telemetry_is_normal():
    d = guard(snaps(), NOW, BATCH)
    assert d.level == "NORMAL" and d.claim_limit == BATCH and d.allow_new_claims and d.allow_inbound


@pytest.mark.parametrize("source", sorted(FIELDS))
@pytest.mark.parametrize("ratio,level", [(0.7499, "NORMAL"), (0.75, "THROTTLE"), (0.8499, "THROTTLE"),
                                         (0.85, "SOFT_STOP"), (0.9499, "SOFT_STOP"), (0.95, "HARD_STOP"),
                                         (1.2, "HARD_STOP")])
def test_level_thresholds_per_source(source, ratio, level):
    d = guard(snaps(**{source: ratio}), NOW, BATCH)
    assert d.level == level
    if level in {"SOFT_STOP", "HARD_STOP"}:
        assert d.claim_limit == 0 and not d.allow_new_claims
    assert d.allow_inbound is (level != "HARD_STOP")


def test_throttle_halves_the_batch():
    assert guard(snaps(0.8), NOW, BATCH).claim_limit == BATCH // 2
    assert guard(snaps(0.8), NOW, 1).claim_limit == 1
    assert guard(snaps(0.8), NOW, 0).claim_limit == 0


def test_worst_source_wins():
    d = guard(snaps(0.1, eac=0.9, rate_limit=0.8), NOW, BATCH)
    assert d.level == "SOFT_STOP" and d.ratio == pytest.approx(0.9)
    assert "eac:SOFT_STOP" in d.reasons and "rate_limit:THROTTLE" in d.reasons


@pytest.mark.parametrize("source", sorted(FIELDS))
def test_missing_snapshot_is_hard_stop(source):
    s = snaps()
    s[source] = None
    d = guard(s, NOW, BATCH)
    assert d.level == "HARD_STOP" and d.claim_limit == 0 and f"{source}:MISSING" in d.reasons


@pytest.mark.parametrize("source", sorted(FIELDS))
def test_absent_key_is_hard_stop(source):
    s = snaps()
    del s[source]
    assert guard(s, NOW, BATCH).level == "HARD_STOP"


@pytest.mark.parametrize("source", sorted(FIELDS))
def test_stale_snapshot_is_hard_stop(source):
    s = snaps()
    s[source] = seal(source, NOW - MAX_AGE_MS[source] - 1, s[source].payload)
    assert f"{source}:STALE" in guard(s, NOW, BATCH).reasons


@pytest.mark.parametrize("source", sorted(FIELDS))
def test_snapshot_at_max_age_is_still_fresh(source):
    s = snaps()
    s[source] = seal(source, NOW - MAX_AGE_MS[source], s[source].payload)
    assert guard(s, NOW, BATCH).level == "NORMAL"


@pytest.mark.parametrize("source", sorted(FIELDS))
def test_future_snapshot_is_hard_stop(source):
    s = snaps()
    s[source] = seal(source, NOW + FUTURE_TOLERANCE_MS + 1, s[source].payload)
    assert f"{source}:FUTURE_SNAPSHOT" in guard(s, NOW, BATCH).reasons


@pytest.mark.parametrize("source", sorted(FIELDS))
def test_tampered_payload_fails_checksum(source):
    s = snaps()
    used_key, _ = FIELDS[source]
    s[source] = replace(s[source], payload={**s[source].payload, used_key: 1})
    assert f"{source}:CHECKSUM_MISMATCH" in guard(s, NOW, BATCH).reasons


@pytest.mark.parametrize("source", sorted(FIELDS))
def test_tampered_timestamp_fails_checksum(source):
    s = snaps()
    s[source] = replace(s[source], captured_at_ms=s[source].captured_at_ms + 1)
    assert f"{source}:CHECKSUM_MISMATCH" in guard(s, NOW, BATCH).reasons


@pytest.mark.parametrize("checksum", ["", "0" * 64, None, 123])
def test_bad_checksum_values(checksum):
    s = snaps()
    s["eac"] = replace(s["eac"], checksum=checksum)
    assert guard(s, NOW, BATCH).level == "HARD_STOP"


@pytest.mark.parametrize("source", sorted(FIELDS))
def test_incomplete_payload_is_hard_stop(source):
    s = snaps()
    _, budget_key = FIELDS[source]
    payload = {k: v for k, v in s[source].payload.items() if k != budget_key}
    s[source] = seal(source, s[source].captured_at_ms, payload)
    assert f"{source}:INCOMPLETE" in guard(s, NOW, BATCH).reasons


@pytest.mark.parametrize("used,budget", [(float("nan"), 100), (float("inf"), 100), (-1, 100), (True, 100),
                                         ("5", 100), (5, 0), (5, -10), (None, 100)],
                         ids=["nan", "inf", "negative", "bool", "string", "zero-budget", "neg-budget", "none"])
def test_invalid_values_are_hard_stop(used, budget):
    s = snaps()
    s["neon_cu"] = seal("neon_cu", NOW - 10, {"used_cu_hours": used, "budget_cu_hours": budget})
    assert "neon_cu:INVALID_VALUE" in guard(s, NOW, BATCH).reasons


def test_source_mismatch_is_rejected():
    s = snaps()
    s["eac"] = s["neon_cu"]
    assert "eac:UNKNOWN_SOURCE" in guard(s, NOW, BATCH).reasons


def test_unexpected_extra_source_is_rejected():
    s = snaps()
    s["shadow_feed"] = seal("eac", NOW, {"used_requests": 1, "budget_requests": 10})
    assert "shadow_feed:UNEXPECTED_SOURCE" in guard(s, NOW, BATCH).reasons


@pytest.mark.parametrize("snap", [
    Snapshot("eac", "1000", {}, ""), Snapshot("eac", -5, {}, ""), Snapshot("eac", NOW, [1, 2], ""),
    Snapshot("eac", True, {}, ""),
], ids=["str-ts", "negative-ts", "list-payload", "bool-ts"])
def test_malformed_snapshot(snap):
    assert check(snap, NOW) == "MALFORMED"


def test_unserializable_payload_is_malformed():
    s = Snapshot("eac", NOW, {"used_requests": object(), "budget_requests": 1}, "x")
    assert check(s, NOW) == "MALFORMED"


@pytest.mark.parametrize("batch,now", [(-1, NOW), ("10", NOW), (10, "now"), (True, NOW)])
def test_invalid_request_is_hard_stop(batch, now):
    d = guard(snaps(), now, batch)
    assert d.level == "HARD_STOP" and d.reasons == ("INVALID_REQUEST",)


@pytest.mark.parametrize("ratio", [float("nan"), -0.1, float("inf")])
def test_level_for_nonsense_ratio_is_hard_stop(ratio):
    assert level_for(ratio) == "HARD_STOP"


def test_guard_is_deterministic():
    assert guard(snaps(0.8), NOW, BATCH) == guard(snaps(0.8), NOW, BATCH)
