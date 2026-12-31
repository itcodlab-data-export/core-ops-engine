from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timedelta, timezone
from itertools import combinations
from pathlib import Path

import pytest

from core_os.dr_policy_engine import break_glass_audit as bg
from core_os.dr_policy_engine import mode_selector as ms
from core_os.dr_policy_engine.break_glass_audit import BreakGlassError, Reason, Trail
from core_os.dr_policy_engine.mode_selector import Mode, PolicyError, PruneFrozenError
from core_os.errors import CoreOSError

R2 = {name: "set" for name in ms.R2_ENV}
DRIVE = {name: f"value-{name}" for name in ms.DRIVE_ENV}
NOW = datetime(2026, 12, 31, 2, tzinfo=timezone.utc)


def test_without_r2_the_mode_is_drive_only_and_nothing_is_pruned():
    for env in (DRIVE, {**DRIVE, **{name: "" for name in ms.R2_ENV}}, {**DRIVE, **{name: " " for name in ms.R2_ENV}}):
        policy = ms.select(env)
        assert policy.mode is Mode.DRIVE_ONLY_4SLOT and not policy.cold_archive_enabled and not policy.prune_allowed
        with pytest.raises(PruneFrozenError):
            ms.assert_prune_allowed(policy)


def test_both_stores_allow_the_archive():
    policy = ms.select({**R2, **DRIVE})
    assert policy.mode is Mode.R2_DRIVE_DUAL and policy.longest_hours == 720
    ms.assert_prune_allowed(policy)


def test_every_partial_r2_setup_is_an_error_not_a_fallback():
    for size in (1, 2, 3):
        for names in combinations(ms.R2_ENV, size):
            with pytest.raises(PolicyError, match="partly configured"):
                ms.select({**DRIVE, **{n: "set" for n in names}})


@pytest.mark.parametrize("name", ms.DRIVE_ENV)
def test_every_partial_drive_setup_is_an_error(name):
    with pytest.raises(PolicyError, match=name):
        ms.select({**R2, **DRIVE, name: ""})


def test_no_drive_or_repeated_slots_are_refused():
    for env in ({}, R2):
        with pytest.raises(PolicyError, match="Drive slots"):
            ms.select(env)
    with pytest.raises(PolicyError, match="four different"):
        ms.select({**DRIVE, "GDRIVE_SLOT_2_FILE_ID": DRIVE["GDRIVE_SLOT_1_FILE_ID"]})


def test_window_matches_a_simulated_rotation():
    coverage = ms.slot_coverage()
    assert (coverage.guaranteed, coverage.longest) == (144, 192)  # 6 to 8 days
    slots, seen = [], []
    for hour in range(0, 48 * 20):
        if hour % 48 == 0:
            slots = [*slots, hour][-4:]
        if len(slots) == 4:
            seen.append(hour - slots[0])
    assert min(seen) == coverage.guaranteed and max(seen) + 1 == coverage.longest
    for bad in ((1, 48), (4, 0)):
        with pytest.raises(PolicyError):
            ms.slot_coverage(*bad)


def test_describe():
    assert ms.describe(ms.select(DRIVE)) == (
        "DRIVE_ONLY_4SLOT | Drive window 6 to 8 days | 90-day archive off (nothing is pruned)")


def test_errors_name_settings_but_never_values():
    with pytest.raises(PolicyError) as caught:
        ms.select({**DRIVE, "R2_SECRET_ACCESS_KEY": "do-not-show"})
    assert "do-not-show" not in str(caught.value)


def key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


def test_separation():
    backup = key()
    good = {"BACKUP_MASTER_KEY": backup, "ROOT_MASTER_KEY_V1": key(), "ROOT_MASTER_KEY_V2": key()}
    assert bg.check_separation(good) == base64.b64decode(backup)
    for name in ("ROOT_MASTER_KEY", "ROOT_MASTER_KEY_V2", "ROOT_MASTER_KEY_OLD"):
        for allow in (False, True):
            with pytest.raises(BreakGlassError, match="must differ"):
                bg.check_separation({**good, name: backup}, allow)


def test_missing_root_needs_an_explicit_request():
    lost = {"BACKUP_MASTER_KEY": key()}
    with pytest.raises(BreakGlassError, match="not requested"):
        bg.check_separation(lost)
    assert bg.check_separation(lost, allow_missing_root=True)
    assert bg.default_is_off(bg.check_separation)


@pytest.mark.parametrize("env", [{}, {"BACKUP_MASTER_KEY": ""}, {"BACKUP_MASTER_KEY": "short"},
                                 {"BACKUP_MASTER_KEY": key(), "ROOT_MASTER_KEY_V1": ""}])
def test_missing_or_malformed_keys_are_refused(env):
    with pytest.raises(CoreOSError):
        bg.check_separation(env, allow_missing_root=True)


def test_default_off_check_is_strict():
    assert bg.default_is_off(lambda *, allow_missing_root=False: None)
    for bad in (lambda allow_missing_root=True: None, lambda allow_missing_root: None, lambda allow_missing_root=0: None,
                lambda allow_missing_root=None: None, lambda: None):
        assert not bg.default_is_off(bad)


def test_source_scan_finds_a_flag_left_on():
    text = ("open(allow_missing_root=True)\nopen(allow_missing_root=False)\nopen(allow_missing_root=args.break_glass)\n"
            "def a(x, allow_missing_root=True): pass\ndef b(*, allow_missing_root=1): pass\n"
            "def c(x=1, *, allow_missing_root=False): pass\n")
    assert bg.forced_on("m.py", text) == ["m.py:1", "m.py:4", "m.py:5"]


def test_only_the_recorded_grant_switches_the_flag_on():
    root = Path(bg.__file__).resolve().parents[1]
    found = [hit for p in root.rglob("*.py") for hit in bg.forced_on(p.name, p.read_text(encoding="utf-8"))]
    assert [hit.split(":")[0] for hit in found] == ["break_glass_audit.py"]  # inside authorize()


@pytest.fixture()
def lost():
    return {"BACKUP_MASTER_KEY": key()}


@pytest.fixture()
def path(tmp_path):
    return tmp_path / "trail.jsonl"


def trail(path, env):
    return Trail(path, base64.b64decode(env["BACKUP_MASTER_KEY"]))


def test_grant_is_recorded_first_and_expires(lost, path):
    grant = bg.authorize(lost, Reason.ROOT_KEY_LOST, path, NOW)
    assert grant.allows(NOW) and grant.allows(NOW + timedelta(minutes=59))
    assert not grant.allows(NOW + timedelta(minutes=60)) and not grant.allows(NOW - timedelta(seconds=1))
    entries, _ = trail(path, lost).verify()
    assert entries == [{"action": "BREAK_GLASS", "reason": "ROOT_KEY_LOST", "at": "2026-12-31T02:00:00+00:00",
                        "expires_at": "2026-12-31T03:00:00+00:00"}]
    assert path.stat().st_mode & 0o777 == 0o600 and lost["BACKUP_MASTER_KEY"] not in path.read_text()


def test_no_record_no_grant(lost, tmp_path):
    with pytest.raises(BreakGlassError, match="cannot be locked"):
        bg.authorize(lost, Reason.REHEARSAL, tmp_path / "missing" / "trail", NOW)


def test_refused_while_a_root_key_is_loaded(lost, path):
    with pytest.raises(BreakGlassError, match="normal restore"):
        bg.authorize({**lost, "ROOT_MASTER_KEY_V1": key()}, Reason.ROOT_KEY_LOST, path, NOW)
    with pytest.raises(ValueError):
        bg.authorize(lost, "because someone asked", path, NOW)
    assert not path.exists()


def test_any_change_to_the_trail_is_detected(lost, path):
    for _ in range(3):
        bg.authorize(lost, Reason.REHEARSAL, path, NOW)
    good, log = path.read_text(), trail(path, lost)
    entries, head = log.verify()
    assert len(entries) == 3
    lines = good.splitlines()
    edited = json.loads(lines[1])
    edited["body"]["reason"] = "ROOT_KEY_LOST"
    for bad in ([lines[0], json.dumps(edited), lines[2]], lines[1:], [lines[0], lines[2]], [lines[1], lines[0], lines[2]],
                [*lines, "junk"], [*lines, "{}"]):
        path.write_text("\n".join(bad) + "\n")
        with pytest.raises(BreakGlassError, match="damaged"):
            log.verify()
        with pytest.raises(BreakGlassError, match="damaged"):
            bg.authorize(lost, Reason.REHEARSAL, path, NOW)
    path.write_text("\n".join(lines[:2]) + "\n")
    assert len(log.verify()[0]) == 2  # a cut tail needs the stored head to be seen
    with pytest.raises(BreakGlassError, match="expected entry"):
        log.verify(head)


def test_another_key_cannot_read_or_forge_the_trail(lost, path):
    bg.authorize(lost, Reason.REHEARSAL, path, NOW)
    with pytest.raises(BreakGlassError):
        trail(path, {"BACKUP_MASTER_KEY": key()}).verify()


def test_second_writer_is_refused_and_the_lock_is_released(lost, path):
    lock = path.with_name("trail.jsonl.lock")
    lock.touch()
    with pytest.raises(BreakGlassError, match="locked"):
        bg.authorize(lost, Reason.REHEARSAL, path, NOW)
    lock.unlink()
    bg.authorize(lost, Reason.REHEARSAL, path, NOW)
    assert not lock.exists()
