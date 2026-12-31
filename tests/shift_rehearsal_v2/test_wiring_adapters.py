from __future__ import annotations

import base64
import inspect
import json
import os
from datetime import datetime, timezone

import pytest

from core_os.dr_wiring_adapters import hooks as hk
from core_os.dr_wiring_adapters import recovery, reporting
from core_os.dr_wiring_adapters import storage_policy as sp
from core_os.errors import CoreOSError

from . import standins

NOW = datetime(2026, 12, 31, 2, tzinfo=timezone.utc)
R2 = {n: "set" for n in standins.R2}
DRIVE = {n: f"value-{n}" for n in standins.DRIVE}


def gone():
    raise ModuleNotFoundError("not merged yet")


def real_or_standin():
    """The real modules once PR #24 is merged, else the stand-ins."""
    found = hk.connect()
    return found if set(found.status.values()) == {hk.CONNECTED} else hk.connect(standins.MODULES)


HOOKS = real_or_standin()
ABSENT = hk.connect(loaders={n: gone for n in hk.NAMES})


def client():
    return lambda request, timeout: None


def status(env, hooks=HOOKS, load=lambda: client()):
    return sp.storage_status(hooks, env, load)


# --- hooks

def test_absent_modules_are_not_connected():
    assert set(ABSENT.status.values()) == {"not_connected"} and set(ABSENT.status) == set(hk.NAMES)


@pytest.mark.parametrize("name", hk.NAMES)
def test_each_hook_refuses_when_absent_off_or_broken(name):
    def crash():
        raise RuntimeError("private detail")
    off = hk.connect({**standins.MODULES, name: None})
    broken = hk.connect(loaders={**{n: gone for n in hk.NAMES}, name: crash})
    assert off.status[name] == "not_connected" and broken.status[name] == "broken"
    for hooks in (ABSENT, off, broken, hk.Hooks()):
        with pytest.raises(hk.NotConnectedError) as caught:
            hooks.need(name)
        assert "private detail" not in str(caught.value)


def test_injection():
    mine = object()
    assert hk.connect({**standins.MODULES, "mode_selector": mine}).need("mode_selector") is mine
    with pytest.raises(ValueError):
        hk.connect({"typo": mine})


def test_default_loaders_never_guess():
    assert set(hk.connect().status.values()) <= {hk.CONNECTED, hk.NOT_CONNECTED}


# --- storage policy

def test_drive_only():
    s = status(DRIVE)
    assert (s.status, s.mode, s.archive_enabled) == ("connected", "DRIVE_ONLY_4SLOT", False)
    assert (s.retention_min_days, s.retention_max_days) == (6, 8)
    assert s.to_dict()["slots"] == 4 and s.to_dict()["cadence_hours"] == 48


def test_dual():
    s = status({**R2, **DRIVE})
    assert (s.status, s.mode, s.archive_enabled, s.retention_min_days, s.retention_max_days) == (
        "connected", "R2_DRIVE_DUAL", True, 6, 8)


def test_window_is_what_a_rotation_really_gives():
    slots, ages = [], []
    for hour in range(48 * 30):
        if hour % sp.CADENCE_HOURS == 0:
            slots = [*slots, hour][-sp.SLOTS:]
        if len(slots) == sp.SLOTS:
            ages.append((hour - slots[0]) / 24)
    assert min(ages) == sp.MIN_DAYS and sp.MAX_DAYS - 1 < max(ages) < sp.MAX_DAYS


class Window:
    def __init__(self, low, high):
        self.low, self.high = low, high

    def select(self, env):
        policy = standins.select(env)
        policy.drive.guaranteed, policy.drive.longest = self.low, self.high
        return policy


@pytest.mark.parametrize("low,high", [(192, 192), (144, 240), (96, 192), (0, 0), (143, 192), (144, 193)])
def test_any_other_window_disconnects(low, high):
    s = status({**R2, **DRIVE}, hk.connect({**standins.MODULES, "mode_selector": Window(low, high)}))
    assert (s.status, s.archive_enabled, s.retention_max_days) == ("not_connected", False, None)


def never():
    raise AssertionError("must not be called")


@pytest.mark.parametrize("name", standins.R2)
def test_half_configured_r2_is_not_a_fallback(name):
    s = status({**DRIVE, **{k: v for k, v in R2.items() if k != name}})
    assert (s.status, s.mode) == ("not_connected", None)
    assert sp.archive_cold(s, never).changed == sp.enforce_retention(s, never).changed == 0


@pytest.mark.parametrize("name", standins.DRIVE)
def test_missing_drive_setting_disconnects(name):
    s = status({**R2, **DRIVE, name: ""})
    assert s.status == "not_connected"
    with pytest.raises(hk.NotConnectedError):
        sp.require_connected(s)


def refuse():
    raise CoreOSError("network client not activated")


@pytest.mark.parametrize("load", [None, refuse, lambda: None, lambda: "client"])
def test_without_a_network_client_nothing_runs(load):
    s = status({**R2, **DRIVE}, load=load)
    assert (s.status, s.network, s.archive_enabled) == ("not_connected", "not_connected", False)
    assert (s.retention_min_days, s.retention_max_days) == (6, 8)  # still known: it comes from the settings
    for guard in (sp.archive_cold, sp.enforce_retention):
        assert guard(s, never) == sp.Outcome("not_connected", 0, "no network client")
    with pytest.raises(hk.NotConnectedError, match="no network client"):
        sp.require_connected(s)


@pytest.mark.parametrize("guard", [sp.archive_cold, sp.enforce_retention])
def test_drive_only_freezes_archive_and_deletion(guard):
    result = guard(status(DRIVE), never)
    assert (result.status, result.changed) == ("frozen", 0)


@pytest.mark.parametrize("guard", [sp.archive_cold, sp.enforce_retention])
def test_policy_module_absent_freezes_archive_and_deletion(guard):
    assert guard(status({**R2, **DRIVE}, ABSENT), never).status == "not_connected"


def test_dual_mode_runs_both():
    s = status({**R2, **DRIVE})
    sp.require_connected(s)
    assert sp.archive_cold(s, lambda: {"mbc_jobs": 2, "transactional_outbox": 1}) == sp.Outcome("done", 3)
    assert sp.enforce_retention(s, lambda: 6) == sp.Outcome("done", 6)


@pytest.mark.parametrize("change", [{"archive_enabled": 1}, {"archive_enabled": "yes"}, {"mode": "DRIVE_ONLY_4SLOT"},
                                    {"mode": None}, {"status": "broken"}])
def test_odd_status_values_never_allow_deletion(change):
    good = status({**R2, **DRIVE})
    odd = sp.StorageStatus(**{**{k: getattr(good, k) for k in good.__dataclass_fields__}, **change})
    assert sp.enforce_retention(odd, never).changed == 0


def test_policy_that_allows_pruning_in_drive_only_mode_is_overruled():
    class Loose:
        @staticmethod
        def select(env):
            policy = standins.select(env)
            policy.prune_allowed = True
            return policy
    s = status(DRIVE, hk.connect({**standins.MODULES, "mode_selector": Loose}))
    assert s.archive_enabled is False and sp.archive_cold(s, never).status == "frozen"


def test_failure_inside_a_run_is_not_hidden():
    with pytest.raises(CoreOSError):
        sp.archive_cold(status({**R2, **DRIVE}), refuse)


def test_status_never_shows_values():
    s = status({**DRIVE, "R2_SECRET_ACCESS_KEY": "do-not-show"})
    assert "do-not-show" not in str(s) and "value-" not in str(s)


# --- recovery

def key():
    return base64.b64encode(os.urandom(32)).decode()


class FromEnv:
    def __init__(self):
        self.calls = []

    def __call__(self, env, *, allow_missing_root):
        self.calls.append(allow_missing_root)
        return "cipher"


@pytest.fixture()
def opener():
    return FromEnv()


def test_default_is_off(opener):
    assert inspect.signature(recovery.open_cipher).parameters["allow_missing_root"].default is False
    assert recovery.open_cipher(opener, {}) == "cipher" and opener.calls == [False]


@pytest.mark.parametrize("value", [1, "true", None, "False", 0])
def test_only_a_real_boolean_is_accepted(opener, value):
    with pytest.raises(ValueError):
        recovery.open_cipher(opener, {}, allow_missing_root=value)
    assert opener.calls == []


@pytest.mark.parametrize("missing", ["hooks", "reason", "trail", "now"])
def test_break_glass_needs_everything(opener, tmp_path, missing):
    full = {"hooks": HOOKS, "reason": "REHEARSAL", "trail": tmp_path / "t", "now": NOW}
    with pytest.raises(hk.NotConnectedError):
        recovery.open_cipher(opener, {"BACKUP_MASTER_KEY": key()}, allow_missing_root=True, **{**full, missing: None})
    assert opener.calls == [] and not (tmp_path / "t").exists()


def test_break_glass_is_recorded_before_it_opens(tmp_path):
    trail, seen = tmp_path / "t", []

    def from_env(env, *, allow_missing_root):
        seen.append((allow_missing_root, "ROOT_KEY_LOST" in trail.read_text()))
    recovery.open_cipher(from_env, {"BACKUP_MASTER_KEY": key()}, hooks=HOOKS, allow_missing_root=True,
                         reason="ROOT_KEY_LOST", trail=trail, now=NOW)
    assert seen == [(True, True)]


@pytest.mark.parametrize("env,reason,hooks", [
    ({"BACKUP_MASTER_KEY": "K", "ROOT_MASTER_KEY_V1": "K2"}, "REHEARSAL", HOOKS), ({"BACKUP_MASTER_KEY": "K"}, "because", HOOKS),
    ({"BACKUP_MASTER_KEY": "K"}, "REHEARSAL", ABSENT), ({"BACKUP_MASTER_KEY": "%"}, "REHEARSAL", HOOKS)])
def test_break_glass_refusals_open_nothing(opener, tmp_path, env, reason, hooks):
    real = {"K": key(), "K2": key()}
    with pytest.raises((CoreOSError, ValueError)):
        recovery.open_cipher(opener, {k: real.get(v, v) for k, v in env.items()}, hooks=hooks, allow_missing_root=True,
                             reason=reason, trail=tmp_path / "t", now=NOW)
    assert opener.calls == [] and not (tmp_path / "t").exists()


# --- digest and manifest

METRICS = {"backup_age_hours": 13.5, "slots_used": 4, "db_mb": 512, "cu_percent": 40, "days_since_commit": 3}


def test_digest_is_sent_with_a_fitting_priority():
    sent = []
    for change in ({}, {"db_mb": 800}):
        result = reporting.deliver_digest(HOOKS, {**METRICS, **change}, lambda *a: sent.append(a) or True)
        assert result.status == "sent" and result.line == sent[-1][2]
    assert [(a[0], a[3]) for a in sent] == [("daily-digest", 2), ("daily-digest", 4)]


@pytest.mark.parametrize("field", list(METRICS))
@pytest.mark.parametrize("value", ["someone@example.com", "+91 98765 43210", 9876543210, "Bearer abc"])
def test_personal_data_never_reaches_the_network(field, value):
    sent = []
    try:
        reporting.deliver_digest(HOOKS, {**METRICS, field: value}, lambda *a: sent.append(a) or True)
    except (CoreOSError, TypeError):
        pass  # refused outright is fine too
    assert str(value) not in str(sent)


def test_a_builder_that_leaks_is_stopped_before_sending():
    real = HOOKS.need("digest_builder")

    class Leaky:
        Metrics, assert_numeric_line = real.Metrics, staticmethod(real.assert_numeric_line)

        @staticmethod
        def build(metrics):
            return "OK | someone@example.com"
    with pytest.raises(CoreOSError):
        reporting.deliver_digest(hk.connect({**standins.MODULES, "digest_builder": Leaky}), METRICS, never)


def test_digest_without_module_client_or_delivery():
    assert reporting.deliver_digest(ABSENT, METRICS, never) == reporting.DigestOutcome("not_connected", None)
    offline = reporting.deliver_digest(HOOKS, METRICS, None)
    assert offline.status == "not_connected" and offline.line.startswith("OK")
    assert reporting.deliver_digest(HOOKS, METRICS, lambda *a: False).status == "held"
    assert reporting.deliver_digest(HOOKS, METRICS, lambda *a: refuse()).status == "failed"


def test_manifest_is_reproducible_and_covers_the_policy():
    drive, dual = status(DRIVE), status({**R2, **DRIVE})
    one = reporting.drill_manifest(HOOKS, {"BDB": {"passed": True, "duration_ms": 1}, "AMB": {"passed": True}}, drive)
    two = reporting.drill_manifest(HOOKS, {"AMB": {"passed": True}, "BDB": {"passed": True, "duration_ms": 9}}, drive)
    assert one == two != reporting.drill_manifest(HOOKS, {"BDB": {"passed": True}, "AMB": {"passed": True}}, dual)
    assert [f["path"] for f in json.loads(one)["files"]] == ["drills/AMB.json", "drills/BDB.json", "storage_status.json"]


def test_manifest_needs_drills_and_its_module():
    with pytest.raises(hk.NotConnectedError):
        reporting.drill_manifest(HOOKS, {}, status(DRIVE))
    with pytest.raises(hk.NotConnectedError):
        reporting.drill_manifest(ABSENT, {"AMB": {}}, status(DRIVE))
