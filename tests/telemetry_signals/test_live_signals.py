"""Live telemetry writers and fail-closed staleness (Neon CU, Drive / R2 backups, watchdog) on real Postgres."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from core_os.db import Database
from core_os.telemetry import live_signals as ls

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)


def test_never_reported_is_unknown_and_ports_refuse(db):
    for signal in ls.SIGNALS:
        assert ls.read(db, signal, NOW)["state"] == "UNKNOWN"
    ports = ls.external_ports(db, clock=lambda: NOW)
    for name in ("neon_used_cu_hours", "watchdog"):
        with pytest.raises(ls.SignalUnavailable):
            ports[name]()
    assert [(b.system, b.status, b.last_backup_at) for b in ports["backups"]()] == [("drive", "UNKNOWN", None),
                                                                                  ("r2", "UNKNOWN", None)]


def test_fresh_readings_flow_and_old_ones_go_stale(db):
    ls.record_neon_cu(db, 15.6, at=NOW)
    ls.record_watchdog(db, healthy=True, at=NOW)
    ls.record_backup(db, "drive", ok=True, at=NOW)
    ls.record_backup(db, "r2", ok=None, at=NOW)  # R2 not connected
    ports = ls.external_ports(db, clock=lambda: NOW + timedelta(minutes=1))
    assert ports["neon_used_cu_hours"]() == 15.6 and ports["watchdog"]().state == "HEALTHY"
    assert [(b.system, b.status) for b in ports["backups"]()] == [("drive", "OK"), ("r2", "UNKNOWN")]
    late = NOW + timedelta(hours=27)
    for signal in ls.SIGNALS:
        assert ls.read(db, signal, late)["state"] == "STALE"
    with pytest.raises(ls.SignalUnavailable):
        ls.external_ports(db, clock=lambda: late)["watchdog"]()
    assert ls.read(db, "watchdog", NOW - timedelta(hours=1))["state"] == "STALE"  # from the future = not trusted


@pytest.mark.parametrize("used,status", [(10, "OK"), (75, "WARN"), (94.9, "WARN"), (95, "FAIL"), (111.6, "FAIL")])
def test_neon_cu_levels(db, used, status):
    ls.record_neon_cu(db, used, at=NOW)
    assert ls.read(db, "neon_cu", NOW)["state"] == status


def test_an_older_reading_never_overwrites_a_newer_one(db):
    ls.record_watchdog(db, healthy=False, at=NOW)
    ls.record_watchdog(db, healthy=True, at=NOW - timedelta(minutes=5))
    assert ls.read(db, "watchdog", NOW)["state"] == "FAIL"


def test_detail_is_scrubbed_on_ingest(db):
    secret = "-".join(("sk", "live", "a" * 24))
    ls.record_backup(db, "drive", ok=False, at=NOW,
                     detail=f"upload failed for ops{'@'}example.com via https://x.example/y +91 98765 43210 {secret} \u202e")
    got = ls.read(db, "backup_drive", NOW)
    assert got["state"] == "FAIL"
    for leak in ("example.com", "https://", "98765", secret, "\u202e"):
        assert leak not in got["detail"]


@pytest.mark.parametrize("kw", [{"signal": "neon", "status": "OK"}, {"signal": "watchdog", "status": "GREEN"},
                                {"signal": "neon_cu", "status": "OK", "value": -1}])
def test_bad_writes_are_refused(db, kw):
    with pytest.raises(ValueError):
        ls.write(db, kw.pop("signal"), kw.pop("status"), observed_at=NOW, **kw)
    with pytest.raises(ValueError):
        ls.write(db, "watchdog", "OK", observed_at=NOW.replace(tzinfo=None))


def test_database_down_reads_unknown():
    down = Database("host=127.0.0.1 port=1 user=nobody dbname=none", connect_timeout=1)
    assert ls.read(down, "neon_cu", NOW)["state"] == "UNKNOWN"
    with pytest.raises(ls.SignalUnavailable):
        ls.external_ports(down, clock=lambda: NOW)["neon_used_cu_hours"]()
