"""Live / environment smoke: detection names variables only, and everything that is not configured fails closed."""
from __future__ import annotations

import pytest

from core_os import cu_guard
from core_os.config import RuntimeConfig
from core_os.control_bridge.ports import ExternalPorts, read_port
from core_os.db_repositories.api_bridge import create_control_app
from core_os.db_repositories.errors import RepositoryNotConfiguredError
from core_os.eac import EACUnavailable, HttpEACClient
from core_os.errors import ConfigError
from core_os.kv_cache_writer.writer_client import NOT_CONFIGURED, CacheWriter
from core_os.telemetry import live_signals
from core_os.wiring import preflight_check
from tests.db_repositories_integration.test_auth_lockout import env
from tools import live_smoke

SECRET = "-".join(("p2", "live", "value" * 8))


def test_without_any_variable_the_mode_is_sandbox_and_every_command_is_printed(capsys):
    assert live_smoke.main({}) == 0
    out = capsys.readouterr().out
    assert "mode: SANDBOX" in out and out.count("NOT_CONFIGURED") == len(live_smoke.REQUIRED)
    assert all(command in out for command in live_smoke.CUTOVER)


def test_half_a_configuration_is_a_failure_not_a_sandbox(capsys):
    assert live_smoke.main({"EAC_ATTEST_KEY": SECRET}) == 1
    out = capsys.readouterr().out
    assert "mode: INCOMPLETE" in out and SECRET not in out


def test_a_full_but_unreachable_configuration_fails_and_shows_no_value(capsys):
    values = {name: SECRET for name in live_smoke.REQUIRED}
    values |= {"DATABASE_URL": f"host=127.0.0.1 port=1 connect_timeout=1 password={SECRET}", "CORE_OS_EAC_URL": "https://eac.example",
               "EAC_ALLOWED_ORIGINS": "https://other.example", "CONTROL_API_URL": "https:" + "//10.0.0.1"}
    assert live_smoke.main(values) == 1
    out = capsys.readouterr().out
    assert "mode: LIVE" in out and "PASS" not in out and SECRET not in out


def test_live_checks_read_only(db, rig):
    """The database check runs in a read-only transaction: Postgres itself refuses a write."""
    rig.sql("UPDATE control_kill_switch SET engaged = TRUE")
    assert live_smoke.check_database(db._dsn) == "kill switch ON, 5 migrations"
    rig.sql("UPDATE control_kill_switch SET engaged = FALSE")
    with pytest.raises(live_smoke.SmokeFailed, match="KILL_SWITCH_NOT_ON"):
        live_smoke.check_database(db._dsn)
    with pytest.raises(Exception, match="read-only"), live_smoke.read_only(db._dsn) as conn:
        conn.execute("DELETE FROM control_kill_switch")


def test_core_config_does_not_start_without_its_variables(monkeypatch):
    for name in ("CORE_OS_DB_DSN", "CORE_OS_EAC_URL"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ConfigError):
        RuntimeConfig.from_env({})


def test_preflight_fails_without_configuration(capsys):
    assert preflight_check.main([], env={}) == 1 and "PREFLIGHT: FAIL" in capsys.readouterr().out


@pytest.mark.parametrize("missing,code", [("NEON_DSN", None), ("CONTROL_TENANT_ID", "CONTROL_TENANT_NOT_CONFIGURED"),
                                          ("CONTROL_API_LOCKOUT_KEY", "LOCKOUT_KEY_NOT_CONFIGURED")])
def test_control_api_does_not_start_without(db, missing, code):
    values = env(db)
    values.pop(missing)
    with pytest.raises(RepositoryNotConfiguredError) as err:
        create_control_app(values)
    assert code is None or err.value.code == code


def test_eac_without_key_is_unavailable():
    with pytest.raises(EACUnavailable):
        HttpEACClient("https://eac.example", "s" * 20, "r" * 20, allowed_origins=["https://eac.example"]).revalidate({})


@pytest.mark.parametrize("namespace", [None, "", "0" * 32, "not-hex"])
def test_kv_writer_without_a_namespace_contacts_nothing(namespace):
    writer = CacheWriter(None, namespace, lambda _d: None)
    assert writer.status()["connected"] is False and writer.publish(None).status == NOT_CONFIGURED


def test_unconnected_ports_give_no_number():
    ports = ExternalPorts()
    for name in ExternalPorts.__dataclass_fields__:
        reading = read_port(getattr(ports, name))
        assert (reading.connected, reading.value, reading.code) == (False, None, "NOT_CONNECTED")


@pytest.mark.parametrize("age_s,state", [(None, "UNKNOWN"), (3 * 3600 * 24, "STALE"), (-3600, "STALE")])
def test_telemetry_without_a_fresh_reading_never_says_ok(db, age_s, state):
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    if age_s is not None:
        live_signals.record_neon_cu(db, 1.0, at=now - timedelta(seconds=age_s))
        live_signals.record_watchdog(db, healthy=True, at=now - timedelta(seconds=age_s))
    for signal in ("neon_cu", "watchdog"):
        assert live_signals.read(db, signal, now)["state"] == state
    used = read_port(live_signals.external_ports(db)["neon_used_cu_hours"])
    assert used.value is None and cu_guard.evaluate(used.value, 10).level == "HARD_STOP"


@pytest.mark.parametrize("used", [float("nan"), -1.0])
def test_a_bogus_reading_is_not_stored(db, used):
    from datetime import datetime, timezone
    with pytest.raises(ValueError):
        live_signals.record_neon_cu(db, used, at=datetime.now(timezone.utc))
