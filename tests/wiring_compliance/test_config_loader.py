from __future__ import annotations

import pytest

from core_os.secret_broker import redact
from core_os.wiring.config_loader import MissingConfigError, Settings, check_key_separation, load_settings

from .conftest import PG, good_env, key

REQUIRED = ["NEON_DSN", "EAC_WORKER_URL", "EAC_SYNC_TOKEN", "EAC_REVALIDATE_TOKEN", "BACKUP_MASTER_KEY",
            "WEBHOOK_HMAC_SECRET", "ERASURE_HMAC_KEY", "CORE_OS_ALERT_URL", "ADAPTER_ENDPOINTS"]


def test_good_env_loads_typed_settings(env):
    s = load_settings(env)
    assert isinstance(s, Settings)
    assert set(s.root_master_keys) == {1, 2}
    assert all(len(k) == 32 for k in s.root_master_keys.values())
    assert s.backup_master_key == bytes([3]) * 32
    assert s.adapter_endpoints == {"mail": "https://mail.example.test/hook", "crm": "https://crm.example.test/in"}
    assert s.eac_url == "https://eac.example.test"


@pytest.mark.parametrize("var", REQUIRED)
@pytest.mark.parametrize("value", [None, "", "   "])
def test_missing_or_blank_var_fails_closed(env, var, value):
    if value is None:
        env.pop(var)
    else:
        env[var] = value
    with pytest.raises(MissingConfigError) as e:
        load_settings(env)
    assert e.value.var == var


def test_no_root_key_fails_closed(env):
    env.pop("ROOT_MASTER_KEY_V1")
    env.pop("ROOT_MASTER_KEY_V2")
    with pytest.raises(MissingConfigError) as e:
        load_settings(env)
    assert e.value.var == "ROOT_MASTER_KEY_V<n>"


@pytest.mark.parametrize("var,value", [
    ("BACKUP_MASTER_KEY", "not base64 !!"),
    ("BACKUP_MASTER_KEY", key(9, 16)),
    ("ROOT_MASTER_KEY_V1", key(9, 31)),
    ("WEBHOOK_HMAC_SECRET", key(9, 16)),
    ("ERASURE_HMAC_KEY", "%%%%"),
    ("EAC_WORKER_URL", "http://eac.example.test"),
    ("EAC_WORKER_URL", "https://eac.example.test/?token=abc"),
    ("EAC_WORKER_URL", "https://user:pw@eac.example.test"),
    ("CORE_OS_ALERT_URL", "ftp://alerts.example.test"),
    ("NEON_DSN", "mysql" + "://db.example.test/core"),
    ("NEON_DSN", PG + "core_user@db.example.test/core"),
    ("NEON_DSN", PG + "core_user@db.example.test/core?sslmode=disable"),
    ("NEON_DSN", PG + "core_user@db.example.test/core?sslmode=prefer"),
    ("EAC_SYNC_TOKEN", "short"),
    ("EAC_SYNC_TOKEN", "has a space in the middle of it 123"),
    ("ADAPTER_ENDPOINTS", "mail"),
    ("ADAPTER_ENDPOINTS", "Mail=https://mail.example.test"),
    ("ADAPTER_ENDPOINTS", "mail=http://mail.example.test"),
    ("ADAPTER_ENDPOINTS", "mail=https://a.example.test,mail=https://b.example.test"),
])
def test_invalid_values_fail_closed_without_echoing_value(env, var, value):
    env[var] = value
    with pytest.raises(MissingConfigError) as e:
        load_settings(env)
    assert e.value.var == var
    assert value.strip() not in str(e.value) or value.strip() == ""
    assert e.value.__cause__ is None


@pytest.mark.parametrize("var,clash_with", [
    ("BACKUP_MASTER_KEY", "ROOT_MASTER_KEY_V1"),
    ("BACKUP_MASTER_KEY", "ROOT_MASTER_KEY_V2"),
    ("WEBHOOK_HMAC_SECRET", "ROOT_MASTER_KEY_V1"),
    ("WEBHOOK_HMAC_SECRET", "BACKUP_MASTER_KEY"),
    ("ERASURE_HMAC_KEY", "ROOT_MASTER_KEY_V2"),
    ("ERASURE_HMAC_KEY", "WEBHOOK_HMAC_SECRET"),
    ("EAC_REVALIDATE_TOKEN", "EAC_SYNC_TOKEN"),
])
def test_key_separation(env, var, clash_with):
    env[var] = env[clash_with]
    with pytest.raises(MissingConfigError) as e:
        load_settings(env)
    assert e.value.var in {var, clash_with}
    s = load_settings(env, check_separation=False)
    with pytest.raises(MissingConfigError):
        check_key_separation(s)


def test_backup_differs_from_root_by_default(env):
    s = load_settings(env)
    assert s.backup_master_key not in set(s.root_master_keys.values())


def test_repr_and_str_never_print_secrets(env):
    s = load_settings(env)
    for text in (repr(s), str(s), f"{s}", f"{s!r}"):
        assert "[REDACTED]" in text
        for value in good_env().values():
            for part in value.split(","):
                assert part not in text
        assert "example.test" not in text


def test_loaded_secrets_are_scrubbed_from_log_lines(env):
    load_settings(env)
    for var in ("EAC_SYNC_TOKEN", "EAC_REVALIDATE_TOKEN", "WEBHOOK_HMAC_SECRET", "ERASURE_HMAC_KEY",
                "BACKUP_MASTER_KEY", "NEON_DSN"):
        line = redact(f"boom value={env[var]} end")
        assert env[var] not in line and "[REDACTED]" in line


def test_settings_are_frozen(env):
    s = load_settings(env)
    with pytest.raises(AttributeError):
        s.neon_dsn = "x"  # type: ignore[misc]
    with pytest.raises(TypeError):
        s.adapter_endpoints["evil"] = "https://evil.example.test"  # type: ignore[index]
    with pytest.raises(TypeError):
        s.root_master_keys[9] = bytes(32)  # type: ignore[index]


def test_loader_reads_os_environ_by_default(monkeypatch):
    for k in list(good_env()):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(MissingConfigError):
        load_settings()
    for k, v in good_env().items():
        monkeypatch.setenv(k, v)
    assert load_settings().eac_url == "https://eac.example.test"
