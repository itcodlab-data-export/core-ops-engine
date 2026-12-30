"""Fail-closed runtime config: a fresh clone has no endpoint, DSN, key or policy and cannot start."""
import base64
import json
import os

import pytest

from core_os.config import RuntimeConfig, load_policy
from core_os.errors import ConfigError


def _k(seed: int) -> str:
    return base64.b64encode(bytes([seed]) * 32).decode()


@pytest.fixture()
def policy_file(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"branch_policy": {"b1": ["acct-1", "acct-2"]},
                                "inbound_form_source": "synthetic_form"}))
    return path


@pytest.fixture()
def env(policy_file):
    return {
        "CORE_OS_DB_DSN": "host=db.example.invalid dbname=app user=app sslmode=verify-full",
        "CORE_OS_EAC_URL": "https://eac.example.invalid/",
        "EAC_SYNC_TOKEN": "s" * 40,
        "EAC_REVALIDATE_TOKEN": "r" * 40,
        "INBOUND_SIGNING_KEY": _k(9),
        "ROOT_MASTER_KEY_V1": _k(1),
        "BACKUP_MASTER_KEY": _k(2),
        "CORE_OS_POLICY_PATH": str(policy_file),
    }


def test_complete_env_loads_and_hides_secrets(env):
    cfg = RuntimeConfig.from_env(env)
    assert cfg.eac_url == "https://eac.example.invalid"
    assert cfg.policy.branch_policy == {"b1": frozenset({"acct-1", "acct-2"})}
    assert cfg.policy.inbound_form_source == "synthetic_form"
    text = repr(cfg)
    for secret in ("s" * 40, "r" * 40, "verify-full", _k(9), _k(1)):
        assert secret not in text


def test_empty_environment_refuses_to_start():
    with pytest.raises(ConfigError, match="missing runtime config"):
        RuntimeConfig.from_env({})


@pytest.mark.parametrize("name", ["CORE_OS_DB_DSN", "CORE_OS_EAC_URL", "EAC_SYNC_TOKEN", "EAC_REVALIDATE_TOKEN",
                                  "INBOUND_SIGNING_KEY", "BACKUP_MASTER_KEY", "CORE_OS_POLICY_PATH"])
def test_each_missing_value_fails_closed(env, name):
    env.pop(name)
    with pytest.raises(ConfigError, match=name):
        RuntimeConfig.from_env(env)


def test_missing_root_key_fails_closed(env):
    env.pop("ROOT_MASTER_KEY_V1")
    with pytest.raises(ConfigError, match="ROOT_MASTER_KEY"):
        RuntimeConfig.from_env(env)


@pytest.mark.parametrize("key,value", [
    ("CORE_OS_DB_DSN", "host=db.example.invalid dbname=app"),
    ("CORE_OS_DB_DSN", "host=db.example.invalid sslmode=disable"),
    ("CORE_OS_DB_DSN", "dbname=app sslmode=require"),
    ("CORE_OS_DB_DSN", "not a dsn = = ="),
    ("CORE_OS_EAC_URL", "http://eac.example.invalid"),
    ("CORE_OS_EAC_URL", "https://user:pw@eac.example.invalid"),
    ("CORE_OS_EAC_URL", "https://eac.example.invalid/?t=1"),
    ("CORE_OS_EAC_URL", "ftp://eac.example.invalid"),
    ("EAC_SYNC_TOKEN", "short"),
    ("EAC_REVALIDATE_TOKEN", "s" * 40),
    ("INBOUND_SIGNING_KEY", base64.b64encode(b"x" * 16).decode()),
    ("INBOUND_SIGNING_KEY", "not-base64!!"),
    ("BACKUP_MASTER_KEY", _k(1)),
    ("CORE_OS_POLICY_PATH", "relative/policy.json"),
    ("CORE_OS_POLICY_PATH", "/nonexistent/policy.json"),
])
def test_unsafe_values_fail_closed(env, key, value):
    env[key] = value
    with pytest.raises(ConfigError):
        RuntimeConfig.from_env(env)


def test_policy_inside_repository_is_refused():
    inside = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "policy.json")
    with pytest.raises(ConfigError, match="outside the repository"):
        load_policy(inside)


@pytest.mark.parametrize("body", [
    "[]", "not json", json.dumps({"branch_policy": {}, "inbound_form_source": "x"}),
    json.dumps({"branch_policy": {"b": []}, "inbound_form_source": "x"}),
    json.dumps({"branch_policy": {"b": ["a"]}}),
    json.dumps({"branch_policy": {"b": [1]}, "inbound_form_source": "x"}),
])
def test_bad_policy_fails_closed(tmp_path, body):
    p = tmp_path / "p.json"
    p.write_text(body)
    with pytest.raises(ConfigError):
        load_policy(str(p))
