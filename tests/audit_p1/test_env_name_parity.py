"""AUDIT-1 track 5: one name per secret across components. ROOT_MASTER_KEY_V1 (wiring, backup templates, the old
broker) is also how the multi-tenant HKDF broker finds key version 1; ROOT_MASTER_KEY stays as its old spelling."""
from __future__ import annotations

import base64
import os

import pytest

from core_os.secrets_broker import RootKeys, SecretsBrokerError

KEY_A, KEY_B = (base64.b64encode(os.urandom(32)).decode() for _ in range(2))


def test_v1_spelling_used_by_wiring_is_read():
    assert RootKeys.from_env({"ROOT_MASTER_KEY_V1": KEY_A}).versions == [1]


def test_old_spelling_still_works_and_equal_values_agree():
    assert RootKeys.from_env({"ROOT_MASTER_KEY": KEY_A}).versions == [1]
    assert RootKeys.from_env({"ROOT_MASTER_KEY": KEY_A, "ROOT_MASTER_KEY_V1": KEY_A}).versions == [1]


def test_two_different_version_1_keys_fail_closed():
    with pytest.raises(SecretsBrokerError, match="ROOT_MASTER_KEY_V1"):
        RootKeys.from_env({"ROOT_MASTER_KEY": KEY_A, "ROOT_MASTER_KEY_V1": KEY_B})


def test_no_version_1_key_fails_closed():
    with pytest.raises(SecretsBrokerError):
        RootKeys.from_env({"ROOT_MASTER_KEY_V2": KEY_A})


# ---- the control API builds its EAC client from the env it was given, not from the process env ----
from core_os.db_repositories import api_bridge  # noqa: E402

BASE = "https://eac.example.com"
GIVEN = {"EAC_WORKER_URL": BASE, "EAC_SYNC_TOKEN": "sync-token-" + "s" * 24, "EAC_REVALIDATE_TOKEN": "reval-token-" + "r" * 24,
         "EAC_ATTEST_KEY": "attest-key-" + "a" * 32, "EAC_ATTEST_KID": "k2", "EAC_ALLOWED_ORIGINS": BASE,
         "EAC_TENANT_ID": "tenant-a"}


def test_eac_client_reads_the_given_env(monkeypatch):
    for name in ("EAC_ATTEST_KEY", "EAC_ATTEST_KID", "EAC_ALLOWED_ORIGINS", "EAC_TENANT_ID", "EAC_ALLOW_LOOPBACK_TEST"):
        monkeypatch.delenv(name, raising=False)
    client = api_bridge.eac_client_from(GIVEN)
    assert client._trusted is True and set(client._keys) == {"k2"} and client._tenant == "tenant-a"


def test_eac_client_is_absent_without_its_three_values():
    assert api_bridge.eac_client_from({k: v for k, v in GIVEN.items() if k != "EAC_SYNC_TOKEN"}) is None
