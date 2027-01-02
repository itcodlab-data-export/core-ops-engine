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
