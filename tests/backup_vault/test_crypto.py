from __future__ import annotations

import pytest

from core_os.backup_vault.crypto import HEADER_LEN, BackupError, StreamCipher
from core_os.secret_broker import redact

from .support import b64key, env


def test_round_trip_and_fresh_randomness():
    cipher = StreamCipher.from_env(env())
    one, two = cipher.seal(b"data", b"a"), cipher.seal(b"data", b"a")
    assert one != two and b"data" not in one
    assert cipher.open(one, b"a") == cipher.open(two, b"a") == b"data"


def test_missing_backup_key_fails_closed():
    for bad in ({"ROOT_MASTER_KEY_V1": b64key()}, env(BACKUP_MASTER_KEY="")):
        with pytest.raises(BackupError, match="not configured"):
            StreamCipher.from_env(bad)


@pytest.mark.parametrize("name", ["ROOT_MASTER_KEY", "ROOT_MASTER_KEY_V1", "ROOT_MASTER_KEY_V7", "ROOT_MASTER_KEY_OLD"])
@pytest.mark.parametrize("allow", [False, True])
def test_backup_key_equal_to_any_root_key_fails_closed(name, allow):
    values = env()
    values[name] = values["BACKUP_MASTER_KEY"]
    with pytest.raises(BackupError, match="must differ"):
        StreamCipher.from_env(values, allow_missing_root=allow)


def test_missing_root_key_fails_closed_unless_disaster_restore():
    values = {"BACKUP_MASTER_KEY": b64key()}
    with pytest.raises(BackupError, match="cannot prove"):
        StreamCipher.from_env(values)
    sealed = StreamCipher.from_env({**values, "ROOT_MASTER_KEY_V1": b64key()}).seal(b"x", b"")
    assert StreamCipher.from_env(values, allow_missing_root=True).open(sealed, b"") == b"x"


@pytest.mark.parametrize("bad", ["", "not base64!", "c2hvcnQ="])
def test_malformed_keys_fail_closed(bad):
    with pytest.raises(BackupError):
        StreamCipher.from_env(env(ROOT_MASTER_KEY_V2=bad))
    with pytest.raises(BackupError):
        StreamCipher.from_env(env(BACKUP_MASTER_KEY=bad))


def test_wrong_key_or_wrong_context_cannot_open():
    cipher = StreamCipher.from_env(env())
    sealed = cipher.seal(b"x", b"AMB")
    with pytest.raises(BackupError, match="authentication failed"):
        StreamCipher.from_env(env()).open(sealed, b"AMB")
    with pytest.raises(BackupError, match="authentication failed"):
        cipher.open(sealed, b"BDB")


def test_every_flipped_byte_and_every_truncation_is_rejected():
    cipher = StreamCipher.from_env(env())
    sealed = cipher.seal(b"payload", b"")
    assert len(sealed) > HEADER_LEN
    for i in range(len(sealed)):
        with pytest.raises(BackupError):
            cipher.open(sealed[:i] + bytes([sealed[i] ^ 1]) + sealed[i + 1:], b"")
        with pytest.raises(BackupError):
            cipher.open(sealed[:i], b"")


def test_key_never_shows_in_repr_or_logs():
    values = env()
    assert values["BACKUP_MASTER_KEY"] not in repr(StreamCipher.from_env(values))
    assert values["BACKUP_MASTER_KEY"] not in redact("k=" + values["BACKUP_MASTER_KEY"])
