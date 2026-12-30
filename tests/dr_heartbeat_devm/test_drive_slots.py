from __future__ import annotations

import base64
import json
from datetime import timedelta
from urllib.parse import parse_qs

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from core_os.dr_storage.drive_slot_rotator import DriveSlotRotator, Slot, choose_slot
from core_os.dr_storage.errors import StorageConfigError, StorageError, StorageIntegrityError
from core_os.dr_storage.google_auth import TOKEN_URL

from .support import NOW, FakeDrive, drive_env, service_account_json


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self):
        return self.now


def make(drive=None):
    drive, clock = drive or FakeDrive(), Clock()
    return DriveSlotRotator.from_env(drive_env(), drive, clock), drive, clock


def test_slots_fill_in_order_then_wrap_to_the_oldest():
    rotator, drive, clock = make()
    used = []
    for n in range(10):
        used.append(rotator.upload(b"set %d" % n).number)
        clock.now += timedelta(hours=48)
    assert used == [1, 2, 3, 4, 1, 2, 3, 4, 1, 2]
    assert rotator.newest().number == 2 and rotator.download(2) == b"set 9"
    assert [f["data"] for f in drive.files.values()] == [b"set 8", b"set 9", b"set 6", b"set 7"]


def test_choice_is_deterministic_and_never_the_newest():
    slots = [Slot(n, NOW - timedelta(days=age), 1, "x") for n, age in ((1, 2), (2, 9), (3, 9), (4, 0))]
    assert choose_slot(slots).number == choose_slot(list(slots)).number == 2
    with pytest.raises(StorageError, match="four"):
        choose_slot(slots[:3])


def test_only_existing_files_are_updated():
    rotator, drive, _ = make()
    rotator.upload(b"x")
    drive_calls = [r for r in drive.requests if "googleapis.com/token" not in r.url]
    assert {r.method for r in drive_calls} == {"GET", "PATCH", "PUT"}  # no POST: nothing is ever created
    assert sum("/token" in r.url for r in drive.requests) == 1  # the token is reused


def test_corrupted_upload_is_detected():
    rotator, drive, _ = make()
    drive.corrupt = True
    with pytest.raises(StorageIntegrityError, match="slot-1"):
        rotator.upload(b"payload")


def test_download_that_does_not_match_its_checksum_is_rejected():
    rotator, drive, _ = make()
    rotator.upload(b"payload")
    real = drive.handle
    drive.handle = lambda r: type(real(r))(200, b"other") if "alt=media" in r.url else real(r)
    with pytest.raises(StorageIntegrityError, match="checksum"):
        rotator.download(1)


@pytest.mark.parametrize("props", [{"core_os_written_at": "garbage"}, {"core_os_written_at": "2026-12-31T00:00:00"}])
def test_unreadable_slot_state_stops_instead_of_overwriting(props):
    rotator, drive, _ = make()
    drive.files["slot-file-003"]["props"] = props
    with pytest.raises(StorageIntegrityError, match="slot-3"):
        rotator.upload(b"x")
    assert all(f["data"] == b"" for f in drive.files.values())


def test_trashed_slot_and_foreign_upload_address_are_refused():
    rotator, drive, _ = make()
    drive.files["slot-file-001"]["trashed"] = True
    with pytest.raises(StorageError, match="trash"):
        rotator.upload(b"x")
    drive.files["slot-file-001"]["trashed"] = False
    drive.session = "https://evil.example/upload"
    with pytest.raises(StorageError, match="unexpected upload address"):
        rotator.upload(b"secret set")
    assert not any("evil.example" in r.url for r in drive.requests)


def test_newest_needs_a_written_slot():
    with pytest.raises(StorageError, match="no Drive slot"):
        make()[0].newest()


@pytest.mark.parametrize("name", list(drive_env()))
def test_missing_setting_fails_closed(name):
    with pytest.raises(StorageConfigError, match=name):
        DriveSlotRotator.from_env({**drive_env(), name: ""}, FakeDrive())


@pytest.mark.parametrize("change", [{"GDRIVE_SLOT_2_FILE_ID": "slot-file-001"}, {"GDRIVE_SLOT_2_FILE_ID": "a/../../bbbbbbb"},
                                    {"GDRIVE_SERVICE_ACCOUNT_JSON": "{}"}, {"GDRIVE_SERVICE_ACCOUNT_JSON": "[]"}])
def test_bad_settings_fail_closed(change):
    with pytest.raises(StorageConfigError):
        DriveSlotRotator.from_env({**drive_env(), **change}, FakeDrive())


def test_service_account_assertion_is_signed_and_scoped():
    rotator, drive, _ = make()
    rotator.slots()
    form = parse_qs(drive.requests[0].body.decode())
    head, claims, signature = form["assertion"][0].split(".")
    decode = lambda part: base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    key = serialization.load_pem_private_key(json.loads(service_account_json())["private_key"].encode(), None)
    key.public_key().verify(decode(signature), f"{head}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())
    body = json.loads(decode(claims))
    assert body["aud"] == TOKEN_URL and body["exp"] - body["iat"] == 3600
    assert form["grant_type"] == ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
