from __future__ import annotations

import io
import tarfile

import pytest

from core_os.backup_vault import archive, manifest
from core_os.backup_vault.archive import Item
from core_os.backup_vault.crypto import BackupError
from core_os.backup_vault.manifest import Stream

from .support import COLUMNS

ID = "20261231T010203Z-0a1b2c3d"
SEALED = b"sealed-bytes"


def build() -> bytes:
    return manifest.build(manifest.make_header(Stream.AMB, ID, "2026-12-31T01:02:03+00:00", 1, 0, "0" * 64), SEALED)


def test_manifest_is_deterministic_and_verifies():
    assert build() == build()
    assert manifest.verify(build(), SEALED, Stream.AMB, ID)["item_count"] == 1


def test_one_changed_byte_anywhere_in_manifest_is_detected():
    raw = build()
    for i in range(len(raw)):
        with pytest.raises(BackupError):
            manifest.verify(raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:], SEALED, Stream.AMB, ID)


def test_changed_or_truncated_bundle_is_detected():
    with pytest.raises(BackupError, match="checksum"):
        manifest.verify(build(), b"Sealed-bytes", Stream.AMB, ID)
    with pytest.raises(BackupError, match="size"):
        manifest.verify(build(), SEALED[:-1], Stream.AMB, ID)


def test_manifest_of_another_backup_is_rejected():
    with pytest.raises(BackupError, match="another backup"):
        manifest.verify(build(), SEALED, Stream.BDB, ID)
    with pytest.raises(BackupError, match="another backup"):
        manifest.verify(build(), SEALED, Stream.AMB, ID[:-1] + "e")
    with pytest.raises(BackupError, match="bad backup_id"):
        manifest.object_names(Stream.AMB, "../x")


def test_archive_is_deterministic_and_order_free():
    items = [Item("b", b"2"), Item("a", b"1")]
    assert archive.pack(items) == archive.pack(reversed(items))


@pytest.mark.parametrize("name", ["", ".", "../a", "/a", "a/../b", "a\\b", "C:a", "a//b", "./a"])
def test_unsafe_names_are_refused(name):
    with pytest.raises(BackupError, match="unsafe"):
        archive.pack([Item(name, b"")])


def test_empty_and_duplicate_sources_are_refused():
    with pytest.raises(BackupError, match="empty"):
        archive.pack([])
    with pytest.raises(BackupError, match="duplicate"):
        archive.pack([Item("a", b""), Item("a", b"")])


@pytest.mark.parametrize("name,kind", [("link", tarfile.SYMTYPE), ("../evil", tarfile.REGTYPE)])
def test_extract_refuses_links_and_path_escape(tmp_path, name, kind):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(name)
        info.type, info.linkname = kind, "/etc/hostname"
        tar.addfile(info, io.BytesIO())
    dest = tmp_path / "dest"
    dest.mkdir()
    with pytest.raises(BackupError):
        archive.extract(buf.getvalue(), dest)
    assert list(tmp_path.rglob("*")) == [dest]


def extracted(tmp_path, data=b"1\ta\n2\tb\n"):
    packed, index, _, _ = archive.pack([Item("t", data, COLUMNS)])
    archive.extract(packed, tmp_path)
    return archive.load_index(tmp_path, manifest.sha256(index))


def test_validate_accepts_good_data(tmp_path):
    assert archive.validate(tmp_path, extracted(tmp_path)) == (1, 2)


def test_validate_catches_data_schema_rows_and_missing_files(tmp_path):
    index = extracted(tmp_path)
    with pytest.raises(BackupError, match="schema"):
        archive.validate(tmp_path, [{**index[0], "columns": [["id", "text"], ["note", "text"]]}])
    with pytest.raises(BackupError, match="row count"):
        archive.validate(tmp_path, [{**index[0], "rows": 3}])
    (tmp_path / "data/t").write_bytes(b"1\ta\n2\tX\n")
    with pytest.raises(BackupError, match="data checksum"):
        archive.validate(tmp_path, index)
    (tmp_path / "data/t").unlink()
    with pytest.raises(BackupError, match="do not match"):
        archive.validate(tmp_path, index)
    with pytest.raises(BackupError, match="index checksum"):
        archive.load_index(tmp_path, "0" * 64)


def test_validate_catches_a_row_that_does_not_fit_the_schema(tmp_path):
    index = extracted(tmp_path, b"1\ta\textra\n")
    with pytest.raises(BackupError, match="does not fit"):
        archive.validate(tmp_path, index)
