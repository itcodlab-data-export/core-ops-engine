from __future__ import annotations

import hashlib
import json

import pytest

from core_os.artifact_manifest import manifest_builder as mb
from core_os.artifact_manifest.manifest_builder import ManifestError

FILES = {"docs/handoffs/b.md": b"b", "docs/handoffs/a.md": b"a", "drill.json": b"{}\n"}
SHA = "8bda81d3e82b30dc4af7"


def test_same_files_give_the_same_bytes_in_any_order():
    manifest = mb.build(FILES)
    assert manifest == mb.build(dict(reversed(FILES.items()))) and mb.verify(manifest, FILES) == 3
    data = json.loads(manifest)
    assert [e["path"] for e in data["files"]] == sorted(FILES)
    assert data["files"][0] == {"path": "docs/handoffs/a.md", "sha256": hashlib.sha256(b"a").hexdigest(), "size": 1}


def test_known_bytes_are_pinned():
    expected = ('{"count":1,"files":[{"path":"a","sha256":"ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",'
                '"size":1}],"format":1}\n')
    assert mb.build({"a": b"a"}) == expected.encode()


@pytest.mark.parametrize("files,message", [
    ({**FILES, "drill.json": b"x"}, "changed file: drill.json"), ({**FILES, "new": b""}, "unlisted file: new"),
    ({k: v for k, v in FILES.items() if k != "drill.json"}, "missing file: drill.json")])
def test_differences_are_named(files, message):
    with pytest.raises(ManifestError, match=message):
        mb.verify(mb.build(FILES), files)


def test_any_changed_manifest_byte_is_detected():
    manifest = mb.build(FILES)
    for i in range(len(manifest)):
        with pytest.raises(ManifestError):
            mb.verify(manifest[:i] + bytes([manifest[i] ^ 1]) + manifest[i + 1:], FILES)


@pytest.mark.parametrize("name", ["", ".", "../a", "/a", "a/../b", "a\\b", "a//b"])
def test_unsafe_paths_and_empty_input_are_refused(name):
    with pytest.raises(ManifestError):
        mb.build({name: b""})
    with pytest.raises(ManifestError, match="no artifacts"):
        mb.build({})


def test_state_file_with_a_commit_sha_is_refused():
    for bad in (SHA, SHA[:7], SHA.upper(), "1" * 40, "ab" * 31 + "12"):
        with pytest.raises(ManifestError, match="commit SHA"):
            mb.build({"STATE.md": f"merged {bad}\n".encode()})
    mb.build({"STATE.md": b"Updated 2026-12-31, 20261231, 1234567 rows, facade\n"})
    mb.build({"docs/handoffs/a.md": SHA.encode()})  # a handoff may name an earlier commit


def test_state_lines_hold_no_hash():
    text = mb.state_lines(mb.build(FILES))
    assert "indexed: 3" in text and mb.check_state_text(text) == text


def test_drill_output_ignores_only_what_changes_each_run():
    first = {"stream": "BDB", "passed": True, "duration_ms": 12, "steps": [{"n": 1, "started_at": "x"}]}
    second = {"steps": [{"started_at": "y", "n": 1}], "duration_ms": 99, "passed": True, "stream": "BDB"}
    assert mb.drill_output(first) == mb.drill_output(second)
    assert mb.drill_output(first) != mb.drill_output({**first, "passed": False})
    with pytest.raises(ValueError):
        mb.drill_output({"x": float("nan")})


def test_read_artifacts(tmp_path):
    folder = tmp_path / "docs" / "handoffs"
    folder.mkdir(parents=True)
    (folder / "a.md").write_bytes(b"a")
    (folder / "skip.txt").write_bytes(b"")
    assert mb.read_artifacts(tmp_path) == {"docs/handoffs/a.md": b"a"}
    (folder / "link.md").symlink_to("/etc/hostname")
    with pytest.raises(ManifestError, match="symlink"):
        mb.read_artifacts(tmp_path)
