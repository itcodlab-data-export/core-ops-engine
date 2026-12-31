"""Wave 3: reproducible checksum manifests for D4 handoff artifacts and Master Shift mount notes."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from core_os.cluster_contracts.handoff_indexer import (Manifest, build_manifest, d4_ultra_paths, from_json,
                                                       verify_manifest)

from .helpers_ultra import real_domain

ROOT = Path(__file__).resolve().parents[2]
NOTES = ("Master Shift: mount D4-ULTRA after D4 merges", "Gemini audits; tracker owned by Gemini")


@pytest.fixture()
def tree(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "one.py").write_bytes(b"x = 1\n")
    (tmp_path / "b.md").write_bytes(b"# report\n")
    return tmp_path


def test_manifest_basic(tree):
    m = build_manifest(tree, ["b.md", "a/one.py"], NOTES)
    assert [e[0] for e in m.entries] == ["a/one.py", "b.md"] and len(m.seal) == 64
    assert verify_manifest(tree, m) == []


def test_manifest_reproducible(tree):
    a = build_manifest(tree, ["a/one.py", "b.md"], NOTES)
    b = build_manifest(tree, ["b.md", "a/one.py", "b.md"], NOTES)
    assert a == b and a.to_json() == b.to_json()


def test_crlf_normalised(tree):
    a = build_manifest(tree, ["a/one.py"])
    (tree / "a" / "one.py").write_bytes(b"x = 1\r\n")
    assert build_manifest(tree, ["a/one.py"]).seal == a.seal


def test_json_roundtrip(tree):
    m = build_manifest(tree, ["a/one.py", "b.md"], NOTES)
    assert from_json(m.to_json()) == m


@pytest.mark.parametrize("edit", [
    lambda t: t.replace('"notes": [', '"notes": ["extra", '),
    lambda t: t.replace('"version": 1', '"version": 2'),
    lambda t: t.replace("one.py", "two.py"),
])
def test_json_tamper_detected(tree, edit):
    m = build_manifest(tree, ["a/one.py", "b.md"], NOTES)
    with pytest.raises(ValueError):
        from_json(edit(m.to_json()))


@pytest.mark.parametrize("text", ["{", "[]", '{"entries": 1}', "null"])
def test_json_malformed(text):
    with pytest.raises(ValueError):
        from_json(text)


def test_changed_file_detected(tree):
    m = build_manifest(tree, ["a/one.py", "b.md"])
    (tree / "b.md").write_bytes(b"# edited\n")
    assert verify_manifest(tree, m) == ["b.md: changed"]


def test_missing_file_detected(tree):
    m = build_manifest(tree, ["a/one.py", "b.md"])
    (tree / "b.md").unlink()
    assert verify_manifest(tree, m) == ["b.md: missing or not a regular file"]


def test_forged_entries_detected(tree):
    m = build_manifest(tree, ["a/one.py"])
    forged = Manifest((("a/one.py", "0" * 64, 6),), m.notes, m.seal)
    assert verify_manifest(tree, forged) == ["manifest: seal mismatch"]


@pytest.mark.parametrize("bad", ["/etc/hosts", "../x", "a/../b.md", "a\\one.py", "./b.md", "a//one.py", "", None,
                                 "a"])
def test_bad_paths_refused(tree, bad):
    with pytest.raises(ValueError):
        build_manifest(tree, [bad])


def test_symlink_refused(tree):
    os.symlink(tree / "b.md", tree / "link.md")
    with pytest.raises(ValueError):
        build_manifest(tree, ["link.md"])


def test_empty_manifest_refused(tree):
    with pytest.raises(ValueError):
        build_manifest(tree, [])


@pytest.mark.parametrize("note", ["", "  ", "two\nlines", "x" * 201, "ping owner@" + real_domain(),
                                  "see " + real_domain("client"), "call +91" + "9800000000", 7])
def test_bad_notes_refused(tree, note):
    with pytest.raises(ValueError):
        build_manifest(tree, ["b.md"], [note])


def test_reserved_note_ok(tree):
    assert build_manifest(tree, ["b.md"], ["contact ops@example.com"]).notes == ("contact ops@example.com",)


def test_notes_change_seal(tree):
    assert build_manifest(tree, ["b.md"], ["one"]).seal != build_manifest(tree, ["b.md"], ["two"]).seal


def test_d4_ultra_paths_cover_real_artifacts():
    paths = d4_ultra_paths(ROOT)
    for need in ("core_os/channel_governance/matrix_guard.py", "core_os/onboarding_verifier/state_verifier.py",
                 "core_os/cluster_contracts/handoff_indexer.py", "tests/ultra_d4_governance/helpers_ultra.py"):
        assert need in paths
    assert all("__pycache__" not in p and not p.endswith(".pyc") for p in paths)


def test_real_manifest_reproducible_and_verifies():
    paths = d4_ultra_paths(ROOT)
    a, b = build_manifest(ROOT, paths, NOTES), build_manifest(ROOT, list(reversed(paths)), NOTES)
    assert a.seal == b.seal and verify_manifest(ROOT, a) == []
