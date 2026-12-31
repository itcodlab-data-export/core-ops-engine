"""The report command: exit codes, stable output, nothing written."""
from __future__ import annotations

import hashlib
import json

import pytest

from core_os.shift_parity_guard import hygiene_ledger, network_audit
from core_os.shift_parity_guard.__main__ import main

from .test_network_audit import GOOD as CLIENT
from .test_ownership_and_feeds import GOOD as FEEDS


@pytest.fixture()
def clean(tmp_path):
    files = {**FEEDS, **{c.parked: CLIENT for c in network_audit.CLIENTS}, **{f.path: "clean\n" for f in hygiene_ledger.LEDGER}}
    for path, text in files.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text, encoding="utf-8")
    return tmp_path


def digest(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file()}


def run(capsys, root):
    code = main(["--root", str(root)])
    return code, capsys.readouterr().out


def test_clean_tree(clean, capsys):
    before = digest(clean)
    first, second = run(capsys, clean), run(capsys, clean)
    assert first == second and first[0] == 0 and json.loads(first[1])["clean"] is True and digest(clean) == before


def test_empty_tree_is_not_clean(tmp_path, capsys):
    code, out = run(capsys, tmp_path)
    assert code == 1 and json.loads(out)["clean"] is False


@pytest.mark.parametrize("path", [hygiene_ledger.LEDGER[0].path, *FEEDS, *(c.parked for c in network_audit.CLIENTS)])
def test_each_missing_file_makes_it_unclean(clean, capsys, path):
    (clean / path).unlink()
    assert run(capsys, clean)[0] == 1


def test_a_finding_makes_it_unclean_and_its_text_is_not_printed(clean, capsys):
    finding = hygiene_ledger.LEDGER[2]
    text = finding.edits[0][0]
    (clean / finding.path).write_text("\n" * (finding.line - 1) + f"'{text}'\n")
    code, out = run(capsys, clean)
    assert code == 1 and json.loads(out)["hygiene"]["H3"] == "OPEN" and text not in out
