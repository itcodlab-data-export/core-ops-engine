"""The hygiene ledger on made-up trees. Samples are joined at run time, so this file stays clean itself."""
from __future__ import annotations

import ast
import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from core_os.shift_parity_guard import hygiene_ledger as h

REPO = Path(__file__).resolve().parent.parent.parent
PG = "postgresql:" + "//"
VALUE = f"{PG}u:p@h/db"
FP = hashlib.sha256(VALUE.encode()).hexdigest()[:16]
SAMPLE = h.Finding("T1", "a/b.py", 2, "database-url", FP, "x", 1, "D9", "TEST_SAMPLE", ((VALUE, f"{PG}u:p@db.example.test/db"),))


def put(root, path, text):
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text, encoding="utf-8")


def test_the_trial_merge_had_eight_and_three_came_later():
    assert [f.fid for f in h.TRIAL] == [f"H{n}" for n in range(1, 9)] and [f.fid for f in h.LATER] == ["H9", "H10", "H11"]
    assert {w: sum(f.worker == w for f in h.TRIAL) for w in ("D1", "D2", "D3", "C1")} == {"D1": 1, "D2": 2, "D3": 1, "C1": 4}
    assert len({(f.path, f.line, f.fingerprint) for f in h.LEDGER}) == 11


@pytest.mark.parametrize("f", h.LEDGER, ids=lambda f: f.fid)
def test_every_entry_is_complete_and_its_replacement_is_clean(f):
    assert f.line > 0 and f.symbol and f.edits and f.kind in ("PROSE", "TEST_SAMPLE") and len(f.fingerprint) == 16
    assert f.pr == {"H1": 14, "H2": 14, "H7": 15, "H8": 18}.get(f.fid, 26 if f in h.LATER else 16)
    line = " ".join(before for before, _ in f.edits)
    after = h.replaced(replace(f, line=1), line)
    assert after != line and h.hits(after) == []


@pytest.mark.parametrize("f", [f for f in h.LEDGER if f.kind == "TEST_SAMPLE" and " + " in f.edits[0][1]], ids=lambda f: f.fid)
def test_split_samples_keep_their_value(f):
    before, after = f.edits[0]
    quote = lambda text: ast.literal_eval((text if text.startswith('"') else '"' + text) + '"')  # noqa: E731
    assert "+" not in quote(before) and eval(f"{after if after.startswith(chr(34)) else chr(34) + after}\"") == quote(before)  # noqa: S307


@pytest.mark.parametrize("text,state", [
    (f"x\ny = '{VALUE}'\n", "OPEN"), (f"y = '{VALUE}'\nx\n", "MOVED"), ("x\ny = 1\n", "FIXED"), ("", "FIXED"),
    (f"x\ny = '{PG}u:p@db.example.test/db'\n", "FIXED")])
def test_state_of_one_finding(tmp_path, text, state):
    put(tmp_path, SAMPLE.path, text)
    assert h.status(tmp_path, (SAMPLE,)) == {"T1": state}


def test_missing_and_unreadable_files_block(tmp_path):
    assert h.status(tmp_path, (SAMPLE,)) == {"T1": "NOT_HERE"}
    (tmp_path / "a/b.py").mkdir(parents=True)
    assert h.status(tmp_path, (SAMPLE,)) == {"T1": "UNREADABLE"}
    (tmp_path / "a/b.py").rmdir()
    (tmp_path / "a/b.py").write_bytes(b"\xff\xfe\x00")
    assert h.status(tmp_path, (SAMPLE,)) == {"T1": "UNREADABLE"}


@pytest.mark.parametrize("state,blocks", [("OPEN", True), ("MOVED", True), ("NOT_HERE", True), ("UNREADABLE", True), ("FIXED", False)])
def test_only_fixed_passes(state, blocks):
    assert h.blocking({"T1": state}) == (["T1"] if blocks else [])


def test_same_text_on_two_lines_is_two_findings(tmp_path):
    pair = (SAMPLE, replace(SAMPLE, fid="T2", line=4))
    put(tmp_path, SAMPLE.path, f"x\n'{VALUE}'\nx\nx\n")
    assert h.status(tmp_path, pair) == {"T1": "OPEN", "T2": "FIXED"}
    put(tmp_path, SAMPLE.path, f"x\n'{VALUE}'\nx\n'{VALUE}'\n'{VALUE}'\n")
    assert h.status(tmp_path, pair) == {"T1": "OPEN", "T2": "OPEN"}


def test_replacement_touches_only_its_line_and_refuses_other_text(tmp_path):
    text = f"'{VALUE}'\n'{VALUE}'\nend"
    assert h.replaced(SAMPLE, text).split("\n") == [f"'{VALUE}'", f"'{PG}u:p@db.example.test/db'", "end"]
    for bad in ("one line", "x\nother\n", f"x\n{VALUE} {VALUE}\n"):
        with pytest.raises(ValueError, match="T1"):
            h.replaced(SAMPLE, bad)


@pytest.mark.parametrize("url", [f"{PG}u@127.0.0.1:5432/x", f"{PG}localhost/x", f"{PG}u:p@[::1]/x", f"{PG}a.example/x", f"{PG}u:p@db.example.com/x",
                                 "task-force-abcdefgh", "sk-short"])
def test_reserved_and_local_values_are_no_finding(url):
    assert h.hits(url) == []


@pytest.mark.parametrize("text,rule", [(f"{PG}u:p" + "@db.internal/x", "database-url"), (f"{PG}", "database-url"), ("REDIS" + "://h", "database-url"),
                                       (f"{PG}localhost" + "@evil.co/x", "database-url"), (f"{PG}x.example.com.evil.co/x", "database-url"),
                                       ("sk" + "-abcdefgh1", "sk-key")])
def test_other_values_are_findings(text, rule):
    assert [(n, r) for n, r, _ in h.hits("\n" + text)] == [(2, rule)]


def test_no_file_of_this_work_is_a_finding():
    files = [*(REPO / "core_os/shift_parity_guard").glob("*.py"), *Path(__file__).parent.glob("*.py")]
    assert len(files) >= 12 and {f.name: h.hits(f.read_text(encoding="utf-8")) for f in files} == {f.name: [] for f in files}
