import pytest

from core_os.integration_harness.deps_unifier import parse_line, satisfiable, unify


def write(root, path, text):
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text)


def test_missing_lines_duplicates_and_conflicts(tmp_path):
    write(tmp_path, "requirements.txt", "psycopg[binary]>=3.2,<4\npytest>=8\n")
    write(tmp_path, "api/requirements.txt", "# api\nfastapi>=0.115,<1  # web\nPytest>=8.1\nhttpx>=0.27,<1\n")
    write(tmp_path, "tool/requirements.txt", "httpx==1.2\n-r other.txt\n")
    write(tmp_path, "node_modules/x/requirements.txt", "evil==1\n")
    before = {p: p.read_text() for p in tmp_path.rglob("*.txt")}
    r = unify(tmp_path)
    assert [c.split(":")[0] for c in r.conflicts] == ["httpx"] and [d.split(":")[0] for d in r.duplicates] == ["pytest"]
    assert "fastapi>=0.115,<1" in r.add_to_root and not any("ytest" in x or "evil" in x for x in r.add_to_root)
    assert r.unreadable == ["tool/requirements.txt:2: -r other.txt"] and not r.ok
    assert before == {p: p.read_text() for p in tmp_path.rglob("*.txt")}


@pytest.mark.parametrize("specs,ok", [
    ([], True), ([(">=", "3.2"), ("<", "4")], True), ([("==", "1.0"), ("==", "1")], True),
    ([("==", "1.0"), ("==", "1.1")], False), ([(">=", "2"), ("<", "2")], False), ([(">", "2"), ("<=", "2")], False),
    ([(">", "2"), ("<", "2.1")], True), ([("~=", "1.4.2"), (">=", "1.5")], False), ([("~=", "1.4"), (">=", "1.9")], True),
    ([(">=", "2"), ("<=", "2"), ("!=", "2")], False), ([("!=", "2"), (">=", "2")], True)])
def test_satisfiable(specs, ok):
    assert satisfiable(specs) is ok


def test_parse():
    r = parse_line("Uvicorn[standard] >=0.30 ; python_version > '3.8'  # note", "x")
    assert (r.name, r.extras, r.specs) == ("uvicorn", "[standard]", ((">=", "0.30"),))
    assert parse_line("  # only a comment", "x") is None
    for bad in ("-e .", "pkg @ https://example.test/x.whl", "pkg==1.*", "pkg>=1.0rc1"):
        with pytest.raises(ValueError):
            parse_line(bad, "x")
