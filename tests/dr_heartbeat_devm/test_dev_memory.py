from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import pytest

from core_os.dev_memory import drift_auditor as drift
from core_os.dev_memory import ledger, render
from core_os.dev_memory.ledger import Event, LedgerError
from core_os.heartbeat.scrubber import AlertPiiLeakError

ROOT = Path(__file__).resolve().parents[2]
DAY = datetime(2026, 12, 31, 2, tzinfo=timezone.utc)
SHA = "8bda81d3e82b"


def event(kind="PR_OPENED", ref="PR#8", title="Encrypted backups", sha=None):
    return Event(kind, ref, title, DAY, sha)


def test_every_event_type_is_stored_once(db):
    for kind in ledger.KINDS:
        assert ledger.record(db, kind, "PR#8", f"about {kind}", SHA)
        assert not ledger.record(db, kind, "PR#8", "again", SHA)
    stored = ledger.events(db)
    assert [e.event_type for e in stored] == list(ledger.KINDS) and stored[0].commit_sha == SHA


def test_parallel_workers_store_one_row(db):
    with ThreadPoolExecutor(4) as pool:
        done = list(pool.map(lambda _: ledger.record(db, "PR_MERGED", "PR#8", "x"), range(8)))
    assert done.count(True) == 1 and len(ledger.events(db)) == 1


def test_older_free_form_rows_are_ignored(db):
    with db.session() as conn:
        conn.execute("INSERT INTO dev_memory_events (kind, ref, status) VALUES ('NOTE', 'x', 'ok')")
    assert ledger.events(db) == []


@pytest.mark.parametrize("change", [{"event_type": "PUSHED"}, {"ref": "a b"}, {"ref": ""}, {"title": " "},
                                    {"title": "a\nb"}, {"title": "x" * 161}, {"commit_sha": "nope"}])
def test_bad_events_are_refused(change):
    good = {"event_type": "PR_OPENED", "ref": "PR#8", "title": "t", "commit_sha": None}
    ledger.check(**good)
    with pytest.raises(LedgerError):
        ledger.check(**{**good, **change})


def test_personal_data_never_enters_the_ledger():
    with pytest.raises(AlertPiiLeakError):
        ledger.check("PR_OPENED", "PR#8", "ask someone@example.com", None)


def test_changelog_only_grows_and_repeats_add_nothing():
    old = "# CHANGELOG\n\n- first"
    new = render.append_changelog(old, [event(), event(), event("PR_MERGED")])
    assert new == old + ("\n- 2026-12-31 PR_OPENED PR#8: Encrypted backups"
                         "\n- 2026-12-31 PR_MERGED PR#8: Encrypted backups\n")
    assert render.append_changelog(new, [event()]) == new


def state(events=(), steps=("merge",), **extra):
    return render.render_state("core-os", "v9.4.0", DAY, list(events), list(steps), **extra)


def test_state_is_deterministic_and_shows_the_latest_status():
    text = state([event(), event("AUDIT_PASSED", "PR#7"), event("PR_MERGED")])
    assert text == state([event(), event("AUDIT_PASSED", "PR#7"), event("PR_MERGED")])
    assert "PR_MERGED PR#8" in text and "PR_OPENED" not in text and drift.audit_state(text) == []


def test_state_never_holds_a_commit_sha():
    assert SHA not in state([event(sha=SHA)])
    for bad in (SHA, SHA[:7], SHA.upper(), "1" * 40):
        with pytest.raises(LedgerError, match="SHA"):
            state([event(title=f"merged {bad}")])
    state([event(title="run 20261231 passed 1234567 checks, facade")])


def test_state_stays_under_80_lines():
    many = [event(ref=f"PR#{n}") for n in range(500)]
    assert len(state(many).splitlines()) < 80
    exact = render.STATE_MAX_LINES - len(state(steps=()).splitlines()) - 1
    assert len(state(steps=["s"] * exact).splitlines()) == 79
    with pytest.raises(LedgerError, match="80 lines"):
        state(steps=["s"] * (exact + 1))


def test_checkpoint():
    text = render.render_checkpoint(DAY, [event(sha=SHA)], {"passed": 5, "failed": 0, "skipped": 0}, [])
    assert "Tests: 5 passed, 0 failed, 0 skipped" in text and f"({SHA})" in text and text.endswith("- none\n")
    with pytest.raises(LedgerError):
        render.render_checkpoint(DAY, [], {"passed": 5}, [])


def test_unanchored_backups_trap_is_caught():
    found, = drift.audit_gitignore("*.csv\nbackups/\n", ["core_os/backups", "core_os"])
    assert (found.severity, found.code, found.line) == ("ERROR", "UNANCHORED_IGNORE", 2)
    assert "core_os/backups/" in found.message and "`/backups/`" in found.message


@pytest.mark.parametrize("text", ["/backups/", "# backups/", "docs/backups/", "backups/\n!core_os/backups/", "dumps/", ""])
def test_safe_patterns_pass(text):
    assert drift.audit_gitignore(text, ["core_os/backups"]) == []


@pytest.mark.parametrize("text", ["backups", "back*/", "  backups/  "])
def test_other_forms_of_the_trap_are_caught(text):
    assert len(drift.audit_gitignore(text, ["core_os/backups"])) == 1


def test_auditor_on_this_repo_agrees_with_its_gitignore():
    text = (ROOT / ".gitignore").read_text(encoding="utf-8")
    trapped = "backups/" in [line.strip() for line in text.splitlines()]
    findings = drift.audit(ROOT)
    assert any(f.code == "UNANCHORED_IGNORE" for f in findings) is trapped
    assert not [f for f in findings if f.path == "STATE.md"]
    assert not [f for f in findings if f.path.startswith(("core_os/dr_storage", "core_os/heartbeat", "core_os/dev_memory"))]


def test_audit_reports_state_and_long_modules(tmp_path, capsys):
    assert [f.code for f in drift.audit(tmp_path)] == ["STATE_MISSING"]
    (tmp_path / "STATE.md").write_text(f"at {SHA}\n" + "x\n" * 79)
    (tmp_path / "long.py").write_text("#\n" * 150)
    (tmp_path / "ok.py").write_text("#\n" * 149)
    found = drift.audit(tmp_path)
    assert [(f.severity, f.code) for f in found] == [
        ("ERROR", "CIRCULAR_SHA"), ("ERROR", "STATE_TOO_LONG"), ("WARN", "MODULE_TOO_LONG")]
    assert drift.main([str(tmp_path)]) == 1
    (tmp_path / "STATE.md").write_text("fine\n")
    assert drift.main([str(tmp_path)]) == 0  # a warning alone does not fail
    assert "MODULE_TOO_LONG long.py:150" in capsys.readouterr().out
