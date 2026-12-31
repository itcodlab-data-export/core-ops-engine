"""Schema and safety checks for docs/ci-templates/public-ci-hardened.yml, plus its two shell decisions run for real."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tests.hygiene_v2 import workflow

ROOT = Path(__file__).resolve().parents[2]
TEXT = (ROOT / "docs/ci-templates/public-ci-hardened.yml").read_text(encoding="utf-8")
DOC = workflow.parse(TEXT)
PIN = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262"


def test_template_passes_every_rule():
    assert workflow.problems(TEXT) == []


def test_job_list():
    assert list(DOC["jobs"]) == ["hygiene", "python", "workers", "dashboard-guard", "dashboard", "ci-gate"]


@pytest.mark.parametrize(("old", "new", "message"), [
    ("  contents: read", "  contents: write", "contents: read only"),
    ("  contents: read", "  contents: read\n  packages: write", "contents: read only"),
    ("  pull_request:\n", "  pull_request" + "_target:\n", "triggers"),
    ("  pull_request:\n", "  pull_request:\n  workflow_dispatch:\n", "triggers"),
    ("cancel-in-progress: true", "cancel-in-progress: false", "cancel-in-progress"),
    (PIN, "actions/checkout@v4", "not pinned"),
    (PIN, "someone/checkout@11d5960a326750d5838078e36cf38b85af677262", "not pinned"),
    ("persist-credentials: false", "persist-credentials: true", "drop credentials"),
    ("    timeout-minutes: 25\n", "", "dashboard: timeout"),
    ("    timeout-minutes: 25\n", "    timeout-minutes: 25\n    permissions:\n      contents: write\n", "change permissions"),
    ("    timeout-minutes: 25\n", "    timeout-minutes: 25\n    continue-on-error: true\n", "hides failures"),
    ("runs-on: ubuntu-latest", "runs-on: self-hosted", "hosted runner"),
    ("${{ join(needs.*.result, ' ') }}", "${{ secrets.TOKEN }}", "no secrets"),
    ('HYGIENE_PUBLIC_STRICT: "1"', 'HYGIENE_PUBLIC_STRICT: "0"', "strict mode"),
    ("python tools/check_pr_rules.py", "echo ok", "tools/check_pr_rules.py"),
    ("python -m pytest tests/hygiene_v2/", "echo tests/hygiene_v2/", "pytest tests/hygiene_v2/"),
    ("npx tsc --noEmit", "echo ok", "tsc --noEmit"),
    ("npx vitest run", "echo", "vitest run"),
    ("[eac-worker, kv-cache-worker]", "[eac-worker]", "both workers"),
    ("          npm run build\n", "", "npm run build"),
    ("present == 'true'", "present != 'x'", "guard output"),
    ("    if: always()\n", "", "ci-gate: must always run"),
    ("dashboard-guard, dashboard]", "dashboard-guard]", "ci-gate: must always run"),
    ('!= "success"', '== "failure"', "anything but success"),
    ('echo "results: $RESULTS"', 'echo "${{ github.event.pull_request.title }}"', "untrusted event text"),
])
def test_weakened_template_is_caught(old, new, message):
    assert old in TEXT
    assert any(message in p for p in workflow.problems(TEXT.replace(old, new)))


@pytest.mark.parametrize("text", [
    "a: 1\na: 2\n", "a:\n    b: 1\n  c: 2\n", "\ta: 1\n", "- a\n", "a: {b: 1}\n", "a: &x 1\n", "a: [1, 2\n", "just text\n", "",
])
def test_reader_refuses_what_it_does_not_understand(text):
    with pytest.raises(workflow.WorkflowError):
        workflow.parse(text)


def test_reader_reads_the_active_workflow_too():
    doc = workflow.parse((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    assert "python" in doc["jobs"]


def script(job: str) -> str:
    return next(s["run"] for s in DOC["jobs"][job]["steps"] if "run" in s)


def bash(code: str, cwd: Path, **env: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-e", "-c", code], cwd=cwd, env={"PATH": "/usr/bin:/bin", **env},
                          capture_output=True, text=True)


GUARD_FILES = [f"{d}/{f}" for d in ("apps/dashboard", "tests/e2e") for f in ("package.json", "package-lock.json")]


@pytest.mark.parametrize(("present", "code", "output"), [
    ([], 0, "present=false\n"),
    (GUARD_FILES[:2], 0, "present=false\n"),
    (GUARD_FILES[2:], 0, "present=false\n"),
    (GUARD_FILES, 0, "present=true\n"),
    *[([f for f in GUARD_FILES if f != gone], 1, "") for gone in GUARD_FILES],
])
def test_dashboard_guard(tmp_path, present, code, output):
    for name in present:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("{}")
    out = tmp_path / "output"
    out.touch()
    done = bash(script("dashboard-guard"), tmp_path, GITHUB_OUTPUT=str(out))
    assert (done.returncode, out.read_text()) == (code, output)
    assert ("dashboard SKIPPED" in done.stdout) == (output == "present=false\n")


@pytest.mark.parametrize(("results", "code"), [
    ("success success success success success", 0), ("success success success success skipped", 1),
    ("failure success success success success", 1), ("success cancelled success success success", 1),
])
def test_ci_gate_accepts_only_success(tmp_path, results, code):
    assert bash(script("ci-gate"), tmp_path, RESULTS=results).returncode == code
