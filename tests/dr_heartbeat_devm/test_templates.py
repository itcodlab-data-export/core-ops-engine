"""The workflow templates are checked as text: PyYAML is not a dependency of this repo."""
from __future__ import annotations

import re
from importlib.util import find_spec
from pathlib import Path

import pytest

DOCS = Path(__file__).resolve().parents[2] / "docs" / "dr_templates"


@pytest.mark.parametrize("name,cron", [("backup-cron.yml", "0 2 */2 * *"), ("heartbeat-cron.yml", "30 15 * * *")])
def test_workflow_template(name, cron):
    text = (DOCS / name).read_text(encoding="utf-8")
    assert f'- cron: "{cron}"' in text and "workflow_dispatch:" in text
    assert "permissions:\n  contents: read\n" in text and "write" not in text
    assert "cancel-in-progress: false" in text
    modules = re.findall(r"python -m (core_os\.\S+)", text)
    assert modules and all(find_spec(m) for m in modules)
    secrets = re.findall(r"^\s+([A-Z0-9_]+): (\S.*)$", text, re.M)
    assert all(v.startswith("${{ ") for k, v in secrets if re.search("KEY|DSN|URL|JSON|_ID|BUCKET", k))


def test_backup_and_verifier_are_wired():
    text = (DOCS / "backup-cron.yml").read_text(encoding="utf-8")
    assert "backup_job" in text and "dr_verifier --from r2" in text and "dr_verifier --from drive" in text


def test_docs_hold_no_identity_or_address():
    from tests.test_public_repo_hygiene import scan_text  # the public gate: names, domains, emails, hosts

    for path in DOCS.iterdir():
        text = path.read_text(encoding="utf-8")
        assert scan_text(path.name, text) == [], path.name
        assert not re.search(r"@gmail|\.r2\.cloudflarestorage", text.lower()), path.name


def test_runbook_covers_each_recovery():
    text = (DOCS / "DISASTER_RECOVERY.md").read_text(encoding="utf-8")
    for part in ("Normal restore", "Break-glass restore", "allow_missing_root=True", "Key custody", "Cold archive (X20)"):
        assert part in text
