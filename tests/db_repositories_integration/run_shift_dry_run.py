"""Runs the Master Shift dry run for real: python -m tests.db_repositories_integration.run_shift_dry_run OUT

Writes OUT/manifest.json and OUT/manifest.md. OUT must be a new folder under /tmp.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from core_os.integration_harness.shift_dry_run import Result, ShiftDryRun

ROOT = Path(__file__).resolve().parents[2]
KEEP = {"PATH", "HOME", "LANG", "TMPDIR", "CORE_OS_TEST_DSN", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy",
        "SSL_CERT_FILE"}


class SubprocessRunner:
    """No shell. Test runs get a reduced environment, so branch code sees no tokens."""

    def run(self, args, cwd: Path) -> Result:
        env = dict(os.environ) if args[0] == "git" else {k: v for k, v in os.environ.items() if k in KEEP}
        done = subprocess.run(list(args), cwd=cwd, capture_output=True, text=True, timeout=1200, env=env)
        return Result(done.returncode, done.stdout)


def main(out: Path) -> int:
    remote = SubprocessRunner().run(("git", "remote", "get-url", "origin"), ROOT).out.strip()
    manifest = ShiftDryRun(SubprocessRunner(), remote, out, protected=ROOT, python=sys.executable).execute()
    (out / "manifest.json").write_text(manifest.to_json())
    (out / "manifest.md").write_text(manifest.to_markdown())
    print(manifest.to_markdown())
    return 0 if manifest.clean else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
