# D1 handoff - CORE-015 + CORE-016 (runtime sandbox, two-stage reaper, self-audit)

- Worker: D1 (parallel batch)
- Branch: `feat/d1-runtime-sandbox-reaper` (from `origin/main` at `d2da45d`)
- Code commit: `2c91154` (this report is the next commit on the same branch)
- Tests: `python -m pytest tests/runtime_sandbox/ -q` -> **94 passed, 0 failed, 0 skipped, 0 xfailed**
  (junit checked with `tools/assert_clean_junit.py`). `tools/check_pr_rules.py`: R1-R12 OK.
- CI: every commit carries `[skip ci]` (Actions quota). PR left open, not merged.

## Files added (exclusive paths only)
| Path | Lines | What |
|---|---|---|
| core_os/runtime/sandbox/workspace.py | 148 | 0700 temp dir -> decrypt bundle -> task -> re-seal + persist -> secure wipe in `finally` |
| core_os/runtime/sandbox/environment.py | 121 | validator: timezone lock, TLS verify ON, account isolation, log redaction |
| core_os/runtime/sandbox/errors.py | 23 | SandboxError, EnvironmentValidationError, SandboxWipeError |
| core_os/runtime/reaper/reaper.py | 134 | TwoStageReaper: 270 s soft flush, 300 s hard SIGTERM -> SIGKILL, tree + zombie reap |
| core_os/runtime/reaper/process.py | 79 | ProcessHandle protocol + OsProcessHandle (os.kill / waitpid, no subprocess) |
| core_os/runtime/reaper/self_audit.py | 95 | fail-closed pre-launch audit, AuditFailedError on BLOCK |
| core_os/runtime/{sandbox,reaper}/__init__.py | 23 | public exports |
| tests/runtime_sandbox/*.py | 713 | 94 deterministic tests + fakes |

## Behaviour proven by tests
- Crash (RuntimeError and KeyboardInterrupt) inside the sandbox: workspace wiped, nothing persisted.
- Secure wipe: read-only files/dirs removed; symlinks and hard links unlinked, outside targets untouched.
- Wrong-scope envelope, bundle for another account, non-object bundle: refused, workspace wiped.
- Updated bundle is re-sealed to the same account only; bundle secrets are redacted in log output.
- Reaper on a fake clock: nothing at 269.5 s, one flush at 270 s, kill at exactly 300 s; failing or
  slow flush never delays the kill; children killed before the parent; zombies reaped; a real child
  process is killed and reaped. Deadlines above 300 s (e.g. a 15 min HITL TTL) are rejected.
- Self-audit: each single failure (TLS, TLS env switch, timezone, TZ env, missing env key, /tmp,
  egress false / crash / truthy-not-True) gives BLOCK; reports carry key names, never values.

## Notes for the merge step
- No `core_os/runtime/__init__.py` (outside D1 paths); `core_os.runtime` works as a namespace
  package. If another worker adds it, nothing here changes.
- `workspace.py` registers bundle strings through `secret_broker._register` (existing redaction
  registry); no change to `secret_broker.py`.
- Not touched: STATE.md, CHANGELOG.md, pyproject.toml, .github/workflows, other workers' folders.
