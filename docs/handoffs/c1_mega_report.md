# C1-MEGA handoff: DR storage, heartbeat and DEV M

Branch `feat/c1-mega-dr-storage-heartbeat-devm`, from `main`. PR #8 is untouched. The commit SHA is in the PR,
because a file cannot hold the SHA of its own commit.

**Status: built and tested, not live. No real R2, Drive, ntfy or Neon account was contacted.** The network client is
not switched on yet, because gate rule R12 needs a reviewer's change (Activation, step 2).

## Files
| Path | Job |
|---|---|
| `core_os/dr_storage/r2_s3_transport.py` | R2 over S3, SigV4, never overwrites |
| `core_os/dr_storage/drive_slot_rotator.py`, `google_auth.py` | four rotating Drive files, service-account sign-in |
| `core_os/dr_storage/cold_archive.py`, `retention_archiver.py` | X20 90-day archive, 750 MB alert, 30-day retention |
| `core_os/dr_storage/offload.py`, `backup_job.py` | verified upload of a backup set, job run by cron |
| `core_os/dr_storage/dr_verifier.py` | recovery rehearsal, `--break-glass` |
| `core_os/dr_storage/wire.py`, `errors.py` | HTTP seam with the 15 s limit, error types |
| `core_os/heartbeat/` | ntfy router, scrubber, daily digest and its job, X6 pre-flight |
| `core_os/dev_memory/` | ledger, generated memory files, drift auditor |
| `docs/dr_templates/` | two workflow templates, `DISASTER_RECOVERY.md` |
| `tests/dr_heartbeat_devm/` | tests, HTTP-level fakes, the network client awaiting activation |

## Tests (local, PostgreSQL 16)
| Run | Passed | Failed | Skipped | Xfailed |
|---|---|---|---|---|
| `pytest tests/dr_heartbeat_devm/ -q` | 197 | 0 | 0 | 0 |
| `pytest -q` on this branch | 448 | 0 | 0 | 0 |
| `pytest -q` rehearsal: this branch + PR #8 + the activation edits | 524 | 0 | 0 | 0 |

- SigV4 matches four examples published by AWS. R2, Drive and ntfy are fakes that check each HTTP request.
- On this branch `core_os.backups` is absent, so the tests use a small stand-in. With PR #8 merged the same tests use
  the real package, as in the rehearsal.
- The rehearsal also ran the backup job and verifier with the real package, and followed the runbook to restore into an
  empty database. Every table matched except `mbc_jobs`, whose old bodies were archived after that backup.
- GitHub CI has not run (`[skip ci]`). The EAC worker suite was not run; `apps/` is unchanged.

## Activation (Master Shift)
1. Merge PR #8, then this PR. In `.gitignore`, change the line `backups/` to:
   ```
   /backups/
   ```
2. Review and switch on the network client:
   ```
   git mv tests/dr_heartbeat_devm/stdlib_http.py core_os/dr_storage/stdlib_http.py
   sed -i 's/from .stdlib_http import/from core_os.dr_storage.stdlib_http import/' tests/dr_heartbeat_devm/test_r2_transport.py
   ```
   In `tools/check_pr_rules.py`:
   ```python
   IMPORT_EXCEPTIONS = {("core_os/eac.py", "urllib"), ("core_os/dr_storage/stdlib_http.py", "urllib")}
   ```
3. Add the secrets named in the templates, then:
   ```
   cp docs/dr_templates/backup-cron.yml .github/workflows/backup-cron.yml
   cp docs/dr_templates/heartbeat-cron.yml .github/workflows/heartbeat-cron.yml
   ```
4. Run `backup-cron` by hand with the drill on. It must pass before anyone relies on it.

## Decisions to review
- **X20 needs R2.** Drive slots are overwritten in turn, so they cannot hold a permanent archive. Without R2 the archive
  step refuses to run and nothing is pruned. It is off by default and started by hand (`archive_cold`).
- **"Prune" never deletes a row.** It swaps one JSON body for a pointer, on finished jobs and processed events only.
- **30-day retention deletes R2 objects.** It keeps at least four finished backups per stream and stops if the newest is
  missing or older than 48 h.
- **ntfy does not go through UPE.** CLAUDE.md sends every outbound side effect through UPE. These are alerts to the owner
  and never reach a prospect, but the reviewer should confirm that reading.
- **Event types.** The `kind` column allows only PR / CI / MERGE / NOTE, and migrations were out of scope, so the exact
  type is in `details_json.event_type`.

## Limits
- `run_preflight` is a library call. Nothing runs it yet, and the caller supplies the EAC check.
- CU % shows `n/a` until `CU_USED_HOURS` has a source; `n/a` there does not raise the alert level.
- The ntfy cooldown lasts for one process unless the caller passes a stored `state`.
- GitHub can start cron jobs late. A backup that starts late can pass 48 h for a short time.
- Bundles are built in memory.
