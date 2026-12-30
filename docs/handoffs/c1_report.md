# C1 handoff: CORE-023 Part A, independent encrypted backups and restore drill

Branch `feat/c1-independent-backups`. Paths touched: `core_os/backups/`, `tests/backups/`, this file.

## What is in it
| File | Job |
|---|---|
| `crypto.py` | AES-256-GCM, one HKDF subkey per bundle, key-separation check |
| `manifest.py` | deterministic SHA-256 manifest and verifier |
| `archive.py` | deterministic tar.gz, per-item index, safe extraction, schema and row validation |
| `sources.py` | database dump (one read-only snapshot), folder, combined |
| `sinks.py` | Local, R2 (S3 client) and Drive storage; never overwrites |
| `runner.py` | AMB / BDB / HBC orchestration; one stream failing does not stop the others |
| `restore_drill.py` | fetch, verify, decrypt, extract, validate, wipe, `RestoreDrillResult` |

## Tests
`python -m pytest -q tests/backups` and the full Python suite: 0 failed, 0 skipped, 0 xfailed, on real PostgreSQL 16.
The BDB test loads three tables from the opened bundle into a second database and compares them byte for byte.
`python tools/check_pr_rules.py`: OK. The EAC worker suite was not run; nothing under `apps/` changed.
Commits carry `[skip ci]`, so **GitHub CI has not run on this PR**. Run it before merging.

## Decisions to review
- **Missing root key.** `StreamCipher.from_env()` refuses to start if no `ROOT_MASTER_KEY*` is loaded. A real disaster
  restore may not have the root key any more, so `allow_missing_root=True` lifts only that check. A backup key equal
  to a loaded root key is refused in both modes.
- **Item names are sealed.** The manifest beside the bundle has counts and hashes only.
- **Secret files are left out** of folder backups (`.env*`, `*.pem`, `*.key`, `secrets/` and similar, see `sources.py`).
  Keys must be kept separately: if `BACKUP_MASTER_KEY` is lost, every backup is unreadable.

## For the integrator
- `.gitignore` has `backups/`, which also matches both new code folders. The files here were added with `git add -f`.
  New files need the same until that line becomes `/backups/`. Not changed here because it is outside C1 paths.
- R2 and Drive were tested against in-process fakes, not live accounts. The caller passes a ready client:
  neither `boto3` nor `google-api-python-client` is in `requirements.txt`.
- Env: `BACKUP_MASTER_KEY`, `ROOT_MASTER_KEY_V<n>`, `BACKUP_SINK` (`local` / `r2` / `drive`), and one of
  `BACKUP_LOCAL_DIR`, `BACKUP_R2_BUCKET`, `BACKUP_DRIVE_FOLDER_ID`.

```python
sources = {
    Stream.AMB: database_source(db, MEMORY_TABLES),
    Stream.BDB: database_source(db),
    Stream.HBC: combined_source({"db": database_source(db), "system": directory_source(repo_root)}),
}
reports = BackupRunner(cipher, sink, sources).run_all()
results = drill_all(cipher, sink)
```

## Limits
- No schedule, CLI, retention or deletion, and no function that restores into a live database.
- The dump holds table data, columns and sequence values. Table definitions come from `migrations/`.
- Bundles are built in memory, which suits the 1 GB free database tier only while dumps stay well below runner RAM.
- The wipe overwrites then deletes; SSDs may keep old blocks, so run drills on throwaway runners.
