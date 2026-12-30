# Disaster recovery runbook

## What is stored
Every 48 hours three encrypted streams are written: AMB (memory), BDB (database), HBC (database, memory and repo).
R2 keeps 30 days, and never fewer than four finished backups per stream. Drive keeps the last four sets, about 8 days.

## Key custody
- `BACKUP_MASTER_KEY` opens every backup. It must differ from every `ROOT_MASTER_KEY*`.
- Keep two offline copies in two places, for example a password manager and a sealed paper copy. Never keep it in
  the database, in git, or beside the backups.
- **If this key is lost, no backup can be opened. There is no way around that.**
- Keep retired backup keys while any backup or cold archive made with them is still needed.

## Activate
1. Merge CORE-023 Part A (`core_os/backup_vault/`) and this pull request.
2. Add the reviewed network client: see "Activation" in `docs/handoffs/c1_mega_report.md`.
3. Add the repository secrets named in the two workflow templates. Set up R2, Drive, or both.
   - Drive: the owner creates four files, shares each with the service account as Editor, and saves the four file IDs.
4. Copy `backup-cron.yml` and `heartbeat-cron.yml` to `.github/workflows/`.
5. Run `backup-cron` by hand with the drill switched on. Continue only if the drill passes.
6. Subscribe to the ntfy topic on a phone. Use a long random topic name: anyone who knows it can read the alerts.

## Daily check
One line arrives around 09:00 PM IST. **No line by 10:00 PM means something is down**: open the `heartbeat-cron` runs.
`CHECK` at the start of the line means a number needs attention. `n/a` means it could not be read.

## Normal restore (root key available)
1. Verify first: `python -m core_os.dr_storage.dr_verifier --from r2` (or `drive`, a folder, or a downloaded slot file).
   Go on only if `passed` is true.
2. Create a new, empty database. Never restore over the damaged one.
3. Apply `migrations/` with `core_os.db.apply_migrations`.
4. Open the newest BDB bundle:
   ```python
   from pathlib import Path
   from core_os.backup_vault import Stream, StreamCipher, archive, manifest
   bundle, listing = manifest.object_names(Stream.BDB, BACKUP_ID)
   info = manifest.verify(store.get(listing), store.get(bundle), Stream.BDB, BACKUP_ID)
   archive.extract(StreamCipher.from_env().open(store.get(bundle), manifest.header_aad(info)), Path("restore"))
   ```
   `store` is `dr_verifier.open_store("r2", os.environ)`; `BACKUP_ID` is in the verifier output.
5. Load `restore/data/tables/<table>.copy` with `COPY <table> FROM STDIN`.
   - `account_pools` goes before `account_shield_state`, which refers to it.
   - Skip `schema_migrations`: step 3 filled it.
   - Migration 001 puts one row in `suppression_version_counter`. Set its version from the backup with an `UPDATE`.
6. Set each sequence with `setval` from `restore/data/sequences.copy`. A value of `\N` means unused: skip it.
7. Compare row counts, above all `global_suppression`. **Keep sending off until that table is confirmed complete.**
8. Overwrite and delete the `restore` folder.

## Break-glass restore (root key lost)
1. Remove every `ROOT_MASTER_KEY*` variable. An empty one still counts as malformed and stops the run.
2. Run `python -m core_os.dr_storage.dr_verifier --from r2 --break-glass`.
   `key_separation` shows `NOT_PROVEN_ROOT_KEY_LOST`, which is expected here.
3. Follow the normal restore, with `StreamCipher.from_env(allow_missing_root=True)` in step 4.
4. Values sealed with the lost root key cannot be read again. Create a new root key and enter those credentials again.

A Drive slot can be downloaded in a browser and checked offline: `--from path/to/slot-file`.

## Cold archive (X20)
- The database has a 1 GB limit. The alert starts at 750 MB.
- Bodies of finished jobs and processed events move to R2 after 90 days. Rows, leads, audit tables and
  `global_suppression` stay. Each moved body leaves `{"cold_archive": "cold/<table>/<id>.bundle"}` in its place.
- It runs only on request: start `backup-cron` with `archive_cold`. It needs R2, because Drive slots are overwritten.
- PostgreSQL reuses the freed space for new rows. The reported size may not fall straight away.
- To bring one archive back:
  ```python
  from core_os.dr_storage.cold_archive import restore_batch
  restore_batch(db, store, cipher, "cold/<table>/<id>.bundle")
  ```
- Cold objects are outside the 30-day retention and are never deleted by it.
