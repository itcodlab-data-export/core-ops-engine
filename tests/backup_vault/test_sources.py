"""Real PostgreSQL: dump, seal, drill, then load the opened data into a second database."""
from __future__ import annotations

import pytest
from psycopg import sql

from core_os.backup_vault import BackupError, Stream, archive, drill_all, manifest
from core_os.backup_vault.sinks import LocalSink
from core_os.backup_vault.sources import MEMORY_TABLES, combined_source, database_source, directory_source
from core_os.db import apply_migrations
from tests.helpers import make_job

from .support import make_runner

TRICKY = "tab\t newline\n back\\slash \\N ₹ हिन्दी"


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "repo"
    for name in ("a.txt", "sub/b.txt", ".env", ".env.example", "x.pem", ".git/config", "secrets/s.txt"):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(name)
    (root / "link").symlink_to("/etc/hostname")
    return root


def test_directory_source_skips_secrets_links_and_git(repo):
    assert {i.name for i in directory_source(repo)()} == {"a.txt", "sub/b.txt", ".env.example"}
    with pytest.raises(BackupError, match="does not exist"):
        directory_source(repo / "nope")()


def test_combined_source_refuses_an_empty_part(repo):
    assert {i.name for i in combined_source({"system": directory_source(repo)})()} >= {"system/a.txt"}
    with pytest.raises(BackupError, match="empty"):
        combined_source({"system": directory_source(repo), "db": lambda: []})()


def test_missing_table_is_an_error(db):
    with pytest.raises(BackupError, match="does not exist"):
        database_source(db, ["branch_memories", "nope"])()


def _count(db, table):
    with db.session() as conn:
        return conn.execute(sql.SQL("SELECT count(*) AS n FROM {}").format(sql.Identifier(table))).fetchone()["n"]


def test_full_path_real_database_all_streams_and_reload(db, empty_db, repo, tmp_path):
    make_job(db, 1)
    make_job(db, 2)
    with db.session() as conn:
        conn.execute("UPDATE raw_leads_intake SET source_name = %s WHERE prospect_key = 'p-1'", (TRICKY,))
    full = database_source(db)
    memory = database_source(db, MEMORY_TABLES)
    sink = LocalSink(tmp_path / "sink")
    runner, cipher = make_runner(sink, sources={
        Stream.AMB: memory, Stream.BDB: full,
        Stream.HBC: combined_source({"db": full, "memory": memory, "system": directory_source(repo)})})
    reports = runner.run_all()
    assert all(r.ok for r in reports.values()), reports
    results = drill_all(cipher, sink, workdir=tmp_path)
    assert all(r.passed for r in results.values()), results
    assert results[Stream.AMB].items == 2 and results[Stream.BDB].rows > 0

    # The bytes that come back out of the sealed bundle load into a fresh database unchanged.
    bundle, raw = (sink.get(n) for n in manifest.object_names(Stream.BDB, reports[Stream.BDB].backup_id))
    opened = tmp_path / "opened"
    archive.extract(cipher.open(bundle, manifest.header_aad(manifest.parse(raw))), opened)
    apply_migrations(empty_db)
    for table in ("account_pools", "raw_leads_intake", "mbc_jobs"):
        with empty_db.session() as conn, conn.cursor().copy(
                sql.SQL("COPY {} FROM STDIN").format(sql.Identifier(table))) as copy:
            copy.write((opened / f"data/tables/{table}.copy").read_bytes())
        assert _count(empty_db, table) == _count(db, table) > 0
        same = {i.name: i for i in database_source(empty_db, [table])()}[f"tables/{table}.copy"]
        assert same.data == (opened / f"data/tables/{table}.copy").read_bytes()
    with empty_db.session() as conn:
        row = conn.execute("SELECT source_name FROM raw_leads_intake WHERE prospect_key = 'p-1'").fetchone()
    assert row["source_name"] == TRICKY


def test_dump_is_deterministic_and_covers_every_table(db):
    make_job(db, 1)
    first, second = database_source(db)(), database_source(db)()
    assert first == second
    with db.session() as conn:
        tables = {r["t"] for r in conn.execute("SELECT tablename AS t FROM pg_tables WHERE schemaname = 'public'")}
    assert {i.name for i in first} == {f"tables/{t}.copy" for t in tables} | {"sequences.copy"}
