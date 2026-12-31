"""Wave 3: migration 001 + 002 rehearsals on real scratch Postgres databases.

Three repeated applies, a transactional and an autocommit failure at every one of the statement
boundaries, and a forward + rollback rehearsal. Every verdict is machine-readable.
"""
from __future__ import annotations

import json

import pytest

from core_os.db import apply_migrations
from core_os.migration_diff_guard import rehearsal
from core_os.migration_diff_guard.catalog_snapshot import snapshot_db
from core_os.migration_diff_guard.schema_canonicalizer import canonicalize, diff

POINTS = rehearsal.failure_points()


def test_failure_point_count_covers_every_statement():
    files = rehearsal.statements_by_file()
    assert [n for n, _ in files] == ["001_core_os_schema", "002_shield", "003_control_plane", "004_control_plane_rls",
                                     "005_wave2_security"]
    assert len(POINTS) == sum(len(s) for _, s in files) == 82


def test_empty_database_snapshot_is_empty(empty_db):
    assert canonicalize(snapshot_db(empty_db)) == {}


def test_three_repeated_applies_show_no_drift(empty_db):
    verdicts = rehearsal.repeated_applies(empty_db, times=3)
    assert [v.status for v in verdicts] == ["NO_DRIFT", "NO_DRIFT"]


def test_fresh_apply_matches_template_fingerprint(empty_db, db):
    apply_migrations(empty_db)
    v = diff(rehearsal.canonical(db), rehearsal.canonical(empty_db))
    assert v.clean and v.expected_fingerprint == v.actual_fingerprint


def test_reference_schema_has_every_object_kind(db):
    kinds = {k.split(":")[0] for k in rehearsal.canonical(db)}
    assert {"table", "column", "constraint", "index", "function", "trigger", "ledger"} <= kinds


@pytest.mark.parametrize("name,k", POINTS, ids=[f"{n[:3]}-{k}" for n, k in POINTS])
def test_transactional_failure_leaves_no_orphans(empty_db, name, k):
    v = rehearsal.transactional_failure(empty_db, name, k)
    assert v.status == "NO_DRIFT", v.to_json()


@pytest.mark.parametrize("name,k", POINTS, ids=[f"{n[:3]}-{k}" for n, k in POINTS])
def test_autocommit_failure_is_detected_then_healed(empty_db, db, name, k):
    partial, healed = rehearsal.autocommit_failure(empty_db, name, k, rehearsal.canonical(db))
    # 004's first statement only creates the cluster-wide role and grants: nothing in the schema is left behind.
    only_cluster_objects = name.startswith("004_") and k == 1
    assert partial.status == ("NO_DRIFT" if k == 0 or only_cluster_objects else "ORPHANED_OBJECTS")
    assert healed.status == "NO_DRIFT", healed.to_json()


def test_forward_then_rollback_returns_to_empty(empty_db):
    assert rehearsal.forward_rollback(empty_db).status == "NO_DRIFT"


def test_forward_rollback_on_migrated_db_is_no_drift(db):
    assert rehearsal.forward_rollback(db).status == "NO_DRIFT"


def test_manual_extra_column_is_orphan_drift(db):
    ref = rehearsal.canonical(db)
    with db.session() as conn:
        conn.execute("ALTER TABLE account_pools ADD COLUMN IF NOT EXISTS shadow_note TEXT")
    v = diff(ref, rehearsal.canonical(db))
    assert v.status == "ORPHANED_OBJECTS" and v.orphaned == ("column:account_pools.shadow_note",)


def test_manual_extra_index_is_orphan(db):
    ref = rehearsal.canonical(db)
    with db.session() as conn:
        conn.execute("CREATE INDEX IF NOT EXISTS shadow_idx ON account_pools (platform)")
    assert "index:shadow_idx" in diff(ref, rehearsal.canonical(db)).orphaned


def test_ledger_checksum_drift_is_detected(db):
    ref = rehearsal.canonical(db)
    with db.session() as conn:
        conn.execute("UPDATE schema_migrations SET checksum = 'tampered' WHERE version = '002_shield'")
    v = diff(ref, rehearsal.canonical(db))
    assert v.status == "DRIFT" and v.changed == ("ledger:002_shield",)
    assert json.loads(v.to_json())["changed"] == ["ledger:002_shield"]


def test_reapply_after_orphan_does_not_hide_the_orphan(db):
    ref = rehearsal.canonical(db)
    with db.session() as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS shadow_table (id INT)")
    apply_migrations(db)
    assert "table:shadow_table" in diff(ref, rehearsal.canonical(db)).orphaned
