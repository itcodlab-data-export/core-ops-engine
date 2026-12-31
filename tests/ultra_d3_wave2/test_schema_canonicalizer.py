"""Wave 3: canonical DDL / catalog snapshots and drift verdicts (pure, no database)."""
from __future__ import annotations

import json

import pytest

from core_os.migration_diff_guard.schema_canonicalizer import (canonical_ddl, canonicalize, diff, diff_rows,
                                                               fingerprint)
from core_os.migration_diff_guard.sql_statements import split_sql

BASE = [("table", "jobs", "r"), ("column", "jobs.id", "text null=NO default=-"),
        ("index", "jobs_pkey", "CREATE UNIQUE INDEX jobs_pkey ON public.jobs USING btree (id)")]


@pytest.mark.parametrize("raw,want", [
    ("CREATE  TABLE x (\n  a int\n);", "CREATE TABLE x (a int)"),
    ("  SELECT 1 ;; ", "SELECT 1"),
    ("SELECT 1 -- note\nFROM t", "SELECT 1 FROM t"),
    ("\tA\t\tB\n", "A B"),
    ("f( a , b )", "f(a , b)"),
])
def test_canonical_ddl(raw, want):
    assert canonical_ddl(raw) == want


def test_canonical_ddl_rejects_non_text():
    with pytest.raises(TypeError):
        canonical_ddl(None)


def test_canonicalize_is_order_independent():
    assert canonicalize(BASE) == canonicalize(list(reversed(BASE)))
    assert fingerprint(canonicalize(BASE)) == fingerprint(canonicalize(list(reversed(BASE))))


def test_whitespace_only_changes_do_not_drift():
    other = [(k, n, "  " + d.replace(" ", "\n  ") + ";") for k, n, d in BASE]
    assert diff(canonicalize(BASE), canonicalize(other)).status == "NO_DRIFT"


def test_duplicate_identical_rows_are_merged():
    assert canonicalize(BASE + BASE[:1]) == canonicalize(BASE)


@pytest.mark.parametrize("bad", [[("table", "jobs", "r"), ("table", "jobs", "v")], [("view", "x", "v")],
                                 [("table", "", "r")], [("table", "x")], ["table:x"], [("table", 5, "r")]],
                         ids=["conflict", "unknown-kind", "empty-name", "short-row", "string-row", "int-name"])
def test_bad_rows_raise(bad):
    with pytest.raises(ValueError):
        canonicalize(bad)


@pytest.mark.parametrize("bad", [[("table", "x", None)], [("table", "x", "r"), ("view", "y", "v")]])
def test_diff_rows_invalid_snapshot_is_never_clean(bad):
    v = diff_rows(BASE, bad)
    assert v.status == "INVALID_SNAPSHOT" and not v.clean


def test_diff_non_dict_is_invalid():
    assert diff(canonicalize(BASE), None).status == "INVALID_SNAPSHOT"


def test_orphaned_object_detected():
    v = diff(canonicalize(BASE), canonicalize(BASE + [("index", "leftover_idx", "CREATE INDEX leftover_idx")]))
    assert v.status == "ORPHANED_OBJECTS" and v.orphaned == ("index:leftover_idx",)


def test_missing_object_is_drift():
    v = diff(canonicalize(BASE), canonicalize(BASE[:2]))
    assert v.status == "DRIFT" and v.missing == ("index:jobs_pkey",)


def test_changed_definition_is_drift():
    changed = BASE[:1] + [("column", "jobs.id", "integer null=NO default=-")] + BASE[2:]
    v = diff(canonicalize(BASE), canonicalize(changed))
    assert v.status == "DRIFT" and v.changed == ("column:jobs.id",)


def test_case_change_in_definition_is_drift():
    changed = BASE[:2] + [("index", "jobs_pkey", BASE[2][2].lower())]
    assert diff(canonicalize(BASE), canonicalize(changed)).status == "DRIFT"


def test_orphans_take_precedence_over_drift():
    actual = BASE[:2] + [("trigger", "jobs.t", "CREATE TRIGGER t")]
    v = diff(canonicalize(BASE), canonicalize(actual))
    assert v.status == "ORPHANED_OBJECTS" and v.missing == ("index:jobs_pkey",)


def test_verdict_json_is_machine_readable():
    v = diff(canonicalize(BASE), canonicalize(BASE[:2]))
    data = json.loads(v.to_json())
    assert data["status"] == "DRIFT" and data["missing"] == ["index:jobs_pkey"]
    assert len(data["expected_fingerprint"]) == 64 and data["expected_fingerprint"] != data["actual_fingerprint"]


def test_fingerprint_detects_any_change():
    a = canonicalize(BASE)
    b = dict(a, **{"table:jobs": "v"})
    assert fingerprint(a) != fingerprint(b)


@pytest.mark.parametrize("sql,count", [
    ("SELECT 1; SELECT 2;", 2),
    ("SELECT ';' ; SELECT 2", 2),
    ("SELECT 'it''s;'; SELECT 3;", 2),
    ("-- a; b\nSELECT 1;", 1),
    ("CREATE FUNCTION f() RETURNS int AS $$ SELECT 1; SELECT 2; $$ LANGUAGE sql; SELECT 4;", 2),
    ("DO $body$ BEGIN PERFORM 1; END $body$;", 1),
    ("   ;;  ", 0),
])
def test_split_sql(sql, count):
    assert len(split_sql(sql)) == count


@pytest.mark.parametrize("sql", ["SELECT 'open", "SELECT $$ never closed"])
def test_split_sql_unterminated(sql):
    with pytest.raises(ValueError):
        split_sql(sql)
