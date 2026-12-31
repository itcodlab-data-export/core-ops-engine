"""D3-WAVE-2 migration schema snapshot and drift guard (read-only catalog snapshots, offline rehearsals)."""
from core_os.migration_diff_guard.schema_canonicalizer import (DriftVerdict, canonical_ddl, canonicalize, diff,
                                                               diff_rows, fingerprint)
from core_os.migration_diff_guard.sql_statements import split_sql

__all__ = ["DriftVerdict", "canonical_ddl", "canonicalize", "diff", "diff_rows", "fingerprint", "split_sql"]
