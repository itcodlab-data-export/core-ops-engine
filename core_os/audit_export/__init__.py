"""Zero-PII telemetry snapshots for the read-only UI cache and one-way mirrors."""
from .pii_guard import PiiLeakError, assert_clean
from .rollup_exporter import build_snapshot, kv_entries, mirror_rows

__all__ = ["PiiLeakError", "assert_clean", "build_snapshot", "kv_entries", "mirror_rows"]
