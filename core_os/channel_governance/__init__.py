"""D4-ULTRA channel governance: fail-closed enablement matrix, 3-YAML schema diff, hygiene scan.

Stands on main alone: it reads already-parsed contract mappings and defines its own small catalog,
so it does not depend on the unmerged channel loader. No network, no outbound call (UPE stays the
only chokepoint). Social channels stay frozen until an explicit, valid owner sign-off.
"""
from .catalog import CHANNELS, DEFAULT_ENABLED, canonical
from .matrix_guard import MatrixGuard, SignOff
from .schema_diff import DiffReport, diff_all, diff_bundle

__all__ = ["CHANNELS", "DEFAULT_ENABLED", "canonical", "MatrixGuard", "SignOff", "DiffReport", "diff_all",
           "diff_bundle"]
