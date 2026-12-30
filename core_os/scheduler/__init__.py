"""core_os.scheduler package.

Time-sliced pacing and the concurrency gate, plus the D1-MEGA slot scheduler and batch claimer.
The original module lives in this package as `pacing.py`; every public name it defines is re-exported here,
so `from core_os import scheduler` and `from core_os.scheduler import ...` keep working unchanged.
"""
from __future__ import annotations

from . import pacing as _pacing

globals().update({k: v for k, v in vars(_pacing).items() if not k.startswith("__")})
