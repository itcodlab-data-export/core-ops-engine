"""core_os.inbound package.

The closed inbound return loop (validate, dedupe, state change, outbox) plus the D1-MEGA engines.
The original module lives in this package as `return_loop.py`; every public name it defines is re-exported here,
so `from core_os import inbound` and `from core_os.inbound import ...` keep working unchanged.
New engines: event_processor, event_handlers, transactional_outbox.
"""
from __future__ import annotations

from . import return_loop as _return_loop

globals().update({k: v for k, v in vars(_return_loop).items() if not k.startswith("__")})
