"""The core_os.inbound / core_os.scheduler packages keep every PR #1 import working."""
from __future__ import annotations

import sys
from pathlib import Path

import core_os.inbound as inbound_pkg
import core_os.scheduler as scheduler_pkg
from core_os import inbound, scheduler
from core_os.inbound import InboundProcessor, sign, suppress
from core_os.inbound.event_processor import EventProcessor
from core_os.scheduler.slot_scheduler import SlotScheduler


def test_legacy_names_re_exported_from_the_unchanged_files():
    legacy_in, legacy_sched = sys.modules["core_os.inbound.return_loop"], sys.modules["core_os.scheduler.pacing"]
    assert InboundProcessor is legacy_in.InboundProcessor and suppress is legacy_in.suppress
    assert sign is legacy_in.sign and inbound.ALLOWED_SOURCES is legacy_in.ALLOWED_SOURCES
    assert scheduler.plan_slices is legacy_sched.plan_slices and scheduler.MAX_BROWSER_SLOTS == 2
    root = Path(inbound_pkg.__file__).resolve().parents[1]
    assert Path(legacy_in.__file__) == root / "inbound" / "return_loop.py"
    assert Path(legacy_sched.__file__) == root / "scheduler" / "pacing.py"
    assert not (root / "inbound.py").exists() and not (root / "scheduler.py").exists()


def test_packages_expose_new_submodules():
    assert inbound_pkg.__path__ and scheduler_pkg.__path__
    assert EventProcessor.__module__ == "core_os.inbound.event_processor"
    assert SlotScheduler.__module__ == "core_os.scheduler.slot_scheduler"


def test_legacy_module_loaded_once():
    import core_os.inbound

    assert core_os.inbound.InboundProcessor is InboundProcessor
