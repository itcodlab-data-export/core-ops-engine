from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .deps_and_guards_plan import build_plan
from .plan_model import patch

parser = argparse.ArgumentParser(prog="python -m core_os.shift_manifest", description="Read-only Master Shift plan")
parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent.parent)
parser.add_argument("--patch", action="store_true", help="print the ready steps as a patch instead of JSON")
args = parser.parse_args()
steps = build_plan(args.root)
print(patch(steps) if args.patch else json.dumps([s.to_dict() for s in steps], indent=2), end="" if args.patch else "\n")
sys.exit(1 if any(s.status == "BLOCKED" for s in steps) else 0)
