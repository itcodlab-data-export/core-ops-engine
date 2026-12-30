#!/usr/bin/env python3
"""Check or refresh contracts/safety_lock.json (SH-26). Refresh only after a reviewed change."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core_os import safety_guard  # noqa: E402

if "--write" in sys.argv[1:]:
    safety_guard.LOCK_FILE.write_text(
        json.dumps({"sha256": safety_guard.current_hashes()}, indent=2) + "\n", encoding="utf-8")
err = safety_guard.lock_error()
print(f"safety_lock: {err or 'OK'}")
sys.exit(1 if err else 0)
