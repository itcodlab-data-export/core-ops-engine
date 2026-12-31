"""python -m core_os.shift_parity_guard [--root DIR]   prints one JSON report; exit 0 only when the tree is clean.

Reads files only. CI, tenants and the kill switch live outside the tree; activation_checklist takes them as facts.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import feed_parity, hygiene_ledger, network_audit


def report(root: Path) -> dict:
    hygiene, feeds, network = hygiene_ledger.status(root), feed_parity.review(root), network_audit.review(root)
    clean = (not hygiene_ledger.blocking(hygiene) and all(f["status"] == "OK" for f in feeds.values())
             and all(n["status"] in ("NEEDS_APPROVAL", "APPROVED") for n in network.values()))
    return {"clean": clean, "hygiene": hygiene, "feeds": feeds, "network": network}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="core_os.shift_parity_guard")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent.parent)
    result = report(parser.parse_args(argv).root)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
