#!/usr/bin/env python3
"""Read-only smoke check of a live installation. Sends nothing, changes nothing, prints names and verdicts only.

Mode is detected from the environment:
  SANDBOX     none of the variables is set: nothing is contacted, the cutover commands are printed (exit 0)
  INCOMPLETE  some are set: a half-configured system is a failure (exit 1)
  LIVE        all are set: database (read-only transaction, kill switch must be ON), signed EAC answer, control API
              health and the KV namespace id are checked (exit 0 only when every check passes)
Run from the repo root: python tools/live_smoke.py
"""
from __future__ import annotations

import os
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator, Mapping

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import psycopg  # noqa: E402
from psycopg.rows import dict_row  # noqa: E402

from core_os.db import migration_files  # noqa: E402
from core_os.eac import HttpEACClient, verdict_of  # noqa: E402
from core_os.kv_cache_writer.store import namespace_problem  # noqa: E402
from core_os.ops_cli.http_wire import HttpWire  # noqa: E402

REQUIRED = ("DATABASE_URL", "CORE_OS_EAC_URL", "EAC_SYNC_TOKEN", "EAC_REVALIDATE_TOKEN", "EAC_ATTEST_KEY",
            "EAC_ALLOWED_ORIGINS", "CONTROL_API_URL", "CONTROL_API_LOCKOUT_KEY", "KV_NAMESPACE_ID")
CUTOVER = ("python tools/live_smoke.py", "python -m core_os.wiring.preflight_check", "python -m core_os.dr_storage.dr_verifier --from drive",
           "cd apps/eac-worker && npx wrangler deploy --dry-run", "cd tests/e2e && npx playwright test --config playwright.live.config.ts")


class SmokeFailed(Exception):
    """A check answered, but not with the safe state. Carries a fixed code."""


@contextmanager
def read_only(dsn: str) -> Iterator[psycopg.Connection]:
    with psycopg.connect(dsn, connect_timeout=10, row_factory=dict_row) as conn:
        conn.read_only = True
        yield conn


def check_database(dsn: str) -> str:
    with read_only(dsn) as conn:
        have = {r["version"] for r in conn.execute("SELECT version FROM schema_migrations").fetchall()}
        if have != {p.stem for p in migration_files()}:
            raise SmokeFailed("MIGRATIONS_DIFFER")
        row = conn.execute("SELECT engaged FROM control_kill_switch WHERE id = 1").fetchone()
    if row is None or row["engaged"] is not True:
        raise SmokeFailed("KILL_SWITCH_NOT_ON")  # smoke runs only while sending is off
    return f"kill switch ON, {len(have)} migrations"


def check_eac(env: Mapping[str, str]) -> str:
    client = HttpEACClient(env["CORE_OS_EAC_URL"], env["EAC_SYNC_TOKEN"], env["EAC_REVALIDATE_TOKEN"],
                           attest_keys={env.get("EAC_ATTEST_KID", "k1"): env["EAC_ATTEST_KEY"]},
                           allowed_origins=env["EAC_ALLOWED_ORIGINS"].split(","), allow_loopback=False)
    if verdict_of(client.revalidate({})) != ("DENY", "BAD_REQUEST"):  # an empty question reads nothing
        raise SmokeFailed("EAC_ANSWER_UNEXPECTED")
    return "signed answer verified"


def check_control_api(env: Mapping[str, str]) -> str:
    wire = HttpWire(env["CONTROL_API_URL"], "smoke-check-without-a-token", allow_private=env.get("CONTROL_API_ALLOW_PRIVATE") == "1")
    if wire.request("GET", "/healthz", None)[0] != 200:
        raise SmokeFailed("HEALTHZ_NOT_200")
    if wire.request("GET", "/api/v1/control/overview", None)[0] not in (401, 429):
        raise SmokeFailed("API_ANSWERS_WITHOUT_LOGIN")
    return "healthy, refuses an unknown token"


def check_settings(env: Mapping[str, str]) -> str:
    if len(env["CONTROL_API_LOCKOUT_KEY"].encode()) < 32:
        raise SmokeFailed("LOCKOUT_KEY_TOO_SHORT")
    problem = namespace_problem(env["KV_NAMESPACE_ID"])
    if problem:
        raise SmokeFailed(problem)
    return "lockout key and KV namespace id are well formed"


def main(env: Mapping[str, str] | None = None) -> int:
    env = os.environ if env is None else env
    present = [name for name in REQUIRED if env.get(name, "").strip()]
    for name in REQUIRED:
        print(f"{'configured    ' if name in present else 'NOT_CONFIGURED'} {name}")
    if len(present) < len(REQUIRED):
        print(f"mode: {'INCOMPLETE' if present else 'SANDBOX'} (nothing was contacted)\nafter cutover, run:")
        print("\n".join(f"  {command}" for command in CUTOVER))
        return 1 if present else 0
    print("mode: LIVE (read-only)")
    checks: dict[str, Callable[[], str]] = {
        "database": lambda: check_database(env["DATABASE_URL"]), "eac": lambda: check_eac(env),
        "control api": lambda: check_control_api(env), "settings": lambda: check_settings(env)}
    failed = 0
    for name, check in checks.items():
        try:
            print(f"PASS {name}: {check()}")
        except Exception as exc:  # noqa: BLE001 - driver text can hold an address or a secret: type or fixed code only
            failed += 1
            print(f"FAIL {name}: {exc if isinstance(exc, SmokeFailed) else type(exc).__name__}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
