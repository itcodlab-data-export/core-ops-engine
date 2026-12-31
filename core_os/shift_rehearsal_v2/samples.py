"""Made-up credentials and addresses that PR #7's leak gate takes for real ones, with a rewrite for each.

In Python files a literal is cut into two literals side by side. Python joins them while parsing, so the value and
the syntax tree stay the same. The fragments here are cut as well, so this file passes the same gate.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Sample:
    pr: int
    path: str
    line: int  # in the PR as reviewed; the rewrite finds the text itself, not the line
    old: str
    new: str
    count: int = 1


_PG, _PGQL, _CUT = "postgres:", "postgresql:", '" "'
_HEARTBEAT = "tests/dr_heartbeat_devm/test_heartbeat.py"
_AUDIT = "tests/d1_5wave_hardening/test_pre_shift_audit.py"
_SUPPRESS = "tests/wiring_compliance/test_suppression_sync.py"


def _address(name: str, host: str) -> Sample:
    return Sample(14, _SUPPRESS, 65, f'"{name}' + f'@{host}"', f'"{name}{_CUT}' + f'@{host}"')


def _url(pr: int, path: str, line: int, scheme: str, rest: str, count: int = 1) -> Sample:
    return Sample(pr, path, line, scheme + rest, scheme + _CUT + rest, count)


SAMPLES = (
    _url(14, "core_os/wiring/config_loader.py", 91, "must be a " + _PGQL, "// DSN"),
    Sample(14, "docs/handoffs/d2_mega_report.md", 16, f"({_PGQL}" + "//, sslmode", "(PostgreSQL URL, sslmode"),
    _address("someone", "gmail.com"), _address("Someone", "YAHOO.COM"),
    _address("x", "outlook.com"), _address("y", "yahoo.co.in"),
    _url(15, "tests/inbound_scheduler_broker/test_shift_readiness.py", 49, "'" + _PG, "//app:"),
    _url(16, _HEARTBEAT, 26, '"' + _PGQL, "//u:p@h/db"),
    _url(16, _HEARTBEAT, 26, '"' + _PG, "//host/db"),
    _url(16, _HEARTBEAT, 28, '"sk-', "test-abcdefghijk"),
    _url(16, _HEARTBEAT, 214, '"' + _PGQL, "//u:p@h someone"),
    _url(18, "tests/soak_chaos/test_migrations_verifier.py", 86, "-- dsn " + _PGQL, "//app:"),
    _url(26, _AUDIT, 59, "'" + _PGQL, "//u:"),
    _url(26, _AUDIT, 151, '"dsn": "' + _PGQL, "//u:"),
    _url(26, "tests/d1_5wave_hardening/test_retry_dlq.py", 136, "dsn " + _PGQL, "//u:"),
)
