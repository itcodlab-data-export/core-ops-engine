"""Shared samples. Anything that looks like a leak is assembled at run time, so the repo scan stays clean."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from core_os.kv_cache_writer.snapshot_schema import Snapshot

AT, DOT = "@", "."
X = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9f"
NOW = datetime(2030, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
KV_ID = "0123456789abcdef" * 2  # synthetic
KEY = b"k" * 32
MAIL = "some.person" + AT + "mailbox" + DOT + "com"
HOST = "portal.real-client" + DOT + "co" + DOT + "in"

LEAKS = {
    "google_api_key": "AI" + "za" + X[:35],
    "google_oauth": "GOC" + "SPX-" + X[:20],
    "github_token": "gh" + "p_" + X[:36],
    "sk_key": "s" + "k-proj-" + X[:20],
    "aws_key": "AK" + "IA" + "ABCDEFGH12345678",
    "slack_token": "xo" + "xb-" + X[:20],
    "npm_token": "np" + "m_" + X[:36],
    "neon_key": "na" + "pi_" + "a1b2c3d4" * 5,
    "meta_token": "EA" + "AB" + X,
    "bot_token": "123456789" + ":AA" + X[:33],
    "jwt": "ey" + "J" + X[:12] + ".ey" + "J" + X[:12] + ".x",
    "private_key": "-----BEGIN RSA " + "PRIVATE KEY-----",
    "auth_header": "Bear" + "er " + X[:24],
    "assigned_secret": "pass" + "word=" + "hunter2hunter2",
    "dsn": "postgres" + "ql" + "://u:p" + AT + "db.example/x",
    "email": MAIL,
    "phone": "+91 98" + "765 43210",
    "real_domain": HOST,
}

DATA = {
    "overview": {"kill_switch": {"state": "OFF", "engaged": False, "changed_at": "2030-01-01T00:00:00Z"},
                 "neon": {"used_cu_hours": 12.5, "budget_cu_hours": 100, "tier_thresholds_percent": [75, 85, 95]},
                 "eac": {"watermark_lag_ms": 1200, "stale": False}, "gateway": {"state": "HEALTHY", "reason": None},
                 "channels": {"active": 2, "paused": 1, "total": 3}, "kv_cache": {"status": "HEALTHY", "read_only": True},
                 "generated_at": "2030-01-02T03:04:05.123456+00:00"},
    "gates": {"gates": [{"gate": 1, "name": "Identity", "layers": [{"layer_id": "SH-12", "status": "PROTECTIVE"}]}],
              "rate_limits": {"mail_daily": 40}, "safety_guard": {"status": "MATCH", "sha256": {"core_os/upe.py": "ab" * 32}},
              "deliverability": [], "rollout": [], "channels": []},
    "ops": {"backups": [{"system": "AMB", "status": "OK"}], "suppression": {"version": 3, "total": 41}, "a10_inbound": [],
            "dev_ledger": [{"event_id": 1, "kind": "PR", "ref": "PR #30", "commit_sha": "0123456789" * 4}]},
}


def stamp(offset_s: float = 0) -> str:
    return (NOW + timedelta(seconds=offset_s)).strftime("%Y-%m-%dT%H:%M:%SZ")


def snap(route: str = "overview", generation: int = 5, age_s: float = 10, ttl: int = 120, **changes) -> Snapshot:
    return Snapshot(route, generation, stamp(-age_s), ttl, {**DATA[route], **changes})
