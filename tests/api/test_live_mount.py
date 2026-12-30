"""The live composition: C2 routers on the control bridge plus the extended feeds, on real PostgreSQL."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.live import create_live_app
from core_os.control_bridge import ControlBridge, ExternalPorts

from .conftest import BASE, ENV

ROOT = Path(__file__).resolve().parents[2]
CORE_READS = ("overview", "gates", "reconciliation", "channels", "ops")
EXTENDED = ("status", "channel-validation", "strikes", "gate-matrix", "rate-limits", "watchdog", "suppression")
TOKENS = {"ADMIN": "CONTROL_API_TOKEN", "OPERATOR": "CONTROL_API_TOKEN_OPERATOR", "AUDITOR": "CONTROL_API_TOKEN_AUDITOR"}


def live_client(db, role: str | None = "ADMIN") -> TestClient:
    app = create_live_app(ControlBridge(db, ExternalPorts(), channels_dir=ROOT / "channels"), env=ENV)
    headers = {"Authorization": f"Bearer {ENV[TOKENS[role]]}"} if role else {}
    return TestClient(app, base_url="http://api.test" + BASE, headers=headers, raise_server_exceptions=False)


@pytest.mark.parametrize("path", CORE_READS)
def test_core_reads_answer_from_the_real_database(db, path):
    r = live_client(db, "AUDITOR").get(f"/{path}")
    assert r.status_code == 200, (path, r.text)
    assert r.headers["cache-control"] == "no-store"


def test_unwired_port_is_a_clean_503_not_fake_data(db):
    r = live_client(db).get("/approvals")  # no approvals port passed in
    assert r.status_code == 503 and r.json()["error"]["code"]


@pytest.mark.parametrize("feed", EXTENDED)
def test_extended_feeds_are_mounted_and_readable(db, feed):
    r = live_client(db, "AUDITOR").get(f"/extended/{feed}")
    assert r.status_code == 200, (feed, r.text)


@pytest.mark.parametrize("path", [*CORE_READS, *(f"extended/{f}" for f in EXTENDED)])
def test_every_mounted_read_needs_a_token(db, path):
    assert live_client(db, None).get(f"/{path}").status_code == 401


def test_missing_tokens_fail_closed(db):
    app = create_live_app(ControlBridge(db), env={})
    r = TestClient(app, base_url="http://api.test" + BASE, raise_server_exceptions=False).get(
        "/overview", headers={"Authorization": "Bearer " + "y" * 40})
    assert r.status_code == 403


def test_dashboard_proxy_allows_exactly_the_mounted_reads(db):
    text = (ROOT / "apps/dashboard/src/lib/proxy.ts").read_text(encoding="utf-8")
    gets = re.findall(r'\["GET", /\^\\/(.*?)\$/\]', text)
    names = {f"{prefix}{n}" for g in gets
             for prefix, body in [(("extended/" if g.startswith("extended") else ""),
                                   re.sub(r"^extended\\/", "", g))]
             for n in re.sub(r"^\(\?:|\)$", "", body).split("|")}
    schema = live_client(db).app.openapi()["paths"]
    app_paths = {p.removeprefix(BASE + "/") for p, ops in schema.items() if "get" in ops and p.startswith(BASE)}
    assert names == {"approvals", *CORE_READS, *(f"extended/{f}" for f in EXTENDED)}
    assert names <= app_paths
