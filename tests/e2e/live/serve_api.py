"""Serves the real C2 app (auth, routers, models, core_os policy) on 127.0.0.1:8000 for live-smoke.spec.ts.

Default mode: C2's own in-memory test ports, so live-smoke.spec.ts sees stable fixture data.
POST /test/reset  -> fresh state. POST /test/reset?bare=1 -> no services at all.

E2E_API_MODE=bridge: the production composition instead (api/live.py): C2 routers on the live control bridge
and the seven extended feeds, over a real PostgreSQL database named by E2E_BRIDGE_DSN (migrated on start).
"""
import os
from pathlib import Path

import uvicorn
from fastapi import FastAPI

from api.auth import AuthConfig
from api.control_plane import create_app
from api.ports import ControlServices
from tests.api import fakes, fakes_people
from tests.api.conftest import ENV


def services(bare: bool) -> ControlServices:
    if bare:
        return ControlServices()
    audit = fakes.Audit()
    return ControlServices(
        overview=fakes.Overview(), kill_switch=fakes.KillSwitch(audit), sync_push=fakes.SyncPush(),
        gate_state=fakes.GateState(audit), reconciliation=fakes.Reconciliation(audit),
        approvals=fakes_people.Approvals(audit), channels=fakes_people.Channels(audit), ops=fakes_people.Ops(),
        clock=lambda: fakes.NOW)


def build() -> FastAPI:
    app = create_app(services(bare=False), AuthConfig.from_env(ENV))

    @app.post("/test/reset")
    def reset(bare: bool = False) -> dict[str, bool]:
        app.state.services = services(bare)
        return {"bare": bare}
    return app


def build_bridge(dsn: str) -> FastAPI:
    from api.live import create_live_app
    from core_os.control_bridge import ControlBridge, ExternalPorts
    from core_os.db import Database, apply_migrations

    db = Database(dsn)
    apply_migrations(db)
    channels = Path(__file__).resolve().parents[3] / "channels"
    return create_live_app(ControlBridge(db, ExternalPorts(), channels_dir=channels), env=ENV)


if __name__ == "__main__":
    bridge_mode = os.environ.get("E2E_API_MODE") == "bridge"
    app = build_bridge(os.environ["E2E_BRIDGE_DSN"]) if bridge_mode else build()
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")
