"""Live composition root: the control plane API on real core data.

    app = create_live_app(ControlBridge(database, ExternalPorts(...)), env=os.environ)

The C2 routers get their services from the control bridge (core tables plus the ports that are wired), and the
seven extended feeds are mounted under /api/v1/control/extended. Both layers read the same CONTROL_API_TOKEN*
values from env; a missing or weak token stops the app before it serves anything (fail closed).
"""
from __future__ import annotations

import os
from typing import Mapping

from fastapi import FastAPI

from core_os.control_bridge import ControlBridge
from core_os.control_bridge.ports import ExternalPorts
from core_os.control_bridge.auth import AuthConfig as BridgeAuthConfig
from core_os.control_bridge.c2_ports import build_services
from core_os.control_bridge.extended_router import create_extended_router

from . import errors, ports, schemas
from .auth import AuthConfig
from .control_plane import create_app


def create_live_app(bridge: ControlBridge, env: Mapping[str, str] | None = None) -> FastAPI:
    env = os.environ if env is None else env
    app = create_app(build_services(bridge, ports, schemas, errors), AuthConfig.from_env(env))
    app.include_router(create_extended_router(bridge, BridgeAuthConfig.from_env(env)))
    return app


def signal_ports(database, **other) -> ExternalPorts:
    """ExternalPorts whose Neon CU, watchdog and backup ports read telemetry_signals (fail closed when stale)."""
    from core_os.telemetry.live_signals import external_ports
    return ExternalPorts(**{**external_ports(database), **other})
