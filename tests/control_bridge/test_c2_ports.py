"""The control plane API adapters, with stand-ins for the api package (it is not on this branch)."""
from __future__ import annotations

import types

import pytest

from core_os.control_bridge import c2_ports, errors
from core_os.control_bridge.audit_store import Intent

from .support import REVIEW_TOKEN, FakeApprovals, bridge, dispatch, healthy


class Schemas:
    """Every model name becomes a plain record with the fields it was given."""
    def __getattr__(self, name):
        return lambda **fields: types.SimpleNamespace(**fields)


PORTS = types.SimpleNamespace(ControlServices=lambda **slots: types.SimpleNamespace(**slots))
ERRORS = types.SimpleNamespace(Unauthenticated=errors.Unauthenticated, Forbidden=errors.Forbidden, NotFound=errors.NotFound,
                               Conflict=errors.Conflict, Expired=errors.Expired, ServiceUnavailable=errors.BridgeError)
ASK = Intent("X", "job-1", "control:admin", "ADMIN", "checked")


def services(b):
    return c2_ports.build_services(b, PORTS, Schemas(), ERRORS)


def test_only_wired_services_are_plugged_in(db):
    assert set(vars(services(bridge()))) == {"clock"}
    assert set(vars(services(bridge(db)))) == {"clock", "overview", "kill_switch", "gate_state", "channels", "reconciliation", "ops"}
    assert {"approvals", "sync_push"} <= set(vars(services(bridge(db, approvals=FakeApprovals(), sync_push=lambda: True))))


def test_overview_gateway_is_never_better_than_the_feed(db):
    assert services(bridge(db)).overview.read().gateway.state == "UNKNOWN"
    assert services(bridge(db, watchdog=healthy)).overview.read().gateway.state == "HEALTHY"
    stale = services(bridge(db, watchdog=lambda: healthy(heartbeat_at=None))).overview.read().gateway
    assert (stale.state, stale.reason) == ("UNKNOWN", "HEARTBEAT_STALE")


def test_channel_pause_is_refused_because_nothing_enforces_it(db):
    with pytest.raises(errors.BridgeError, match="CHANNEL_PAUSE_NOT_ENFORCED"):
        services(bridge(db)).gate_state.set_paused("mail", True, ASK)


def test_resolve_checks_the_provider_again(db):
    key = dispatch(db, 1, TimeoutError())
    port = services(bridge(db, provider_check=lambda j, k: "NOT_SENT")).reconciliation
    with pytest.raises(errors.Conflict, match="PROVIDER_CHECK_DISAGREES"):
        port.resolve("job-1", key, "CONFIRMED", ASK)
    assert port.resolve("job-1", key, "ABORTED", ASK).target == "job-1"
    assert port.find("job-1").resolution_audit is None or port.find("job-1").state == "ABORTED"
    with pytest.raises(errors.Conflict, match="ALREADY_RESOLVED"):
        port.resolve("job-1", key, "ABORTED", ASK)


def test_approvals_and_onboarding(db):
    s = services(bridge(db, approvals=FakeApprovals(), onboarding=lambda c, a, who: ("onb-1", "PENDING_OWNER_AUTH")))
    assert s.approvals.tickets()[0].ticket_id == "t-1"
    assert s.approvals.act("t-1", "REQUEST_TOKEN", None, ASK).review_token == REVIEW_TOKEN
    with pytest.raises(errors.Forbidden):
        s.approvals.act("t-1", "APPROVE", "wrong", ASK)
    assert s.approvals.act("t-1", "APPROVE", REVIEW_TOKEN, ASK).state == "APPROVED"
    assert s.approvals.act("t-1", "ABORT_RELEASE_LOCKS", None, ASK).locks_released is True
    assert s.channels.start_onboarding("mail", "acct-1", ASK).onboarding_id == "onb-1"
    with pytest.raises(errors.BridgeError, match="SERVICE_NOT_CONFIGURED"):
        services(bridge(db)).channels.start_onboarding("mail", "acct-1", ASK)
