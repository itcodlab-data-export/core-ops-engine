"""Wave 2: deterministic freeze / hold directives on failed verification or strikes."""
from __future__ import annotations

import pytest

from core_os import safety_guard
from core_os.onboarding_verifier.quarantine_hooks import (FREEZE, HOLD, NONE, RETIRE, Directive,
                                                          VerificationEvent, evaluate, evaluate_all)

from .helpers_ultra import DAY, HOUR, NOW, ref

A, B = ref("account-a"), ref("account-b")


def ev(kind="otp", ok=False, at=NOW - HOUR, acct=A, ch="email"):
    return VerificationEvent(acct, ch, kind, ok, at)


def test_clean_account_no_directive():
    d = evaluate(A, [ev(ok=True), ev("2fa", ok=True)], NOW)
    assert d.action == NONE and not d.blocks_activity and d.strikes == 0


def test_no_events_is_verified():
    assert evaluate(A, [], NOW).action == NONE


@pytest.mark.parametrize("kind", ["otp", "2fa"])
def test_first_strike_holds_72h(kind):
    d = evaluate(A, [ev(kind)], NOW)
    assert d.action == HOLD and d.strikes == 1
    assert d.until_ms == NOW - HOUR + safety_guard.CEILINGS["strike_1_hours"] * HOUR


def test_second_strike_holds_336h():
    d = evaluate(A, [ev(at=NOW - 3 * HOUR), ev("2fa", at=NOW - HOUR)], NOW)
    assert d.action == HOLD and d.strikes == 2 and d.until_ms == NOW - HOUR + 336 * HOUR


def test_third_strike_retires():
    d = evaluate(A, [ev(at=NOW - i * HOUR) for i in (1, 2, 3)], NOW)
    assert d.action == RETIRE and d.until_ms is None and d.blocks_activity


@pytest.mark.parametrize("ok", [True, False])
def test_secret_broker_failure_freezes_regardless(ok):
    events = [ev(ok=ok), ev("secret_broker", ok=False)]
    d = evaluate(A, events, NOW)
    assert d.action == FREEZE and d.until_ms is None and d.reason == "secret broker verification failed"


def test_secret_broker_success_is_fine():
    assert evaluate(A, [ev("secret_broker", ok=True)], NOW).action == NONE


def test_success_does_not_erase_strike():
    d = evaluate(A, [ev(at=NOW - 2 * HOUR), ev(ok=True, at=NOW - HOUR)], NOW)
    assert d.action == HOLD and d.strikes == 1


def test_old_failures_leave_the_window():
    old = NOW - (safety_guard.CEILINGS["strike_window_days"] * DAY) - 1
    assert evaluate(A, [ev(at=old)] * 3, NOW).action == NONE


def test_served_hold_keeps_strike_count():
    at = NOW - 73 * HOUR
    d = evaluate(A, [ev(at=at)], NOW)
    assert d.action == NONE and d.strikes == 1 and "served" in d.reason


@pytest.mark.parametrize("extra,action", [(1, HOLD), (2, RETIRE), (3, RETIRE)])
def test_shield_strikes_add_up(extra, action):
    assert evaluate(A, [ev()], NOW, extra_strikes=extra).action == action


def test_extra_strikes_alone_hold_from_now():
    d = evaluate(A, [], NOW, extra_strikes=1)
    assert d.action == HOLD and d.until_ms == NOW + 72 * HOUR


@pytest.mark.parametrize("bad", [
    VerificationEvent(A, "sms", "otp", False, NOW - 1),
    VerificationEvent(A, "meta", "otp", False, NOW - 1),
    VerificationEvent(A, "email", "sms_code", False, NOW - 1),
    VerificationEvent(A, "email", "otp", 0, NOW - 1),
    VerificationEvent(A, "email", "otp", False, NOW + 1),
    VerificationEvent(A, "email", "otp", False, -5),
    VerificationEvent(A, "email", "otp", False, True),
])
def test_malformed_event_freezes(bad):
    d = evaluate(A, [bad], NOW)
    assert d.action == FREEZE and d.reason == "malformed verification event"


@pytest.mark.parametrize("now,extra", [(True, 0), (NOW, -1), (NOW, True), ("now", 0)])
def test_malformed_inputs_freeze(now, extra):
    assert evaluate(A, [], now, extra_strikes=extra).action == FREEZE


@pytest.mark.parametrize("raw", ["owner@example.com", "ABC", A.upper(), A[:-1], 123, ""])
def test_raw_or_bad_reference_refused(raw):
    with pytest.raises(ValueError):
        evaluate(raw, [], NOW)


def test_other_accounts_ignored():
    assert evaluate(A, [ev(acct=B), ev("secret_broker", acct=B)], NOW).action == NONE


def test_directive_is_order_independent_and_deterministic():
    events = [ev(at=NOW - 3 * HOUR), ev("2fa", at=NOW - HOUR, ch="meta_official_api")]
    d1, d2 = evaluate(A, events, NOW), evaluate(A, list(reversed(events)), NOW)
    assert d1 == d2 and len(d1.directive_id) == 64


def test_directive_id_changes_with_outcome():
    assert evaluate(A, [ev()], NOW).directive_id != evaluate(A, [], NOW).directive_id
    assert evaluate(A, [], NOW).directive_id != evaluate(B, [], NOW).directive_id


def test_directive_is_immutable():
    d = evaluate(A, [], NOW)
    with pytest.raises(AttributeError):
        d.action = FREEZE  # type: ignore[misc]
    assert isinstance(d, Directive)


def test_evaluate_all_groups_and_sorts():
    out = evaluate_all([ev(acct=B), ev("secret_broker", acct=A)], NOW)
    assert [d.account_ref for d in out] == sorted([A, B])
    assert {d.account_ref: d.action for d in out} == {A: FREEZE, B: HOLD}


def test_evaluate_all_rejects_raw_reference():
    with pytest.raises(ValueError):
        evaluate_all([VerificationEvent("owner@example.com", "email", "otp", False, NOW - 1)], NOW)


def test_input_events_not_mutated():
    events = [ev(at=NOW - HOUR), ev(at=NOW - 2 * HOUR)]
    snapshot = list(events)
    evaluate(A, events, NOW)
    assert events == snapshot
