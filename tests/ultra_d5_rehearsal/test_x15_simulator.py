"""Wave 2: deterministic X15 Sent-folder rehearsal state machine."""
import pytest

from core_os.deliverability_rehearsal import ABSENT, REQUIRED, SENT, SimulatedSentFolder, X15Rehearsal
from core_os.deliverability_rehearsal.x15_simulator import ProbeTimeout

from .support import F, M, NOW

ACCT, RCPT = "acct-1", "rcpt-token-1"
MID = F.message_id(1)


def rehearsal(folder=None, **kw):
    return X15Rehearsal(folder or SimulatedSentFolder(), ACCT, MID, RCPT, NOW, **kw)


def test_found_in_sent_confirms():
    f = SimulatedSentFolder()
    f.deliver(ACCT, MID, RCPT)
    step = rehearsal(f).check(NOW + M)
    assert (step.state, step.reason, step.escalate) == (SENT, "FOUND_IN_SENT", False)


@pytest.mark.parametrize("minutes", [0, 1, 10, 29])
def test_within_grace_waits(minutes):
    step = rehearsal().check(NOW + minutes * M)
    assert (step.state, step.reason, step.escalate) == (REQUIRED, "WITHIN_GRACE_WINDOW", False)


@pytest.mark.parametrize("minutes", [30, 31, 120, 1440])
def test_absent_after_grace(minutes):
    step = rehearsal().check(NOW + minutes * M)
    assert (step.state, step.reason) == (ABSENT, "ABSENT_AFTER_GRACE")


@pytest.mark.parametrize("call", [1, 2, 3])
def test_timeout_fails_closed_and_escalates(call):
    f = SimulatedSentFolder(fail_calls={call})
    r = rehearsal(f)
    steps = r.run([NOW + n * M for n in range(1, 4)])
    bad = steps[call - 1]
    assert (bad.state, bad.reason, bad.escalate) == (REQUIRED, "PROBE_TIMEOUT", True)


def test_timeout_after_grace_never_becomes_absent():
    step = rehearsal(SimulatedSentFolder(fail_calls={1})).check(NOW + 90 * M)
    assert step.state == REQUIRED and step.escalate


def test_garbage_answer_fails_closed():
    step = rehearsal(SimulatedSentFolder(garbage_calls={1})).check(NOW + 90 * M)
    assert (step.state, step.reason, step.escalate) == (REQUIRED, "PROBE_ANSWER_INVALID", True)


class Exploding(SimulatedSentFolder):
    def probe(self, account, message_id):
        raise RuntimeError("socket closed")


def test_any_probe_error_fails_closed():
    step = rehearsal(Exploding()).check(NOW + 90 * M)
    assert (step.state, step.reason, step.escalate) == (REQUIRED, "PROBE_ERROR:RuntimeError", True)


def test_recipient_mismatch_never_confirms():
    f = SimulatedSentFolder()
    f.deliver(ACCT, MID, "someone-else")
    step = rehearsal(f).check(NOW + 90 * M)
    assert (step.state, step.reason, step.escalate) == (REQUIRED, "RECIPIENT_MISMATCH", True)


def test_other_account_or_message_is_not_a_match():
    f = SimulatedSentFolder()
    f.deliver("acct-2", MID, RCPT)
    f.deliver(ACCT, F.message_id(2), RCPT)
    assert rehearsal(f).check(NOW + 90 * M).state == ABSENT


def test_sent_is_terminal():
    f = SimulatedSentFolder()
    f.deliver(ACCT, MID, RCPT)
    r = rehearsal(f)
    r.check(NOW + M)
    f.messages.clear()
    f.fail_calls.add(2)
    later = r.check(NOW + 90 * M)
    assert (later.state, later.reason) == (SENT, "ALREADY_CONFIRMED_SENT") and f.calls == 1


def test_waiting_then_found_moves_to_sent():
    f = SimulatedSentFolder()
    r = rehearsal(f)
    assert r.check(NOW + 5 * M).state == REQUIRED
    f.deliver(ACCT, MID, RCPT)
    assert r.check(NOW + 10 * M).state == SENT
    assert [s.state for s in r.history] == [REQUIRED, SENT]


def test_late_arrival_after_absent_is_a_conflict():
    f = SimulatedSentFolder()
    r = rehearsal(f)
    assert r.check(NOW + 40 * M).state == ABSENT
    f.deliver(ACCT, MID, RCPT)
    step = r.check(NOW + 50 * M)
    assert (step.state, step.reason, step.escalate) == (REQUIRED, "LATE_ARRIVAL_CONFLICT", True)


def test_absent_stays_absent_while_nothing_arrives():
    r = rehearsal()
    assert [s.state for s in r.run([NOW + 40 * M, NOW + 60 * M, NOW + 600 * M])] == [ABSENT] * 3


def test_run_sorts_times_and_is_deterministic():
    times = [NOW + 40 * M, NOW + 5 * M, NOW + 20 * M]
    a, b = rehearsal().run(times), rehearsal().run(list(reversed(times)))
    assert a == b and [s.at for s in a] == sorted(times)


@pytest.mark.parametrize("grace_min", [1, 15, 60])
def test_custom_grace(grace_min):
    from datetime import timedelta
    r = rehearsal(grace=timedelta(minutes=grace_min))
    assert r.check(NOW + (grace_min - 1) * M if grace_min > 1 else NOW).state == REQUIRED
    assert r.check(NOW + grace_min * M).state == ABSENT


def test_guards():
    from datetime import timedelta
    with pytest.raises(ValueError):
        X15Rehearsal(SimulatedSentFolder(), ACCT, MID, RCPT, NOW.replace(tzinfo=None))
    with pytest.raises(ValueError):
        rehearsal(grace=timedelta(0))
    with pytest.raises(ValueError):
        rehearsal().check(NOW - M)
    with pytest.raises(ValueError):
        rehearsal().check(NOW.replace(tzinfo=None))
    assert issubclass(ProbeTimeout, Exception)
