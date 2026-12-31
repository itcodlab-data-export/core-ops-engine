"""Wave 3: bounded retry with jitter, never-retry short circuit, scrubbed replay-safe DLQ,
and the guarded runners around the copy linter, footer builder and audit."""
from __future__ import annotations

import random
import threading

import pytest

from core_os.errors import BlindRetryRefused, EACUnavailable, StaleWorkerError
from core_os.hardening_gates.dlq_and_retry import OK, QUARANTINED, REFUSED, GateRunner, redacted_error
from core_os.hardening_gates.errors import PayloadRejected, QuarantineFull
from core_os.hardening_gates.quarantine import Quarantine
from core_os.hardening_gates.retry import RetryPolicy, backoff_delay, retry_call
from core_os.spam_linter.footer_builder import FooterParts
from core_os.spam_linter.violations import LintBlocked, LintReport

FOOTER = ('Asha Rao, IT Code Lab\n1 Example Street, Example City 000000\n'
          'Not the right person, or not interested? Reply "no thanks" and I will not email you again.')


class Flaky:
    def __init__(self, fails: int, exc: type[BaseException] = TimeoutError):
        self.calls, self.fails, self.exc = 0, fails, exc

    def __call__(self):
        self.calls += 1
        if self.calls <= self.fails:
            raise self.exc("transient, host=db.internal token=" + "x" * 30)
        return "done"


def runner(max_attempts=3, capacity=100):
    slept = []
    q = Quarantine(clock=lambda: 1000.0, capacity=capacity)
    return GateRunner(q, RetryPolicy(max_attempts=max_attempts, base_s=1, cap_s=8), sleep=slept.append,
                      rng=random.Random(7)), q, slept


@pytest.mark.parametrize("kw", [{"max_attempts": 0}, {"max_attempts": 11}, {"base_s": 0}, {"base_s": 5, "cap_s": 1},
                                {"cap_s": 301}])
def test_policy_bounds(kw):
    with pytest.raises(ValueError):
        RetryPolicy(**kw)


def test_backoff_is_bounded_jittered_and_deterministic():
    p = RetryPolicy(max_attempts=10, base_s=1, cap_s=8)
    a = [backoff_delay(n, p, random.Random(42)) for n in range(10)]
    b = [backoff_delay(n, p, random.Random(42)) for n in range(10)]
    assert a == b
    rng = random.Random(1)
    for n in range(10):
        for _ in range(50):
            assert 0 <= backoff_delay(n, p, rng) <= min(8, 2 ** n)


def test_transient_error_retried_then_succeeds():
    slept = []
    out = retry_call(Flaky(2), RetryPolicy(max_attempts=3, base_s=1, cap_s=8), sleep=slept.append,
                     rng=random.Random(3))
    assert out.value == "done" and out.attempts == 3 and len(slept) == 2 and out.slept == tuple(slept)


def test_attempts_are_capped():
    fn = Flaky(99)
    with pytest.raises(TimeoutError):
        retry_call(fn, RetryPolicy(max_attempts=4, base_s=1, cap_s=2), sleep=lambda s: None, rng=random.Random(0))
    assert fn.calls == 4


@pytest.mark.parametrize("exc", [StaleWorkerError("j", 1), BlindRetryRefused("x"), EACUnavailable("x"),
                                 PayloadRejected("f", "r"), LintBlocked(LintReport(()))])
def test_decision_errors_are_never_retried(exc):
    calls = []

    def fn():
        calls.append(1)
        raise exc

    with pytest.raises(type(exc)):
        retry_call(fn, RetryPolicy(max_attempts=5, base_s=1, cap_s=2), sleep=lambda s: None, rng=random.Random(0))
    assert calls == [1]


def test_unlisted_errors_are_not_retried():
    fn = Flaky(1, exc=ValueError)
    with pytest.raises(ValueError):
        retry_call(fn, RetryPolicy(), sleep=lambda s: None, rng=random.Random(0))
    assert fn.calls == 1


def test_guarded_copy_lint_ok_and_refused():
    r, q, slept = runner()
    ok = r.lint_copy("m1", "Quick question", " ".join(["word"] * 50), FOOTER)
    assert ok.status == OK and ok.value.ok and ok.attempts == 1
    bad = r.lint_copy("m2", "FREE stuff!", "short https://example.com", None)
    assert bad.status == REFUSED and bad.error_code == "LintBlocked" and bad.attempts == 1
    assert "SUBJECT_EXCLAMATION" in bad.error_text and "example.com" not in bad.error_text
    assert len(q) == 0 and slept == []  # a content decision is not a failure: no DLQ, no retry


def test_guarded_footer():
    r, q, _ = runner()
    good = r.footer("f1", FooterParts("Asha Rao", "IT Code Lab", "1 Example Street, Example City 000000"))
    bad = r.footer("f2", FooterParts("Asha Rao", "None", "1 Example Street, Example City 000000"))
    assert good.status == OK and good.value.endswith("again.") and bad.status == REFUSED and len(q) == 0


def test_transient_failure_exhausts_into_dlq_with_scrubbed_payload_and_error():
    r, q, slept = runner(max_attempts=3)
    fn = Flaky(99)
    res = r.guarded_run("pre_shift_audit", "a1", {"note": "owner lee" + "@" + "realmail.com",
                                                  "api_key": "k" * 30}, fn)
    assert res.status == QUARANTINED and res.attempts == 3 and fn.calls == 3 and len(slept) == 2
    assert res.error_code == "TimeoutError" and "x" * 30 not in res.error_text and "token=[SECRET]" in res.error_text
    [item] = q.items()
    assert item.reason_code == "pre_shift_audit:timeouterror" and item.payload == {"note": "owner [EMAIL]",
                                                                                   "api_key": "[REDACTED]"}


def test_unexpected_error_is_quarantined_not_retried():
    r, q, _ = runner()
    fn = Flaky(5, exc=KeyError)
    res = r.audit("a2", fn)
    assert res.status == QUARANTINED and fn.calls == 1 and len(q) == 1


def test_unknown_engine_refused():
    r, _, _ = runner()
    with pytest.raises(ValueError):
        r.guarded_run("spintax_engine", "x", {}, lambda: 1)


def test_redacted_error_caps_and_scrubs():
    code, text = redacted_error(RuntimeError("dsn postgresql://u:" + "pw123456" + "@db/x " + "y" * 500))
    assert code == "RuntimeError" and "pw123456" not in text and len(text) <= 160


def test_quarantine_is_idempotent_and_replay_safe():
    q = Quarantine(clock=lambda: 5.0)
    a = q.put("job-1", "copy_linter:timeouterror", {"k": 1}, event_id="ev-1")
    again = q.put("job-1", "copy_linter:timeouterror", {"k": 1}, event_id="ev-1")
    assert again is a and a.failures == 1 and len(a.record_id) == 64
    q.put("job-1", "copy_linter:connectionerror", {"k": 1}, event_id="ev-2")
    assert a.failures == 2 and a.reasons == ["copy_linter:timeouterror", "copy_linter:connectionerror"]
    released = q.release("job-1")
    assert released is a and len(q) == 0
    assert q.put("job-1", "copy_linter:timeouterror", {"k": 1}, event_id="ev-1") is None  # no resurrection
    with pytest.raises(KeyError):
        q.release("job-1")


def test_record_id_is_stable():
    a = Quarantine(clock=lambda: 1.0).put("i", "x:y", {"b": 2, "a": 1})
    b = Quarantine(clock=lambda: 9.0).put("i", "x:y", {"a": 1, "b": 2})
    assert a.record_id == b.record_id


def test_quarantine_full_fails_closed_and_does_not_burn_event():
    q = Quarantine(clock=lambda: 1.0, capacity=1)
    q.put("a", "x:y", {})
    with pytest.raises(QuarantineFull):
        q.put("b", "x:y", {}, event_id="ev-b")
    q.release("a")
    assert q.put("b", "x:y", {}, event_id="ev-b") is not None  # the refused event can still be stored later


@pytest.mark.parametrize("item_id,reason", [("", "x:y"), (None, "x:y"), ("a", "Free text with spaces"),
                                            ("a", ""), ("a", "UPPER")])
def test_quarantine_input_validation(item_id, reason):
    with pytest.raises(PayloadRejected):
        Quarantine(clock=lambda: 1.0).put(item_id, reason, {})


def test_quarantine_capacity_must_be_positive():
    with pytest.raises(ValueError):
        Quarantine(clock=lambda: 1.0, capacity=0)


def test_quarantine_concurrent_puts_keep_one_record_per_item():
    q = Quarantine(clock=lambda: 1.0)

    def worker(n):
        for i in range(50):
            q.put(f"item-{i % 10}", "x:y", {"n": n}, event_id=f"w{n}-{i}")

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(q) == 10 and sum(i.failures for i in q.items()) == 8 * 50
