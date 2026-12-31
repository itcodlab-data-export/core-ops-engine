"""Pause truth table, the activation order, and the kill switch in the sender that is already on main."""
from __future__ import annotations

from dataclasses import dataclass, replace

import pytest

from core_os import mbc
from core_os.eac import InMemoryEAC
from core_os.shift_parity_guard import activation_checklist as ac
from core_os.shift_parity_guard import pause_contract as pc
from core_os.upe import UPE
from tests import helpers


# ---------------- pause contract ----------------
@dataclass(frozen=True)
class Answer:
    allowed: object
    code: str


def reference(facts):
    return Answer(*pc.expected(facts))


CASES = list(pc.cases())


def test_exactly_one_of_108_cases_may_send():
    assert len(CASES) == 108 and [f for f in CASES if pc.expected(f)[0]] == [pc.CLEAR]
    assert pc.conformance(reference, dict) == []


@pytest.mark.parametrize("fact,value,code", [(f, v, c) for f, codes in pc._CODES.items() for v, c in codes.items()])
def test_each_single_obstacle_blocks_with_its_own_code(fact, value, code):
    assert pc.expected({**pc.CLEAR, fact: value}) == (False, code)


@pytest.mark.parametrize("fact", pc.FACTS)
def test_a_gate_that_ignores_one_fact_is_caught(fact):
    problems = pc.conformance(lambda facts: reference({**facts, fact: pc.CLEAR[fact]}), dict)
    assert problems and all(f"{fact}={pc.CLEAR[fact]}" not in p.split(":")[0].split(",") for p in problems)


@pytest.mark.parametrize("fact", ["kill_switch", "channel_paused", "evidence_conflict"])
def test_a_gate_that_reads_unknown_as_no_is_caught(fact):
    assert pc.conformance(lambda f: reference({**f, fact: False if f[fact] is None else f[fact]}), dict)


@pytest.mark.parametrize("gate", [lambda f: Answer(True, "PAUSE_GATE_CLEAR"), lambda f: Answer(False, "NO"), lambda f: None, lambda f: 1 / 0,
                                  lambda f: Answer(int(pc.expected(f)[0]), pc.expected(f)[1])])
def test_careless_gates_are_caught(gate):
    assert len(pc.conformance(gate, dict)) >= 107


# ---------------- activation ----------------
SHA = "a" * 40
CI = ac.CiRun(SHA, {job: "success" for job in ac.CI_JOBS}, 0)
READY = ac.Facts(hygiene_open=0, network={c: "APPROVED" for c in ac.NETWORK_CLIENTS}, ownership_problems=0, feed_drift=0, merged_sha=SHA,
                 merge_message="Wire everything", ci=CI, active_branches=frozenset({"mail-b1", "mail-b2"}),
                 tenant_rows=(("mail-b1", "tenant-1"), ("mail-b2", "tenant-1")), switch_history=())


def problems(facts):
    return [p for step in ac.evaluate(facts) for p in step.problems]


def test_with_no_facts_everything_is_blocked():
    steps = ac.evaluate(ac.Facts())
    assert len(steps) == 7 and {s.status for s in steps} == {"BLOCKED"} and not ac.may_switch_off(ac.Facts())


@pytest.mark.parametrize("history,state", [((), "READY"), ((True,), "READY"), ((False,), "DONE"), ((True, False), "DONE"), ((True, True, False), "DONE")])
def test_the_switch_goes_off_once(history, state):
    facts = replace(READY, switch_history=history)
    assert ac.evaluate(facts)[-1] == ac.Step("KILL_SWITCH_OFF_ONCE", state) and ac.may_switch_off(facts) is (state == "READY")


@pytest.mark.parametrize("history,code", [
    ((False, False), "MORE_THAN_ONE_OFF"), ((False, True, False), "MORE_THAN_ONE_OFF"), ((False, True), "SWITCHED_ON_AGAIN"),
    (None, "SWITCH_HISTORY_UNKNOWN"), ((0,), "SWITCH_HISTORY_UNKNOWN"), ((None,), "SWITCH_HISTORY_UNKNOWN")])
def test_any_other_history_needs_a_person(history, code):
    facts = replace(READY, switch_history=history)
    assert problems(facts) == [code] and not ac.may_switch_off(facts)


BROKEN = [
    ({"hygiene_open": 1}, "HYGIENE_FINDINGS_OPEN"), ({"hygiene_open": None}, "HYGIENE_UNKNOWN"), ({"hygiene_open": False}, "HYGIENE_UNKNOWN"),
    ({"hygiene_open": -1}, "HYGIENE_UNKNOWN"), ({"network": {**READY.network, "operator CLI": "CHANGES_NEEDED"}}, "NOT_APPROVED operator CLI"),
    ({"network": {**READY.network, "backup storage": "NEEDS_APPROVAL"}}, "NOT_APPROVED backup storage"),
    ({"ownership_problems": 2}, "OWNERSHIP_PROBLEMS"), ({"feed_drift": 1}, "FEED_DRIFT"), ({"feed_drift": None}, "FEEDS_UNKNOWN"),
    ({"merged_sha": None}, "MERGED_SHA_UNKNOWN"), ({"merged_sha": "abc"}, "MERGED_SHA_UNKNOWN"), ({"merge_message": None}, "MERGE_MESSAGE_UNKNOWN"),
    ({"ci": None}, "CI_NOT_RUN"), ({"ci": replace(CI, sha="b" * 40)}, "CI_RAN_ON_ANOTHER_COMMIT"),
    ({"ci": replace(CI, conclusions={ac.CI_JOBS[0]: "success"})}, f"CI_JOB_NOT_GREEN {ac.CI_JOBS[1]}"),
    ({"ci": replace(CI, conclusions={**CI.conclusions, ac.CI_JOBS[0]: "skipped"})}, f"CI_JOB_NOT_GREEN {ac.CI_JOBS[0]}"),
    ({"ci": replace(CI, conclusions={**CI.conclusions, "new job": "cancelled"})}, "CI_JOB_NOT_GREEN new job"),
    ({"ci": replace(CI, not_run=1)}, "CI_HAS_SKIPPED_TESTS"), ({"ci": replace(CI, not_run=None)}, "CI_SKIPS_UNKNOWN"),
    ({"active_branches": None}, "BRANCHES_OR_TENANTS_UNKNOWN"), ({"active_branches": frozenset()}, "BRANCHES_OR_TENANTS_UNKNOWN"),
    ({"tenant_rows": None}, "BRANCHES_OR_TENANTS_UNKNOWN"), ({"tenant_rows": READY.tenant_rows[:1]}, "NO_TENANT mail-b2"),
    ({"tenant_rows": (*READY.tenant_rows, ("mail-b1", "tenant-2"))}, "SEVERAL_TENANTS mail-b1"),
    ({"tenant_rows": (("mail-b1", "Tenant 1"), ("mail-b2", "tenant-1"))}, "TENANT_NAME_INVALID mail-b1")]


@pytest.mark.parametrize("change,code", BROKEN)
def test_one_open_step_keeps_the_switch_on(change, code):
    facts = replace(READY, **change)
    assert problems(facts) == [code, "EARLIER_STEPS_OPEN"] and not ac.may_switch_off(facts)
    assert problems(replace(facts, switch_history=(False,))) == [code, "OFF_BEFORE_THE_OTHER_STEPS"]


@pytest.mark.parametrize("message", [*(f"Merge\n\n* part {m}" for m in ac.SKIP_MARKS), "Merge [SKIP " + "CI]", "Merge\n\nskip-checks: true"])
def test_a_skip_mark_carried_into_the_merge_commit_blocks(message):
    assert problems(replace(READY, merge_message=message)) == ["CI_SKIP_MARK_IN_MERGE_MESSAGE", "EARLIER_STEPS_OPEN"]


# ---------------- the sender on main ----------------
def sender(db, eac):
    helpers.make_job(db)
    job = mbc.claim_batch(db, "w1", 1, used_cu_hours=1.0)[0]
    return job, UPE(db, eac, branch_policy=helpers.BRANCH_POLICY, today=lambda: helpers.TODAY)


def test_the_same_job_is_sent_while_the_switch_is_off(db):
    eac, provider = InMemoryEAC(), helpers.RecordingProvider()
    job, upe = sender(db, eac)
    assert upe.dispatch(job, upe.authorize(job).permit, provider).status == "ACCEPTED" and len(provider.sent) == 1


def test_a_switch_turned_on_after_the_permit_stops_the_send(db):
    eac, provider = InMemoryEAC(), helpers.RecordingProvider()
    job, upe = sender(db, eac)
    permit = upe.authorize(job).permit
    eac.state.kill_switch = True
    result = upe.dispatch(job, permit, provider)
    assert result.status != "ACCEPTED" and provider.sent == []


@pytest.mark.parametrize("fault", ["unreachable", "error500", "garbage"])
def test_an_unreadable_switch_stops_the_send(db, fault):
    eac, provider = InMemoryEAC(), helpers.RecordingProvider()
    job, upe = sender(db, eac)
    permit = upe.authorize(job).permit
    eac.fault = fault
    assert upe.dispatch(job, permit, provider).status == "HOLD" and provider.sent == []


@pytest.mark.parametrize("value", [None, 1, "true", "off"])
def test_an_unclear_sync_value_never_changes_the_switch(value):
    for before in (True, False):
        eac = InMemoryEAC()
        eac.state.kill_switch = before
        eac.sync({"watermark_ms": 1, "suppression_version": 0, "suppress": [], "locks_upsert": [], "locks_release": [], "kill_switch": value})
        assert eac.state.kill_switch is before
