"""Pause gate, sources, audit events and the hook inside the real UPE on PostgreSQL."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core_os.db import Database
from core_os.eac import InMemoryEAC
from core_os.errors import EACUnavailable, StaleWorkerError
from core_os.pause_enforcement import (GuardedUPE, GuardEvent, PauseAwareEAC, PauseFacts, SqlEventSink, SqlPauseSource,
                                       UnguardedDispatchError, assert_guarded, evaluate, reconciliation_allowed)
from core_os.upe import UPE, retry
from tests import helpers

from .support import CLEAR, Sink, Source, claim, ready, sql


# ---------------- the decision ----------------
@pytest.mark.parametrize("change,code", [
    ({"kill_switch": True}, "KILL_SWITCH_ON"), ({"kill_switch": None}, "KILL_SWITCH_UNKNOWN"), ({"job_known": False}, "JOB_UNKNOWN"),
    ({"tenant_known": False}, "TENANT_UNKNOWN"), ({"channel_paused": True}, "CHANNEL_PAUSED"), ({"channel_paused": None}, "CHANNEL_STATE_UNKNOWN"),
    ({"evidence_conflict": True}, "RECONCILIATION_MISMATCH"), ({"evidence_conflict": None}, "RECONCILIATION_UNKNOWN"),
    ({"kill_switch": 0}, "KILL_SWITCH_UNKNOWN"), ({"channel_paused": "no"}, "CHANNEL_STATE_UNKNOWN"),
    ({"kill_switch": True, "channel_paused": True}, "KILL_SWITCH_ON")])
def test_every_obstacle_blocks(change, code):
    got = evaluate(replace(CLEAR, **change))
    assert (got.allowed, got.code) == (False, code)


def test_only_full_knowledge_passes():
    assert evaluate(CLEAR).allowed is True
    assert evaluate(PauseFacts()).allowed is False and evaluate(None).code == evaluate({}).code == "PAUSE_STATE_UNAVAILABLE"


@pytest.mark.parametrize("action,answer,code", [
    ("CONFIRM", "SENT", "EVIDENCE_AGREES"), ("SAFE_ABORT", "NOT_SENT", "EVIDENCE_AGREES"), ("CONFIRM", "NOT_SENT", "PROVIDER_CHECK_DISAGREES"),
    ("SAFE_ABORT", "SENT", "PROVIDER_CHECK_DISAGREES"), ("CONFIRM", "UNKNOWN", "PROVIDER_CHECK_REQUIRED"), ("SAFE_ABORT", None, "PROVIDER_CHECK_REQUIRED"),
    ("CONFIRM", "sent", "PROVIDER_CHECK_REQUIRED"), ("FORCE", "SENT", "ACTION_INVALID")])
def test_reconciliation_needs_matching_evidence(action, answer, code):
    got = reconciliation_allowed(action, answer)
    assert (got.code, got.allowed) == (code, code == "EVIDENCE_AGREES")


# ---------------- the source ----------------
def test_source_reads_the_control_tables(db):
    ready(db)
    source = SqlPauseSource(db)
    assert source.read("job-1") == CLEAR
    sql(db, "INSERT INTO control_channel_state (tenant_id, channel, paused, reason, version) VALUES ('tenant-1','mail',TRUE,'test pause',4)")
    assert source.read("job-1") == replace(CLEAR, channel_paused=True, state_version="k1.p4")
    sql(db, "UPDATE control_channel_state SET tenant_id = 'tenant-2'")  # another tenant's pause
    assert source.read("job-1") == CLEAR
    assert source.read("job-9").job_known is False
    sql(db, "DELETE FROM tenant_branches")
    assert source.read("job-1").tenant_known is False
    sql(db, "DELETE FROM control_kill_switch")
    assert source.read("job-1").kill_switch is None


@pytest.mark.parametrize("state,checks,conflict", [
    ("ABORTED", ["SENT"], True), ("CONFIRMED", ["NOT_SENT"], True), ("ABORTED", ["NOT_SENT"], False), ("CONFIRMED", ["SENT"], False),
    ("ABORTED", ["SENT", "NOT_SENT"], False), ("ABORTED", ["NOT_SENT", "SENT"], True), ("ABORTED", ["UNKNOWN"], False),
    ("RECONCILIATION_REQUIRED", ["SENT"], False)])
def test_contradicting_evidence_on_the_account_is_found(db, state, checks, conflict):
    ready(db)
    helpers.make_job(db, 2)
    sql(db, "UPDATE mbc_jobs SET state = %s WHERE job_id = 'job-2'", state)
    for result in checks:
        sql(db, "INSERT INTO control_provider_checks (job_id, idempotency_key, result) VALUES ('job-2', 'ik-job-2', %s)", result)
    assert SqlPauseSource(db).read("job-1").evidence_conflict is conflict


def test_missing_tables_or_database_mean_unknown(db):
    helpers.make_job(db)
    sql(db, "ALTER TABLE control_channel_state RENAME TO control_channel_state_moved")  # table not readable
    assert SqlPauseSource(db).read("job-1") is None
    assert SqlPauseSource(Database("postgresql" + "://nobody@127.0.0.1:1/none", connect_timeout=1)).read("job-1") is None


# ---------------- the hook inside UPE ----------------
def guarded(db, source=None, events=None, eac=None):
    return GuardedUPE(db, eac or InMemoryEAC(), source=source or SqlPauseSource(db), events=events or SqlEventSink(db),
                      branch_policy=helpers.BRANCH_POLICY, today=lambda: helpers.TODAY)


def job_state(db):
    return sql(db, "SELECT state FROM mbc_jobs WHERE job_id = 'job-1'")[0]["state"]


def test_clear_job_is_sent_once_with_two_events(db):
    job, provider, sink = ready(db), helpers.RecordingProvider(), Sink()
    upe = guarded(db, events=sink)
    assert upe.dispatch(job, upe.authorize(job).permit, provider).status == "ACCEPTED"
    assert len(provider.sent) == 1 and [(e.stage, e.allowed) for e in sink.events] == [("AUTHORIZE", True), ("DISPATCH", True)]


@pytest.mark.parametrize("change,code", [
    ("UPDATE control_kill_switch SET engaged = TRUE", "KILL_SWITCH_ON"), ("DELETE FROM control_kill_switch", "KILL_SWITCH_UNKNOWN"),
    ("INSERT INTO control_channel_state (tenant_id, channel, paused, reason, version) VALUES ('tenant-1','mail',TRUE,'test pause',1)", "CHANNEL_PAUSED"), ("DELETE FROM tenant_branches", "TENANT_UNKNOWN"),
    ("DROP TABLE control_channel_state", "PAUSE_STATE_UNAVAILABLE")])
@pytest.mark.parametrize("late", [False, True])
def test_nothing_is_sent_whenever_the_block_arrives(db, change, code, late):
    job, provider, upe = ready(db), helpers.RecordingProvider(), guarded(db)
    if late:  # after the permit, right before the send
        permit = upe.authorize(job).permit
        sql(db, change)
        result = upe.dispatch(job, permit, provider)
        assert (result.status, result.reason) == ("HOLD", f"EAC:{code}")
    else:
        sql(db, change)
        decision = upe.authorize(job)
        assert (decision.verdict, decision.rule, decision.permit) == ("HOLD", f"PAUSE:{code}", None)
        assert sql(db, "SELECT count(*) AS n FROM prospect_locks")[0]["n"] == 0
    assert provider.sent == [] and job_state(db) == "HELD"
    last = sql(db, "SELECT decision, rule_triggered FROM policy_decisions ORDER BY decision_id DESC LIMIT 1")[0]
    assert last["decision"] == "HOLD" and last["rule_triggered"].endswith(code)


def test_held_job_goes_out_after_the_resume(db):
    job, provider, upe = ready(db), helpers.RecordingProvider(), guarded(db)
    sql(db, "INSERT INTO control_channel_state (tenant_id, channel, paused, reason, version) VALUES ('tenant-1','mail',TRUE,'test pause',1)")
    assert upe.authorize(job).verdict == "HOLD"
    sql(db, "UPDATE control_channel_state SET paused = FALSE, version = 2")
    assert retry(db, "job-1") is True
    again = claim(db, 1)
    assert upe.dispatch(again, upe.authorize(again).permit, provider).status == "ACCEPTED" and len(provider.sent) == 1


def test_a_stale_worker_still_gets_its_own_error(db):
    job = ready(db)
    sql(db, "UPDATE control_kill_switch SET engaged = TRUE")
    sql(db, "UPDATE mbc_jobs SET fencing_token = fencing_token + 1")
    with pytest.raises(StaleWorkerError):
        guarded(db).authorize(job)


@pytest.mark.parametrize("facts,fail,code", [
    (CLEAR, True, "PAUSE_AUDIT_UNAVAILABLE"), (replace(CLEAR, channel_paused=True), True, "CHANNEL_PAUSED"),
    (OSError("db"), False, "PAUSE_STATE_UNAVAILABLE")])
def test_a_yes_needs_its_audit_row_and_a_no_does_not(facts, fail, code):
    class Allow:
        def revalidate(self, req):
            return {"verdict": "ALLOW", "reason": "OK"}
    answer = PauseAwareEAC(Allow(), Source(facts), Sink(fail)).revalidate({"job_id": "job-1", "fencing_token": 1})
    assert answer == {"verdict": "HOLD", "reason": code}


@pytest.mark.parametrize("answer", [{"verdict": "DENY", "reason": "SUPPRESSED"}, {"verdict": "HOLD", "reason": "STALE"}, {"verdict": "YES"}, None])
def test_the_hook_never_loosens_an_eac_answer(answer):
    inner = type("Eac", (), {"revalidate": lambda self, req: answer})()
    source = Source(CLEAR)
    assert PauseAwareEAC(inner, source, Sink()).revalidate({"job_id": "job-1", "fencing_token": 1}) == answer
    assert source.asked == []


def test_eac_failures_and_sync_pass_through():
    eac = InMemoryEAC()
    hook = PauseAwareEAC(eac, Source(CLEAR), Sink())
    hook.sync({"watermark_ms": 5, "suppression_version": 0, "suppress": [], "locks_upsert": [], "locks_release": [], "kill_switch": True})
    assert eac.state.kill_switch is True

    class Down:
        def revalidate(self, req):
            raise EACUnavailable("down")
    with pytest.raises(EACUnavailable):
        PauseAwareEAC(Down(), Source(CLEAR), Sink()).revalidate({"job_id": "job-1", "fencing_token": 1})


def test_an_unguarded_upe_is_refused_at_start(db):
    with pytest.raises(UnguardedDispatchError):
        assert_guarded(UPE(db, InMemoryEAC(), branch_policy={}))
    upe = guarded(db)
    assert assert_guarded(upe) is upe


# ---------------- events ----------------
def test_events_are_deterministic_and_stored_once(db):
    event = GuardEvent("job-1", 3, "DISPATCH", False, "CHANNEL_PAUSED", "k1.p4")
    assert event.event_id == GuardEvent("job-1", 3, "DISPATCH", False, "CHANNEL_PAUSED", "k1.p4").event_id
    variants = [replace(event, **c) for c in ({"job_id": "job-2"}, {"fencing_token": 4}, {"stage": "AUTHORIZE"}, {"allowed": True},
                                             {"code": "KILL_SWITCH_ON"}, {"state_version": "k1.p5"})]
    assert len({e.event_id for e in (event, *variants)}) == 7
    sink = SqlEventSink(db)
    sink.write(event)
    sink.write(event)
    rows = sql(db, "SELECT mem_key, value_json FROM branch_memories WHERE branch = '_pause_guard'")
    assert len(rows) == 1 and rows[0]["mem_key"] == event.event_id and rows[0]["value_json"]["code"] == "CHANNEL_PAUSED"
