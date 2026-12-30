"""CORE-020 Part B: M (Core Rules) and WB (Worker Brain)."""
import pytest

from core_os import safety_guard
from core_os.cluster import channel_loader as cl
from core_os.cluster.core_rules import GLOBAL_RULES, CoreRules
from core_os.cluster.errors import ChannelContractFrozenError, ChannelDisabledError, TaskRejected
from core_os.cluster.worker_brain import DONE, FAILED, HELD, Task, WorkerBrain


@pytest.fixture()
def registry():
    return cl.load_all()


@pytest.fixture()
def rules(registry):
    return CoreRules(registry)


@pytest.fixture()
def brain(rules):
    wb = WorkerBrain(rules)
    wb.register("research", lambda t: {"topic": t.payload["topic"]})
    wb.register("prepare", lambda t: f"prepared {t.action}")
    return wb


# ---------------- M ----------------
def test_m_global_rules_are_pinned_and_read_only(rules):
    assert rules.global_rules["fail_closed"] is True and rules.global_rules["browser_slots"] == 0
    assert rules.global_rules["api_slots"] == safety_guard.CEILINGS["api_slots"]
    with pytest.raises(TypeError):
        GLOBAL_RULES["fail_closed"] = False  # type: ignore[index]


def test_m_limits_never_above_pinned_ceiling(rules):
    lim = rules.limits("email")
    assert (lim.hourly, lim.daily, lim.weekly) == (10, 40, 200)
    assert lim.daily <= safety_guard.CEILINGS["mail_daily"]


def test_m_actions_scopes_providers_digest(rules):
    assert rules.allows("email", "send_owned_mailbox") and not rules.allows("email", "publish_owned_post")
    assert "mail.send" in rules.scopes("email")
    assert rules.providers("email") == {"google_workspace", "zoho_admin"}
    assert len(rules.policy_digest("email")) == 64 and rules.policy_digest("email") == rules.policy_digest("email")


def test_m_disabled_or_frozen_channel_refused(rules, registry):
    with pytest.raises(ChannelDisabledError):
        rules.limits("meta_official_api")
    registry.freeze("email", "test freeze")
    with pytest.raises(ChannelContractFrozenError):
        rules.allows("email", "send_owned_mailbox")


def test_m_freezes_channel_if_limits_drift_above_ceiling(registry, rules, monkeypatch):
    patched = dict(safety_guard.CEILINGS, mail_hourly=5)
    monkeypatch.setattr(safety_guard, "CEILINGS", patched)
    with pytest.raises(ChannelContractFrozenError):
        rules.limits("email")
    assert "email" in registry.frozen


# ---------------- WB ----------------
def test_wb_runs_by_priority_then_fifo(brain):
    brain.submit(Task("t-low", "research", "email", payload={"topic": "a"}, priority=9))
    brain.submit(Task("t-hi", "prepare", "email", "send_owned_mailbox", priority=0))
    brain.submit(Task("t-mid1", "research", payload={"topic": "b"}))
    brain.submit(Task("t-mid2", "research", payload={"topic": "c"}))
    out = brain.drain()
    assert [r.task_id for r in out] == ["t-hi", "t-mid1", "t-mid2", "t-low"]
    assert all(r.status == DONE for r in out) and out[0].output == "prepared send_owned_mailbox"
    assert brain.run_once() is None


@pytest.mark.parametrize("task", [
    Task("x1", "unknown_kind"),
    Task("x2", "prepare", "email", "publish_owned_post"),       # action not in policy
    Task("x3", "prepare", "meta_official_api", "publish_owned_post"),  # disabled channel
    Task("x4", "prepare", "nope", "send_owned_mailbox"),        # unknown channel
    Task("x5", "prepare", None, "send_owned_mailbox"),          # action without channel
    Task("x6", "research", priority=11),
])
def test_wb_refuses_bad_tasks(brain, task):
    with pytest.raises(TaskRejected):
        brain.submit(task)
    assert brain.pending() == 0


def test_wb_duplicates_queue_limit_and_handler_registry(rules):
    wb = WorkerBrain(rules, max_queue=1)
    wb.register("k", lambda t: None)
    with pytest.raises(TaskRejected):
        wb.register("k", lambda t: None)
    wb.submit(Task("a", "k"))
    with pytest.raises(TaskRejected):
        wb.submit(Task("a", "k"))
    with pytest.raises(TaskRejected):
        wb.submit(Task("b", "k"))


def test_wb_holds_task_when_channel_frozen_after_submit(brain, registry):
    brain.submit(Task("t1", "prepare", "email", "send_owned_mailbox"))
    registry.freeze("email", "contract mismatch")
    res = brain.run_once()
    assert res.status == HELD and "email" in res.detail and brain.pending() == 0


def test_wb_handler_error_fails_once_without_retry_or_leak(rules):
    calls = []
    wb = WorkerBrain(rules)

    def boom(task):
        calls.append(task.task_id)
        raise RuntimeError("token=abc123-secret")
    wb.register("boom", boom)
    wb.submit(Task("b1", "boom"))
    res = wb.drain()
    assert [r.status for r in res] == [FAILED] and calls == ["b1"]
    assert res[0].detail == "RuntimeError" and wb.pending() == 0
