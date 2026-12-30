"""CORE-020 Part B: RM (Research Manager) and DEV M (PR / CI ledger)."""
import pytest

from core_os.cluster import channel_loader as cl
from core_os.cluster.core_rules import CoreRules
from core_os.cluster.dev_memory import DevMemoryLedger, scrub
from core_os.cluster.errors import DevMemoryError, IntakeRejected
from core_os.cluster.research_manager import ResearchIntake, ResearchManager, ResearchRequest
from core_os.cluster.worker_brain import DONE, WorkerBrain

from .helpers_d4 import copy_channels, enable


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


# ---------------- RM ----------------
def _req(**kw):
    base = dict(request_id="r1", topic="Interior design demand in tier-2 cities", channel="email",
                requested_by="owner", sources=("public_docs", "owner_notes"))
    base.update(kw)
    return ResearchRequest(**base)


def test_rm_intake_hands_task_to_wb(brain):
    rm = ResearchManager(brain)
    assert isinstance(rm, ResearchIntake)
    receipt = rm.intake(_req())
    assert receipt.task_id.startswith("rm-") and brain.pending() == 1
    (res,) = brain.drain()
    assert res.status == DONE and res.output == {"topic": "Interior design demand in tier-2 cities"}


@pytest.mark.parametrize("kw", [
    {"topic": ""}, {"topic": "x" * 201}, {"requested_by": ""}, {"request_id": ""},
    {"topic": "find the owner at someone@example.com"}, {"topic": "call +91 99999 99999 today"},
    {"sources": ()}, {"sources": ("scraped_profiles",)}, {"channel": "meta_official_api"}, {"channel": "nope"},
])
def test_rm_refuses_bad_requests(brain, kw):
    with pytest.raises(IntakeRejected):
        ResearchManager(brain).intake(_req(**kw))
    assert brain.pending() == 0


def test_rm_dedups_same_research(brain):
    rm = ResearchManager(brain)
    rm.intake(_req())
    with pytest.raises(IntakeRejected):
        rm.intake(_req(request_id="r2", topic="  interior DESIGN demand in tier-2 cities "))
    rm.intake(_req(request_id="r3", topic="Different topic"))
    assert brain.pending() == 2


def test_rm_works_on_an_enabled_social_channel(tmp_path):
    root = copy_channels(tmp_path)
    enable(root, "linkedin_official_api")
    wb = WorkerBrain(CoreRules(cl.load_all(root)))
    wb.register("research", lambda t: "ok")
    ResearchManager(wb).intake(_req(channel="linkedin_official_api", sources=("official_api",)))
    assert wb.drain()[0].status == DONE


# ---------------- DEV M ----------------
def test_devm_writes_and_reads_structured_rows(db):
    ledger = DevMemoryLedger(db)
    first = ledger.record("PR", "PR#7", "OPENED", commit_sha="abcdef1",
                          details={"title": "D4", "branch": "feat/d4", "files": 12})
    second = ledger.record("CI", "PR#7", "PASSED", details={"pytest": {"passed": 10, "failed": 0}})
    ledger.record("NOTE", "main", "INFO")
    assert second > first
    rows = ledger.recent(ref="PR#7")
    assert [r.kind for r in rows] == ["CI", "PR"] and rows[1].commit_sha == "abcdef1"
    assert rows[0].details == {"pytest": {"passed": 10, "failed": 0}} and len(ledger.recent(limit=500)) == 3


def test_devm_scrubs_secrets(db):
    ledger = DevMemoryLedger(db)
    ledger.record("NOTE", "secrets-check", "INFO", details={
        "api_key": "plain-value-1", "nested": {"refresh_token": "plain-value-2", "ok": "fine"},
        "log": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123"})
    (row,) = ledger.recent(ref="secrets-check")
    text = str(row.details)
    assert "plain-value" not in text and "abcdefghijklmnop" not in text and row.details["nested"]["ok"] == "fine"


@pytest.mark.parametrize("kw", [
    {"kind": "DEPLOY"}, {"status": "WHATEVER"}, {"ref": ""}, {"ref": "bad ref with spaces"},
    {"commit_sha": "XYZ"}, {"commit_sha": "ABCDEF1"}, {"details": {f"k{i}": "y" * 400 for i in range(40)}},
])
def test_devm_refuses_invalid_rows(db, kw):
    args = {"kind": "PR", "ref": "PR#1", "status": "OPENED", **kw}
    details = args.pop("details", None)
    with pytest.raises(DevMemoryError):
        DevMemoryLedger(db).record(args.pop("kind"), args.pop("ref"), args.pop("status"), details=details, **args)
    assert DevMemoryLedger(db).recent() == []


def test_scrub_caps_depth_and_size():
    deep: dict = {}
    node = deep
    for i in range(10):
        node["n"] = {}
        node = node["n"]
    out = scrub(deep)
    assert "[TRUNCATED]" in str(out)
    assert len(scrub({"s": "z" * 5000})["s"]) == 500 and len(scrub(list(range(100)))) == 50
