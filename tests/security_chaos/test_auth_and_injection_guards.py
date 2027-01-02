"""Hostile text at the intake, inbound, outbound and ledger boundaries of core_os on main."""
from __future__ import annotations

import ast
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import psycopg
import pytest

from core_os import compliance, inbound, mbc, upe
from core_os.errors import InboundRejected

from ..helpers import BRANCH_POLICY, GOOD_MESSAGE, TODAY, RecordingProvider, make_job, seed_account, seed_lead
from . import contracts
from .payloads import HOSTILE, NUL

KEY = b"k" * 32
TABLES = ("mbc_jobs", "global_suppression", "inbox_deduplication", "raw_leads_intake", "idempotency_keys",
          "execution_ledger", "policy_decisions", "transactional_outbox")


def counts(db) -> dict[str, int]:
    with db.session() as conn:
        return {t: conn.execute(f"SELECT count(*) AS n FROM {t}").fetchone()["n"] for t in TABLES}


def gate(db, eac) -> upe.UPE:
    return upe.UPE(db, eac, branch_policy=BRANCH_POLICY, today=lambda: TODAY)


def event(etype="opt_out", source="mail_provider", *, eid="e-1", key=KEY, **payload) -> dict:
    e = {"event_id": eid, "type": etype, "source": source, "payload": payload,
         "event_ts": datetime.now(timezone.utc).isoformat()}
    return {**e, "signature": inbound.sign(e, key)}


# ---------------- intake ----------------
@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_job_is_stored_as_inert_text_and_never_sent(db, eac, text):
    make_job(db, 1)
    before = counts(db)
    mbc.enqueue(db, job_id=text, branch=text, account_id=text, prospect_key=text, contact_hmac=text,
                jurisdiction="US", action=text, payload={"message": GOOD_MESSAGE, "note": text})
    after = counts(db)
    assert after == {**before, "mbc_jobs": before["mbc_jobs"] + 1}  # one row, nothing dropped or deleted
    assert (mbc.get_job(db, text).branch, mbc.get_job(db, text).payload["note"]) == (text, text)

    provider, statuses = RecordingProvider(), {}
    for job in mbc.claim_batch(db, "w", 5, used_cu_hours=0):
        d = gate(db, eac).authorize(job)
        statuses[job.job_id] = d.verdict
        if d.permit:
            gate(db, eac).dispatch(job, d.permit, provider)
    assert statuses == {"job-1": "ALLOW", text: "DENY"}
    assert [job_id for job_id, _ in provider.sent] == ["job-1"]


@pytest.mark.parametrize("field", ["job_id", "branch", "account_id", "prospect_key", "contact_hmac", "payload"])
def test_nul_byte_is_refused_with_nothing_written(db, field):
    job = {"job_id": "j", "branch": "b", "account_id": "a", "prospect_key": "p", "contact_hmac": "h", "payload": {}}
    before = counts(db)
    with pytest.raises((psycopg.Error, ValueError)):
        mbc.enqueue(db, **{**job, field: {"note": NUL} if field == "payload" else NUL})
    assert counts(db) == before


@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_jurisdiction_is_blocked(text):
    r = compliance.check(text, "mail", "send", GOOD_MESSAGE, {"eligibility_status": "ELIGIBLE"}, today=TODAY)
    assert not r.allowed and r.rule.startswith("JURISDICTION_BLOCKED")


@pytest.mark.parametrize("value", ["true", "True", 1, "yes", [True], {"x": True}, None])
@pytest.mark.parametrize("flag", sorted(GOOD_MESSAGE))
def test_compliance_flags_cannot_be_faked_with_truthy_values(flag, value):
    prov = {"eligibility_status": "ELIGIBLE", "source_name": "s", "source_url": "ref-1", "collected_at": "t"}
    assert compliance.check("US", "mail", "send", GOOD_MESSAGE, prov, today=TODAY).allowed
    assert not compliance.check("US", "mail", "send", {**GOOD_MESSAGE, flag: value}, prov, today=TODAY).allowed


# ---------------- inbound ----------------
@pytest.mark.parametrize("field", ["event_id", "type", "source", "event_ts", "signature"])
@pytest.mark.parametrize("text", [*HOSTILE, NUL, "", None, 7])
def test_tampered_event_is_rejected_and_leaves_no_trace(db, field, text):
    before = counts(db)
    with pytest.raises(InboundRejected if not (field == "signature" and isinstance(text, str) and not text.isascii())
                       else (InboundRejected, TypeError)):
        inbound.InboundProcessor(db, KEY).process({**event(contact_hmac="h"), field: text})
    assert counts(db) == before


def test_event_signed_with_another_key_or_changed_after_signing_is_rejected(db):
    p, good = inbound.InboundProcessor(db, KEY), event(contact_hmac="h")
    for bad in (event(contact_hmac="h", key=b"z" * 32), {**good, "payload": {"contact_hmac": "other"}},
                {k: v for k, v in good.items() if k != "signature"}, {**good, "signature": good["signature"][:-1]}):
        with pytest.raises(InboundRejected, match="bad signature"):
            p.process(bad)
    assert counts(db)["inbox_deduplication"] == 0


@pytest.mark.parametrize("text", HOSTILE)
def test_signed_hostile_opt_out_is_refused_and_touches_nothing(db, eac, text):
    """A contact reference must be opaque: hostile text is refused before any row is written."""
    make_job(db, 1)
    p = inbound.InboundProcessor(db, KEY, eac=eac)
    before = counts(db)
    with pytest.raises(InboundRejected):
        p.process(event(contact_hmac=text))
    assert counts(db) == before
    assert p.process(event(eid="e-ok", contact_hmac="acct-mail_01:v1.2")).action == "suppressed"
    [job] = mbc.claim_batch(db, "w", 1, used_cu_hours=0)
    assert gate(db, eac).authorize(job).verdict == "ALLOW"  # nobody else was suppressed


def test_nul_in_a_signed_event_rolls_the_whole_transaction_back(db):
    before = counts(db)
    with pytest.raises(InboundRejected):  # refused by the reference rule before the database sees it
        inbound.InboundProcessor(db, KEY).process(event(contact_hmac=NUL))
    assert counts(db) == before  # also no dedup row, so the corrected event can still be delivered


def test_large_forged_event_is_refused_fast(db):
    forged = {**event(contact_hmac="h"), "payload": {"contact_hmac": "h", "pad": "x" * 5_000_000}}
    start = time.perf_counter()
    with pytest.raises(InboundRejected, match="bad signature"):
        inbound.InboundProcessor(db, KEY).process(forged)
    assert time.perf_counter() - start < 2 and counts(db)["inbox_deduplication"] == 0


# ---------------- outbound and ledger ----------------
def test_provider_errors_with_hostile_text_never_reach_the_ledger(db, eac):
    """Only the exception class name is stored, so a provider cannot write text into the audit trail."""
    make_job(db, 1)
    [job] = mbc.claim_batch(db, "w", 1, used_cu_hours=0)
    g = gate(db, eac)
    r = g.dispatch(job, g.authorize(job).permit, RecordingProvider(fail=RuntimeError(" ".join(HOSTILE))))
    assert (r.status, r.reason) == ("RECONCILIATION_REQUIRED", "UNKNOWN:RuntimeError")
    with db.session() as conn:
        stored = json.dumps(conn.execute("SELECT reason FROM execution_ledger").fetchall())
    assert not any(t in stored for t in ("DROP", "script", "HYPERLINK"))


@pytest.mark.parametrize("name", ["password", "Cookie", "api_key", "sessionId", "private_key", "TOTP"])
def test_credentials_in_a_payload_block_the_send(db, eac, name):
    d = authorize_with_field(db, eac, name)
    assert (d.verdict, d.rule) == ("HOLD", "SHIELD:SH-12:CREDENTIAL_IN_PAYLOAD")


def authorize_with_field(db, eac, name) -> upe.Decision:
    seed_account(db)
    seed_lead(db, "p", "h")
    mbc.enqueue(db, job_id="j", branch="mail-b1", account_id="acct-1", prospect_key="p", contact_hmac="h",
                jurisdiction="US", payload={"message": GOOD_MESSAGE, "deep": [{"er": {name: "x"}}]})
    [job] = mbc.claim_batch(db, "w", 1, used_cu_hours=0)
    return gate(db, eac).authorize(job)


# Audited: each file builds SQL only from repo files or fixed clauses, never from input.
DYNAMIC_SQL = {
    "core_os/db.py": "runs the migration files",
    "core_os/mbc.py": "adds one of two constant lease clauses",
    "core_os/cluster/dev_memory.py": "adds an empty or a constant WHERE clause",
    "core_os/chaos_drills/migration_guard.py": "replays the migration files",
    "core_os/db_repositories/connection_pool.py": "applies the control schema files",
}


def test_every_sql_statement_is_a_constant():
    """User input can only travel as a bound parameter. Every f-string or format() in execute() is listed here."""
    root = Path(mbc.__file__).parent
    dynamic = set()
    for path in sorted(root.rglob("*.py")):
        for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("execute", "executemany"):
                if not n.args:  # a client library's request.execute(): no SQL text
                    continue
                if any(isinstance(x, (ast.JoinedStr, ast.Call, ast.Mod)) for x in ast.walk(n.args[0])):
                    dynamic.add(path.relative_to(root.parent).as_posix())
    assert dynamic == set(DYNAMIC_SQL)


# ---------------- closed gaps (were known_gap, now enforced) ----------------
@pytest.mark.parametrize("bad", [{"type": ["opt_out"]}, {"source": ["mail_provider"]}, {"signature": "\u00e9" * 64}])
def test_fixed_malformed_event_types_are_rejected(db, bad):
    """Fail closed either way: nothing is written. But the caller sees TypeError, not InboundRejected."""
    before = counts(db)
    try:
        inbound.InboundProcessor(db, KEY).process({**event(contact_hmac="h"), **bad})
    except InboundRejected:
        pass
    except TypeError as exc:
        raise AssertionError("TypeError instead of InboundRejected") from exc
    assert counts(db) == before


def test_fixed_core_accepts_only_opaque_contact_references(db):
    """C2 and D3 validate references; core_os itself does not, so an address could be stored as contact_hmac."""
    n = iter(range(10_000))
    contracts.refs_are_opaque(lambda v: inbound.InboundProcessor(db, KEY).process(event(eid=f"e-{next(n)}", contact_hmac=v)))


@pytest.mark.parametrize("name", ["api-key", "private-key", "pwd", "authorization"])
def test_fixed_credential_field_names_are_blocked_by_sh12(db, eac, name):
    assert authorize_with_field(db, eac, name).verdict != "ALLOW", f"{name} went through"


def test_fixed_payload_size_is_capped(db):
    stored = mbc.enqueue(db, job_id="big", branch="b", account_id="a", prospect_key="p", contact_hmac="h",
                         payload={"note": "x" * 5_000_000})
    assert not stored, "a 5 MB payload was stored"
