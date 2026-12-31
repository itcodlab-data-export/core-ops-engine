"""Wave 1: append-only, hash-chained, PII-free audit ledger."""
from dataclasses import replace

import pytest

from core_os.swap_approval_gate import AuditLedger, LedgerError
from core_os.swap_approval_gate.audit_ledger import GENESIS

from .support import M, NOW


def filled(n=3):
    led = AuditLedger()
    actions = ["TICKET_QUEUED", "TICKET_APPROVED", "TICKET_REJECTED", "TICKET_EXPIRED"]
    for i in range(n):
        led.append(f"swp_{i:04d}", actions[i % 4], "reviewer-1", "OPERATOR_DECISION", NOW + i * M)
    return led


def test_empty_ledger_head_is_genesis():
    assert AuditLedger().head() == GENESIS and AuditLedger.verify(()) is True


def test_chain_links_and_sequences():
    led = filled(4)
    recs = led.records
    assert [r.seq for r in recs] == [1, 2, 3, 4] and recs[0].prev_hash == GENESIS
    assert all(recs[i].prev_hash == recs[i - 1].hash for i in range(1, 4)) and led.head() == recs[-1].hash


@pytest.mark.parametrize("n", [1, 2, 5, 20])
def test_chain_verifies(n):
    assert AuditLedger.verify(filled(n).records)


@pytest.mark.parametrize("field,value", [("action", "TICKET_APPROVED_X"), ("actor_ref", "reviewer-2"),
                                         ("reason_code", "CHANGED_CODE"), ("ticket_id", "swp_9999"),
                                         ("at", "2026-12-31T00:00:00+00:00"), ("note_digest", "0" * 64)])
def test_any_tampered_field_breaks_the_chain(field, value):
    recs = list(filled(3).records)
    recs[1] = replace(recs[1], **{field: value})
    assert AuditLedger.verify(recs) is False


def test_dropped_or_reordered_records_break_the_chain():
    recs = list(filled(4).records)
    assert AuditLedger.verify(recs[:1] + recs[2:]) is False
    assert AuditLedger.verify([recs[1], recs[0], *recs[2:]]) is False


def test_records_are_a_copy():
    led = filled(2)
    snapshot = led.records
    led.append("swp_x", "TICKET_QUEUED", "reviewer-1", "OPERATOR_DECISION", NOW + 9 * M)
    assert len(snapshot) == 2 and len(led.records) == 3 and not hasattr(led, "delete")


def test_note_kept_only_as_digest():
    rec = AuditLedger().append("swp_1", "TICKET_REJECTED", "reviewer-1", "OPERATOR_DECISION", NOW,
                               note="cause still open per postmaster data")
    assert rec.note_digest and len(rec.note_digest) == 64 and "postmaster" not in repr(rec)


@pytest.mark.parametrize("ref", ["someone" + chr(64) + "corp.example", "https://x.example/y", "has space", "",
                                 "x" * 65, None])
def test_actor_and_ticket_refs_reject_pii_and_urls(ref):
    with pytest.raises(LedgerError):
        AuditLedger().append("swp_1", "TICKET_QUEUED", ref, "OPERATOR_DECISION", NOW)
    with pytest.raises(LedgerError):
        AuditLedger().append(ref, "TICKET_QUEUED", "reviewer-1", "OPERATOR_DECISION", NOW)


@pytest.mark.parametrize("code", ["", "lower", "HAS SPACE", "X", "CODE-WITH-DASH", None])
def test_reason_must_be_machine_code(code):
    with pytest.raises(LedgerError):
        AuditLedger().append("swp_1", "TICKET_QUEUED", "reviewer-1", code, NOW)


@pytest.mark.parametrize("action", ["", "DELETE", "TICKET_DELETED", "ticket_queued"])
def test_unknown_action_refused(action):
    with pytest.raises(LedgerError):
        AuditLedger().append("swp_1", action, "reviewer-1", "OPERATOR_DECISION", NOW)


def test_time_rules():
    led = AuditLedger()
    with pytest.raises(LedgerError):
        led.append("swp_1", "TICKET_QUEUED", "reviewer-1", "OPERATOR_DECISION", NOW.replace(tzinfo=None))
    led.append("swp_1", "TICKET_QUEUED", "reviewer-1", "OPERATOR_DECISION", NOW)
    with pytest.raises(LedgerError):
        led.append("swp_1", "TICKET_REJECTED", "reviewer-1", "OPERATOR_DECISION", NOW - M)
