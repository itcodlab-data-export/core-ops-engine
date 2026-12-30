from __future__ import annotations

from datetime import date, datetime

import pytest

from core_os.compliance.consent_engine import (DPDP_CONSENT_MANAGER_FROM, DPDP_FULL_FROM, Basis, evaluate)

TODAY = date(2027, 1, 15)
OPT_IN = {"basis": "EXPLICIT_OPT_IN", "consent_ref": "cr_1", "captured_at": date(2026, 12, 1), "notice_ref": "nt_1"}
INQUIRY = {"basis": "LEGITIMATE_BUSINESS_INQUIRY", "inquiry_ref": "iq_1", "inquiry_at": date(2027, 1, 1),
           "purpose": "inquiry_response", "opt_out_honored": True, "notice_ref": "nt_1"}


def ev(record, j="US", channel="mail", today=TODAY):
    return evaluate(record, jurisdiction=j, channel=channel, today=today)


def test_milestones_match_dpdp_rules():
    assert DPDP_CONSENT_MANAGER_FROM == date(2026, 11, 13) and DPDP_FULL_FROM == date(2027, 5, 13)


@pytest.mark.parametrize("record,reason", [
    (None, "CONSENT_RECORD_MISSING"), ("yes", "CONSENT_RECORD_MISSING"), ({}, "CONSENT_BASIS_AMBIGUOUS"),
    ({"basis": "explicit_opt_in"}, "CONSENT_BASIS_AMBIGUOUS"), ({"basis": "IMPLIED"}, "CONSENT_BASIS_AMBIGUOUS"),
    ({"basis": None}, "CONSENT_BASIS_AMBIGUOUS"), ({"basis": ["EXPLICIT_OPT_IN"]}, "CONSENT_BASIS_AMBIGUOUS"),
    ({"basis": "WITHDRAWN"}, "CONSENT_WITHDRAWN"), ({"basis": "SUPPRESSED"}, "CONSENT_SUPPRESSED"),
    ({**OPT_IN, "withdrawn_at": date(2027, 1, 2)}, "CONSENT_CONTRADICTORY"),
    ({**INQUIRY, "suppressed": True}, "CONSENT_CONTRADICTORY"),
])
def test_missing_ambiguous_or_withdrawn_blocks(record, reason):
    d = ev(record)
    assert (d.allowed, d.verdict, d.reason) == (False, "BLOCK", reason)


@pytest.mark.parametrize("j,channel", [("DE", "mail"), ("", "mail"), (None, "mail"), ("US", "sms"), ("IN", "")])
def test_unsupported_scope_blocks(j, channel):
    assert not ev(OPT_IN, j=j, channel=channel).allowed


@pytest.mark.parametrize("j", ["US", "IN", " in ", "us"])
def test_complete_opt_in_allows(j):
    d = ev(OPT_IN, j=j)
    assert (d.allowed, d.verdict, d.basis) == (True, "ALLOW", Basis.EXPLICIT_OPT_IN.value)


@pytest.mark.parametrize("key", ["consent_ref", "captured_at"])
def test_opt_in_missing_field_blocks(key):
    rec = {k: v for k, v in OPT_IN.items() if k != key}
    assert ev(rec).reason == "OPT_IN_RECORD_INCOMPLETE"
    assert ev({**OPT_IN, key: "  " if key == "consent_ref" else "2026-12-01"}).reason == "OPT_IN_RECORD_INCOMPLETE"


def test_opt_in_future_capture_blocks_and_datetime_ok():
    assert ev({**OPT_IN, "captured_at": date(2027, 2, 1)}).reason == "OPT_IN_RECORD_INCOMPLETE"
    assert ev({**OPT_IN, "captured_at": datetime(2026, 12, 1, 10, 30)}).allowed


def test_dpdp_notice_required_from_full_enforcement():
    rec = {k: v for k, v in OPT_IN.items() if k != "notice_ref"}
    assert ev(rec, j="IN", today=date(2027, 5, 12)).allowed
    assert ev(rec, j="IN", today=DPDP_FULL_FROM).reason == "DPDP_NOTICE_MISSING"
    assert ev(OPT_IN, j="IN", today=DPDP_FULL_FROM).allowed
    assert ev(rec, j="US", today=DPDP_FULL_FROM).allowed  # DPDP is India only


def test_consent_manager_id_required_from_nov_2026():
    rec = {**OPT_IN, "captured_at": date(2026, 1, 1), "via_consent_manager": True}
    assert ev(rec, j="IN", today=date(2026, 11, 12)).allowed
    assert ev(rec, j="IN", today=DPDP_CONSENT_MANAGER_FROM).reason == "DPDP_CONSENT_MANAGER_ID_MISSING"
    assert ev({**rec, "consent_manager_id": "cm_1"}, j="IN", today=DPDP_CONSENT_MANAGER_FROM).allowed


def test_inquiry_allows_only_when_complete():
    assert ev(INQUIRY).allowed and ev(INQUIRY, j="IN").allowed and ev(INQUIRY, channel="api").allowed


@pytest.mark.parametrize("change,reason", [
    ({"inquiry_ref": ""}, "INQUIRY_RECORD_INCOMPLETE"),
    ({"inquiry_at": None}, "INQUIRY_RECORD_INCOMPLETE"),
    ({"inquiry_at": date(2027, 2, 1)}, "INQUIRY_RECORD_INCOMPLETE"),
    ({"inquiry_at": date(2026, 10, 16)}, "INQUIRY_EXPIRED"),
    ({"purpose": "marketing"}, "PURPOSE_NOT_INQUIRY_RESPONSE"),
    ({"purpose": None}, "PURPOSE_NOT_INQUIRY_RESPONSE"),
    ({"opt_out_honored": False}, "CAN_SPAM_OPT_OUT_NOT_HONORED"),
    ({"opt_out_honored": "yes"}, "CAN_SPAM_OPT_OUT_NOT_HONORED"),
])
def test_inquiry_gaps_block(change, reason):
    assert ev({**INQUIRY, **change}).reason == reason


def test_inquiry_window_edge():
    assert ev({**INQUIRY, "inquiry_at": date(2026, 10, 17)}).allowed  # exactly 90 days


def test_inquiry_dpdp_notice_after_full_enforcement():
    rec = {k: v for k, v in INQUIRY.items() if k != "notice_ref"}
    rec["inquiry_at"] = date(2027, 5, 1)
    assert ev(rec, j="IN", today=date(2027, 5, 12)).allowed
    assert ev(rec, j="IN", today=DPDP_FULL_FROM).reason == "DPDP_NOTICE_MISSING"


def test_removing_any_required_field_never_allows():
    for base, required in ((OPT_IN, ("basis", "consent_ref", "captured_at")),
                           (INQUIRY, ("basis", "inquiry_ref", "inquiry_at", "purpose", "opt_out_honored"))):
        for key in required:
            rec = {k: v for k, v in base.items() if k != key}
            assert not ev(rec).allowed, key
