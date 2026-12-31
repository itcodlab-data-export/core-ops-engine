"""Wave 1: human-review-only standby swap tickets."""
import pytest

from core_os.swap_approval_gate import SwapRequestRejected
from core_os.swap_approval_gate.approval_queue import PENDING

from .support import H, NOW, ticket


def test_ticket_is_human_review_only():
    t = ticket()
    assert t.status == PENDING and t.auto_swap is False and t.mailbox_changes == () and t.execution == "NONE"


def test_ticket_keeps_only_same_region_distinct_candidates():
    assert ticket().candidates == ("standby-us1.example", "standby-us2.example")


def test_ticket_id_is_deterministic():
    assert ticket().ticket_id == ticket().ticket_id and ticket().ticket_id.startswith("swp_")


def test_ticket_id_ignores_reason_order_and_duplicates():
    a = ticket(reasons=["LISTED:surbl", "SPAM_RATE_HIGH"])
    b = ticket(reasons=["SPAM_RATE_HIGH", "LISTED:surbl", "LISTED:surbl"])
    assert a.ticket_id == b.ticket_id and a.reasons == b.reasons


@pytest.mark.parametrize("over", [dict(domain="cold-b.example"), dict(region="IN"), dict(reasons=["OTHER_CODE"]),
                                  dict(requested_at=NOW + H)])
def test_ticket_id_changes_with_inputs(over):
    assert ticket(**over).ticket_id != ticket().ticket_id


@pytest.mark.parametrize("region", [None, "", "DE", "us", "CA", "UNKNOWN"])
def test_missing_or_unsupported_region_fails_closed(region):
    with pytest.raises(SwapRequestRejected):
        ticket(region=region)


@pytest.mark.parametrize("reasons", [[], [""], ["lower_case"], ["has space"], ["AB"], [None], ["OK", "x y"]])
def test_missing_or_free_text_reason_fails_closed(reasons):
    with pytest.raises(SwapRequestRejected):
        ticket(reasons=reasons)


@pytest.mark.parametrize("domain", ["", "   ", "no-dot", "bad_domain.example", "-x.example", "a..example", None])
def test_bad_domain_fails_closed(domain):
    with pytest.raises(SwapRequestRejected):
        ticket(domain=domain)


def test_naive_request_time_fails_closed():
    with pytest.raises(SwapRequestRejected):
        ticket(requested_at=NOW.replace(tzinfo=None))


def test_bad_candidate_domain_fails_closed():
    with pytest.raises(SwapRequestRejected):
        ticket(candidates={"not a domain": "US"})
