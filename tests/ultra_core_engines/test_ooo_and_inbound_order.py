"""OOO return date, job-change referrals, and the strict 4-step inbound order."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

import pytest

from core_os.bot_detector.ooo_and_referral import (add_business_days, ooo_follow_up_at, parse_return_date,
                                                   referral_contacts)
from core_os.bot_detector.promo_and_bounce import (BOUNCE_HARD, BOUNCE_SOFT, CLASSIFY, DROP_PROMO, IGNORE_OWN,
                                                   REFERRAL, InboundGate, Outbound, dsn_status)

RECEIVED = datetime(2026, 12, 30, 10, 0, tzinfo=timezone.utc)  # a Wednesday


@pytest.mark.parametrize("text,expected", [
    ("I am back on 2027-01-04.", date(2027, 1, 4)),
    ("Returning on 4 January 2027", date(2027, 1, 4)),
    ("back on 4th Jan", date(2027, 1, 4)),
    ("I will be back January 4, 2027", date(2027, 1, 4)),
    ("back Jan 4", date(2027, 1, 4)),
    ("in the office on 31 December", date(2026, 12, 31)),
    ("available from Sept 7, 2027", date(2027, 9, 7)),
])
def test_return_date_parsing(text, expected):
    assert parse_return_date(text, RECEIVED.date()) == expected


@pytest.mark.parametrize("text", ["back on 05/01/2027", "back soon", "", "back on 31 February 2027",
                                  "Returning on 2027-13-01"])
def test_ambiguous_or_invalid_dates_not_guessed(text):
    assert parse_return_date(text, RECEIVED.date()) is None


def test_follow_up_is_return_plus_two_business_days():
    # back Fri 8 Jan 2027 -> Mon 11, Tue 12
    assert ooo_follow_up_at("back on 8 January 2027", RECEIVED).date() == date(2027, 1, 12)
    assert ooo_follow_up_at("back on 2027-01-04", RECEIVED) == RECEIVED.replace(year=2027, month=1, day=6)


@pytest.mark.parametrize("text", ["I'm away for a while", "back on 2026-12-01", "back on 2027-09-30"])
def test_follow_up_fallback_is_seven_days(text):
    assert ooo_follow_up_at(text, RECEIVED) == RECEIVED + timedelta(days=7)


def test_add_business_days_skips_weekends():
    assert add_business_days(date(2027, 1, 1), 2) == date(2027, 1, 5)  # Fri -> Mon, Tue


def test_referral_contacts_exclude_self_ours_and_noreply():
    body = ("Priya has left the company. Please contact Ops@Example.org or ravi@example.org instead. "
            "This reply came from noreply@example.org; you wrote from asha@mail.example.com.")
    assert referral_contacts(body, exclude=["asha@mail.example.com", "priya@example.org"]) == \
        ["ops@example.org", "ravi@example.org"]
    assert referral_contacts("", ()) == []


OUT = [Outbound("p-1", "<m1@mail.example.com>", "Quick site question", "example.org")]
OWN = {"asha@mail.example.com"}


def gate():
    return InboundGate(OWN, OUT)


def dsn(status: str) -> tuple[dict, str]:
    return ({"From": "MAILER-DAEMON@mx.example.net", "Content-Type": "multipart/report; report-type=delivery-status",
             "Precedence": "bulk", "List-Unsubscribe": "<mailto:x@example.net>"},
            f"Reporting-MTA: dns; mx.example.net\nFinal-Recipient: rfc822; lee@example.org\nStatus: {status}\n")


def test_hard_bounce_5xx_suppresses_first_even_with_bulk_headers():
    g = gate()
    d = g.decide(*dsn("5.1.1"), bounced_contact="c1", now=RECEIVED)
    assert (d.step, d.action, d.detail["suppressed"]) == (1, BOUNCE_HARD, True) and "c1" in g.suppressed


def test_soft_bounce_4xx_three_strike_backoff():
    g = gate()
    for n, delay in enumerate((4, 24, 72), 1):
        d = g.decide(*dsn("4.2.2"), bounced_contact="c2", now=RECEIVED)
        assert d.action == BOUNCE_SOFT and d.detail["strikes"] == n
        assert d.detail["retry_at"] == RECEIVED + timedelta(hours=delay)
    d = g.decide(*dsn("4.2.2"), bounced_contact="c2", now=RECEIVED)
    assert d.action == BOUNCE_HARD and d.detail["strikes"] == 4 and "c2" in g.suppressed


@pytest.mark.parametrize("body,status", [("Status: 5.7.1\n", "5.7.1"), ("550 5.1.1 user unknown\n", "5.0.0"),
                                         ("451 4.7.1 try later\n", "4.0.0"), ("garbled report\n", "5.0.0")])
def test_dsn_status_reading(body, status):
    assert dsn_status({"From": "postmaster@mx.example.net"}, body) == status


def test_not_a_dsn_without_dsn_markers():
    assert dsn_status({"From": "lee@example.org"}, "Status: 5.1.1") is None


def test_unmatched_bounce_is_reported_not_guessed():
    d = gate().decide(*dsn("5.1.1"), now=RECEIVED)
    assert d.action == BOUNCE_HARD and d.detail == {"status": "5.1.1", "suppressed": False, "unmatched": True}


def test_own_sender_is_ignored_before_promo_gate():
    d = gate().decide({"From": "Asha <ASHA@mail.example.com>", "Precedence": "bulk"}, "hello", now=RECEIVED)
    assert (d.step, d.action) == (2, IGNORE_OWN)


@pytest.mark.parametrize("headers", [{"Precedence": "bulk"}, {"List-Id": "<news.example.net>"},
                                     {"X-Mailchimp-Id": "1"}, {"X-Campaign": "x"},
                                     {"List-Unsubscribe": "<mailto:u@example.net>"}])
def test_promo_and_newsletters_dropped(headers):
    d = gate().decide({"From": "news@example.net", **headers}, "Big sale", now=RECEIVED)
    assert (d.step, d.action) == (3, DROP_PROMO)


def test_list_mail_that_replies_to_our_thread_is_not_dropped():
    h = {"From": "lee@example.org", "List-Id": "<team.example.org>", "In-Reply-To": "<m1@mail.example.com>"}
    assert gate().decide(h, "Interested", now=RECEIVED).action == CLASSIFY


def test_cross_domain_referral_uses_full_body():
    body = "Forwarding this to you.\n\n---------- Forwarded message ---------\nSubject: Quick site question\n"
    d = gate().decide({"From": "boss@example.net"}, body, now=RECEIVED)
    assert (d.step, d.action, d.detail["prospect_id"]) == (4, REFERRAL, "p-1")


def test_same_domain_reply_is_not_a_referral():
    body = "Interested.\n> Subject: Quick site question <m1@mail.example.com>"
    assert gate().decide({"From": "lee@example.org"}, body, now=RECEIVED).action == CLASSIFY


def test_plain_human_reply_goes_to_classifier():
    d = gate().decide({"From": "lee@example.org"}, "Sounds good", now=RECEIVED)
    assert (d.step, d.action) == (5, CLASSIFY)
