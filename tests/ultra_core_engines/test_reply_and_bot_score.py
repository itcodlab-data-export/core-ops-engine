"""Reply splitter (visible vs full) and the header + body bot scorer (BOT1..BOT4)."""
from __future__ import annotations

import pytest

from core_os.bot_detector.header_scorer import (AUTO_ROUTE, CHALLENGE, HUMAN, JOB_CHANGE, NONE, OOO, REVIEW, TICKET,
                                                route_for, score)
from core_os.bot_detector.reply_splitter import is_opt_out, opt_out_from_reply, split_reply

OUR_FOOTER = ('Asha Rao, IT Code Lab, 1 Example Street\nNot the right person, or not interested? '
              'Reply "no thanks" and I will not email you again.')


def quoted(text: str) -> str:
    return "\n".join("> " + line for line in text.split("\n"))


def test_quoted_can_spam_footer_never_opts_out():
    body = f"Sounds good, can you send it over?\n\nOn Tue, 29 Dec 2026, Asha wrote:\n{quoted(OUR_FOOTER)}"
    split = split_reply(body)
    assert split.visible_reply == "Sounds good, can you send it over?" and split.full_body == body
    assert not opt_out_from_reply(body)
    assert is_opt_out(body)  # proof the footer WOULD match if the quote were not stripped


@pytest.mark.parametrize("marker", ["On Mon, Dec 28, 2026 at 9:00 AM Asha <asha@mail.example.com> wrote:",
                                    "-----Original Message-----", "________________________________",
                                    "From: Asha Rao <asha@mail.example.com>", "---------- Forwarded message ---------",
                                    "Le lun. 28 déc. 2026, Asha a écrit :", "-- ", "Sent from my iPhone",
                                    "Get Outlook for Android"])
def test_everything_after_quote_or_signature_is_cut(marker):
    body = f"Yes please.\n{marker}\nnot interested, unsubscribe"
    assert split_reply(body).visible_reply == "Yes please."
    assert not opt_out_from_reply(body)


@pytest.mark.parametrize("text", ["Please unsubscribe me", "remove me from your list", "Not interested, thanks",
                                  "no thanks", "STOP emailing me", "please do not contact me again", "opt out",
                                  "Take me off this list", "don't email me"])
def test_real_opt_out_in_visible_text(text):
    assert opt_out_from_reply(f"{text}\n\nOn Tue, Asha wrote:\n> hi")


@pytest.mark.parametrize("text", ["Interested, send details", "Can we talk Thursday?", "Thanks for the note",
                                  "Who else uses this?"])
def test_normal_replies_are_not_opt_outs(text):
    assert not opt_out_from_reply(text)


def test_split_handles_crlf_and_empty():
    assert split_reply("Hi\r\n> quoted").visible_reply == "Hi"
    assert split_reply("").visible_reply == "" and split_reply(None).full_body == ""


HUMAN_BODY = "Thanks, this looks useful. Can you send the note?"


@pytest.mark.parametrize("delay", [0, 1, 5, 30, 300, 3600, 86400, None])
def test_bot1_reply_speed_is_never_a_signal(delay):
    s = score({"From": "Lee <lee@example.org>", "Subject": "Re: Quick question"}, HUMAN_BODY, reply_delay_s=delay)
    assert (s.bot_probability, s.bot_type, s.route, s.bot_evidence) == (0, NONE, HUMAN, ())


def test_five_second_human_reply_is_zero_percent_bot():
    assert score({"From": "lee@example.org"}, "Yes, interested!", reply_delay_s=5).bot_probability == 0


def test_bot1_same_bot_score_at_any_speed():
    h = {"Auto-Submitted": "auto-replied", "X-Auto-Response-Suppress": "All"}
    body = "I am out of the office until 5 January 2027."
    assert len({score(h, body, reply_delay_s=d) for d in (1, 5, 600, 99999)}) == 1


@pytest.mark.parametrize("headers,body,kind", [
    ({"Auto-Submitted": "auto-replied", "X-Auto-Response-Suppress": "All"},
     "I am out of the office until Monday with limited access to email.", OOO),
    ({"Auto-Submitted": "auto-generated", "X-Zendesk-From-Account-Id": "1"},
     "We have received your request. Your ticket number is 4411.", TICKET),
    ({"Auto-Submitted": "auto-replied", "Return-Path": "<>"},
     "Please click the link below to verify you are human so your message can be delivered.", CHALLENGE),
    ({"Auto-Submitted": "auto-replied", "Precedence": "auto_reply"},
     "Priya is no longer with the company. Please contact ops@example.org instead.", JOB_CHANGE),
])
def test_confirmed_bots_auto_route(headers, body, kind):
    s = score(headers, body)
    assert s.bot_probability >= 95 and s.bot_type == kind and s.route == AUTO_ROUTE
    assert any(e.startswith("header:") for e in s.bot_evidence) and any(e.startswith("body:") for e in s.bot_evidence)


def test_headers_without_body_confirmation_stay_in_review():
    h = {"Auto-Submitted": "auto-replied", "Precedence": "bulk", "Return-Path": "<>", "X-Autoreply": "yes"}
    s = score(h, "Thanks for your message.")
    assert s.bot_probability == 94 and s.route == REVIEW and s.bot_type == OOO


def test_helpdesk_headers_alone_review_as_ticket():
    s = score({"X-Freshdesk-Ticket": "1", "Auto-Submitted": "auto-generated"}, "Thank you.")
    assert s.route == REVIEW and s.bot_type == TICKET


@pytest.mark.parametrize("body", ["I'm out of office next week but very interested!",
                                  "I will be back on Monday, let's talk then", "Your ticket number reminder"])
def test_body_alone_never_makes_a_bot(body):
    s = score({"From": "lee@example.org"}, body)
    assert s.bot_probability == 0 and s.route == HUMAN


def test_weak_header_only_is_human():
    s = score({"From": "noreply@example.org"}, "hello")
    assert s.bot_probability == 15 and s.route == HUMAN and s.bot_type == NONE


def test_auto_submitted_no_is_not_evidence():
    assert score({"Auto-Submitted": "no"}, "out of office").bot_probability == 0


def test_header_names_are_case_insensitive():
    a = score({"auto-submitted": "auto-replied", "x-auto-response-suppress": "OOF"}, "out of the office")
    b = score({"AUTO-SUBMITTED": "auto-replied", "X-AUTO-RESPONSE-SUPPRESS": "OOF"}, "out of the office")
    assert a == b and a.route == AUTO_ROUTE


@pytest.mark.parametrize("p,route", [(100, AUTO_ROUTE), (95, AUTO_ROUTE), (94, REVIEW), (50, REVIEW),
                                     (49, HUMAN), (0, HUMAN)])
def test_thresholds(p, route):
    assert route_for(p) == route


def test_probability_is_capped_at_100():
    h = {"Auto-Submitted": "auto-replied", "Precedence": "bulk", "Return-Path": "<>", "X-Autoreply": "1",
         "X-Zendesk-Id": "1", "From": "noreply@example.org", "X-Auto-Response-Suppress": "All"}
    assert score(h, "out of the office").bot_probability == 100
