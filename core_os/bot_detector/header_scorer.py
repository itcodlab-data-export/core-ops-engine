"""Deterministic bot scoring from RFC headers plus body confirmation (BOT1..BOT4).

BOT1 hard invariant: reply speed is never a signal. `reply_delay_s` is accepted only so callers
can pass it; it is ignored, so a human answering in 5 seconds scores 0.

Score 0-100 = header evidence + body confirmation. Without a body confirmation the score is
capped at 94, so headers alone can never auto-route a message. Body text alone never makes a
bot either (a person may write "I'm out of office next week").
  95-100  AUTO_ROUTE          confirmed bot, routed without a HUMAN_HANDOFF lock
  50-94   HUMAN_NEEDS_REVIEW
   0-49   HUMAN
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Mapping

NONE, OOO, TICKET, CHALLENGE, JOB_CHANGE = ("NONE", "BOT_OOO", "BOT_TICKET_ACK", "BOT_CHALLENGE",
                                            "BOT_JOB_CHANGE_REFERRAL")
AUTO_ROUTE, REVIEW, HUMAN = "AUTO_ROUTE", "HUMAN_NEEDS_REVIEW", "HUMAN"
AUTO_ROUTE_MIN, REVIEW_MIN, UNCONFIRMED_CAP = 95, 50, 94

_BODY: tuple[tuple[str, int, re.Pattern[str]], ...] = (
    (CHALLENGE, 45, re.compile(r"(?i)(verify (that )?you('re| are) (a )?(human|real)|sender verification|"
                               r"confirm your (email|message) (to|so it can) (be )?deliver|"
                               r"click (the link )?below to (verify|confirm|release))")),
    (JOB_CHANGE, 40, re.compile(r"(?i)(no longer (with|at|works? (at|for)|employed)|has (left|moved on from) "
                                r"(the company|the business|us|our)|please (contact|reach out to|email) \S+ instead|"
                                r"this (mailbox|address) is no longer (monitored|in use))")),
    (TICKET, 40, re.compile(r"(?i)(ticket (number|no\.?|#|id)|case (number|#|id)|request (number|#|id)|"
                            r"we('ve| have) received your (request|email|message)|"
                            r"(a member of )?our (support )?team will (get back|respond|reply))")),
    (OOO, 40, re.compile(r"(?i)(out of (the )?office|on (annual |parental |sick )?leave|away (from the office )?until|"
                         r"limited access to (my )?e-?mail|i('ll| will) be back on|currently (away|travelling|traveling)|"
                         r"automatic reply|auto-?reply)")),
)
_HELPDESK = re.compile(r"(?i)^x-(zendesk|freshdesk|helpscout|help-scout|kayako|desk|zoho-desk|jira-servicedesk|"
                       r"servicenow|ticket)")
_NOREPLY = re.compile(r"(?i)(^|[<\s])(no-?reply|do-?not-?reply|mailer-daemon|postmaster|autoresponder)@")


@dataclass(frozen=True)
class BotScore:
    bot_probability: int
    bot_type: str
    bot_evidence: tuple[str, ...]
    route: str


def _headers(raw: Mapping[str, str]) -> dict[str, str]:
    return {str(k).strip().lower(): str(v).strip() for k, v in raw.items()}


def _header_points(h: dict[str, str]) -> tuple[int, list[str], bool]:
    pts, ev = 0, []
    auto = h.get("auto-submitted", "").lower()
    if auto and auto != "no":
        pts, ev = pts + 55, ev + [f"header:auto-submitted={auto.split(';')[0]}"]
    if "x-auto-response-suppress" in h:
        pts, ev = pts + 15, ev + ["header:x-auto-response-suppress"]
    if h.get("precedence", "").lower() in ("bulk", "junk", "list", "auto_reply", "auto-reply"):
        pts, ev = pts + 25, ev + [f"header:precedence={h['precedence'].lower()}"]
    if h.get("return-path", "").replace(" ", "") == "<>":
        pts, ev = pts + 25, ev + ["header:null-return-path"]
    if any(k in h for k in ("x-autoreply", "x-autorespond", "x-autoresponse")):
        pts, ev = pts + 35, ev + ["header:x-autoreply"]
    helpdesk = any(_HELPDESK.match(k) for k in h)
    if helpdesk:
        pts, ev = pts + 35, ev + ["header:helpdesk"]
    if _NOREPLY.search(h.get("from", "")):
        pts, ev = pts + 15, ev + ["header:noreply-sender"]
    return pts, ev, helpdesk


def route_for(probability: int) -> str:
    if probability >= AUTO_ROUTE_MIN:
        return AUTO_ROUTE
    return REVIEW if probability >= REVIEW_MIN else HUMAN


def score(headers: Mapping[str, str], visible_body: str, *, reply_delay_s: float | None = None) -> BotScore:
    """`reply_delay_s` is deliberately unused (BOT1)."""
    del reply_delay_s
    h = _headers(headers)
    pts, evidence, helpdesk = _header_points(h)
    if pts == 0:
        return BotScore(0, NONE, (), HUMAN)  # no machine header at all: always a human
    body_type, body_pts = None, 0
    for kind, weight, pat in _BODY:
        if pat.search(visible_body or ""):
            body_type, body_pts = kind, weight
            evidence.append(f"body:{kind.lower()}")
            break
    probability = pts + body_pts
    if body_type is None:
        probability = min(probability, UNCONFIRMED_CAP)
    probability = max(0, min(100, probability))
    kind = body_type or (TICKET if helpdesk else OOO)
    if probability < REVIEW_MIN:
        kind = NONE
    return BotScore(probability, kind, tuple(evidence), route_for(probability))
