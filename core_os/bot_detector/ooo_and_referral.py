"""Out-of-office return date and job-change referral contact extraction.

Follow-up after an OOO = the stated return date + 2 business days. Only unambiguous dates are
read (ISO, "5 January 2027", "January 5, 2027", "5 Jan", "Jan 5"); numeric dates such as
05/01/2027 differ between the US and India, so they are not guessed. Without a usable date
(missing, in the past, or more than 120 days out) the fallback is received + 7 days.
"""
from __future__ import annotations

import re
from datetime import date, datetime, timedelta
from typing import Iterable

FALLBACK_DAYS = 7
BUSINESS_DAYS_AFTER_RETURN = 2
MAX_AHEAD_DAYS = 120
_MONTHS = {m: i for i, m in enumerate(
    ("january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
     "november", "december"), 1)}
_MON = r"(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|" \
       r"oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
_CTX = r"(?:back|return(?:ing)?|returning on|in the office|available)\D{0,25}?"
_ISO = re.compile(r"(?i)" + _CTX + r"(\d{4})-(\d{2})-(\d{2})")
_DMY = re.compile(r"(?i)" + _CTX + r"(\d{1,2})(?:st|nd|rd|th)?\s+(?:of\s+)?" + _MON + r"\.?(?:,?\s+(\d{4}))?")
_MDY = re.compile(r"(?i)" + _CTX + _MON + r"\.?\s+(\d{1,2})(?:st|nd|rd|th)?(?:,?\s+(\d{4}))?")
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")


def _month(token: str) -> int:
    token = token.lower().rstrip(".")
    return next(n for name, n in _MONTHS.items() if name.startswith(token[:3]))


def _make(year: int | None, month: int, day: int, received: date) -> date | None:
    try:
        d = date(year or received.year, month, day)
    except ValueError:
        return None
    if year is None and d < received:  # "back Jan 5" written in December means next year
        try:
            d = date(received.year + 1, month, day)
        except ValueError:
            return None
    return d


def parse_return_date(visible_body: str, received: date) -> date | None:
    text = visible_body or ""
    if m := _ISO.search(text):
        return _make(int(m.group(1)), int(m.group(2)), int(m.group(3)), received)
    if m := _DMY.search(text):
        return _make(int(m.group(3)) if m.group(3) else None, _month(m.group(2)), int(m.group(1)), received)
    if m := _MDY.search(text):
        return _make(int(m.group(3)) if m.group(3) else None, _month(m.group(1)), int(m.group(2)), received)
    return None


def add_business_days(d: date, n: int) -> date:
    while n > 0:
        d += timedelta(days=1)
        if d.weekday() < 5:
            n -= 1
    return d


def ooo_follow_up_at(visible_body: str, received_at: datetime) -> datetime:
    received = received_at.date()
    back = parse_return_date(visible_body, received)
    if back is None or back < received or (back - received).days > MAX_AHEAD_DAYS:
        return received_at + timedelta(days=FALLBACK_DAYS)
    target = add_business_days(back, BUSINESS_DAYS_AFTER_RETURN)
    return received_at.replace(year=target.year, month=target.month, day=target.day)


def referral_contacts(visible_body: str, exclude: Iterable[str] = ()) -> list[str]:
    """Addresses a job-change auto-reply points to, without the sender's own or ours."""
    skip = {e.lower() for e in exclude}
    out: list[str] = []
    for addr in _EMAIL.findall(visible_body or ""):
        a = addr.lower().rstrip(".")
        if a not in skip and a not in out and not re.match(r"(no-?reply|mailer-daemon|postmaster)@", a):
            out.append(a)
    return out
