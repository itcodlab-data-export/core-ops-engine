"""Major public holidays to skip, computed for any year (no hard-coded year tables).

US: New Year, MLK Day, Presidents' Day, Memorial Day, Juneteenth, Independence Day, Labor Day,
    Thanksgiving, Christmas (+ the Friday / Monday observed day for fixed dates on a weekend).
UK: New Year, Good Friday, Easter Monday, Early May, Spring and Summer bank holidays,
    Christmas, Boxing Day (+ substitute weekdays).
IN: Republic Day, Independence Day, Gandhi Jayanti, Christmas. Lunar-calendar festivals change
    every year and are not guessed here; add them per year through `extra`.
"""
from __future__ import annotations

from datetime import date, timedelta
from functools import lru_cache
from typing import Iterable


def nth_weekday(year: int, month: int, weekday: int, n: int) -> date:
    d = date(year, month, 1)
    d += timedelta(days=(weekday - d.weekday()) % 7)
    return d + timedelta(weeks=n - 1)


def last_weekday(year: int, month: int, weekday: int) -> date:
    d = date(year + (month == 12), month % 12 + 1, 1) - timedelta(days=1)
    return d - timedelta(days=(d.weekday() - weekday) % 7)


def easter(year: int) -> date:
    """Anonymous Gregorian algorithm."""
    a, b, c = year % 19, year // 100, year % 100
    d, e = b // 4, b % 4
    f = (b + 8) // 25
    g = (b - f + 1) // 3
    h = (19 * a + b - d - g + 15) % 30
    i, k = c // 4, c % 4
    lday = (32 + 2 * e + 2 * i - h - k) % 7
    m = (a + 11 * h + 22 * lday) // 451
    month = (h + lday - 7 * m + 114) // 31
    return date(year, month, (h + lday - 7 * m + 114) % 31 + 1)


def _us_observed(d: date) -> set[date]:
    if d.weekday() == 5:
        return {d, d - timedelta(days=1)}
    if d.weekday() == 6:
        return {d, d + timedelta(days=1)}
    return {d}


def _uk_substitutes(days: list[date]) -> set[date]:
    out, taken = set(days), set(days)
    for d in days:
        if d.weekday() >= 5:
            sub = d + timedelta(days=7 - d.weekday())
            while sub in taken:
                sub += timedelta(days=1)
            out.add(sub)
            taken.add(sub)
    return out


@lru_cache(maxsize=64)
def holidays(country: str, year: int) -> frozenset[date]:
    if country == "US":
        fixed = [date(year, 1, 1), date(year, 6, 19), date(year, 7, 4), date(year, 12, 25)]
        days = set().union(*(_us_observed(d) for d in fixed))
        days |= {nth_weekday(year, 1, 0, 3), nth_weekday(year, 2, 0, 3), last_weekday(year, 5, 0),
                 nth_weekday(year, 9, 0, 1), nth_weekday(year, 11, 3, 4)}
        return frozenset(days)
    if country == "UK":
        e = easter(year)
        days = _uk_substitutes([date(year, 1, 1), date(year, 12, 25), date(year, 12, 26)])
        days |= {e - timedelta(days=2), e + timedelta(days=1), nth_weekday(year, 5, 0, 1), last_weekday(year, 5, 0),
                 last_weekday(year, 8, 0)}
        return frozenset(days)
    if country == "IN":
        return frozenset({date(year, 1, 26), date(year, 8, 15), date(year, 10, 2), date(year, 12, 25)})
    return frozenset()


def is_holiday(country: str, day: date, extra: Iterable[date] = ()) -> bool:
    return day in holidays(country, day.year) or day in set(extra)
