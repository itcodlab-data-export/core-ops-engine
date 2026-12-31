"""Geo compliance: country normalizer, fail-closed allowlist, send windows, holidays, UK PECR."""
from __future__ import annotations

from datetime import date, datetime, timezone

import pytest

from core_os.geo_compliance.country_rules import (ALLOWED, ALLOWED_COUNTRIES, BLOCKED_HOLD, country_from_domain,
                                                  country_gate, normalize_country)
from core_os.geo_compliance.holidays import easter, holidays, is_holiday
from core_os.geo_compliance.pecr import (BAD, FREEMAIL_DOMAINS, OK, UK_BLOCKED_FREEMAIL, WATCH, is_freemail, pecr_check,
                                         recipient_domain, relative_health)
from core_os.geo_compliance.send_windows import GOLDEN_OVERLAP, US_STATE_TZ, send_allowed, zone_and_window


@pytest.mark.parametrize("raw,code", [
    ("India", "IN"), ("IND", "IN"), ("in", "IN"), (" india ", "IN"), ("Bharat", "IN"),
    ("USA", "US"), ("United States", "US"), ("united  states of america", "US"), ("U.S.A.", "US"), ("us", "US"),
    ("UK", "UK"), ("GB", "UK"), ("United Kingdom", "UK"), ("England", "UK"), ("Scotland", "UK"),
    ("Canada", "CA"), ("Germany", "DE"), ("UAE", "AE"), ("Switzerland", "CH"), ("Austria", "AT"), ("nl", "NL"),
])
def test_country_normalizer(raw, code):
    assert normalize_country(raw) == code


@pytest.mark.parametrize("raw", [None, "", "Atlantis", "U", "123", 44])
def test_unreadable_country_is_none(raw):
    assert normalize_country(raw) is None


def test_allowlist_is_exactly_us_in_uk():
    assert ALLOWED_COUNTRIES == {"US", "IN", "UK"}


@pytest.mark.parametrize("country,domain,verdict,resolved", [
    ("India", "shop.example.in", ALLOWED, "IN"), ("USA", "shop.example.com", ALLOWED, "US"),
    ("UK", "firm.example.co.uk", ALLOWED, "UK"), (None, "firm.example.co.uk", ALLOWED, "UK"),
    ("Canada", "shop.example.com", BLOCKED_HOLD, "CA"), ("Germany", None, BLOCKED_HOLD, "DE"),
    ("USA", "shop.example.ca", BLOCKED_HOLD, "CA"), ("USA", "shop.example.de", BLOCKED_HOLD, "DE"),
    ("UK", "firm.example.at", BLOCKED_HOLD, "AT"), ("UK", "firm.example.ch", BLOCKED_HOLD, "CH"),
    ("India", "shop.example.ae", BLOCKED_HOLD, "AE"), (None, None, BLOCKED_HOLD, None),
    ("", "shop.example.com", BLOCKED_HOLD, None), ("Atlantis", "x.example.com", BLOCKED_HOLD, None),
    ("India", "firm.example.co.uk", BLOCKED_HOLD, "IN"), ("USA", "shop.example.in", BLOCKED_HOLD, "US"),
])
def test_country_gate_fails_closed(country, domain, verdict, resolved):
    assert country_gate(country, domain) == (verdict, resolved)


@pytest.mark.parametrize("domain,code", [("a.example.in", "IN"), ("a.example.co.in", "IN"), ("a.example.com", None),
                                         ("a.example.io", None), ("a.example.fr", "FR"), ("nodot", None), (None, None)])
def test_country_from_domain(domain, code):
    assert country_from_domain(domain) == code


def utc(*a):
    return datetime(*a, tzinfo=timezone.utc)


@pytest.mark.parametrize("now,state,ok", [
    (utc(2027, 1, 13, 14, 0), "NY", True),     # Wed 09:00 New York
    (utc(2027, 1, 13, 13, 59), "NY", False),   # 08:59
    (utc(2027, 1, 13, 22, 0), "NY", False),    # 17:00 is closed
    (utc(2027, 1, 13, 17, 0), "CA", True),     # 09:00 Los Angeles
    (utc(2027, 1, 13, 16, 59), "CA", False),
    (utc(2027, 1, 13, 15, 0), "TX", True),     # 09:00 Chicago
    (utc(2027, 1, 13, 16, 30), None, True),    # 11:30 New York, golden overlap
    (utc(2027, 1, 13, 18, 29), "", True),      # 13:29
    (utc(2027, 1, 13, 18, 30), "ZZ", False),   # 13:30 closes
    (utc(2027, 1, 16, 16, 30), None, False),   # Saturday
])
def test_us_windows(now, state, ok):
    assert send_allowed("US", now, state) is ok


def test_us_dst_shift_is_handled():
    # 09:30 New York is 14:30 UTC in winter and 13:30 UTC in summer
    assert send_allowed("US", utc(2027, 1, 13, 14, 30), "NY") and not send_allowed("US", utc(2027, 1, 13, 13, 30), "NY")
    assert send_allowed("US", utc(2027, 7, 14, 13, 30), "NY")


@pytest.mark.parametrize("country,now,ok", [
    ("IN", utc(2027, 1, 13, 4, 30), True),    # 10:00 Kolkata
    ("IN", utc(2027, 1, 13, 4, 29), False),
    ("IN", utc(2027, 1, 13, 12, 30), False),  # 18:00
    ("IN", utc(2027, 1, 26, 6, 0), False),    # Republic Day
    ("UK", utc(2027, 1, 13, 9, 0), True),     # 09:00 London (GMT)
    ("UK", utc(2027, 7, 14, 8, 0), True),     # 09:00 London (BST)
    ("UK", utc(2027, 7, 14, 7, 59), False),
    ("UK", utc(2027, 3, 26, 10, 0), False),   # Good Friday 2027
    ("CA", utc(2027, 1, 13, 15, 0), False),   # not an allowed country: never
    ("DE", utc(2027, 1, 13, 10, 0), False),
])
def test_in_uk_and_blocked_windows(country, now, ok):
    assert send_allowed(country, now) is ok


def test_naive_now_refused():
    with pytest.raises(ValueError):
        send_allowed("US", datetime(2027, 1, 13, 15, 0))


def test_zone_lookup():
    assert zone_and_window("US", None) == ("America/New_York", GOLDEN_OVERLAP)
    assert zone_and_window("US", "wa")[0] == "America/Los_Angeles" and zone_and_window("FR") is None
    assert len(US_STATE_TZ) == 51  # 50 states + DC


@pytest.mark.parametrize("country,day", [
    ("US", date(2027, 1, 18)), ("US", date(2027, 2, 15)), ("US", date(2027, 5, 31)), ("US", date(2027, 6, 18)),
    ("US", date(2027, 7, 5)), ("US", date(2027, 9, 6)), ("US", date(2027, 11, 25)), ("US", date(2027, 12, 24)),
    ("UK", date(2027, 3, 26)), ("UK", date(2027, 3, 29)), ("UK", date(2027, 5, 3)), ("UK", date(2027, 5, 31)),
    ("UK", date(2027, 8, 30)), ("UK", date(2027, 12, 27)), ("UK", date(2027, 12, 28)),
    ("IN", date(2027, 8, 15)), ("IN", date(2027, 10, 2)), ("IN", date(2027, 12, 25)),
])
def test_holidays(country, day):
    assert is_holiday(country, day)


def test_ordinary_days_and_extra_holidays():
    assert not is_holiday("US", date(2027, 1, 13)) and not is_holiday("FR", date(2027, 1, 1))
    assert is_holiday("IN", date(2027, 10, 29), extra=[date(2027, 10, 29)])
    assert holidays("XX", 2027) == frozenset()


@pytest.mark.parametrize("year,day", [(2026, date(2026, 4, 5)), (2027, date(2027, 3, 28)), (2028, date(2028, 4, 16))])
def test_easter(year, day):
    assert easter(year) == day


def test_freemail_list_is_shared_and_large():
    assert len(FREEMAIL_DOMAINS) >= 40
    for d in ("gmail.com", "btinternet.com", "sky.com", "icloud.com", "proton.me", "yahoo.co.uk"):
        assert is_freemail(d)
    assert is_freemail("mail.gmail.com") and not is_freemail("firm.example.co.uk")


@pytest.mark.parametrize("domain", ["gmail.com", "btinternet.com", "sky.com", "icloud.com", "proton.me",
                                    "virginmedia.com", "hotmail.co.uk"])
def test_uk_pecr_blocks_freemail(domain):
    assert pecr_check("UK", "lee" + "@" + domain) == UK_BLOCKED_FREEMAIL


def test_uk_corporate_and_other_countries_pass_pecr():
    assert pecr_check("UK", "lee" + "@" + "firm.example.co.uk") is None
    assert pecr_check("US", "lee" + "@" + "gmail.com") is None and pecr_check("IN", "a" + "@" + "shop.example.in") is None


@pytest.mark.parametrize("addr", ["nobody", "a@b@c", 7])
def test_recipient_domain_needs_one_address(addr):
    with pytest.raises(ValueError):
        recipient_domain(addr)


def test_relative_health_is_country_scoped():
    accounts = {"us1": ("US", 10.0), "us2": ("US", 9.0), "us3": ("US", 3.0),
                "in1": ("IN", 2.0), "in2": ("IN", 2.2), "in3": ("IN", 1.5), "uk1": ("UK", 1.0)}
    out = relative_health(accounts)
    assert out["us3"] == BAD and out["us1"] == OK and out["in3"] == WATCH and out["in1"] == OK
    assert out["uk1"] == WATCH  # too few peers to judge


def test_relative_health_lower_is_better():
    accounts = {"a": ("US", 1.0), "b": ("US", 1.2), "c": ("US", 4.0)}
    out = relative_health(accounts, higher_is_better=False)
    assert out == {"a": OK, "b": OK, "c": BAD}
