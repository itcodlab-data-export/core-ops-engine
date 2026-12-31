"""CQ1 name / greeting sanitizer and CQ2 audit-fact translator."""
from __future__ import annotations

import pytest

from core_os.copy_engine.sanitizer import FALLBACK_GREETING, clean_first_name, fact_to_english, greeting


@pytest.mark.parametrize("raw,name", [
    ("Dr. Priya Sharma", "Priya"), ("Mr John Smith", "John"), ("Ms. Anna", "Anna"), ("Prof. Lee", "Lee"),
    ("DR. MARY-JANE O'NEIL", "Mary-Jane"), ("RAHUL", "Rahul"), ("rahul verma", "Rahul"), ("o'brien", "O'Brien"),
    ("McDonald", "McDonald"), ("  Sam  ", "Sam"), ("Shri Arjun", "Arjun"), ("José", "José"), ("Mrs. Dr. Kim", "Kim"),
    ("Ana, Sales", "Ana"), ("LeAnne", "LeAnne"),
])
def test_names_cleaned(raw, name):
    assert clean_first_name(raw) == name
    assert greeting(raw) == f"Hi {name},"


@pytest.mark.parametrize("raw", [
    "Info", "ADMIN", "sales", "Team", "Support", "noreply", "Hello", "Customer Care", "Webmaster", "N/A", "None",
    "", "   ", "Dr.", "Mr", "J", "A1ex", "user123", "{first_name}", None, 42, "x" * 31, "null", "Sir/Madam",
])
def test_non_human_or_doubtful_falls_back(raw):
    assert clean_first_name(raw) is None
    assert greeting(raw) == FALLBACK_GREETING == "Hi there,"


@pytest.mark.parametrize("fact,expected", [
    ({"type": "slow_page_speed", "seconds": 7.6}, "your homepage takes about 8 seconds to load on a phone"),
    ({"type": "broken_links", "count": 1}, "one link on your site leads to an error page"),
    ({"type": "broken_links", "count": 12}, "12 links on your site lead to error pages"),
    ({"type": "outdated_copyright", "year": 2019}, "the footer of your site still shows 2019"),
    ({"type": "no_https"}, "your site does not load over a secure https connection"),
    ({"type": "missing_meta_description"}, "a few of your main pages have no search description"),
    ({"type": "no_mobile_viewport"}, "your site is not set up for phone screens"),
    ({"type": "missing_contact_form"}, "there is no contact form on your site"),
])
def test_known_facts_become_plain_english(fact, expected):
    text = fact_to_english(fact)
    assert text == expected
    assert not any(ch in text for ch in "={}_[]")


@pytest.mark.parametrize("fact", [
    {"type": "slow_page_speed", "seconds": "7"}, {"type": "slow_page_speed", "seconds": 0}, {"type": "slow_page_speed"},
    {"type": "slow_page_speed", "seconds": True}, {"type": "broken_links", "count": 0},
    {"type": "broken_links", "count": 2.5}, {"type": "outdated_copyright", "year": 1800},
    {"type": "unknown_check", "value": "x=1"}, {"value": "page_speed=7"}, "page_speed=7.6", None, ["no_https"],
])
def test_unknown_or_bad_facts_never_leak(fact):
    assert fact_to_english(fact) is None
