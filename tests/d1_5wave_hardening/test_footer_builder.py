"""Wave 2: static plain-text opt-out footer (no links, no rotation, postal address, no PII)."""
from __future__ import annotations

import pytest

from core_os.spam_linter import footer_builder as fb
from core_os.spam_linter.footer_builder import OPT_OUT_LINE, FooterParts, build_footer
from core_os.spam_linter.violations import Code, LintBlocked

GOOD = FooterParts("Asha Rao", "IT Code Lab", "1 Example Street, Example City 000000")


def blocked(parts) -> set[str]:
    with pytest.raises(LintBlocked) as exc:
        build_footer(parts)
    return set(exc.value.report.codes())


def test_footer_layout_and_fixed_opt_out_line():
    text = build_footer(GOOD)
    assert text.splitlines() == ["Asha Rao, IT Code Lab", "1 Example Street, Example City 000000", OPT_OUT_LINE]
    assert "http" not in text and "www" not in text and "<" not in text and "?utm" not in text


def test_footer_is_deterministic_and_never_rotates():
    outs = {build_footer(GOOD) for _ in range(50)}
    assert len(outs) == 1
    other = build_footer(FooterParts("Lee Park", "Example Bakery", "22 Example Road, Example Town 11111"))
    assert other.splitlines()[-1] == OPT_OUT_LINE


def test_module_has_one_opt_out_line_only():
    lines = [v for k, v in vars(fb).items() if isinstance(v, str) and "no thanks" in v]
    assert lines == [OPT_OUT_LINE]
    assert not any(isinstance(v, (list, tuple)) and len(v) > 1 and all(isinstance(x, str) for x in v)
                   for k, v in vars(fb).items() if "OPT" in k.upper())


@pytest.mark.parametrize("field", ["sender_name", "business_name", "postal_address"])
@pytest.mark.parametrize("value", [None, "", "   ", 7])
def test_missing_parts_fail_closed(field, value):
    parts = FooterParts(**{**GOOD.__dict__, field: value})
    assert blocked(parts) == {Code.FOOTER_MISSING.value}


@pytest.mark.parametrize("field", ["sender_name", "business_name", "postal_address"])
@pytest.mark.parametrize("value", ["None", "N/A", "n/a", "null", "TBD", "-", "?", "{company}", "<b>x</b>",
                                   "https://example.com", "www.example.com"])
def test_blank_tokens_placeholders_and_links_fail_closed(field, value):
    parts = FooterParts(**{**GOOD.__dict__, field: value})
    assert blocked(parts) & {Code.FOOTER_BLANK_TOKEN.value, Code.FOOTER_POSTAL_INVALID.value}


@pytest.mark.parametrize("address", ["Example City", "No number street here", "12", "Unit 4"])
def test_postal_address_must_look_like_one(address):
    assert blocked(FooterParts("Asha Rao", "IT Code Lab", address)) == {Code.FOOTER_POSTAL_INVALID.value}


@pytest.mark.parametrize("address", ["1 Example Street, Example City 000000", "Plot 12, Example Nagar, 440001",
                                     "PO Box 77, Example Town"])
def test_valid_postal_addresses(address):
    assert build_footer(FooterParts("Asha Rao", "IT Code Lab", address)).count("\n") == 2


def _pii_values():
    at = "@"
    return ["asha" + at + "example.com", "+91 98" + "765 43210", "98765" + "43210", "(212) 555" + "-0142",
            "sk" + "-live-abcdefghijkl", "gh" + "p_abcdefghijklmnop", "AK" + "IAABCDEFGHIJ", "token: abc"]


@pytest.mark.parametrize("value", _pii_values())
@pytest.mark.parametrize("field", ["sender_name", "business_name", "postal_address"])
def test_pii_and_secrets_are_rejected(field, value):
    parts = FooterParts(**{**GOOD.__dict__, field: value})
    assert blocked(parts) == {Code.FOOTER_PII.value}


def test_overlong_or_multiline_part_rejected():
    assert blocked(FooterParts("A" * 161, "IT Code Lab", GOOD.postal_address)) == {Code.FOOTER_BLANK_TOKEN.value}
    assert blocked(FooterParts("Asha\nRao", "IT Code Lab", GOOD.postal_address)) == {Code.FOOTER_BLANK_TOKEN.value}


def test_error_never_echoes_the_value():
    secretish = "gh" + "p_abcdefghijklmnop"
    with pytest.raises(LintBlocked) as exc:
        build_footer(FooterParts(secretish, "IT Code Lab", GOOD.postal_address))
    assert secretish not in str(exc.value) and "footer:sender_name" in str(exc.value.report.as_dict())
