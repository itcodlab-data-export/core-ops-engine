"""Wave 1: subject, body and placeholder rules of the copy linter, with structured codes."""
from __future__ import annotations

import pytest

from core_os.spam_linter.copy_linter import lint, lint_body, lint_subject, render_guard, require_clean, shouting
from core_os.spam_linter.violations import Code, LintBlocked

FOOTER = ('Asha Rao, IT Code Lab\n1 Example Street, Example City 000000\n'
          'Not the right person, or not interested? Reply "no thanks" and I will not email you again.')


def body(n: int, extra: str = "") -> str:
    return " ".join(["word"] * n) + (" " + extra if extra else "")


def codes(violations):
    return {v.code for v in violations}


@pytest.mark.parametrize("subject", ["Quick question", "Your site speed", "About the bakery site", "SEO idea today"])
def test_good_subjects(subject):
    assert lint_subject(subject, first_email=True) == []


@pytest.mark.parametrize("subject,code", [
    ("Hello", Code.SUBJECT_WORD_COUNT), ("A quick question about your site", Code.SUBJECT_WORD_COUNT),
    ("Quick question 😀", Code.SUBJECT_EMOJI), ("Quick ✅ check", Code.SUBJECT_EMOJI),
    ("Quick question!", Code.SUBJECT_EXCLAMATION), ("¡Hola amigo", Code.SUBJECT_EXCLAMATION),
    ("FREE site audit", Code.SUBJECT_ALL_CAPS), ("QUICK QUESTION", Code.SUBJECT_ALL_CAPS),
    ("Re: your site", Code.SUBJECT_FAKE_REPLY), ("RE: your site", Code.SUBJECT_FAKE_REPLY),
    ("Fwd: your site", Code.SUBJECT_FAKE_REPLY), ("FW: your site", Code.SUBJECT_FAKE_REPLY),
    ("Re[2]: your site", Code.SUBJECT_FAKE_REPLY), ("AW: your site", Code.SUBJECT_FAKE_REPLY),
    ("two\nlines here", Code.SUBJECT_MULTILINE), ("", Code.SUBJECT_BLANK), ("   ", Code.SUBJECT_BLANK),
    ("{company} question", Code.PLACEHOLDER_UNRESOLVED), ("Hi None there", Code.BLANK_TOKEN),
    ("Question about N/A", Code.BLANK_TOKEN),
])
def test_bad_subjects(subject, code):
    assert code in codes(lint_subject(subject, first_email=True))


def test_follow_up_may_be_a_real_reply():
    assert lint_subject("Re: quick question", first_email=False) == []


@pytest.mark.parametrize("subject,shout", [("SEO idea", False), ("SEO and CRM", True), ("FREE audit", True),
                                           ("Quick idea", False), ("OK GO", True), ("A B", False), ("Q4 plan", False)])
def test_shouting(subject, shout):
    assert shouting(subject) is shout


@pytest.mark.parametrize("n,ok", [(1, False), (39, False), (40, True), (60, True), (85, True), (86, False)])
def test_body_word_range(n, ok):
    assert (Code.BODY_WORD_COUNT in codes(lint_body(body(n), first_email=True))) is (not ok)


def test_blank_body():
    assert codes(lint_body("  \n ", first_email=True)) == {Code.BODY_BLANK}


@pytest.mark.parametrize("extra,code", [
    ("see https://example.com/page", Code.BODY_LINK), ("visit www.example.com", Code.BODY_LINK),
    ("mailto:someone", Code.BODY_LINK), ("[click](https://example.com)", Code.BODY_LINK),
    ("example.com/pricing", Code.BODY_LINK), ("ftp://example.com", Code.BODY_LINK),
    ('<img src="cid:logo">', Code.BODY_IMAGE), ("![logo](cid:logo)", Code.BODY_IMAGE),
    ('<img src="https://t.example.com/o.gif" width="1" height="1">', Code.BODY_TRACKING_PIXEL),
    ('<img src="cid:x" style="display:none">', Code.BODY_TRACKING_PIXEL),
    ('<img src="cid:pixel">', Code.BODY_TRACKING_PIXEL),
    ("<p>hello</p>", Code.BODY_HTML), ("<br>", Code.BODY_HTML), ("&nbsp;", Code.BODY_HTML),
])
def test_first_email_links_images_pixels_html(extra, code):
    assert code in codes(lint_body(body(50, extra), first_email=True))


def test_pixel_also_counts_as_image_and_link():
    found = codes(lint_body(body(50, '<img src="https://t.example.com/o.gif" width="1" height="1">'), first_email=True))
    assert {Code.BODY_TRACKING_PIXEL, Code.BODY_IMAGE, Code.BODY_LINK, Code.BODY_HTML} <= found


def test_follow_up_body_may_hold_a_link():
    assert lint_body(body(50, "https://example.com/x"), first_email=False) == []


@pytest.mark.parametrize("text", ["Hi {first_name},", "Hi {{name}}", "Hi ${name}", "Hi %(name)s", "Hi [[name]]",
                                  "stray } brace", "stray { brace"])
def test_unresolved_placeholders(text):
    assert Code.PLACEHOLDER_UNRESOLVED in codes(lint_body(body(45, text), first_email=True))


@pytest.mark.parametrize("token", ["None", "null", "NULL", "undefined", "NaN", "N/A", "n/a", "TBD", "XXX", "[]"])
def test_leaked_blank_tokens(token):
    assert Code.BLANK_TOKEN in codes(lint_body(body(45, f"Hi {token},"), first_email=True))


@pytest.mark.parametrize("text", ["None of the pages load slowly", "I found none", "Nancy says hi"])
def test_ordinary_english_is_not_a_blank_token(text):
    assert Code.BLANK_TOKEN not in codes(lint_body(body(45, text), first_email=True))


@pytest.mark.parametrize("value,code", [(None, Code.FIELD_BLANK), ("", Code.FIELD_BLANK), ("   ", Code.FIELD_BLANK),
                                        ("None", Code.BLANK_TOKEN), ("n/a", Code.BLANK_TOKEN),
                                        ("NA", Code.BLANK_TOKEN), ("null", Code.BLANK_TOKEN), ("-", Code.BLANK_TOKEN),
                                        ("{city}", Code.PLACEHOLDER_UNRESOLVED), ("?", Code.BLANK_TOKEN)])
def test_render_guard_fields(value, code):
    found = render_guard({"company": value})
    assert code in codes(found) and all(v.field == "field:company" for v in found)


def test_render_guard_good_fields():
    assert render_guard({"company": "Example Bakery", "city": "Pune", "count": 3}) == []


def test_full_lint_clean_and_report_shape():
    report = lint("Quick question", body(55), FOOTER, fields={"company": "Example Bakery"})
    assert report.ok and report.as_dict() == {"ok": True, "violations": []}
    assert require_clean("Quick question", body(55), FOOTER) == report


def test_full_lint_collects_sorted_unique_codes_without_text():
    report = lint("Re: FREE stuff!", body(10, "https://example.com {x}"), None, fields={"name": "None"})
    assert not report.ok
    assert list(report.violations) == sorted(report.violations)
    found = set(report.codes())
    assert {"SUBJECT_FAKE_REPLY", "SUBJECT_ALL_CAPS", "SUBJECT_EXCLAMATION", "BODY_WORD_COUNT", "BODY_LINK",
            "PLACEHOLDER_UNRESOLVED", "FOOTER_MISSING", "BLANK_TOKEN"} <= found
    assert "example.com" not in str(report.as_dict()) and len(report.violations) == len(set(report.violations))


def test_require_clean_raises_with_codes_only():
    with pytest.raises(LintBlocked) as exc:
        require_clean("Hi", body(50, "secret-ish-text https://example.com"), FOOTER)
    assert "SUBJECT_WORD_COUNT" in str(exc.value) and "secret-ish-text" not in str(exc.value)


@pytest.mark.parametrize("footer,code", [(None, Code.FOOTER_MISSING), ("  ", Code.FOOTER_MISSING),
                                         ("Reply stop. https://example.com/u", Code.FOOTER_LINK),
                                         ("Asha, N/A, Reply no thanks", Code.FOOTER_BLANK_TOKEN),
                                         ("Asha, {company}", Code.FOOTER_BLANK_TOKEN)])
def test_footer_lint(footer, code):
    assert code in set(lint("Quick question", body(50), footer).codes())
