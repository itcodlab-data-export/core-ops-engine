"""3-stage render pipeline (clean -> fill + footer -> L6 guard last) and the offer mapper."""
from __future__ import annotations

import pytest

from core_os.copy_engine import pipeline_linter as pl
from core_os.copy_engine.offer_mapper import MICRO_OFFERS, SIGNAL_PRIORITY, load_peer_proof, pick_offer
from core_os.copy_engine.pipeline_linter import Footer, RenderBlocked, clean_field, guard_findings, render_email

FOOTER = Footer("Asha Rao", "IT Code Lab", "1 Example Street, Example City 000000")
BODY = ("{greeting} I was looking at {company} this week and noticed that {fact}. That usually costs a few "
        "enquiries a month without anyone noticing, because people simply leave. I put together {offer}. "
        "It is free and takes two minutes to read. Would it be useful if I sent it over to you this week?")
FIELDS = {"greeting": "Hi Priya,", "company": "Example Bakery", "fact": "your homepage takes about 8 seconds to load",
          "offer": "a short note on the three changes that would help most"}


def ok_body(n_words: int) -> str:
    return " ".join(["word"] * n_words)


def test_happy_path_renders_with_footer():
    mail = render_email("Quick question {company}", BODY, {**FIELDS, "company": "Bakery"}, FOOTER)
    assert mail.subject == "Quick question Bakery"
    assert "Example Bakery" not in mail.subject and "{" not in mail.text
    assert mail.footer.startswith("Asha Rao, IT Code Lab, 1 Example Street")
    assert "no thanks" in mail.footer and mail.text.endswith(mail.footer)


def test_stage_order_scraped_braces_cannot_become_placeholders():
    scraped = {**FIELDS, "company": "{offer} Bakery}}"}
    mail = render_email("About your site", BODY, scraped, FOOTER)
    assert "offer} Bakery" not in mail.body and "offer Bakery" in mail.body


def test_guard_runs_last_and_catches_unresolved_slot():
    with pytest.raises(RenderBlocked) as exc:
        render_email("About your site", BODY + " {typo_slot}", FIELDS, FOOTER)
    assert "body_unresolved_placeholder" in exc.value.violations


def test_stage_order_is_clean_fill_guard(monkeypatch):
    calls = []
    real_clean, real_fill, real_guard = pl.clean_field, pl._fill, pl.guard_findings
    monkeypatch.setattr(pl, "clean_field", lambda v: calls.append("clean") or real_clean(v))
    monkeypatch.setattr(pl, "_fill", lambda t, f: calls.append("fill") or real_fill(t, f))
    monkeypatch.setattr(pl, "guard_findings", lambda *a, **k: calls.append("guard") or real_guard(*a, **k))
    render_email("About your site", BODY, FIELDS, FOOTER)
    assert calls == ["clean"] * len(FIELDS) + ["fill", "fill", "guard"]


@pytest.mark.parametrize("value", [None, "", "   ", "{}", "{ }"])
def test_blank_fields_block(value):
    with pytest.raises(RenderBlocked) as exc:
        render_email("About your site", BODY, {**FIELDS, "company": value}, FOOTER)
    assert "field_blank:company" in exc.value.violations


@pytest.mark.parametrize("token", ["None", "null", "N/A", "n/a", "NA", "undefined", "TBD", "nan"])
def test_blank_tokens_in_copy_block(token):
    with pytest.raises(RenderBlocked) as exc:
        render_email("About your site", BODY, {**FIELDS, "company": token}, FOOTER)
    assert "body_blank_token" in exc.value.violations


@pytest.mark.parametrize("subject,finding", [
    ("Hi", "subject_word_count"), ("A very long subject line here", "subject_word_count"),
    ("Quick question 🚀", "subject_emoji"), ("Quick question!", "subject_exclamation"),
    ("Re: your site", "subject_fake_reply"), ("Fwd: your site", "subject_fake_reply"),
    ("FW: site audit", "subject_fake_reply"), ("", "subject_blank"), ("{company} idea", "subject_unresolved_placeholder"),
])
def test_subject_rules(subject, finding):
    assert finding in guard_findings(subject, ok_body(50))


@pytest.mark.parametrize("words,ok", [(39, False), (40, True), (85, True), (86, False)])
def test_body_word_range(words, ok):
    assert ("body_word_count" in guard_findings("Quick question", ok_body(words))) is (not ok)


@pytest.mark.parametrize("extra,finding", [
    ("see https://example.com/x", "body_link"), ("visit www.example.com", "body_link"),
    ("[here](https://example.com)", "body_link"), ("go to example.com/pricing", "body_link"),
    ('<img src="cid:x" width="1" height="1">', "body_html_or_image"), ("<p>hello</p>", "body_html_or_image"),
])
def test_first_email_has_no_links_images_or_pixels(extra, finding):
    assert finding in guard_findings("Quick question", ok_body(50) + " " + extra)


def test_follow_up_may_be_threaded_reply():
    assert guard_findings("Re: quick question", ok_body(50), first_email=False) == []


def test_clean_subject_and_body_pass():
    assert guard_findings("Quick question", ok_body(60)) == []


@pytest.mark.parametrize("footer", [Footer("", "IT Code Lab", "1 Example Street"), Footer("A", " ", "x"),
                                    Footer("A", "B", "")])
def test_footer_needs_sender_company_and_postal_address(footer):
    with pytest.raises(RenderBlocked) as exc:
        render_email("About your site", BODY, FIELDS, footer)
    assert exc.value.violations == ["footer_incomplete"]


def test_malformed_template_blocks():
    with pytest.raises(RenderBlocked) as exc:
        render_email("About {", BODY, FIELDS, FOOTER)
    assert exc.value.violations == ["template_malformed"]


@pytest.mark.parametrize("raw,clean", [("{x}", "x"), ("a   b\n c", "a b c"), (None, ""), (42, "42")])
def test_clean_field(raw, clean):
    assert clean_field(raw) == clean


def test_one_signal_one_offer_by_priority():
    offer = pick_offer(["outdated_copyright", "broken_links", "slow_page_speed"])
    assert offer.signal == "slow_page_speed" and offer.offer == MICRO_OFFERS["slow_page_speed"]
    assert pick_offer(["missing_meta_description"]).signal == "missing_meta_description"
    assert pick_offer([]) is None and pick_offer(["made_up_signal"]) is None


@pytest.mark.parametrize("sig", SIGNAL_PRIORITY)
def test_every_signal_has_exactly_one_offer(sig):
    assert pick_offer([sig]).offer == MICRO_OFFERS[sig]


GOOD_CASE = {"case_id": "c1", "industry_tag": "bakery", "summary": "Cut page load from 8 s to 3 s.",
             "source_ref": "case-library/c1", "verified": True, "client_consent": True}


def test_peer_proof_loaded_only_when_verified_consented_sourced():
    proof = load_peer_proof([GOOD_CASE], "bakery")
    assert proof.case_id == "c1" and proof.source_ref == "case-library/c1"


@pytest.mark.parametrize("change", [{"verified": False}, {"verified": "yes"}, {"client_consent": False},
                                    {"source_ref": ""}, {"summary": "  "}, {"industry_tag": "dentist"},
                                    {"case_id": None}])
def test_peer_proof_never_fabricated(change):
    assert load_peer_proof([{**GOOD_CASE, **change}], "bakery") is None


def test_no_case_studies_means_no_proof():
    assert load_peer_proof([], "bakery") is None and load_peer_proof(["junk"], "bakery") is None
