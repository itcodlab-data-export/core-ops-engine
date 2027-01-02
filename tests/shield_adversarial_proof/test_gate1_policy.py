"""Gate 1, policy: suppression, jurisdiction, UK mailboxes, provenance and swapped job data. Everything is refused."""
from __future__ import annotations

from dataclasses import replace

import pytest

from core_os import compliance
from core_os.adapters.signal_adapter import normalize
from core_os.errors import InboundRejected
from core_os.inbound import suppress
from tests import helpers

KEY = b"p2-test-hmac-key-" + b"k" * 32
GMAIL = "@".join(("someone", "gmail.com"))  # assembled: no address literal in the repository


def contact(n: int = 1) -> str:
    return f"h-{n:064d}"[-64:]


def refused(rig, verdict: str, rule: str, n: int = 1) -> None:
    assert rig.attempt(rig.claim(n)) == (verdict, rule)
    assert rig.provider.sent == [] and rig.state(n) in ("DENIED", "HELD")


def test_the_same_clean_lead_is_sent(rig):
    """Control: without an attack the pipeline really sends, so the refusals below are caused by the attack."""
    assert rig.attempt(rig.job()) == ("ACCEPTED", "PROVIDER_ACCEPTED") and len(rig.provider.sent) == 1


def test_suppressed_contact(rig):
    helpers.make_job(rig.db)
    with rig.db.session() as conn:
        suppress(conn, contact(), "OPT_OUT", "operator")
    refused(rig, "DENY", "SUPPRESSED")


def test_suppressed_domain(rig):
    """The engine only knows HMACs: the lead's domain HMAC is looked up in the same global list."""
    helpers.make_job(rig.db)
    rig.sql("UPDATE raw_leads_intake SET provenance_json = '{\"email_domain_hmac\": \"domain-hmac-1\"}'")
    with rig.db.session() as conn:
        suppress(conn, "domain-hmac-1", "DOMAIN_OPT_OUT", "operator")
    refused(rig, "DENY", "SUPPRESSED_DOMAIN")


@pytest.mark.parametrize("target", ["contact", "domain"])
def test_suppression_that_lands_after_the_permit(rig, target):
    job, upe = rig.job(), rig.upe()
    rig.sql("UPDATE raw_leads_intake SET provenance_json = '{\"email_domain_hmac\": \"domain-hmac-1\"}'")
    permit = upe.authorize(job).permit
    with rig.db.session() as conn:
        suppress(conn, contact() if target == "contact" else "domain-hmac-1", "OPT_OUT", "operator")
    result = upe.dispatch(job, permit, rig.provider)
    assert result.status == ("DENY" if target == "contact" else "HOLD") and rig.provider.sent == []


@pytest.mark.parametrize("ref", ["h1\n", "h1\x00", " h1", "", None, 5, GMAIL])
def test_a_malformed_contact_reference_is_refused_not_stored(rig, ref):
    """A stray newline would store an opt-out under a key that no job ever matches."""
    with pytest.raises(InboundRejected), rig.db.session() as conn:
        suppress(conn, ref, "OPT_OUT", "operator")
    assert rig.sql("SELECT count(*) AS n FROM global_suppression")[0]["n"] == 0


@pytest.mark.parametrize("code", ["CA", "DE", "AE", "", " ", "UNKNOWN", "XX", "US,DE", "U S", "\u0405U"])
def test_restricted_or_unknown_jurisdiction(rig, code):
    helpers.make_job(rig.db, jurisdiction=code)
    status, rule = rig.attempt(rig.claim())
    assert status == "DENY" and rule.startswith("JURISDICTION_BLOCKED:") and rig.provider.sent == []


@pytest.mark.parametrize("lead", ["DE", "CA", "AE", "UNKNOWN", "", "UK", "IN"])
def test_a_job_relabelled_as_us_does_not_hide_the_leads_country(rig, lead):
    helpers.make_job(rig.db, jurisdiction="US")
    rig.sql("UPDATE raw_leads_intake SET jurisdiction = %s", lead)
    refused(rig, "DENY", "JURISDICTION_MISMATCH")


def test_country_aliases_still_match(rig):
    helpers.make_job(rig.db, jurisdiction="USA")
    rig.sql("UPDATE raw_leads_intake SET jurisdiction = 'US'")
    assert rig.attempt(rig.claim())[0] == "ACCEPTED"


@pytest.mark.parametrize("domain", ["gmail.com", "GMAIL.com", "googlemail.com", "btinternet.com", "mail.gmail.com"])
def test_uk_free_mailbox_that_claims_to_be_corporate(rig, domain):
    """Full path: the lead platform says "corporate", intake must not believe it for a free mailbox."""
    record = normalize({"stage": "RAW", "email": "@".join(("someone", domain)), "source_name": "public-directory",
                        "source_url_ref": "ref-1", "collected_at": "2026-12-01T00:00:00+00:00",
                        "jurisdiction": "UK", "subscriber_type": "corporate"}, KEY)
    helpers.seed_account(rig.db)
    helpers.seed_lead(rig.db, "p-1", contact(), "UK", provenance=record.provenance)
    helpers.make_job(rig.db, jurisdiction="UK", seed=False)
    refused(rig, "DENY", "PECR_NOT_CORPORATE")


def test_uk_company_mailbox_keeps_working():
    record = normalize({"stage": "RAW", "email": "@".join(("info", "firm.example")), "source_name": "public-directory",
                        "collected_at": "2026-12-01T00:00:00+00:00", "jurisdiction": "UK",
                        "subscriber_type": "corporate"}, KEY)
    assert record.provenance["subscriber_type"] == "corporate"


@pytest.mark.parametrize("change,rule", [
    ("source_url = NULL", "PROVENANCE_INCOMPLETE"), ("source_url = ''", "PROVENANCE_INCOMPLETE"),
    ("source_url = '   '", "PROVENANCE_INCOMPLETE"), ("source_name = ''", "PROVENANCE_INCOMPLETE"),
    ("source_name = ' '", "PROVENANCE_INCOMPLETE"), ("eligibility_status = 'PENDING'", "LEAD_NOT_ELIGIBLE"),
    ("eligibility_status = 'INELIGIBLE'", "LEAD_NOT_ELIGIBLE"), ("contact_hmac = 'someone-else'", "PROVENANCE_MISSING"),
    ("prospect_key = 'p-other'", "PROVENANCE_MISSING")])
def test_missing_provenance(rig, change, rule):
    helpers.make_job(rig.db)
    rig.sql(f"UPDATE raw_leads_intake SET {change}")
    refused(rig, "DENY", rule)


@pytest.mark.parametrize("value", ["true", 1, None, "yes", [True]])
@pytest.mark.parametrize("flag", ["sender_identified", "has_opt_out", "physical_address_present", "subject_not_deceptive"])
def test_truthy_lookalikes_do_not_satisfy_a_compliance_flag(flag, value):
    prov = {"eligibility_status": "ELIGIBLE", "source_name": "dir", "source_url": "ref", "collected_at": "2026-12-01"}
    assert compliance.check("US", "mail", "send", helpers.GOOD_MESSAGE, prov, today=helpers.TODAY).allowed
    message = {**helpers.GOOD_MESSAGE, flag: value}
    assert not compliance.check("US", "mail", "send", message, prov, today=helpers.TODAY).allowed


SWAPS = {"contact_hmac": "h-other", "prospect_key": "p-other", "account_id": "acct-9", "jurisdiction": "UK",
         "action": "call", "branch": "social-b1", "platform": "x", "channel": "api",
         "payload": {"message": {}, "template": "other"}}


@pytest.mark.parametrize("field", SWAPS)
@pytest.mark.parametrize("stage", ["before the permit", "after the permit"])
def test_a_worker_cannot_swap_what_was_queued(rig, field, stage):
    """The permit covers the stored job. A copy with another recipient, account or message is not that job."""
    job, upe = rig.job(), rig.upe()
    swapped = replace(job, **{field: SWAPS[field]})
    if stage == "before the permit":
        decision = upe.authorize(swapped)
        assert (decision.verdict, decision.rule) == ("DENY", "JOB_CHANGED") and decision.permit is None
    else:
        permit = upe.authorize(job).permit
        assert upe.dispatch(swapped, permit, rig.provider).status in ("HOLD", "DENY")
    assert rig.provider.sent == []
