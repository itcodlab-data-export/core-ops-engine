"""The new core_os/compliance/ package must keep the jurisdiction engine API used by UPE."""
from __future__ import annotations

from datetime import date

from core_os import compliance, upe

MSG = {"sender_identified": True, "has_opt_out": True, "physical_address_present": True,
       "subject_not_deceptive": True}
PROV = {"eligibility_status": "ELIGIBLE", "source_name": "web_form", "source_url": "ref-1", "collected_at": "2026-12-01"}


def test_legacy_jurisdiction_api_reexported():
    assert compliance.check("US", "mail", "send", MSG, PROV, today=date(2026, 12, 30)).allowed
    assert compliance.check("DE", "mail", "send", MSG, PROV, today=date(2026, 12, 30)).rule == "JURISDICTION_BLOCKED:DE"
    assert compliance.normalize("gb") == "UK"
    assert compliance.DPDP_FULL_ENFORCEMENT == date(2027, 5, 13)
    assert upe.compliance is compliance


def test_new_submodules_import():
    from core_os.compliance import consent_engine, erasure_ledger, suppression_sync
    assert consent_engine.evaluate and erasure_ledger.ErasureLedger and suppression_sync.apply_delta
