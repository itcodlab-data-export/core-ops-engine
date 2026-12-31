"""Wave 3: WB / M / RM / DEV M report parity against the C2 and C4 envelopes (zero silent drift)."""
from __future__ import annotations

import copy

import pytest

from core_os.cluster_contracts import parity_suite as ps
from core_os.cluster_contracts.parity_suite import (ContractDrift, check_contracts, from_c4, parity, to_c2, to_c4,
                                                    verify_c4)

from .helpers_ultra import NOW, ref

REPORTS = {
    "WB": {"task_id": "task-1", "kind": "research", "channel": "email", "status": "DONE", "at_ms": NOW},
    "M": {"rule_id": "limit.mail_daily", "channel": "email", "verdict": "HOLD", "at_ms": NOW},
    "RM": {"request_id": "req-7", "source_kind": "public_dataset", "channel": "email", "verdict": "ACCEPTED",
           "at_ms": NOW},
    "DEV M": {"event_kind": "pr_opened", "ref": "pr-11", "status": "OPEN", "sha256": ref("artifact"), "at_ms": NOW},
}
COMPS = tuple(REPORTS)


def test_shipped_contracts_have_zero_drift():
    assert check_contracts() == []


@pytest.mark.parametrize("comp", COMPS)
def test_parity_clean(comp):
    assert parity(comp, REPORTS[comp]) == []


@pytest.mark.parametrize("comp", COMPS)
def test_c4_rebuilds_report(comp):
    assert from_c4(to_c4(comp, REPORTS[comp])) == REPORTS[comp]


@pytest.mark.parametrize("comp", COMPS)
def test_c2_is_projection(comp):
    c4 = to_c4(comp, REPORTS[comp])
    c2 = to_c2(c4)
    assert set(c2) == {"component", "event_id", "status", "at_ms"} and all(c2[k] == c4[k] for k in c2)


@pytest.mark.parametrize("comp", COMPS)
def test_c4_is_deterministic(comp):
    assert to_c4(comp, REPORTS[comp]) == to_c4(comp, dict(reversed(list(REPORTS[comp].items()))))


def test_dev_m_channel_constant():
    assert to_c4("DEV M", REPORTS["DEV M"])["channel"] == "core"


@pytest.mark.parametrize("comp", COMPS)
def test_extra_field_is_drift(comp):
    r = dict(REPORTS[comp], payload="x")
    assert parity(comp, r) == [f"{comp}: report fields differ from the contract"]


@pytest.mark.parametrize("comp", COMPS)
def test_missing_field_is_drift(comp):
    r = dict(REPORTS[comp])
    r.pop("at_ms")
    with pytest.raises(ContractDrift):
        to_c4(comp, r)


@pytest.mark.parametrize("comp", COMPS)
def test_wrong_type_is_drift(comp):
    r = dict(REPORTS[comp], at_ms=str(NOW))
    assert parity(comp, r) == [f"{comp}.at_ms: wrong type, want int"]


@pytest.mark.parametrize("comp", COMPS)
def test_bool_for_int_is_drift(comp):
    assert parity(comp, dict(REPORTS[comp], at_ms=True))


@pytest.mark.parametrize("comp,field", [("WB", "status"), ("M", "verdict"), ("RM", "verdict"), ("DEV M", "status")])
def test_unknown_status_is_drift(comp, field):
    assert parity(comp, dict(REPORTS[comp], **{field: "SILENT"})) == [f"{comp}: status not in the contract"]


@pytest.mark.parametrize("comp", ["W B", "dev m", "C4", ""])
def test_unknown_component(comp):
    assert parity(comp, REPORTS["WB"]) == ["component: unknown"]


@pytest.mark.parametrize("comp", COMPS)
def test_intact_envelope_verifies(comp):
    assert verify_c4(to_c4(comp, REPORTS[comp])) == []


@pytest.mark.parametrize("comp,slot,value", [
    ("WB", "status", "FAILED"), ("M", "event_id", "other"), ("RM", "at_ms", NOW + 1), ("DEV M", "status", "DONE"),
    ("WB", "channel", "x_official_api"),
])
def test_tampered_envelope_digest_mismatch(comp, slot, value):
    c4 = to_c4(comp, REPORTS[comp])
    c4[slot] = value
    assert "C4: digest mismatch" in verify_c4(c4)


@pytest.mark.parametrize("comp", ["WB", "RM", "DEV M"])
def test_tampered_body(comp):
    c4 = to_c4(comp, REPORTS[comp])
    key = next(iter(c4["body"]))
    c4["body"][key] = "changed"
    assert verify_c4(c4)


def test_body_extra_field_detected():
    c4 = to_c4("WB", REPORTS["WB"])
    c4["body"]["hidden"] = "x"
    assert "C4.body: fields differ from the contract" in verify_c4(c4)


def test_dev_m_constant_tamper():
    c4 = to_c4("DEV M", REPORTS["DEV M"])
    c4["channel"] = "email"
    assert "C4.channel: constant changed" in verify_c4(c4)


@pytest.mark.parametrize("broken", [{}, {"component": "WB"}, "not-a-mapping", None])
def test_malformed_envelopes(broken):
    assert verify_c4(broken)


def test_c4_extra_slot_detected():
    c4 = to_c4("M", REPORTS["M"])
    c4["extra"] = 1
    assert verify_c4(c4) == ["C4: envelope fields differ from the contract"]


@pytest.mark.parametrize("patch,needle", [
    (lambda m: m["WB"].pop("kind"), "mapping does not cover"),
    (lambda m: m["M"].__setitem__("verdict", "event_id"), "share one envelope slot"),
    (lambda m: m["RM"].__setitem__("source_kind", "nowhere"), "unknown envelope slot"),
    (lambda m: m["WB"].__setitem__("channel", "body.channel"), "C4 slots not covered"),
    (lambda m: m["M"].__setitem__("at_ms", "digest"), "unknown envelope slot"),
])
def test_mapping_drift_detected(monkeypatch, patch, needle):
    mapping = {k: dict(v) for k, v in ps.MAPPING.items()}
    patch(mapping)
    monkeypatch.setattr(ps, "MAPPING", mapping)
    assert any(needle in d for d in check_contracts())


def test_type_drift_detected(monkeypatch):
    comps = {k: dict(v) for k, v in ps.COMPONENTS.items()}
    comps["WB"]["at_ms"] = str
    monkeypatch.setattr(ps, "COMPONENTS", comps)
    assert "WB.at_ms: type differs from C4.at_ms" in check_contracts()


def test_c2_projection_drift_detected(monkeypatch):
    envs = {k: dict(v) for k, v in ps.ENVELOPES.items()}
    envs["C2"]["severity"] = int
    monkeypatch.setattr(ps, "ENVELOPES", envs)
    assert "C2.severity: not a typed projection of C4" in check_contracts()


def test_to_c4_does_not_mutate_report():
    r = copy.deepcopy(REPORTS["RM"])
    to_c4("RM", r)
    assert r == REPORTS["RM"]
