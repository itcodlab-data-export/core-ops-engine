"""Reporting-contract parity: WB, M, RM and DEV M reports against the C4 telemetry envelope and the
C2 control envelope. Zero silent drift: every report field lands in exactly one envelope slot with
the same type, a report with an unknown, missing or mistyped field raises, and the C4 envelope
must rebuild the report bit for bit.
"""
from __future__ import annotations

import hashlib
import json
from types import MappingProxyType
from typing import Any, Mapping

COMPONENTS: Mapping[str, Mapping[str, type]] = MappingProxyType({
    "WB": MappingProxyType({"task_id": str, "kind": str, "channel": str, "status": str, "at_ms": int}),
    "M": MappingProxyType({"rule_id": str, "channel": str, "verdict": str, "at_ms": int}),
    "RM": MappingProxyType({"request_id": str, "source_kind": str, "channel": str, "verdict": str, "at_ms": int}),
    "DEV M": MappingProxyType({"event_kind": str, "ref": str, "status": str, "sha256": str, "at_ms": int}),
})
STATUSES: Mapping[str, frozenset] = MappingProxyType({
    "WB": frozenset({"QUEUED", "DONE", "FAILED", "HELD"}), "M": frozenset({"ALLOW", "HOLD", "FREEZE"}),
    "RM": frozenset({"ACCEPTED", "REFUSED"}), "DEV M": frozenset({"OPEN", "DONE", "FAILED"}),
})
ENVELOPES: Mapping[str, Mapping[str, type]] = MappingProxyType({
    "C2": MappingProxyType({"component": str, "event_id": str, "status": str, "at_ms": int}),
    "C4": MappingProxyType({"component": str, "event_id": str, "channel": str, "status": str, "at_ms": int,
                            "digest": str, "body": dict}),
})
# report field -> envelope slot ("body.<name>" = carried inside C4.body)
MAPPING: Mapping[str, Mapping[str, str]] = MappingProxyType({
    "WB": MappingProxyType({"task_id": "event_id", "kind": "body.kind", "channel": "channel", "status": "status",
                            "at_ms": "at_ms"}),
    "M": MappingProxyType({"rule_id": "event_id", "channel": "channel", "verdict": "status", "at_ms": "at_ms"}),
    "RM": MappingProxyType({"request_id": "event_id", "source_kind": "body.source_kind", "channel": "channel",
                            "verdict": "status", "at_ms": "at_ms"}),
    "DEV M": MappingProxyType({"event_kind": "body.event_kind", "ref": "event_id", "status": "status",
                               "sha256": "body.sha256", "at_ms": "at_ms"}),
})
CONSTANTS: Mapping[str, Mapping[str, Any]] = MappingProxyType({"DEV M": MappingProxyType({"channel": "core"})})
DERIVED = frozenset({"component", "digest", "body"})


class ContractDrift(ValueError):
    """A report or envelope does not match its contract."""


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def check_contracts() -> list[str]:
    """Static parity of the shipped contracts. Empty list = zero drift."""
    drift: list[str] = []
    c4, c2 = ENVELOPES["C4"], ENVELOPES["C2"]
    for comp, fields in COMPONENTS.items():
        m = MAPPING.get(comp, {})
        if set(m) != set(fields):
            drift.append(f"{comp}: mapping does not cover exactly the report fields")
        targets = list(m.values())
        if len(set(targets)) != len(targets):
            drift.append(f"{comp}: two report fields share one envelope slot")
        for f, slot in m.items():
            if slot.startswith("body."):
                continue
            if slot not in c4 or slot in DERIVED:
                drift.append(f"{comp}.{f}: maps to an unknown envelope slot")
            elif fields.get(f) is not c4[slot]:
                drift.append(f"{comp}.{f}: type differs from C4.{slot}")
        covered = {s for s in targets if not s.startswith("body.")} | set(CONSTANTS.get(comp, {})) | DERIVED
        if covered != set(c4):
            drift.append(f"{comp}: C4 slots not covered exactly")
    for k, t in c2.items():
        if c4.get(k) is not t:
            drift.append(f"C2.{k}: not a typed projection of C4")
    return drift


def _check_report(comp: str, report: Mapping) -> None:
    spec = COMPONENTS.get(comp)
    if spec is None:
        raise ContractDrift("component: unknown")
    if not isinstance(report, Mapping) or set(report) != set(spec):
        raise ContractDrift(f"{comp}: report fields differ from the contract")
    for k, t in spec.items():
        if type(report[k]) is not t:
            raise ContractDrift(f"{comp}.{k}: wrong type, want {t.__name__}")
    status = report[next(f for f, s in MAPPING[comp].items() if s == "status")]
    if status not in STATUSES[comp]:
        raise ContractDrift(f"{comp}: status not in the contract")


def to_c4(comp: str, report: Mapping) -> dict:
    _check_report(comp, report)
    env: dict[str, Any] = {"component": comp, "body": {}, **dict(CONSTANTS.get(comp, {}))}
    for f, slot in MAPPING[comp].items():
        if slot.startswith("body."):
            env["body"][slot[5:]] = report[f]
        else:
            env[slot] = report[f]
    env["digest"] = hashlib.sha256(_canon({"component": comp, "report": dict(report)}).encode()).hexdigest()
    return env


def to_c2(c4: Mapping) -> dict:
    if not isinstance(c4, Mapping) or set(c4) != set(ENVELOPES["C4"]):
        raise ContractDrift("C4: envelope fields differ from the contract")
    return {k: c4[k] for k in ENVELOPES["C2"]}


def from_c4(c4: Mapping) -> dict:
    comp = c4.get("component") if isinstance(c4, Mapping) else None
    if comp not in MAPPING or not isinstance(c4.get("body"), Mapping):
        raise ContractDrift("C4: component or body malformed")
    return {f: (c4["body"].get(s[5:]) if s.startswith("body.") else c4.get(s)) for f, s in MAPPING[comp].items()}


def verify_c4(c4: Mapping) -> list[str]:
    """Tamper check for a received C4 envelope; empty list = intact."""
    try:
        to_c2(c4)
        report = from_c4(c4)
        _check_report(c4["component"], report)
    except ContractDrift as exc:
        return [str(exc)]
    drift = [f"C4.{k}: constant changed" for k, v in CONSTANTS.get(c4["component"], {}).items() if c4[k] != v]
    if set(c4["body"]) != {s[5:] for s in MAPPING[c4["component"]].values() if s.startswith("body.")}:
        drift.append("C4.body: fields differ from the contract")
    want = hashlib.sha256(_canon({"component": c4["component"], "report": report}).encode()).hexdigest()
    return drift + ([] if c4["digest"] == want else ["C4: digest mismatch"])


def parity(comp: str, report: Mapping) -> list[str]:
    """Run the full chain for one report; empty list = zero drift."""
    try:
        c4 = to_c4(comp, report)
        c2 = to_c2(c4)
    except ContractDrift as exc:
        return [str(exc)]
    drift = verify_c4(c4)
    if from_c4(c4) != dict(report):
        drift.append(f"{comp}: C4 does not rebuild the report")
    if any(c2[k] != c4[k] for k in c2):
        drift.append(f"{comp}: C2 differs from its C4 projection")
    return drift
