"""1 signal = 1 micro-offer, and zero-fabrication peer proof.

- Each email carries exactly one offer, mapped from the single strongest signal (fixed priority).
  Offers are never stacked.
- Peer proof is only ever loaded from a stored case study that is verified, has the client's
  consent and a source reference, and matches the prospect's industry. Otherwise None: the
  engine never writes a case study, number or client name of its own.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

SIGNAL_PRIORITY = ("slow_page_speed", "no_https", "broken_links", "no_mobile_viewport", "missing_contact_form",
                   "missing_meta_description", "outdated_copyright")
MICRO_OFFERS: Mapping[str, str] = {
    "slow_page_speed": "a short note on the three changes that would cut most of the load time",
    "no_https": "a one-page checklist for switching the site to https",
    "broken_links": "the list of the broken links I found, so your team can fix them",
    "no_mobile_viewport": "two screenshots of how the site looks on a phone today",
    "missing_contact_form": "a simple contact form layout that fits your current site",
    "missing_meta_description": "draft search descriptions for your three main pages",
    "outdated_copyright": "a quick list of the small footer and page updates I noticed",
}
assert set(SIGNAL_PRIORITY) == set(MICRO_OFFERS)


@dataclass(frozen=True)
class Offer:
    signal: str
    offer: str


def pick_offer(signals: Iterable[str]) -> Offer | None:
    """The single offer for the strongest known signal, or None when no signal is known."""
    present = set(signals)
    for sig in SIGNAL_PRIORITY:
        if sig in present:
            return Offer(sig, MICRO_OFFERS[sig])
    return None


@dataclass(frozen=True)
class PeerProof:
    case_id: str
    industry_tag: str
    summary: str
    source_ref: str


_REQUIRED = ("case_id", "industry_tag", "summary", "source_ref")


def _valid(record: Mapping[str, Any]) -> bool:
    if record.get("verified") is not True or record.get("client_consent") is not True:
        return False
    return all(isinstance(record.get(k), str) and record[k].strip() for k in _REQUIRED)


def load_peer_proof(case_studies: Iterable[Mapping[str, Any]], industry_tag: str) -> PeerProof | None:
    """First verified, consented, sourced case study for this industry; None rather than invent one."""
    for rec in case_studies:
        if isinstance(rec, Mapping) and _valid(rec) and rec["industry_tag"] == industry_tag:
            return PeerProof(rec["case_id"], rec["industry_tag"], rec["summary"].strip(), rec["source_ref"])
    return None
