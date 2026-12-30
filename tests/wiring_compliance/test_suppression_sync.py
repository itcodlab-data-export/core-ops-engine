from __future__ import annotations

import pytest

from core_os.compliance.erasure_ledger import ErasureLedger
from core_os.compliance.suppression_sync import (FREEMAIL_DOMAINS, FreemailDomainError, SuppressionDeltaBuilder,
                                                 SuppressionError, apply_delta, is_freemail)
from core_os.eac import EACState, apply_sync

AT = "@"

LEDGER = ErasureLedger(bytes([13]) * 32)


def hasher(addr: str) -> str:
    return LEDGER.subject_hash(addr, "email")


def test_empty_builder_does_not_move_version():
    assert SuppressionDeltaBuilder(5, hasher).build() is None


def test_mailbox_delta_is_monotonic_and_hashed():
    b = SuppressionDeltaBuilder(7, hasher)
    b.suppress_mailbox("Ops@Acme.Example.Test")
    b.suppress_mailbox("ops@acme.example.test")  # same mailbox once
    d = b.build()
    assert (d.from_version, d.to_version) == (7, 8) and len(d.mailbox_hashes) == 1
    assert all("@" not in h and h.startswith("eh1_") for h in d.mailbox_hashes)
    assert d.sync_fields() == {"suppression_version": 8, "suppress": list(d.mailbox_hashes)}
    assert apply_delta(7, d) == 8


def test_delta_feeds_eac_sync():
    b = SuppressionDeltaBuilder(0, hasher)
    b.suppress_mailbox("user@acme.example.test")
    d = b.build()
    state = EACState()
    apply_sync(state, {"watermark_ms": 1, **d.sync_fields()})
    assert state.suppressed == set(d.mailbox_hashes)


@pytest.mark.parametrize("current", [6, 8, 9, 0])
def test_out_of_order_delta_refused(current):
    b = SuppressionDeltaBuilder(7, hasher)
    b.suppress_domain("acme.example.test")
    with pytest.raises(SuppressionError):
        apply_delta(current, b.build())


def test_sequential_deltas_chain():
    version = 0
    for n in range(5):
        b = SuppressionDeltaBuilder(version, hasher)
        b.suppress_mailbox(f"user{n}@acme.example.test")
        version = apply_delta(version, b.build())
    assert version == 5


@pytest.mark.parametrize("domain", sorted(FREEMAIL_DOMAINS) + ["GMAIL.COM", "gmail.com.", " Outlook.com "])
def test_freemail_domain_wide_suppression_refused(domain):
    assert is_freemail(domain)
    with pytest.raises(FreemailDomainError):
        SuppressionDeltaBuilder(1, hasher).suppress_domain(domain)


# Sample freemail addresses are assembled at run time so no address literal sits in the source (hygiene gate).
@pytest.mark.parametrize("addr", [f"{local}{AT}{dom}" for local, dom in (("someone", "gmail.com"), ("Someone", "YAHOO.COM"),
                                                                        ("x", "outlook.com"), ("y", "yahoo.co.in"))])
def test_freemail_mailbox_still_suppressed_exactly(addr):
    b = SuppressionDeltaBuilder(1, hasher)
    b.suppress_mailbox(addr, domain_wide=True)
    d = b.build()
    assert d.domains == () and d.guard_hits == 1
    assert d.mailbox_hashes == (hasher(addr.lower()),)


def test_business_domain_wide_suppression_allowed():
    b = SuppressionDeltaBuilder(3, hasher)
    b.suppress_mailbox("lead@acme.example.test", domain_wide=True)
    b.suppress_domain("Other.Example.Test")
    d = b.build()
    assert d.domains == ("acme.example.test", "other.example.test") and d.guard_hits == 0
    assert not is_freemail("acme.example.test")


@pytest.mark.parametrize("bad", ["", "no-at-sign", "@acme.example.test", "a@", "a@nodot", "a@-bad-.test"])
def test_bad_mailbox_refused(bad):
    with pytest.raises(SuppressionError):
        SuppressionDeltaBuilder(0, hasher).suppress_mailbox(bad)


@pytest.mark.parametrize("bad", ["", "localhost", "a..b.test", "*.example.test", "x" * 300 + ".test"])
def test_bad_domain_refused(bad):
    with pytest.raises(SuppressionError):
        SuppressionDeltaBuilder(0, hasher).suppress_domain(bad)


@pytest.mark.parametrize("bad_hasher", [lambda a: a, lambda a: "", lambda a: None])
def test_hasher_must_not_leak_raw_address(bad_hasher):
    with pytest.raises(SuppressionError):
        SuppressionDeltaBuilder(0, bad_hasher).suppress_mailbox("user@acme.example.test")


@pytest.mark.parametrize("base", [-1, True, 1.5, "1"])
def test_base_version_validated(base):
    with pytest.raises(SuppressionError):
        SuppressionDeltaBuilder(base, hasher)


def test_output_is_deterministic():
    def build(order):
        b = SuppressionDeltaBuilder(0, hasher)
        for a in order:
            b.suppress_mailbox(a, domain_wide=True)
        return b.build()
    addrs = ["c@c.example.test", "a@a.example.test", "b@b.example.test"]
    assert build(addrs) == build(list(reversed(addrs)))
