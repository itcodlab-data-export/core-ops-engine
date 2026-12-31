"""Deterministic generator of synthetic test identities under RFC 2606 reserved names only."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

RESERVED_SUFFIXES = (".example", ".test", ".invalid")
RESERVED_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
AT = chr(64)  # assembled at run time: no address literal in this file


def is_reserved(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    return h.endswith(RESERVED_SUFFIXES) or h in RESERVED_DOMAINS or ".".join(h.split(".")[-2:]) in RESERVED_DOMAINS


@dataclass(frozen=True)
class Identity:
    email: str
    domain: str
    account_ref: str
    prospect_key: str


class SyntheticFactory:
    """Same seed -> same identities, keys and ids, on every machine."""

    def __init__(self, seed: str, suffix: str = ".example") -> None:
        if not seed or suffix not in RESERVED_SUFFIXES:
            raise ValueError("need a seed and a reserved suffix")
        self.seed, self.suffix = seed, suffix

    def _hex(self, *parts: object, n: int = 64) -> str:
        return hashlib.sha256("|".join([self.seed, *map(str, parts)]).encode()).hexdigest()[:n]

    def domain(self, n: int) -> str:
        return f"org{self._hex('domain', n, n=8)}{self.suffix}"

    def email(self, n: int, *, domain: str | None = None) -> str:
        host = domain or self.domain(n)
        if not is_reserved(host):
            raise ValueError("synthetic addresses only use reserved domains")
        return f"user{self._hex('user', n, n=8)}{AT}{host}"

    def identity(self, n: int) -> Identity:
        dom = self.domain(n)
        return Identity(self.email(n, domain=dom), dom, f"acct-{self._hex('acct', n, n=10)}",
                        f"pk_{self._hex('pk', n, n=40)}")

    def idempotency_key(self, n: int) -> str:
        return "ik_" + self._hex("ik", n)  # 64 hex: matches the control plane's key pattern

    def job_id(self, n: int) -> str:
        return f"job-{self._hex('job', n, n=12)}"

    def message_id(self, n: int, domain: str | None = None) -> str:
        host = domain or self.domain(n)
        if not is_reserved(host):
            raise ValueError("synthetic message ids only use reserved domains")
        return f"<{self._hex('mid', n, n=32)}{AT}{host}>"

    def batch(self, count: int) -> list[Identity]:
        if not 0 < count <= 10_000:
            raise ValueError("count out of range")
        return [self.identity(n) for n in range(count)]
