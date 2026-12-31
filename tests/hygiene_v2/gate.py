"""What the gate tolerates. Exact (path, rule, fingerprint) only."""
from __future__ import annotations

from tests.hygiene_v2.rules import Finding

# Leaks that existed before this gate, in files this gate may not edit. The public repo starts clean, so the list is
# empty here; HYGIENE_PUBLIC_STRICT=1 (public CI) fails on any finding anyway. Never add here.
KNOWN_PRIVATE: frozenset[tuple[str, str, str]] = frozenset()


def blocking(findings: list[Finding], strict: bool) -> list[Finding]:
    return [f for f in findings if strict or f.key not in KNOWN_PRIVATE]
