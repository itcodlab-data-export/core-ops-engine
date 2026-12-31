"""Real domains that must not be in the export, kept as SHA-256 so this file does not name them."""
from __future__ import annotations

import hashlib

from ..kv_cache_writer.patterns import HOST

PRODUCTION = frozenset({
    "5a136adcdb379031453689776e07a24e3ddad6438085c35bb40f039759d7e2a3",
    "e5e46b1dcedba102e065adc5c596512b3a084c02842b3d2c9229e7256d80e7af",
})


def is_production(host: str) -> bool:
    labels = host.lower().split(".")
    return any(hashlib.sha256(".".join(labels[i:]).encode()).hexdigest() in PRODUCTION for i in range(len(labels) - 1))


def production_lines(text: str) -> list[int]:
    """Line numbers that name a real domain, also inside an email address."""
    return [n for n, line in enumerate(text.splitlines(), 1)
            if any(is_production(m.group(1)) for m in HOST.finditer(line.replace("@", " ")))]
