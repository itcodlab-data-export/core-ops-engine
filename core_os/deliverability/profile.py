"""Inputs for the validator: the domain profile under test and the DNS resolver protocol."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime
from typing import Mapping, Protocol


class Resolver(Protocol):
    """Injected DNS lookups. Return [] for no answer; raise on resolver failure (= check FAIL)."""

    def txt(self, name: str) -> list[str]: ...
    def cname(self, name: str) -> list[str]: ...
    def a(self, name: str) -> list[str]: ...
    def mx(self, name: str) -> list[str]: ...
    def ptr(self, ip: str) -> list[str]: ...


@dataclass(frozen=True)
class DomainProfile:
    """One cold sending domain and its neighbours. Every value comes from config/env, none hard-coded."""
    cold_domain: str
    primary_domain: str
    dkim_selectors: tuple[str, ...]
    bulk_domains: tuple[str, ...] = ()
    tracking_host: str | None = None
    tracking_target: str | None = None
    sending_ips: tuple[str, ...] = ()
    baseline: Mapping[str, tuple[str, ...]] | None = None
    baseline_taken_at: datetime | None = None
    now: datetime | None = None
    bulk_prefixes: tuple[str, ...] = ("news", "mail")
    extra: Mapping[str, str] = field(default_factory=dict)


def norm(name: str) -> str:
    return name.strip().lower().rstrip(".")


def tags(record: str) -> dict[str, str]:
    """Parse a 'k=v; k=v' DNS tag list (DKIM / DMARC / MTA-STS)."""
    out: dict[str, str] = {}
    for part in record.split(";"):
        k, sep, v = part.partition("=")
        if sep:
            out[k.strip().lower()] = "".join(v.split())
    return out


# Cloudflare's published proxy ranges. A mail host resolving here is orange-clouded (proxied),
# which breaks SMTP and hides the real MX: a hard fail.
CLOUDFLARE_PROXY_RANGES = tuple(ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32"))


def is_cloudflare_proxy(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in CLOUDFLARE_PROXY_RANGES)


MULTI_LABEL_SUFFIXES = {"co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in", "co.uk", "org.uk",
                        "ltd.uk", "plc.uk", "com.au", "net.au", "org.au", "co.nz", "com.sg", "com.br"}


def registrable(name: str) -> str:
    """Best-effort registrable domain (last two labels, three for known multi-label suffixes)."""
    labels = norm(name).split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])
