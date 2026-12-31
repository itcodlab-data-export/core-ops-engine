"""Cloudflare proxy (orange cloud) detection for mail-critical records."""
from __future__ import annotations

import ipaddress

# Cloudflare's published proxy ranges. A mail host answering from here is proxied: SMTP breaks.
PROXY_RANGES = tuple(ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32"))
PROXY_CNAME_SUFFIXES = (".cdn.cloudflare.net",)


def ip_is_proxied(ip: str) -> bool:
    try:
        net = ipaddress.ip_network(ip.strip(), strict=False)
    except ValueError:
        return False
    return any(net.version == r.version and (net.subnet_of(r) or r.subnet_of(net)) for r in PROXY_RANGES)


def cname_is_proxied(target: str) -> bool:
    return target.strip().lower().rstrip(".").endswith(PROXY_CNAME_SUFFIXES)
