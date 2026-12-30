"""Review endpoint bind check: Tailscale CGNAT (100.64.0.0/10) or loopback 127.0.0.1 only.

No DNS lookups: the host must be a literal IP. 0.0.0.0, ::, any public, private-LAN or link-local
address is refused with PublicBindForbiddenError, so the review page is never reachable from the internet.
"""
from __future__ import annotations

import ipaddress

from core_os.hitl.errors import PublicBindForbiddenError

TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")
LOOPBACK = ipaddress.ip_address("127.0.0.1")


def validate_review_bind(host: str, port: int) -> tuple[str, int]:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be an integer between 1 and 65535")
    if not isinstance(host, str) or host != host.strip() or not host:
        raise PublicBindForbiddenError("review bind host must be a literal IP address")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise PublicBindForbiddenError("review bind host must be a literal IP, not a name") from None
    if ip.version == 4 and (ip == LOOPBACK or ip in TAILSCALE_CGNAT):
        return str(ip), port
    raise PublicBindForbiddenError(f"review bind {ip} refused: only 127.0.0.1 or 100.64.0.0/10 allowed")
