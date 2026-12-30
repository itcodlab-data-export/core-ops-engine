"""Feed 7: one-time review links that only work inside the Tailscale network or on the machine itself.

The host must be a literal IPv4 address: 127.0.0.1 or 100.64.0.0/10. Names are refused without a lookup,
because a name can be pointed anywhere. The token sits in the URL fragment, which browsers do not send to a
server, so it stays out of access logs and referrers.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timedelta

from .errors import InvalidInput, PublicBindForbiddenError

TAILSCALE = ipaddress.ip_network("100.64.0.0/10")
LOOPBACK = ipaddress.ip_address("127.0.0.1")
LINK_TTL = timedelta(minutes=10)  # same as core_os/hitl/tokens.py
REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.\-]{0,127}")
TOKEN = re.compile(r"[A-Za-z0-9_\-]{16,512}")


@dataclass(frozen=True)
class ReviewLink:
    ticket_id: str
    url: str
    expires_at: datetime

    def __repr__(self) -> str:  # the URL holds a live token
        return f"ReviewLink(ticket_id={self.ticket_id!r}, url=[REDACTED])"


def check_bind(host: str, port: int) -> tuple[str, int]:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise InvalidInput("REVIEW_PORT_INVALID")
    try:
        ip = ipaddress.IPv4Address(host if isinstance(host, str) else "")
    except ValueError:
        raise PublicBindForbiddenError() from None
    if ip != LOOPBACK and ip not in TAILSCALE:
        raise PublicBindForbiddenError()
    return str(ip), port


def build(ticket_id: str, token: str, bind: tuple[str, int], issued_at: datetime) -> ReviewLink:
    host, port = check_bind(*bind)
    if not REF.fullmatch(ticket_id) or not TOKEN.fullmatch(token):
        raise InvalidInput("REVIEW_LINK_INPUT_INVALID")
    return ReviewLink(ticket_id, f"http://{host}:{port}/review/{ticket_id}#token={token}", issued_at + LINK_TTL)
