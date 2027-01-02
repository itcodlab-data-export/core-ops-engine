"""Outbound target guard for ManagedHTTPClient (D2 SSRF fix).

A request goes out only to https on a public host whose exact origin is on the account's allowlist.
Refused: other schemes, credentials in the URL, IPv6 literals, private / loopback / link-local / shared /
multicast / reserved IPv4 (any spelling), local-only names, and every origin not listed. No allowlist = no send.
DNS is not resolved here (gate R12: no socket in core_os); a listed name is still pinned by TLS.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Iterable, Mapping

from .errors import TransportError
from .urlparts import split_url

_HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]")
_LOCAL_TLDS = {"localhost", "local", "internal", "intranet", "lan", "home", "corp", "private", "arpa", "localdomain"}
_VISIBLE = re.compile(r"[\x21-\x7e]+")
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")  # RFC 9110 method and header name
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


class OutboundTargetError(TransportError):
    """The URL is not a public https target on the allowlist. Nothing was sent."""


def public_host(host: str) -> bool:
    if _HOST.fullmatch(host):
        return host.rsplit(".", 1)[-1] not in _LOCAL_TLDS
    try:
        ip = ipaddress.IPv4Address(host)  # only the normal dotted spelling parses; 127.1 / 0x7f... do not
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


def origin_of(url: str) -> str:
    """Normalised https origin of a safe target, else OutboundTargetError."""
    bad = OutboundTargetError("outbound target refused: needs https to a public host, no credentials")
    if not isinstance(url, str) or not _VISIBLE.fullmatch(url) or "\\" in url:
        raise bad
    try:
        parts = split_url(url)
    except ValueError:
        raise bad from None
    if parts.scheme != "https" or parts.userinfo or not public_host(parts.host):  # a fragment never travels
        raise bad
    return "https://" + parts.host + ("" if parts.port in (None, 443) else f":{parts.port}")


def check_headers(method: str, headers: Mapping[str, str]) -> None:
    """No CR, LF or NUL in any part of the request head. The message never repeats the value."""
    if not isinstance(method, str) or not _TOKEN.fullmatch(method):
        raise OutboundTargetError("outbound request refused: malformed method")
    for name, value in headers.items():
        if not (isinstance(name, str) and _TOKEN.fullmatch(name) and isinstance(value, str) and not _CONTROL.search(value)):
            raise OutboundTargetError("outbound request refused: malformed header")


def normalise_allowlist(origins: Iterable[str] | None) -> frozenset[str]:
    if origins is None:
        return frozenset()
    if isinstance(origins, str):
        origins = [origins]
    out = set()
    for entry in origins:
        origin = origin_of(entry.strip().rstrip("/"))
        if origin != entry.strip().rstrip("/").lower().replace(":443", ""):
            raise OutboundTargetError("allowlist entries must be bare https origins")
        out.add(origin)
    return frozenset(out)


def check_target(url: str, allowlist: frozenset[str]) -> str:
    origin = origin_of(url)
    if origin not in allowlist:
        raise OutboundTargetError("outbound target refused: origin is not on this account's allowlist")
    return origin
