"""Minimal URL splitter (stdlib urllib is a forbidden import in core_os, gate R12)."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class UrlParts:
    scheme: str
    userinfo: str
    host: str
    port: int | None
    path: str
    query: str
    fragment: str


def split_url(url: str) -> UrlParts:
    """Split scheme://[userinfo@]host[:port][/path][?query][#fragment]. Raises ValueError."""
    if "://" not in url:
        raise ValueError("url needs a scheme")
    scheme, rest = url.split("://", 1)
    rest, _, fragment = rest.partition("#")
    rest, _, query = rest.partition("?")
    authority, slash, path = rest.partition("/")
    path = slash + path
    userinfo, at, hostport = authority.rpartition("@")
    if not at:
        userinfo, hostport = "", authority
    port: int | None = None
    host = hostport
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0:
            raise ValueError("bad ipv6 host")
        host, tail = hostport[1:end], hostport[end + 1:]
        if tail:
            if not tail.startswith(":"):
                raise ValueError("bad port")
            port = _port(tail[1:])
    elif ":" in hostport:
        host, raw = hostport.rsplit(":", 1)
        port = _port(raw)
    return UrlParts(scheme.lower(), userinfo, host.lower(), port, path, query, fragment)


def _port(raw: str) -> int:
    if not raw.isdigit() or not 0 < int(raw) < 65536:
        raise ValueError("bad port")
    return int(raw)
