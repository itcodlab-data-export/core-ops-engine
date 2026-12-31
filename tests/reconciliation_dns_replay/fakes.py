"""Offline test doubles: Sent-folder port, outbox port, DNS resolver, reputation port."""
from __future__ import annotations

import base64
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
KEY = b"v" * 32
AT = "@"


class Boom(Exception):
    pass


class SentPort:
    def __init__(self, result=None, error: Exception | None = None) -> None:
        self.result, self.error, self.calls = result or [], error, []

    def search(self, account_id, message_id, since, until):
        self.calls.append((account_id, message_id, since, until))
        if self.error:
            raise self.error
        return self.result


class Outbox:
    def __init__(self, items=None, error: Exception | None = None) -> None:
        self.items, self.error, self.calls = items or [], error, []

    def lookup(self, provider, client_reference):
        self.calls.append((provider, client_reference))
        if self.error:
            raise self.error
        return self.items


class Resolver:
    def __init__(self, txt=None, cname=None, a=None, mx=None) -> None:
        self.data = {"txt": dict(txt or {}), "cname": dict(cname or {}), "a": dict(a or {}), "mx": dict(mx or {})}

    def _get(self, kind, name):
        value = self.data[kind].get(name.lower().rstrip("."), [])
        if isinstance(value, Exception):
            raise value
        return list(value)

    def txt(self, name):
        return self._get("txt", name)

    def cname(self, name):
        return self._get("cname", name)

    def a(self, name):
        return self._get("a", name)

    def mx(self, name):
        return self._get("mx", name)


class Reputation:
    def __init__(self, data) -> None:
        self.data = data  # domain -> (listings dict, spam rate) or Exception

    def _row(self, domain):
        row = self.data[domain]
        if isinstance(row, Exception):
            raise row
        return row

    def listings(self, domain):
        return self._row(domain)[0]

    def spam_rate_pct(self, domain):
        return self._row(domain)[1]


def dkim_record(bits: int) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return f"v=DKIM1; k=rsa; p={base64.b64encode(der).decode()}"
