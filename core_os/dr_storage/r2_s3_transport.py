"""Cloudflare R2 through its S3 API, signed with AWS Signature Version 4.

Usable anywhere a backup sink is: put / get / names, plus delete for retention. put never overwrites.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Callable, Mapping

from ..secret_broker import _register
from .errors import StorageConfigError, StorageError
from .wire import HttpCall, Request, call, encode, require

SERVICE = "r2"
ENV = ("R2_ACCOUNT_ID", "R2_BUCKET", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY")
KEY_SHAPE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,500}")


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def sign(method: str, host: str, path: str, query: Mapping[str, str], headers: Mapping[str, str], body: bytes,
         *, access_key: str, secret_key: str, region: str, now: datetime) -> tuple[str, dict[str, str]]:
    """Return (canonical query string, headers including Authorization). path is not yet encoded."""
    stamp = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    digest = hashlib.sha256(body).hexdigest()
    signed = {**{k.lower(): v.strip() for k, v in headers.items()},
              "host": host, "x-amz-content-sha256": digest, "x-amz-date": stamp}
    names = ";".join(sorted(signed))
    query_string = "&".join(f"{encode(k)}={encode(v)}" for k, v in sorted(query.items()))
    canonical = "\n".join([method, encode(path, "/"), query_string,
                           *(f"{k}:{signed[k]}" for k in sorted(signed)), "", names, digest])
    scope = f"{stamp[:8]}/{region}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = f"AWS4{secret_key}".encode()
    for part in scope.split("/"):
        key = _hmac(key, part)
    signature = _hmac(key, to_sign).hex()
    signed["authorization"] = (f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
                               f"SignedHeaders={names}, Signature={signature}")
    return query_string, signed


class R2Transport:
    def __init__(self, account_id: str, bucket: str, access_key: str, secret_key: str, http: HttpCall,
                 now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> None:
        if not re.fullmatch(r"[0-9a-f]{32}", account_id):
            raise StorageConfigError("R2_ACCOUNT_ID is malformed")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", bucket):
            raise StorageConfigError("R2_BUCKET is malformed")
        _register(secret_key)
        self._host, self._bucket = f"{account_id}.r2.cloudflarestorage.com", bucket
        self._access, self._secret, self._http, self._now = access_key, secret_key, http, now

    def __repr__(self) -> str:
        return "R2Transport([REDACTED])"

    @classmethod
    def from_env(cls, env: Mapping[str, str], http: HttpCall, **extra) -> "R2Transport":
        return cls(*require(env, *ENV), http, **extra)

    def _request(self, method: str, key: str = "", query: Mapping[str, str] | None = None, body: bytes = b"",
                 headers: Mapping[str, str] | None = None, ok: tuple[int, ...] = (200,)) -> bytes:
        if key and (not KEY_SHAPE.fullmatch(key) or ".." in key or "//" in key):
            raise StorageError("unsafe object name")
        path = f"/{self._bucket}/{key}" if key else f"/{self._bucket}"
        query_string, signed = sign(method, self._host, path, query or {}, headers or {}, body,
                                    access_key=self._access, secret_key=self._secret, region="auto", now=self._now())
        signed.pop("host")  # the HTTP client sets it from the URL
        url = f"https://{self._host}{encode(path, '/')}" + (f"?{query_string}" if query_string else "")
        return call(self._http, SERVICE, Request(method, url, signed, body), ok).body

    def _named(self, key: str) -> str:
        if not key:
            raise StorageError("unsafe object name")
        return key

    def put(self, name: str, data: bytes) -> None:
        self._request("PUT", self._named(name), body=data, headers={"if-none-match": "*"})

    def get(self, name: str) -> bytes:
        return self._request("GET", self._named(name))

    def delete(self, name: str) -> None:
        self._request("DELETE", self._named(name), ok=(200, 204))

    def names(self, prefix: str) -> list[str]:
        found: list[str] = []
        query = {"list-type": "2", "prefix": prefix}
        while True:
            try:
                root = ET.fromstring(self._request("GET", query=query))
            except ET.ParseError:
                raise StorageError("r2 sent an unreadable listing") from None
            tags = {(el.tag.rsplit("}", 1)[-1]): el.text for el in root}
            found += [el.text or "" for el in root.iter() if el.tag.rsplit("}", 1)[-1] == "Key"]
            if tags.get("IsTruncated") == "false":
                return sorted(found)
            token = tags.get("NextContinuationToken")
            if tags.get("IsTruncated") != "true" or not token or token == query.get("continuation-token"):
                raise StorageError("r2 sent an incomplete listing")
            query = {**query, "continuation-token": token}
