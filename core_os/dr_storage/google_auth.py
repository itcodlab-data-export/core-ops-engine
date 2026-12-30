"""Service-account access token: a signed JWT exchanged at Google's fixed token address."""
from __future__ import annotations

import base64
import json
from datetime import datetime
from typing import Callable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from ..secret_broker import _register
from .errors import StorageConfigError, StorageError
from .wire import HttpCall, Request, call

TOKEN_URL = "https://oauth2.googleapis.com/token"
SCOPE = "https://www.googleapis.com/auth/drive"  # drive.file cannot reach files the owner created and shared


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class ServiceAccount:
    def __init__(self, raw_json: str, http: HttpCall, now: Callable[[], datetime]) -> None:
        try:
            info = json.loads(raw_json)
            self._email = info["client_email"]
            self._key = serialization.load_pem_private_key(info["private_key"].encode(), None)
        except (ValueError, KeyError, TypeError, AttributeError):
            raise StorageConfigError("GDRIVE_SERVICE_ACCOUNT_JSON is malformed") from None
        if not isinstance(self._key, rsa.RSAPrivateKey) or not isinstance(self._email, str):
            raise StorageConfigError("GDRIVE_SERVICE_ACCOUNT_JSON is malformed")
        self._http, self._now = http, now
        self._token, self._expires = "", 0.0

    def __repr__(self) -> str:
        return "ServiceAccount([REDACTED])"

    def token(self) -> str:
        issued = int(self._now().timestamp())
        if self._token and issued < self._expires - 60:
            return self._token
        claims = {"iss": self._email, "scope": SCOPE, "aud": TOKEN_URL, "iat": issued, "exp": issued + 3600}
        unsigned = ".".join(_b64(json.dumps(part, separators=(",", ":")).encode())
                            for part in ({"alg": "RS256", "typ": "JWT"}, claims))
        signature = self._key.sign(unsigned.encode(), padding.PKCS1v15(), hashes.SHA256())
        body = f"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={unsigned}.{_b64(signature)}"
        answer = call(self._http, "google-auth", Request(
            "POST", TOKEN_URL, {"content-type": "application/x-www-form-urlencoded"}, body.encode()))
        try:
            data = json.loads(answer.body)
            token, lifetime = str(data["access_token"]), int(data["expires_in"])
        except (ValueError, KeyError, TypeError):
            raise StorageError("google-auth sent an unreadable token") from None
        _register(token)
        self._token, self._expires = token, issued + lifetime
        return token
