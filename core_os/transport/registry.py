"""Per-account client registry (CORE-017).

Each official API account gets its own ManagedHTTPClient and its own Transport
instance from the factory, so no session, cookie or header crosses accounts.
"""
from __future__ import annotations

import threading
from typing import Callable, Mapping

from .client import ManagedHTTPClient
from .egress import EgressConfig
from .models import Transport
from .retry import RetryPolicy
from .telemetry import TelemetryHook

TransportFactory = Callable[[str], Transport]
EgressResolver = Callable[[str], EgressConfig | None]


class SessionRegistry:
    def __init__(self, transport_factory: TransportFactory, egress_resolver: EgressResolver, *,
                 retry: RetryPolicy | None = None, telemetry: TelemetryHook | None = None,
                 base_headers: Callable[[str], Mapping[str, str]] | None = None, **client_kwargs) -> None:
        self._factory = transport_factory
        self._egress = egress_resolver
        self._retry = retry
        self._telemetry = telemetry
        self._base_headers = base_headers
        self._client_kwargs = client_kwargs
        self._clients: dict[str, ManagedHTTPClient] = {}
        self._lock = threading.Lock()

    def get(self, account_id: str) -> ManagedHTTPClient:
        with self._lock:
            client = self._clients.get(account_id)
            if client is None:
                headers = dict(self._base_headers(account_id)) if self._base_headers else {}
                client = ManagedHTTPClient(account_id, transport=self._factory(account_id),
                                           egress=self._egress(account_id), retry=self._retry,
                                           base_headers=headers, telemetry=self._telemetry, **self._client_kwargs)
                self._clients[account_id] = client
            return client

    def close(self, account_id: str) -> bool:
        with self._lock:
            return self._clients.pop(account_id, None) is not None

    def accounts(self) -> list[str]:
        with self._lock:
            return sorted(self._clients)
