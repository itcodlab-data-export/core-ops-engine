"""Composition root: turns validated Settings + injected bindings into a Runtime.

Building a Runtime opens no connection. Database sessions are short (Claim-All-Then-Close),
the EAC client and alert sink use URLs from settings only, and every repr is redacted.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Mapping

from ..compliance.erasure_ledger import ErasureLedger
from ..db import Database
from ..eac import HttpEACClient
from ..secret_broker import BackupCipher, KeyRing
from ..webhooks.dispatcher_dlq import DeadLetterStore, RetryPolicy, WebhookDispatcher
from ..webhooks.hmac_signer import NonceStore
from .config_loader import Settings
from .network_bindings import BindingError, HttpAlertSink, HttpTransport, NeonPoolPolicy


@dataclass(frozen=True, repr=False)
class Runtime:
    settings: Settings
    pool_policy: NeonPoolPolicy
    db: Database
    eac: HttpEACClient
    keyring: KeyRing
    backup: BackupCipher
    alerts: HttpAlertSink
    webhooks: WebhookDispatcher
    nonces: NonceStore
    erasure: ErasureLedger
    adapters: Mapping[str, str] = field(default_factory=dict)

    def __repr__(self) -> str:
        return f"Runtime(adapters={sorted(self.adapters)}, secrets=[REDACTED])"

    @property
    def webhook_secret(self) -> bytes:
        return self.settings.webhook_hmac_secret

    def adapter_url(self, name: str) -> str:
        try:
            return self.adapters[name]
        except KeyError:
            raise BindingError(f"no adapter endpoint configured for {name!r}") from None


class UnboundTransport:
    """Placeholder that refuses every request (fail closed until a real one is injected)."""

    def perform(self, method, url, headers, body, timeout_s):  # noqa: ANN001
        raise BindingError("no HTTP transport bound")


def build_runtime(settings: Settings, *, transport: HttpTransport, dlq: DeadLetterStore,
                  nonces: NonceStore, sleep: Callable[[float], None] = time.sleep,
                  pool_policy: NeonPoolPolicy | None = None, retry: RetryPolicy | None = None,
                  database_factory: Callable[..., Database] = Database,
                  eac_factory: Callable[..., HttpEACClient] = HttpEACClient) -> Runtime:
    if transport is None or dlq is None or nonces is None:
        raise BindingError("transport, dlq and nonce store must all be injected")
    policy = (pool_policy or NeonPoolPolicy()).validate()
    ring = KeyRing(settings.root_master_keys)
    return Runtime(
        settings=settings,
        pool_policy=policy,
        db=database_factory(settings.neon_dsn, connect_timeout=policy.connect_timeout_s),
        eac=eac_factory(settings.eac_url, settings.eac_sync_token, settings.eac_revalidate_token),
        keyring=ring,
        backup=BackupCipher(settings.backup_master_key, ring),
        alerts=HttpAlertSink(transport, settings.alert_url),
        webhooks=WebhookDispatcher(transport, dlq, policy=retry, sleep=sleep),
        nonces=nonces,
        erasure=ErasureLedger(settings.erasure_hmac_key),
        adapters=dict(settings.adapter_endpoints),
    )
