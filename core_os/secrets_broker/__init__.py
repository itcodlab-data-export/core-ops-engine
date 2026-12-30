"""Scoped HKDF secret broker (D1-MEGA): per (tenant, channel, account, key_version) keys,
AES-256-GCM with AAD, one-time grants, key_version rotation and redacted logging."""
from .grant_and_rotation import (GrantIssuer, RedactedLogger, RotationReport, redact, register_secret,
                                 rotate_batch, rotate_envelope, safe_errors, still_using)
from .hkdf_broker import HKDFBroker, RootKeys, Scope, SecretsBrokerError, key_is_weak

__all__ = ["GrantIssuer", "HKDFBroker", "RedactedLogger", "RootKeys", "RotationReport", "Scope",
           "SecretsBrokerError", "key_is_weak", "redact", "register_secret", "rotate_batch", "rotate_envelope",
           "safe_errors", "still_using"]
