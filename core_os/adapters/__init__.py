"""CORE-021 cross-account contract adapters.

Every adapter talks to another system through an injected Transport (no network import here)
and reads its base URL and token from environment variables only. Outbound sends to a contact
happen only through core_os/upe.py, which calls MailEngineAdapter as its Provider.
"""
from .base import AdapterConfigError, AdapterError, EndpointConfig, ReadOnlyViolation, Transport, TransportResponse

__all__ = ["AdapterConfigError", "AdapterError", "EndpointConfig", "ReadOnlyViolation", "Transport",
           "TransportResponse"]
