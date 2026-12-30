"""Managed HTTP transport for official API accounts (CORE-017)."""
from .client import ManagedHTTPClient
from .egress import EgressConfig, egress_from_env, validate_egress
from .errors import (AuthError, EgressConfigError, RateLimitError, TransportError, TransportNetworkError,
                     TransportTimeout, UpstreamUnavailableError)
from .models import DEFAULT_TIMEOUT_S, HTTPRequest, HTTPResponse, Transport
from .registry import SessionRegistry
from .retry import RetryPolicy
from .telemetry import TelemetryEvent, redact_headers

__all__ = ["AuthError", "DEFAULT_TIMEOUT_S", "EgressConfig", "EgressConfigError", "HTTPRequest", "HTTPResponse",
           "ManagedHTTPClient", "RateLimitError", "RetryPolicy", "SessionRegistry", "TelemetryEvent", "Transport",
           "TransportError", "TransportNetworkError", "TransportTimeout", "UpstreamUnavailableError",
           "egress_from_env", "redact_headers", "validate_egress"]
