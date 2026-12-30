"""Core OS error types. Every error here means: stop, no outbound side effect."""


class CoreOSError(Exception):
    """Base class."""


class StaleWorkerError(CoreOSError):
    """A fenced write matched 0 rows: another worker holds a newer fencing token."""

    def __init__(self, job_id: str, fencing_token: int) -> None:
        super().__init__(f"stale worker for job {job_id} (token {fencing_token} superseded)")
        self.job_id = job_id
        self.fencing_token = fencing_token


class CapacityExhausted(CoreOSError):
    """A concurrency slot ceiling (10 API / 2 Browser) is full."""


class DuplicateDispatchError(CoreOSError):
    """An idempotency key already exists: refusing a second dispatch."""


class BlindRetryRefused(CoreOSError):
    """Job is UNKNOWN / RECONCILIATION_REQUIRED: retry refused until reconciled."""


class EACUnavailable(CoreOSError):
    """EAC unreachable, errored or answered garbage. Callers must fail closed."""


class InboundRejected(CoreOSError):
    """Inbound event failed source / signature / timestamp validation."""


class SecretBrokerError(CoreOSError):
    """Secret broker refused an operation (bad key, expired lease, tampered data)."""


class ProviderChallenge(CoreOSError):
    """The provider answered with a rate limit, captcha, checkpoint or action block."""


class ProviderContractChanged(CoreOSError):
    """The provider's page or API no longer looks as expected: freeze the branch."""


class ConfigError(CoreOSError):
    """Runtime configuration missing or unsafe. The process must not start."""
