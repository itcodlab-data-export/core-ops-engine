"""Repository errors. str() is a fixed code; it never holds SQL, a DSN or row data."""
from core_os.errors import CoreOSError


class RepositoryError(CoreOSError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class RepositoryNotConfiguredError(RepositoryError):
    """A required setting is missing."""


class RepositoryUnavailableError(RepositoryError):
    """The database cannot be reached or the statement failed."""


class NotFoundError(RepositoryError):
    """No such row for this tenant (another tenant's row looks the same)."""


class ConflictError(RepositoryError):
    """The row is not in the state the caller assumed, or evidence is missing."""


class ExpiredError(RepositoryError):
    """The ticket or token ran out."""


class RefusedError(RepositoryError):
    """The review token is wrong or already used."""
