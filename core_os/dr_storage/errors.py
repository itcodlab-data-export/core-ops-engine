"""Storage errors. Messages never hold credentials, URLs, response bodies or row data."""
from ..errors import CoreOSError


class StorageError(CoreOSError):
    """A storage step failed: treat the backup, archive or prune as not done."""


class StorageConfigError(StorageError):
    """A required setting is missing or malformed."""


class StorageIntegrityError(StorageError):
    """Stored bytes are not the bytes that were written."""


class StorageHttpError(StorageError):
    def __init__(self, service: str, status: int) -> None:
        super().__init__(f"{service} answered HTTP {status}")
        self.status = status
