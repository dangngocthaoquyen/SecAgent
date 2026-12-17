"""Bounded, process-local provider credentials; no environment or persistence IO.

This store is intentionally independent of target credentials and execution.
Clearing removes the entire record; absent records have null generation/time.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import re
import secrets
from threading import Lock


MAX_PROVIDER_CREDENTIALS = 16
MAX_PROVIDER_SECRET_LENGTH = 4096


class ProviderCredentialError(ValueError):
    """Validation failure with a fixed message that never contains input."""


@dataclass(frozen=True)
class _Credential:
    value: str = field(repr=False)
    generation: str
    updated_at: str

    def metadata(self) -> dict:
        return {"credential_available": True, "generation": self.generation,
                "updated_at": self.updated_at}


class ProviderCredentialStore:
    def __init__(self) -> None:
        self._lock = Lock()
        self._records: dict[str, _Credential] = {}

    @staticmethod
    def _validate_provider(provider: str) -> None:
        if not isinstance(provider, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", provider):
            raise ProviderCredentialError("Invalid provider identifier.")

    @staticmethod
    def _missing() -> dict:
        return {"credential_available": False, "generation": None, "updated_at": None}

    def set(self, provider: str, value: str) -> dict:
        self._validate_provider(provider)
        if (not isinstance(value, str) or not 1 <= len(value) <= MAX_PROVIDER_SECRET_LENGTH
                or any(ord(char) < 33 or ord(char) > 126 for char in value)):
            raise ProviderCredentialError("Invalid provider credential value.")
        with self._lock:
            if provider not in self._records and len(self._records) >= MAX_PROVIDER_CREDENTIALS:
                raise ProviderCredentialError("Provider credential capacity reached.")
            record = _Credential(value, secrets.token_hex(16), datetime.now(timezone.utc).isoformat())
            self._records[provider] = record
            return record.metadata()

    def clear(self, provider: str) -> dict:
        self._validate_provider(provider)
        with self._lock:
            self._records.pop(provider, None)
            return self._missing()

    def resolve(self, provider: str) -> str | None:
        self._validate_provider(provider)
        with self._lock:
            record = self._records.get(provider)
            return record.value if record else None

    def sensitive_values(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(record.value for record in self._records.values())

    def public_metadata(self, provider: str) -> dict:
        self._validate_provider(provider)
        with self._lock:
            record = self._records.get(provider)
            return record.metadata() if record else self._missing()
