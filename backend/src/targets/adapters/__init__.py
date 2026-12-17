"""Target adapter abstractions and implementations."""

from targets.adapters.base import BaseTargetAdapter, TargetAdapterError
from targets.adapters.http_adapter import HttpTargetAdapter
from targets.adapters.offline_stored_adapter import OfflineStoredTargetAdapter

__all__ = [
    "BaseTargetAdapter",
    "HttpTargetAdapter",
    "OfflineStoredTargetAdapter",
    "TargetAdapterError",
]
