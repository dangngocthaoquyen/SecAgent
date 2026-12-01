"""Strict JSON decoding and bounded nesting depth helpers."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import json
from typing import Any


def strict_json_loads(
    raw: bytes | str,
    *,
    encoding: str = "utf-8",
    duplicate_error: Callable[[str], Exception] = ValueError,
    nonfinite_error: Callable[[str], Exception] = ValueError,
) -> Any:
    """Decode JSON strictly, rejecting duplicate object keys and NaN/Infinity constants."""
    text = raw.decode(encoding) if isinstance(raw, (bytes, bytearray)) else raw

    def _no_duplicate_pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise duplicate_error("Duplicate JSON key.")
            result[key] = value
        return result

    def _reject_nonfinite(_constant: str) -> Any:
        raise nonfinite_error("Nonfinite JSON number.")

    return json.loads(
        text,
        object_pairs_hook=_no_duplicate_pairs,
        parse_constant=_reject_nonfinite,
    )


def exceeds_json_depth(
    value: Any,
    *,
    max_depth: int = 32,
    count_scalar_leaves: bool = False,
    initial_depth: int = 0,
) -> bool:
    """Return True if JSON nesting depth exceeds max_depth.

    When ``count_scalar_leaves`` is False (default), only nested mappings and
    sequences are pushed onto the traversal stack (container-only semantics).
    When ``count_scalar_leaves`` is True, scalar leaf values inside mappings and
    sequences are also checked at ``depth + 1``.
    """
    stack: list[tuple[Any, int]] = [(value, initial_depth)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            return True
        if isinstance(current, Mapping):
            for child in current.values():
                if count_scalar_leaves or isinstance(child, (Mapping, list, tuple)):
                    stack.append((child, depth + 1))
        elif isinstance(current, (list, tuple)):
            for child in current:
                if count_scalar_leaves or isinstance(child, (Mapping, list, tuple)):
                    stack.append((child, depth + 1))
    return False
