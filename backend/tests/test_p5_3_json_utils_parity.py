"""Boundary regression tests for core.json_utils depth and strict JSON parity."""

from __future__ import annotations

import pytest

from core.evidence_v2 import _exceeds_depth as evidence_v2_exceeds_depth
from core.json_utils import exceeds_json_depth, strict_json_loads
from core.models.evidence_v2 import MAX_INPUT_DEPTH
from core.models.tool_intent import (
    MAX_JSON_DEPTH,
    _exceeds_json_depth as tool_intent_exceeds_depth,
)
from reporting.artifacts import _json as artifacts_json
from reporting.normalizers import NormalizationError, normalize_report_bytes
from testing.archived_crosscheck import ArchiveError, parse_json as archived_parse_json
from testing.offline_stored_import import _check_nesting_depth
from workflow.catalog import read_json as catalog_read_json
from workflow.discovery import MAX_OPENAPI_DEPTH, _check_json_depth


def _wrap_dict(leaf, levels: int):
    value = leaf
    for _ in range(levels):
        value = {"k": value}
    return value


def _wrap_list(leaf, levels: int):
    value = leaf
    for _ in range(levels):
        value = [value]
    return value


@pytest.mark.parametrize("limit", [1, 2, 24, 32])
def test_scalar_leaf_boundary_for_discovery_and_offline_stored_import(limit: int):
    at_limit_dict = _wrap_dict(0, limit)
    beyond_limit_dict = _wrap_dict(0, limit + 1)
    at_limit_list = _wrap_list("x", limit)
    beyond_limit_list = _wrap_list("x", limit + 1)

    # Scalar leaf exactly at max_depth is accepted.
    assert exceeds_json_depth(at_limit_dict, max_depth=limit, count_scalar_leaves=True) is False
    assert _check_json_depth(at_limit_dict, max_depth=limit) is True
    assert _check_json_depth(at_limit_list, max_depth=limit) is True
    _check_nesting_depth(at_limit_dict, max_depth=limit)
    _check_nesting_depth(at_limit_list, max_depth=limit)

    # Scalar leaf at max_depth + 1 is rejected.
    assert exceeds_json_depth(beyond_limit_dict, max_depth=limit, count_scalar_leaves=True) is True
    assert _check_json_depth(beyond_limit_dict, max_depth=limit) is False
    assert _check_json_depth(beyond_limit_list, max_depth=limit) is False
    with pytest.raises(ArchiveError, match="nesting depth"):
        _check_nesting_depth(beyond_limit_dict, max_depth=limit)
    with pytest.raises(ArchiveError, match="nesting depth"):
        _check_nesting_depth(beyond_limit_list, max_depth=limit)


def test_reproduced_max_depth_1_example_and_offline_depth_argument_contract():
    sample = {"a": {"b": 0}}
    assert _check_json_depth(sample, max_depth=1) is False
    with pytest.raises(ArchiveError, match="nesting depth"):
        _check_nesting_depth(sample, max_depth=1)

    # Empty inner container at depth == max_depth has no child at depth + 1, so accepted.
    assert _check_json_depth({"a": {}}, max_depth=1) is True
    _check_nesting_depth({"a": {}}, max_depth=1)

    # Preserve original initial `depth` parameter contract of `_check_nesting_depth`.
    _check_nesting_depth(0, max_depth=1, depth=1)
    with pytest.raises(ArchiveError, match="nesting depth"):
        _check_nesting_depth(0, max_depth=1, depth=2)
    with pytest.raises(ArchiveError, match="nesting depth"):
        _check_nesting_depth({"a": 0}, max_depth=1, depth=1)
    _check_nesting_depth({"a": 0}, max_depth=2, depth=1)
    _check_nesting_depth({"a": {"b": 0}}, max_depth=1, depth=-1)


def test_container_only_semantics_preserved_for_evidence_v2_and_tool_intent():
    # Scalar leaf at depth 2 inside container at depth 1 does NOT exceed container-only limit 1.
    sample = {"a": {"b": 0}}
    assert exceeds_json_depth(sample, max_depth=1) is False
    assert evidence_v2_exceeds_depth(sample, max_depth=1) is False
    assert tool_intent_exceeds_depth(sample, max_depth=1) is False

    # Nested container at depth 2 exceeds container-only limit 1.
    deeper = {"a": {"b": {"c": 0}}}
    assert exceeds_json_depth(deeper, max_depth=1) is True
    assert evidence_v2_exceeds_depth(deeper, max_depth=1) is True
    assert tool_intent_exceeds_depth(deeper, max_depth=1) is True


def test_real_configured_depth_limits_preserve_exact_semantics():
    # OpenAPI discovery default MAX_OPENAPI_DEPTH = 24 (scalar-leaf counting).
    assert MAX_OPENAPI_DEPTH == 24
    assert _check_json_depth(_wrap_dict(0, MAX_OPENAPI_DEPTH)) is True
    assert _check_json_depth(_wrap_dict(0, MAX_OPENAPI_DEPTH + 1)) is False

    # Offline stored import default max_depth = 32 (scalar-leaf counting).
    _check_nesting_depth(_wrap_dict(0, 32))
    with pytest.raises(ArchiveError, match="nesting depth"):
        _check_nesting_depth(_wrap_dict(0, 33))

    # Evidence v2 default MAX_INPUT_DEPTH = 6 (container-only).
    assert MAX_INPUT_DEPTH == 6
    assert evidence_v2_exceeds_depth(_wrap_dict(0, MAX_INPUT_DEPTH + 1)) is False
    assert evidence_v2_exceeds_depth(_wrap_dict(0, MAX_INPUT_DEPTH + 2)) is True

    # Tool intent default MAX_JSON_DEPTH = 32 (container-only).
    assert MAX_JSON_DEPTH == 32
    assert tool_intent_exceeds_depth(_wrap_dict(0, MAX_JSON_DEPTH + 1)) is False
    assert tool_intent_exceeds_depth(_wrap_dict(0, MAX_JSON_DEPTH + 2)) is True


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a": 1, "a": 2}',
        b'{"a": NaN}',
        b'{"a": Infinity}',
        b'{"a": -Infinity}',
    ],
)
def test_strict_json_loads_and_callers_reject_duplicate_keys_and_nonfinite(raw: bytes):
    with pytest.raises(ValueError):
        strict_json_loads(raw)
    with pytest.raises(ValueError):
        catalog_read_json(raw)
    with pytest.raises(ValueError):
        artifacts_json(raw)
    with pytest.raises(ArchiveError):
        archived_parse_json(raw)
    with pytest.raises(NormalizationError):
        normalize_report_bytes(raw)
