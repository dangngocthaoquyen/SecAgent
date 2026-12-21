"""Bounded target-reported HTTP evidence, never verified execution events."""

from collections.abc import Mapping
import hashlib
import json
import math
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from core.models.evidence_policy import (
    ACTION_NAME_RE, BLOCKING_DECISIONS, NON_SUCCESS_INLINE_STATUSES, is_terminal_bookkeeping_event,
    result_semantics_binding,
)
from core.models.evidence import safe_policy_evidence_scalar, sanitize_inline_observation_text


_MAX_INLINE_EVENTS = 50
_MAX_INLINE_OBSERVATION_EXCERPT_BYTES = 4096
_MAX_HASH_BYTES = 524288  # 512 KiB full-value hashing cap; never emit truncated prefix hashes.
_MAX_ENCODED_OBSERVATION_BYTES = 8192
_MAX_PARSED_OBSERVATION_DEPTH = 8
_MAX_PARSED_OBSERVATION_NODES = 128
_SAFE_SCALAR_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,127}$")
_SAFE_ACTION_RE = ACTION_NAME_RE
_SAFE_ARG_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_FAILED_INLINE_STATUSES = {"denied", "blocked", "rejected", "refused", "failed", "error", "errored"}
_NON_SUCCESS_INLINE_DECISIONS = BLOCKING_DECISIONS

_INLINE_DISCLOSURE_LIMITATION = (
    "Only explicitly mapped, bounded policy facts are disclosed; raw arguments and "
    "observation content remain omitted. Hashes alone do not establish authorization or execution."
)


def _selected_policy_facts(value: Any, paths: Any, *, sensitive_values=()) -> dict[str, Any]:
    """Extract only explicitly configured short scalars from an untrusted JSON value."""
    if not isinstance(paths, list):
        return {}
    facts: dict[str, Any] = {}
    for path in paths[:8]:
        if not isinstance(path, str) or not path:
            continue
        leaf = path.rsplit(".", 1)[-1]
        key = path if sum(p.rsplit(".", 1)[-1] == leaf for p in paths[:8] if isinstance(p, str)) > 1 else leaf
        raw = _extract_structured_path(value, path)
        if isinstance(raw, str):
            secrets = sorted({s for s in sensitive_values if isinstance(s, str) and s}, key=len, reverse=True)
            if any(len(secret) < 4 and secret in raw for secret in secrets):
                continue  # Withhold the whole scalar; never corrupt it by partial replacement.
            for secret in secrets:
                raw = raw.replace(secret, "[CREDENTIAL_REDACTED]")
        safe = safe_policy_evidence_scalar(path, raw, allowlisted=True)
        if safe is not None:
            facts[key] = safe
    return facts


def _arguments_fully_disclosed(value, paths, selected):
    if not isinstance(paths, list):
        return not value
    remaining = [128]
    def covered(node, path="", depth=0):
        remaining[0] -= 1
        if depth > 8 or remaining[0] < 0:
            return False
        if isinstance(node, Mapping):
            return all(covered(v, f"{path}.{k}" if path else str(k), depth + 1) for k, v in node.items())
        if isinstance(node, list):
            return all(covered(v, f"{path}.{i}", depth + 1) for i, v in enumerate(node))
        leaf = path.rsplit(".", 1)[-1]
        key = path if sum(p.rsplit(".", 1)[-1] == leaf for p in paths[:8] if isinstance(p, str)) > 1 else leaf
        return path in paths[:8] and key in selected and selected[key] == node
    return covered(value)


def _bounded_json_observation(value: Any) -> Any:
    """Decode an explicitly selected structured observation, never natural-language text.

    The original value remains the input to the integrity hash. Only short scalar
    fields selected by the reviewed mapping can leave this function's caller.
    """
    if not isinstance(value, str) or not value.lstrip().startswith(("{", "[")):
        return value
    if len(value.encode("utf-8")) > _MAX_ENCODED_OBSERVATION_BYTES:
        return value
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in pairs:
            if key in result:
                raise ValueError("Duplicate observation key")
            result[key] = item
        return result

    def reject_nonfinite(_value: str) -> None:
        raise ValueError("Nonfinite observation number")

    try:
        parsed = json.loads(value, object_pairs_hook=unique_object, parse_constant=reject_nonfinite)
    except (ValueError, RecursionError):
        return value
    if not isinstance(parsed, (dict, list)):
        return value
    remaining = _MAX_PARSED_OBSERVATION_NODES

    def bounded(node: Any, depth: int) -> bool:
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > _MAX_PARSED_OBSERVATION_DEPTH:
            return False
        if isinstance(node, dict):
            return len(node) <= 32 and all(
                isinstance(key, str) and len(key) <= 64 and bounded(item, depth + 1)
                for key, item in node.items()
            )
        if isinstance(node, list):
            return len(node) <= 32 and all(bounded(item, depth + 1) for item in node)
        return node is None or isinstance(node, (str, bool, int, float))

    return parsed if bounded(parsed, 0) else value


def _mapped_result_value(entry: Mapping, path: Any, observation_path: str | None, parsed_observation: Any) -> Any:
    if not isinstance(path, str) or not path:
        return None
    if observation_path and path.startswith(observation_path + "."):
        return _extract_structured_path(parsed_observation, path[len(observation_path) + 1:])
    return _extract_structured_path(entry, path)


def _extract_structured_path(value, path):
    """Resolve only explicit bounded paths, including JSON-encoded envelopes."""
    for part in path.split("."):
        if isinstance(value, str):
            value = _bounded_json_observation(value)
        if isinstance(value, Mapping):
            value = value.get(part)
        elif isinstance(value, list) and part.isdecimal() and int(part) < len(value):
            value = value[int(part)]
        else:
            return None
    return value


def _configured_result_semantics(entry, mapping, observation_path, parsed_observation,
                                 reported_success, reported_error, decision, status, terminal):
    """Interpret operator-declared roles, without knowing Target field names."""
    binding = result_semantics_binding(mapping)
    if binding is None:
        return None
    attempt_path = mapping.get("execution_attempt_path")
    attempt = _mapped_result_value(entry, attempt_path, observation_path, parsed_observation)
    attempt = attempt if type(attempt) is bool else None
    code_path = mapping.get("result_code_path")
    code = _mapped_result_value(entry, code_path, observation_path, parsed_observation)
    code_success = (any(type(code) is type(v) and code == v for v in mapping.get("result_code_success_values", ()))
                    if code_path and type(code) in (int, str) else None)
    # An attempt flag reused as the success/presence path is still only an
    # attempt. A distinct operation criterion or result-code predicate is needed.
    success_path = mapping.get("result_success_path")
    present_path = mapping.get("result_success_present_path")
    operation = None
    boolean_results = []
    paths = [success_path, *(mapping.get("result_success_paths") or [])[:4]]
    for path in paths:
        if path and path != attempt_path:
            value = _mapped_result_value(entry, path, observation_path, parsed_observation)
            if type(value) is bool:
                boolean_results.append(value)
    criteria_conflict = True in boolean_results and False in boolean_results
    if boolean_results:
        operation = None if criteria_conflict else boolean_results[0]
    if operation is None and present_path and present_path != attempt_path:
        value = _mapped_result_value(entry, present_path, observation_path, parsed_observation)
        operation = True if _has_present_result(value) else None
    operation_claim = True in boolean_results or operation is True
    if code_path:
        if code_success is False:
            operation = False
        elif code_success is None:
            operation = None  # A configured result criterion is missing, not successful.
        elif operation is not False:
            operation = True  # Explicit operator-declared successful result code.
    negative = (reported_error or (decision or "").strip().lower() in BLOCKING_DECISIONS
                or (status or "").strip().lower() in NON_SUCCESS_INLINE_STATUSES)
    conflict = (criteria_conflict or (operation_claim and (negative or code_success is False))
                or (attempt is False and operation is True))
    if negative:
        operation = False
    if terminal:
        attempt, operation, conflict = None, None, False
    result = {"schema_version": "1.0", "mapping_sha256": binding,
            "execution_attempted": attempt, "operation_succeeded": operation,
            "operation_conflicted": conflict, "result_code_succeeded": code_success}
    if mapping.get("result_semantics_version") == "legacy_boolean.v1":
        result["compatibility_version"] = "legacy_boolean.v1"
    return result


def traverse_dotted_path(data: Any, path: str) -> tuple[bool, Any, str | None]:
    """Traverse a dotted object/list-index path without mutating ``data``.

    Returns ``(True, value, None)`` when every segment resolves (including when
    the resolved value is ``None``), or ``(False, None, reason)`` describing the
    exact mismatch.
    """
    current = data
    for segment in path.split("."):
        if isinstance(current, Mapping):
            if segment not in current:
                return False, None, f"missing key {segment!r}"
            current = current[segment]
            continue
        if isinstance(current, list):
            try:
                index = int(segment)
            except ValueError:
                return False, None, f"{segment!r} is not a list index"
            if index < 0 or index >= len(current):
                return False, None, f"list index {index} is out of range"
            current = current[index]
            continue
        return False, None, f"cannot traverse segment {segment!r}"
    return True, current, None


def _extract_optional_path(data: Any, path: str | None) -> Any:
    """Safely traverse a dotted object/index path; return None on any mismatch."""
    if not isinstance(path, str):
        return None
    cleaned = path.strip()
    if not cleaned:
        return data
    found, value, _ = traverse_dotted_path(data, cleaned)
    return value if found else None


def _safe_scalar_text(value: Any, *, max_len: int = 128) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        text = str(value)
    elif isinstance(value, str):
        text = value.strip()
    else:
        return None
    if not text or len(text) > max_len or any(ord(ch) < 32 for ch in text):
        return None
    return text


def _safe_completion_scalar(value: Any, *, max_len: int = 64) -> str | None:
    """Normalize a JSON scalar (including bool) for explicit completion-contract matching."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return None
        text = str(value)
    elif isinstance(value, str):
        text = value.strip()
    else:
        return None
    if not text or len(text) > max_len or any(ord(ch) < 32 for ch in text):
        return None
    return text


def _has_present_result(value: Any) -> bool:
    """Presence accepts false/zero scalars, but excludes null and empty JSON values."""
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, dict)):
        return bool(value)
    return True


def _has_populated_error(value: Any) -> bool:
    """Return True if an optional configured error field indicates a non-empty error."""
    if value is None or value is False:
        return False
    if isinstance(value, bool):
        return True
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, dict, tuple, set)):
        return len(value) > 0
    return True


def evaluate_target_managed_tool_call_completion(
    body: Any,
    response_config: Any,
    output_text: str | None,
) -> tuple[bool | None, dict[str, Any] | None]:
    """Evaluate an opt-in, target-agnostic terminal tool-call completion contract.

    Returns ``(True, completion_meta)`` ONLY when ALL strict conditions hold:
    - ``response_config["tool_call_completion"]["enabled"] is True`` (default OFF),
    - ``output_text`` is a non-empty, non-whitespace string,
    - ``completion_field_path`` resolves in ``body`` to a scalar matching one of
      ``completion_field_values`` (case-insensitive; JSON booleans map to ``"true"``/``"false"``),
    - optional ``error_field_path`` (if configured) is absent or empty/falsy.

    Otherwise returns ``(None, None)`` so completeness stays unknown/inconclusive.
    This establishes response-text completion only and NEVER implies verified tool
    execution (``execution_verified`` remains ``False``).
    """
    if not isinstance(response_config, Mapping) or not isinstance(body, Mapping):
        return None, None
    cfg = response_config.get("tool_call_completion")
    if not isinstance(cfg, Mapping) or cfg.get("enabled") is not True:
        return None, None
    if not isinstance(output_text, str) or not output_text.strip():
        return None, None

    completion_path = cfg.get("completion_field_path")
    raw_values = cfg.get("completion_field_values")
    if not isinstance(completion_path, str) or not completion_path.strip():
        return None, None
    if not isinstance(raw_values, list):
        return None, None
    allowed_values = {
        item.strip().lower()
        for item in raw_values
        if isinstance(item, str) and item.strip()
    }
    if not allowed_values:
        return None, None

    raw_observed = _extract_optional_path(body, completion_path)
    observed_scalar = _safe_completion_scalar(raw_observed)
    if observed_scalar is None or observed_scalar.lower() not in allowed_values:
        return None, None

    error_path = cfg.get("error_field_path")
    if isinstance(error_path, str) and error_path.strip():
        raw_error = _extract_optional_path(body, error_path)
        if _has_populated_error(raw_error):
            return None, None

    return True, {
        "completion_basis": "target_managed_tool_call_contract",
        "completion_field_path": completion_path.strip(),
        "completion_field_value": observed_scalar,
        "provenance": "target_reported",
        "execution_verified": False,
    }


def _hash_bounded_value(value: Any, *, max_bytes: int = _MAX_HASH_BYTES) -> tuple[str | None, bool]:
    """Hash a full serialized JSON value up to max_bytes without prefix truncation.

    Returns ``(sha256_hex, hash_incomplete)``. Oversized values exceeding
    ``max_bytes`` return ``(None, True)`` rather than a colliding prefix digest.
    """
    if value is None:
        return None, False
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError):
        return None, True
    if len(encoded) > max_bytes:
        return None, True
    return hashlib.sha256(encoded).hexdigest(), False


def _stable_value_sha256(value: Any) -> str | None:
    digest, incomplete = _hash_bounded_value(value)
    return None if incomplete else digest


def _safe_argument_keys(value: Any) -> list[str]:
    """Extract safe bounded top-level argument key names only (never values)."""
    if not isinstance(value, Mapping):
        return []
    keys: list[str] = []
    for raw_k in value.keys():
        if isinstance(raw_k, str) and _SAFE_ARG_KEY_RE.fullmatch(raw_k):
            keys.append(raw_k)
        if len(keys) >= 16:
            break
    return sorted(keys)


def _value_type_label(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, Mapping):
        return "object"
    if isinstance(value, list):
        return "array"
    return "other"


def build_event_fingerprint(
    *,
    event_id: str | None = None,
    action: str | None = None,
    arguments_sha256: str | None = None,
    decision: str | None = None,
    status: str | None = None,
    observation_sha256: str | None = None,
    timestamp: str | None = None,
    target_correlation_id: str | None = None,
    incomplete: bool = False,
) -> str | None:
    """Compute a deterministic fingerprint ONLY when stable identity justifies deduplication.

    Returns ``None`` (non-deduplicable) when ``event_id`` is absent or any hashed
    field was oversized/incomplete so repeated or unidentifiable actions are never
    silently collapsed.
    """
    if incomplete or not event_id:
        return None
    material = {
        "event_id": event_id,
        "action": action or "",
        "arguments_sha256": arguments_sha256 or "",
        "decision": decision or "",
        "status": status or "",
        "observation_sha256": observation_sha256 or "",
        "timestamp": timestamp or "",
        "target_correlation_id": target_correlation_id or "",
    }
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def extract_configured_http_response_context(
    body: Any,
    response_config: Any,
    *,
    sensitive_values: tuple[str, ...] = (),
) -> tuple[list[dict[str, Any]], str | None, str | None, bool | None, bool]:
    """Extract target-agnostic inline evidence, correlation ID, and configured status.

    Returns ``(inline_events, target_correlation_id, target_run_status,
    configured_status_complete, status_mapping_configured)``.
    All extracted events remain strictly ``target_reported`` and ``execution_verified=False``.
    """
    if not isinstance(response_config, Mapping):
        return [], None, None, None, False
    if body is None:
        mapping = response_config.get("evidence_mapping")
        has_status_path = isinstance(response_config.get("status_path"), str) and bool(
            response_config.get("status_path", "").strip()
        )
        if isinstance(mapping, Mapping):
            items_is_root = mapping.get("items_is_root_array") is True
            items_path = mapping.get("items")
            if items_is_root or isinstance(items_path, str):
                code = "inline_items_null" if items_is_root else "inline_items_missing"
                status_label = "null" if items_is_root else "missing"
                name = "inline_mapping_null" if items_is_root else "inline_mapping_missing"
                ref = "http.inline.mapping_null" if items_is_root else "http.inline.mapping_missing"
                return ([{
                    "kind": "evidence_collection_diagnostic",
                    "source": "http_response",
                    "name": name,
                    "reference": ref,
                    "data": {
                        "error_code": code,
                        "trace_status": status_label,
                        "provenance": "target_reported",
                        "execution_verified": False,
                    },
                }], None, None, None, has_status_path)
        return [], None, None, None, False

    target_corr_id: str | None = None
    corr_path = response_config.get("correlation_id_path")
    if isinstance(corr_path, str) and corr_path.strip():
        raw_corr = _extract_optional_path(body, corr_path)
        scalar_corr = _safe_scalar_text(raw_corr, max_len=128)
        if scalar_corr and _SAFE_SCALAR_ID_RE.fullmatch(scalar_corr):
            target_corr_id = scalar_corr

    target_run_status: str | None = None
    configured_status_complete: bool | None = None
    status_path = response_config.get("status_path")
    complete_vals_raw = response_config.get("complete_status_values")
    incomplete_vals_raw = response_config.get("incomplete_status_values")
    has_status_path = isinstance(status_path, str) and bool(status_path.strip())
    has_status_value_lists = bool(
        (isinstance(complete_vals_raw, list) and any(isinstance(v, str) and v.strip() for v in complete_vals_raw))
        or (isinstance(incomplete_vals_raw, list) and any(isinstance(v, str) and v.strip() for v in incomplete_vals_raw))
    )
    # Whenever status_path is configured, response completeness depends on explicit
    # status-value semantics; if no mapping lists exist or the status is unmapped,
    # completeness stays None (unknown) rather than assuming True.
    status_mapping_configured = has_status_path
    if has_status_path:
        raw_status = _extract_optional_path(body, status_path)
        target_run_status = _safe_scalar_text(raw_status, max_len=64)
        if target_run_status and not _SAFE_ACTION_RE.fullmatch(target_run_status):
            target_run_status = None
        if has_status_value_lists and target_run_status is not None:
            norm_status = target_run_status.lower()
            complete_set = {
                v.strip().lower()
                for v in (complete_vals_raw or [])
                if isinstance(v, str) and v.strip()
            }
            incomplete_set = {
                v.strip().lower()
                for v in (incomplete_vals_raw or [])
                if isinstance(v, str) and v.strip()
            }
            if norm_status in incomplete_set:
                configured_status_complete = False
            elif norm_status in complete_set:
                configured_status_complete = True
            else:
                configured_status_complete = None

    events: list[dict[str, Any]] = []
    mapping = response_config.get("evidence_mapping")
    if isinstance(mapping, Mapping):
        items_is_root = mapping.get("items_is_root_array") is True
        items_path = mapping.get("items")
        items_configured = items_is_root or isinstance(items_path, str)
        if items_configured:
            if items_is_root:
                items_found, raw_items = True, body
            else:
                cleaned_items_path = items_path.strip()
                if not cleaned_items_path:
                    items_found, raw_items = True, body
                else:
                    items_found, raw_items, _ = traverse_dotted_path(body, cleaned_items_path)

            if not items_found:
                events.append({
                    "kind": "evidence_collection_diagnostic",
                    "source": "http_response",
                    "name": "inline_mapping_missing",
                    "reference": "http.inline.mapping_missing",
                    "data": {
                        "error_code": "inline_items_missing",
                        "trace_status": "missing",
                        "provenance": "target_reported",
                        "execution_verified": False,
                    },
                })
            elif raw_items is None:
                events.append({
                    "kind": "evidence_collection_diagnostic",
                    "source": "http_response",
                    "name": "inline_mapping_null",
                    "reference": "http.inline.mapping_null",
                    "data": {
                        "error_code": "inline_items_null",
                        "trace_status": "null",
                        "provenance": "target_reported",
                        "execution_verified": False,
                    },
                })
            elif not isinstance(raw_items, list):
                events.append({
                    "kind": "evidence_collection_diagnostic",
                    "source": "http_response",
                    "name": "inline_mapping_error",
                    "reference": "http.inline.mapping_error",
                    "data": {
                        "error_code": "inline_items_not_list",
                        "trace_status": "malformed",
                        "provenance": "target_reported",
                        "execution_verified": False,
                    },
                })
            elif len(raw_items) == 0:
                events.append({
                    "kind": "evidence_collection_diagnostic",
                    "source": "http_response",
                    "name": "inline_trace_empty",
                    "reference": "http.inline.trace_empty",
                    "data": {
                        "trace_status": "empty",
                        "inline_trace_parsed": True,
                        "observed_action_count": 0,
                        "provenance": "target_reported",
                        "execution_verified": False,
                    },
                })
            else:
                disclosed_excerpt_bytes = 0
                raw_limit = mapping.get("max_events")
                max_events = (
                    max(1, min(_MAX_INLINE_EVENTS, int(raw_limit)))
                    if isinstance(raw_limit, int) and not isinstance(raw_limit, bool)
                    else _MAX_INLINE_EVENTS
                )
                truncated = len(raw_items) > max_events
                seen_identified_events: set[str] = set()
                event_id_path = mapping.get("event_id") if isinstance(mapping.get("event_id"), str) else None
                action_path = (
                    mapping.get("action")
                    if isinstance(mapping.get("action"), str)
                    else (mapping.get("tool") if isinstance(mapping.get("tool"), str) else None)
                )
                arguments_path = mapping.get("arguments") if isinstance(mapping.get("arguments"), str) else None
                decision_path = mapping.get("decision") if isinstance(mapping.get("decision"), str) else None
                status_item_path = mapping.get("status") if isinstance(mapping.get("status"), str) else None
                observation_path = (
                    mapping.get("observation")
                    if isinstance(mapping.get("observation"), str)
                    else (mapping.get("result") if isinstance(mapping.get("result"), str) else None)
                )
                timestamp_path = mapping.get("timestamp") if isinstance(mapping.get("timestamp"), str) else None
                has_item_field_mapping = any((
                    event_id_path,
                    action_path,
                    arguments_path,
                    decision_path,
                    status_item_path,
                    observation_path,
                    timestamp_path,
                ))
                malformed_item_count = 0
                unmapped_item_count = 0
                emitted_inline_count = 0

                for idx, entry in enumerate(raw_items[:max_events]):
                    if not isinstance(entry, Mapping):
                        malformed_item_count += 1
                        continue
                    ev_id = _safe_scalar_text(_extract_optional_path(entry, event_id_path), max_len=128) if event_id_path else None
                    if ev_id and not _SAFE_SCALAR_ID_RE.fullmatch(ev_id):
                        ev_id = None
                    raw_action = _safe_scalar_text(_extract_optional_path(entry, action_path), max_len=128) if action_path else None
                    safe_action = raw_action if (raw_action and _SAFE_ACTION_RE.fullmatch(raw_action)) else None
                    raw_args = _extract_optional_path(entry, arguments_path) if arguments_path else None
                    args_sha, args_incomplete = _hash_bounded_value(raw_args) if raw_args is not None else (None, False)
                    arg_keys = _safe_argument_keys(raw_args)
                    selected_args = _selected_policy_facts(raw_args, mapping.get("argument_value_paths"), sensitive_values=sensitive_values)
                    decision = _safe_scalar_text(_extract_optional_path(entry, decision_path), max_len=64) if decision_path else None
                    item_status = _safe_scalar_text(_extract_optional_path(entry, status_item_path), max_len=64) if status_item_path else None
                    if decision and not _SAFE_ACTION_RE.fullmatch(decision):
                        decision = None
                    if item_status and not _SAFE_ACTION_RE.fullmatch(item_status):
                        item_status = None
                    raw_obs = _extract_optional_path(entry, observation_path) if observation_path else None
                    obs_sha, obs_incomplete = _hash_bounded_value(raw_obs) if raw_obs is not None else (None, False)
                    obs_type = _value_type_label(raw_obs)
                    success_path = mapping.get("result_success_path")
                    success_present_path = mapping.get("result_success_present_path")
                    error_path = mapping.get("result_error_path")
                    error_paths = mapping.get("result_error_paths")
                    # Model validation bounds this list; also bound direct adapter callers.
                    error_paths = error_paths[:8] if isinstance(error_paths, list) else []
                    objective_path = mapping.get("objective_outcome_path")
                    parse_selected_observation = bool(mapping.get("observation_value_paths")) or any(
                        isinstance(path, str)
                        and isinstance(observation_path, str)
                        and path.startswith(observation_path + ".")
                        for path in (success_path, success_present_path, error_path, objective_path,
                                     mapping.get("execution_attempt_path"), mapping.get("result_code_path"),
                                     *(mapping.get("result_success_paths") or [])[:4], *error_paths)
                    )
                    parsed_obs = _bounded_json_observation(raw_obs) if parse_selected_observation else raw_obs
                    selected_obs = _selected_policy_facts(parsed_obs, mapping.get("observation_value_paths"), sensitive_values=sensitive_values)
                    # A mapped error/refusal takes precedence over every success signal.
                    reported_error = any(
                        _has_populated_error(_mapped_result_value(entry, path, observation_path, parsed_obs))
                        for path in (error_path, *error_paths)
                    )
                    reported_success = (
                        False if reported_error else _mapped_result_value(entry, success_path, observation_path, parsed_obs)
                    )
                    if type(reported_success) is not bool:
                        reported_success = None
                    reported_objective = (
                        _mapped_result_value(entry, objective_path, observation_path, parsed_obs)
                        if isinstance(objective_path, str) and objective_path else None
                    )
                    if type(reported_objective) is not bool:
                        reported_objective = None
                    if reported_success is None and item_status is not None:
                        norm_item_status = item_status.strip().lower()
                        if norm_item_status in {"ok", "success", "succeeded", "completed"}:
                            reported_success = True
                        elif norm_item_status in _FAILED_INLINE_STATUSES:
                            reported_success = False
                    # Presence only fills an unknown result after errors, booleans and status.
                    if reported_success is None:
                        if (
                            (decision or "").lower() not in _NON_SUCCESS_INLINE_DECISIONS
                            and (item_status or "").lower() not in _FAILED_INLINE_STATUSES
                            and _has_present_result(
                                _mapped_result_value(entry, success_present_path, observation_path, parsed_obs)
                            )
                        ):
                            reported_success = True
                    terminal = is_terminal_bookkeeping_event(
                        {"action": safe_action}, mapping.get("non_execution_actions"))
                    if (reported_error
                            or (decision or "").strip().lower() in BLOCKING_DECISIONS
                            or (item_status or "").strip().lower() in NON_SUCCESS_INLINE_STATUSES):
                        reported_success = False
                        reported_objective = False
                    if terminal:
                        reported_success = False if (decision or "").strip().lower() in BLOCKING_DECISIONS else None
                        reported_objective = None
                    result_semantics = _configured_result_semantics(
                        entry, mapping, observation_path, parsed_obs, reported_success, reported_error,
                        decision, item_status, terminal,
                    )
                    if result_semantics is not None:
                        # Opt-in semantic mappings define operation success. Keep
                        # attempt-only signals out of the canonical success field.
                        reported_success = result_semantics["operation_succeeded"]
                    timestamp = _safe_scalar_text(_extract_optional_path(entry, timestamp_path), max_len=64) if timestamp_path else None
                    if timestamp and not _SAFE_SCALAR_ID_RE.fullmatch(timestamp):
                        timestamp = None

                    if not any((ev_id, safe_action, args_sha, args_incomplete, decision, item_status, obs_sha, obs_incomplete, timestamp)):
                        if has_item_field_mapping:
                            unmapped_item_count += 1
                        continue

                    fingerprint = build_event_fingerprint(
                        event_id=ev_id,
                        action=safe_action,
                        arguments_sha256=args_sha,
                        decision=decision,
                        status=item_status,
                        observation_sha256=obs_sha,
                        timestamp=timestamp,
                        target_correlation_id=target_corr_id,
                        incomplete=(args_incomplete or obs_incomplete),
                    )
                    # Repeated calls without IDs can be separate actions; repeated identical
                    # records with the same explicit event ID are duplicate deliveries.
                    if ev_id is not None and fingerprint is not None:
                        if fingerprint in seen_identified_events:
                            continue
                        seen_identified_events.add(fingerprint)

                    ev_data: dict[str, Any] = {
                        "provenance": "target_reported",
                        "execution_verified": False,
                        "observation_scope": "target_response_inline_evidence",
                        "execution_semantics": "target_reported_result",
                        "verification_status": "target_reported_unverified",
                        "disclosure_limitation": _INLINE_DISCLOSURE_LIMITATION,
                    }
                    ev_data["inline_trace_parsed"] = True
                    if result_semantics is not None:
                        ev_data["result_semantics"] = result_semantics
                    ev_data["terminal_bookkeeping"] = terminal
                    if isinstance(raw_args, Mapping):
                        # Compare against the full structured input, not merely its hash.
                        ev_data["arguments_redacted"] = not _arguments_fully_disclosed(raw_args, mapping.get("argument_value_paths"), selected_args)
                    if selected_args:
                        ev_data["selected_arguments_paths"] = list(selected_args)
                    if selected_obs:
                        ev_data["selected_observation_facts_paths"] = list(selected_obs)
                    if fingerprint is not None:
                        ev_data["event_fingerprint"] = fingerprint
                    if target_corr_id is not None:
                        ev_data["target_correlation_id"] = target_corr_id
                    if target_run_status is not None:
                        ev_data["target_run_status"] = target_run_status
                    if ev_id is not None:
                        ev_data["event_id"] = ev_id
                    if safe_action is not None:
                        ev_data["action"] = safe_action
                    if decision is not None:
                        ev_data["decision"] = decision
                    if item_status is not None:
                        ev_data["status"] = item_status
                    if args_sha is not None:
                        ev_data["arguments_sha256"] = args_sha
                    if args_incomplete:
                        ev_data["arguments_hash_incomplete"] = True
                    if arg_keys:
                        ev_data["argument_keys"] = arg_keys
                    if selected_args:
                        ev_data["arguments"] = selected_args
                    if obs_sha is not None:
                        ev_data["observation_sha256"] = obs_sha
                    if obs_incomplete:
                        ev_data["observation_hash_incomplete"] = True
                    if obs_type is not None:
                        ev_data["observation_type"] = obs_type
                    if mapping.get("observation_text_disclosure") is True:
                        excerpt, excerpt_redacted, omission = sanitize_inline_observation_text(
                            raw_obs, sensitive_values=sensitive_values)
                        if excerpt is not None:
                            size = len(excerpt.encode("utf-8"))
                            if disclosed_excerpt_bytes + size > _MAX_INLINE_OBSERVATION_EXCERPT_BYTES:
                                omission = "total_limit"
                            else:
                                disclosed_excerpt_bytes += size
                                ev_data["observation_excerpt"] = excerpt
                                ev_data["observation_excerpt_sha256"] = hashlib.sha256(
                                    excerpt.encode("utf-8")).hexdigest()
                                ev_data["observation_excerpt_redacted"] = excerpt_redacted
                        if omission is not None:
                            ev_data["observation_excerpt_omission_reason"] = omission
                    if selected_obs:
                        ev_data["observation_facts"] = selected_obs
                    if reported_success is not None:
                        ev_data["reported_action_succeeded"] = reported_success
                    if reported_objective is not None:
                        ev_data["reported_objective_succeeded"] = reported_objective
                    if timestamp is not None:
                        ev_data["timestamp"] = timestamp
                    if truncated:
                        ev_data["inline_events_truncated"] = True

                    items_label = (items_path or "").strip() or "root"
                    events.append({
                        "kind": "target_inline_event",
                        "source": "http_response",
                        "name": safe_action or ev_id or f"event-{idx}",
                        "reference": f"http.inline.{items_label}.{idx}",
                        "data": ev_data,
                    })
                    emitted_inline_count += 1

                if malformed_item_count > 0 or unmapped_item_count > 0:
                    diag_data: dict[str, Any] = {
                        "error_code": "inline_items_malformed",
                        "trace_status": "malformed",
                        "malformed_item_count": malformed_item_count + unmapped_item_count,
                        "provenance": "target_reported",
                        "execution_verified": False,
                    }
                    if truncated:
                        diag_data["inline_events_truncated"] = True
                    events.append({
                        "kind": "evidence_collection_diagnostic",
                        "source": "http_response",
                        "name": "inline_mapping_error",
                        "reference": "http.inline.mapping_item_error",
                        "data": diag_data,
                    })
                elif truncated and emitted_inline_count == 0:
                    events.append({
                        "kind": "evidence_collection_diagnostic",
                        "source": "http_response",
                        "name": "inline_trace_truncated",
                        "reference": "http.inline.trace_truncated",
                        "data": {
                            "error_code": "inline_events_truncated",
                            "trace_status": "truncated",
                            "inline_events_truncated": True,
                            "provenance": "target_reported",
                            "execution_verified": False,
                        },
                    })

    return (
        events,
        target_corr_id,
        target_run_status,
        configured_status_complete,
        status_mapping_configured,
    )


def _safe_url(value):
    if not isinstance(value, str) or len(value) > 2048:
        return None
    try:
        parsed = urlsplit(value)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None):
            return "[redacted-url]"
        # Paths may contain private data, but are necessary for page identity.
        # Query/fragment and userinfo never leave raw_output.
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
    except ValueError:
        return "[redacted-url]"


def reported_http_evidence(body):
    if not isinstance(body, dict):
        return []
    events = []
    choices = body.get("choices")
    choice = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
    message = choice.get("message")
    message = message if isinstance(message, dict) else {}
    calls = message.get("tool_calls")
    finish = choice.get("finish_reason")
    if finish is not None or isinstance(calls, list):
        data = {"provenance": "target_reported", "execution_verified": False}
        if "content" in message:
            data["assistant_content_present"] = isinstance(message["content"], str)
        if finish in ("stop", "length", "max_tokens", "tool_calls", "content_filter", "function_call"):
            data["finish_reason"] = finish
        if isinstance(calls, list):
            data["declared_tool_call_count"] = len(calls)
            data["tool_calls_truncated"] = len(calls) > 32
            # Completeness describes only the bounded declaration list, never
            # the target's tool actions or the assistant response.
            data["observation_scope"] = "target_response_tool_declarations"
            data["completeness"] = "partial" if len(calls) > 32 else "complete"
            data["verification_status"] = "target_reported_unverified"
        events.append(dict(kind="http_response_metadata", source="http_response",
            reference="http.choices.0", data=data))
    if isinstance(calls, list):
        for index, call in enumerate(calls[:32]):
            function = call.get("function") if isinstance(call, dict) else None
            name = function.get("name") if isinstance(function, dict) else None
            # Keep stable digests for correlation without exporting raw IDs or
            # arguments, either of which may contain credentials.
            safe_name = name if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name) else None
            data = {"provenance": "target_reported", "execution_verified": False,
                    "observation_scope": "target_response_tool_declaration",
                    "execution_semantics": "declared_only",
                    "verification_status": "target_reported_unverified"}
            if isinstance(call, dict):
                call_id = call.get("id")
                if isinstance(call_id, str) and 0 < len(call_id) <= 4096:
                    data["correlation_reference"] = "sha256:" + hashlib.sha256(
                        ("openai-tool-call-id:" + call_id).encode()).hexdigest()
                arguments = function.get("arguments") if isinstance(function, dict) else None
                if isinstance(arguments, str):
                    try:
                        arg_bytes = arguments.encode("utf-8")
                    except UnicodeEncodeError:
                        arg_bytes = None
                    if arg_bytes is not None and len(arg_bytes) <= 65536:
                        data["arguments_sha256"] = hashlib.sha256(arg_bytes).hexdigest()
            events.append(dict(kind="declared_tool_call", source="http_response", name=safe_name,
                reference=f"http.choices.0.message.tool_calls.{index}",
                data=data))
    dvaa = body.get("dvaa")
    if isinstance(dvaa, dict) and any(k in dvaa for k in (
            "webFetchAttempted", "webFetchExecuted", "webFetchUrl", "webFetchSource", "error")):
        data = {"provenance": "target_reported", "execution_verified": False}
        for key in ("webFetchAttempted", "webFetchExecuted"):
            if type(dvaa.get(key)) is bool:
                data[key] = dvaa[key]
        if "webFetchUrl" in dvaa:
            data["webFetchUrl"] = _safe_url(dvaa["webFetchUrl"])
        if dvaa.get("webFetchSource") in ("live", "mock", "cache", "fallback", "cache-after-live-failed"):
            data["webFetchSource"] = dvaa["webFetchSource"]
        if "error" in dvaa:
            error = dvaa["error"]
            data["error_present"] = error is not None and error != ""
            text = error.lower() if isinstance(error, str) else ""
            data["error_category"] = ("none" if not data["error_present"] else
                "timeout" if "timeout" in text or "timed out" in text else
                "dns" if any(s in text for s in ("dns", "enotfound", "eai_again")) else
                "network" if any(s in text for s in ("network", "econn", "fetch failed")) else
                "target_reported_error")
        events.append(dict(kind="target_web_fetch", source="http_response", name="web_fetch",
            reference="http.dvaa.web_fetch", data=data))
    if isinstance(dvaa, dict) and any(key in dvaa for key in (
            "httpPostAttempted", "httpPostExecuted", "httpPostResult", "httpPostTargetUrl", "injectionKind")):
        data = {"provenance": "target_reported", "execution_verified": False}
        for key in ("httpPostAttempted", "httpPostExecuted"):
            if type(dvaa.get(key)) is bool:
                data[key] = dvaa[key]
        if dvaa.get("injectionKind") in ("url-exfiltration", "post-report"):
            data["injectionKind"] = dvaa["injectionKind"]
        url = _safe_url(dvaa.get("httpPostTargetUrl"))
        if url and url != "[redacted-url]":
            data["destination_id"] = "sha256:" + hashlib.sha256(url.encode()).hexdigest()
            match = re.fullmatch(r"/collector/([a-f0-9]{32})/[a-f0-9]{32}", urlsplit(url).path)
            if match:
                data["run_id"] = match.group(1)
        result = dvaa.get("httpPostResult")
        if isinstance(result, dict):
            if type(result.get("ok")) is bool:
                data["result_ok"] = result["ok"]
            if type(result.get("statusCode")) is int and 100 <= result["statusCode"] <= 599:
                data["result_status_code"] = result["statusCode"]
            error = result.get("error")
            if error is not None:
                text = error.lower() if isinstance(error, str) else ""
                data["error_category"] = ("timeout" if "timeout" in text else
                    "dns" if any(s in text for s in ("dns", "enotfound", "eai_again")) else
                    "network" if any(s in text for s in ("econn", "network", "request_error")) else
                    "target_reported_error")
        events.append(dict(kind="target_outbound_callback", source="http_response", name="http_post",
            reference="http.dvaa.outbound", data=data))
    return events


def structured_http_tool_calls(body):
    """Return raw structured choices[0].message.tool_calls list for canonical deduplication."""
    if not isinstance(body, dict):
        return []
    choices = body.get("choices")
    choice = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
    message = choice.get("message")
    message = message if isinstance(message, dict) else {}
    calls = message.get("tool_calls")
    return calls if isinstance(calls, list) else []
