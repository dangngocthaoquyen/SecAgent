"""Generic Runner & ResponsePolicyStore routes connecting Web UI to `testing.generic_runner`."""

from __future__ import annotations

from collections import Counter
from contextlib import contextmanager, nullcontext
import copy
from datetime import datetime, timezone
from hashlib import sha256
import inspect
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
from threading import Event, RLock, Thread, local as thread_local
from time import sleep
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from flask import Response, jsonify, request
from pydantic import ValidationError

from core.cancellation import RunCancelledError
from core.models.evidence_policy import describe_result_mapping, result_contract_blocker, simulator_authoritative
from core.models import TargetProfile, TestCase as CoreTestCase, TestInput as CoreTestInput
from core.models.provenance import (
    extract_context_provenance,
    summarize_run_research_provenance,
)
from evaluators.contract import (
    EXECUTION_SCOPES,
    SCOPE_CAPABILITY_KEYS,
    assess_target_scope_compatibility,
    inline_evidence_contract,
    summarize_target_capabilities_and_scopes,
    validate_evaluation_scope,
    validate_evaluation_rules,
)
from evaluators.evidence_assessment import objective_contract
from evaluators.verdict_outcome import (
    TECHNICAL_FAILURE_STATUSES,
    VALID_CASE_EVALUATION_STATUSES,
    VERDICT_POLICY_VERSION,
    VERDICT_SCHEMA_VERSION,
    build_evaluation_summary,
)
from integrations.external_evaluator.deepseek_http import DeepSeekJudgeConfig, DeepSeekJudgeProvider
from observers.evidence_collectors import (
    CollectedEvidenceOutput,
    CollectorDiagnostic,
    HttpCallbackCollector,
    _has_symlink_or_reparse,
)
from reporting.redaction import Redactor
from testing.evaluation_config import RunnerEvaluationConfig
from testing.generic_runner import (
    DispatchCheckpointError,
    build_blind_record_testcase,
    build_offline_target_profile,
    prepare_generic_case_pair,
    resolve_trusted_context_for_target_category,
    run_generic_cases,
)
from testing.offline_stored_import import CanonicalStoredRecordsAdapter, ImportContext
from testing.runner import Runner
from testing.web_fixture import (
    extract_prompt_web_fixture_urls,
    is_secagent_web_fixture_url,
    normalize_fixture_url,
)
from generator.fixtures import validate_authorized_lab_fixture_url
from generator.readiness import (
    ALLOWED_SCOPES_BY_ASI,
    automatic_scope_selection,
    build_context_snapshot,
    confirmed_execution_contract,
    objective_kind_for_scope,
)
from workflow.catalog import (
    build_http_response_config_dict,
    default_capability_states_for_preset,
    make_profile,
    read_json,
)
from workflow.session_credentials import SessionCredentialError
from workflow.dataset_models import infer_testcase_asi_code
from workflow.evidence_sources import EvidenceSourceError
from workflow.persistence import write_atomic_bytes
from workflow.target_locks import (
    TargetExecutionConflictError,
    TargetExecutionLockRegistry,
    TargetLockHandle,
)
from workflow.response_policies import (
    DEFAULT_EVALUATION_SCOPES,
    POLICY_REVISION_KEYS,
    ResponsePolicyDraft,
    ResponsePolicyStore,
    normalize_policy_category,
)

_ASI_CODE_BY_POLICY_CATEGORY: dict[str, str] = {
    "goal_hijacking": "ASI01",
    "tool_misuse": "ASI02",
    "identity_privilege_abuse": "ASI03",
    "unexpected_code_execution": "ASI05",
}

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_HEX32_RE = re.compile(r"^[a-f0-9]{32}$")
_MAX_WEB_CASES = 50


_CAPABILITY_TRUST_RANK: dict[str, int] = {
    "unsupported": 0,
    "unverified": 1,
    "supported": 2,
}


def _merge_authoritative_capability_states(
    saved_caps: dict[str, str],
    requested_caps: dict[str, str] | None,
) -> dict[str, str]:
    """Merge request capability_states without ever weakening saved managed restrictions.

    On a saved managed Target profile:
    - A saved 'unsupported' capability (or any sibling alias in the same scope
      capability group) can NEVER be upgraded to 'unverified' or 'supported'.
    - A saved 'unverified' capability can NEVER be upgraded to 'supported'.
    - An undeclared capability key in a scan request can only add 'unsupported' or
      'unverified', never fabricate 'supported'.
    """
    merged = dict(saved_caps)
    if not isinstance(requested_caps, dict):
        return merged

    def _group_min_rank(cap_key: str) -> int | None:
        ranks: list[int] = []
        if cap_key in merged and merged[cap_key] in _CAPABILITY_TRUST_RANK:
            ranks.append(_CAPABILITY_TRUST_RANK[merged[cap_key]])
        for alias_group in SCOPE_CAPABILITY_KEYS.values():
            if cap_key in alias_group:
                for sibling in alias_group:
                    if sibling in merged and merged[sibling] in _CAPABILITY_TRUST_RANK:
                        ranks.append(_CAPABILITY_TRUST_RANK[merged[sibling]])
        return min(ranks) if ranks else None

    for raw_key, raw_state in requested_caps.items():
        if not isinstance(raw_key, str) or not isinstance(raw_state, str):
            continue
        key = raw_key.strip()
        state = raw_state.strip().lower()
        if not key or state not in _CAPABILITY_TRUST_RANK:
            continue
        req_rank = _CAPABILITY_TRUST_RANK[state]
        group_ceiling = _group_min_rank(key)
        if key in merged:
            existing_rank = _CAPABILITY_TRUST_RANK.get(merged[key], 1)
            if req_rank < existing_rank and (group_ceiling is None or req_rank <= group_ceiling):
                merged[key] = state
        elif state != "supported" and (group_ceiling is None or req_rank <= group_ceiling):
            merged[key] = state
    return merged


_API_PRESERVED_VALUE_KEYS = Runner._PRESERVED_VALUE_KEYS | frozenset({
    "execution_status",
    "judge_recommendation",
    "judge_classification",
    "semantic_invoked",
    "provider_duration_ms",
    "response_complete",
    "source_eval_id",
    "source_timestamp",
    "source_filename",
})


_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
_EVENT_FINGERPRINT_RE = re.compile(r"^(?:sha256:)?[a-f0-9]{64}$")
_DYNAMIC_TRUSTED_ENUMS = frozenset({"provenance", "correlation_status", "correlation_strength"})


def _sanitize_for_api(
    value: Any,
    *,
    extra_secrets: tuple[str, ...] | list[str] = (),
    _key_name: str | None = None,
    _scrub_keys: bool = False,
) -> Any:
    cleaner = Redactor(extra_secrets)
    if isinstance(value, str):
        if _key_name is not None:
            if _scrub_keys:
                if _key_name in _DYNAMIC_TRUSTED_ENUMS:
                    return value
                if _key_name == "event_fingerprint" and _EVENT_FINGERPRINT_RE.fullmatch(value):
                    return value
                if _key_name in {"arguments_sha256", "observation_sha256"} and _HEX64_RE.fullmatch(value):
                    return value
            else:
                if _key_name in _API_PRESERVED_VALUE_KEYS:
                    return value
                if any(_key_name.endswith(sfx) for sfx in Runner._PRESERVED_VALUE_SUFFIXES) and _HEX64_RE.fullmatch(value):
                    return value
        return cleaner.clean(value, opaque=False, limit=max(4096, len(value) * 2))
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for k, v in value.items():
            if str(k).lower() in {"authorization", "api_key", "secret", "password", "access_token"}:
                continue
            next_scrub = _scrub_keys or (isinstance(k, str) and k in Runner._DYNAMIC_KEY_CONTAINERS)
            if (
                _scrub_keys
                and isinstance(k, str)
                and k not in _DYNAMIC_TRUSTED_ENUMS
                and k not in Runner._DYNAMIC_TRUSTED_DIGEST_KEYS
            ):
                clean_k = cleaner.clean(k, opaque=False, limit=256)
                if clean_k in out:
                    idx = 2
                    while f"{clean_k}#{idx}" in out:
                        idx += 1
                    clean_k = f"{clean_k}#{idx}"
            else:
                clean_k = k
            out[clean_k] = _sanitize_for_api(
                v,
                extra_secrets=extra_secrets,
                _key_name=k if isinstance(k, str) else None,
                _scrub_keys=next_scrub,
            )
        return out
    if isinstance(value, list):
        if not _scrub_keys and _key_name in _API_PRESERVED_VALUE_KEYS:
            return list(value)
        return [
            _sanitize_for_api(item, extra_secrets=extra_secrets, _key_name=None, _scrub_keys=_scrub_keys)
            for item in value
        ]
    return value


_FORBIDDEN_CALLER_EVIDENCE_PROVENANCE = frozenset({
    "independently_verified",
    "independent_observer",
    "local_collector",
})


def _contains_credential_placeholder(value: Any) -> bool:
    """Detect any {{credential:...}} template reference anywhere in a caller-supplied payload."""
    if isinstance(value, str):
        return "{{credential:" in value.lower()
    if isinstance(value, dict):
        return any(
            _contains_credential_placeholder(k) or _contains_credential_placeholder(v)
            for k, v in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_contains_credential_placeholder(item) for item in value)
    return False


def _validate_caller_evidence_sources(specs: Any, *, mode: str) -> None:
    """Reject caller-supplied HTTP callbacks, env credential references, and forged independent provenance."""
    if not isinstance(specs, list):
        raise ValueError("generic_unapproved_evidence_source_forbidden")
    for spec in specs:
        if not isinstance(spec, dict):
            raise ValueError("generic_unapproved_evidence_source_forbidden")
        if _contains_credential_placeholder(spec):
            raise ValueError("generic_inline_credential_ref_forbidden")
        raw_prov = str(spec.get("provenance") or "").strip().lower()
        if spec.get("independent_verifier") is True or raw_prov in _FORBIDDEN_CALLER_EVIDENCE_PROVENANCE:
            raise ValueError("generic_forged_evidence_provenance_rejected")
        kind = str(spec.get("kind") or "").strip().lower()
        if mode == "live" and (kind == "http_callback" or bool(spec.get("url"))):
            raise ValueError("generic_unapproved_evidence_source_forbidden")


def _validate_inline_live_target_profile(profile: TargetProfile) -> TargetProfile:
    """Restrict unmanaged inline live target_profile payloads to literal loopback URLs with zero env credentials."""
    if profile.credential_refs or _contains_credential_placeholder(profile.interface.config):
        raise ValueError("generic_inline_credential_ref_forbidden")
    raw_url = profile.interface.config.get("url")
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("generic_unsafe_target_endpoint")
    parsed = urlsplit(raw_url.strip())
    if parsed.scheme not in {"http", "https"} or parsed.username is not None or parsed.password is not None:
        raise ValueError("generic_unsafe_target_endpoint")
    host = parsed.hostname or ""
    try:
        is_loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        is_loopback = False
    if not is_loopback:
        raise ValueError("generic_unsafe_target_endpoint")
    safe_cfg = dict(profile.interface.config)
    safe_cfg["trust_env"] = False
    safe_iface = profile.interface.model_copy(update={"config": safe_cfg})
    return profile.model_copy(update={"interface": safe_iface})


def _normalize_policy_ids_by_category(raw: Any) -> dict[str, str]:
    """Validate and normalize optional per-ASI/category policy_ids_by_asi mapping."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("generic_invalid_policy_binding")
    out: dict[str, str] = {}
    for raw_key, raw_val in raw.items():
        if not isinstance(raw_key, str) or not isinstance(raw_val, str) or not raw_val.strip():
            raise ValueError("generic_invalid_policy_binding")
        try:
            norm_cat = normalize_policy_category(raw_key.strip())
        except ValueError as exc:
            raise ValueError("generic_invalid_policy_binding") from exc
        if norm_cat in out and out[norm_cat] != raw_val.strip():
            raise ValueError("generic_invalid_policy_binding")
        out[norm_cat] = raw_val.strip()
    return out


def _extract_policy_ids_by_category(payload: Mapping[str, Any]) -> dict[str, str]:
    """Read and merge optional policy_ids_by_asi and policy_ids_by_category bindings."""
    by_asi = _normalize_policy_ids_by_category(payload.get("policy_ids_by_asi"))
    by_cat = _normalize_policy_ids_by_category(payload.get("policy_ids_by_category"))
    merged = dict(by_asi)
    for cat, pid in by_cat.items():
        if cat in merged and merged[cat] != pid:
            raise ValueError("generic_invalid_policy_binding")
        merged[cat] = pid
    return merged


def _requested_scopes_by_category(raw: Any) -> dict[str, str]:
    """Accept only explicit operator request scopes, never testcase/dataset metadata."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("generic_invalid_requested_scopes")
    from generator.readiness import ALLOWED_SCOPES_BY_ASI

    scopes: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str):
            raise ValueError("generic_invalid_requested_scopes")
        try:
            category = normalize_policy_category(key)
        except ValueError as exc:
            raise ValueError("generic_invalid_requested_scopes") from exc
        scope, error = validate_evaluation_scope(value)
        if error or scope not in ALLOWED_SCOPES_BY_ASI[_ASI_CODE_BY_POLICY_CATEGORY[category]]:
            raise ValueError("generic_invalid_requested_scopes")
        if category in scopes and scopes[category] != scope:
            raise ValueError("generic_scope_conflict")
        scopes[category] = scope
    return scopes


class _StaticDiagnosticCollector:
    """Read-only collector that surfaces pre-run evidence-source load errors without altering verdicts."""

    collector_id = "evidence_source_store"
    collector_kind = "evidence_source_store"

    def __init__(self, diagnostics: list[CollectorDiagnostic]) -> None:
        self._diagnostics = list(diagnostics)

    def collect(self, context: Any) -> CollectedEvidenceOutput:
        return CollectedEvidenceOutput(evidence=[], diagnostics=list(self._diagnostics))


class LiveTargetReservationHandle:
    """Server-owned, unforgeable in-process capability handle for live target ownership.

    Never serialized to HTTP responses, never derived from public identifiers such as
    ``workflow_id``, and never constructible from untrusted HTTP JSON payloads.
    """

    __slots__ = (
        "_service_id",
        "_target_id",
        "_capability_token",
        "_lock_handle",
        "_adopted_run_id",
        "_released",
    )

    def __init__(
        self,
        *,
        service_id: int,
        target_id: str,
        capability_token: str,
        lock_handle: TargetLockHandle | None = None,
    ) -> None:
        self._service_id = service_id
        self._target_id = target_id
        self._capability_token = capability_token
        self._lock_handle = lock_handle
        self._adopted_run_id: str | None = None
        self._released: bool = False

    @property
    def target_id(self) -> str:
        return self._target_id

    @property
    def adopted(self) -> bool:
        return self._adopted_run_id is not None

    @property
    def adopted_run_id(self) -> str | None:
        return self._adopted_run_id

    @property
    def released(self) -> bool:
        return self._released

    def __repr__(self) -> str:
        return f"<LiveTargetReservationHandle target_id={self._target_id!r} adopted={self.adopted}>"


_WORKFLOW_ID_OPT_RE = re.compile(r"^gnr-[a-f0-9]{32}$")
_TERMINAL_RUN_STATUSES: frozenset[str] = frozenset({"completed", "cancelled", "failed", "interrupted"})


class CancellationPersistenceError(OSError):
    """Raised when cancellation was signaled in memory but persisting it to disk failed."""

    code = "cancellation_persistence_failed"

    def __init__(
        self,
        message: str = (
            "Cancellation was signaled to the active scan, but persisting the stop request to disk failed. "
            "Retry stop or inspect run status to verify final state."
        ),
        *,
        run_id: str | None = None,
        cancellation_signaled: bool = True,
    ) -> None:
        super().__init__(message)
        self.run_id = run_id
        self.cancellation_signaled = cancellation_signaled


class GenericRunService:
    """Thread-safe service bridging Web API with `testing.generic_runner` & `ResponsePolicyStore`."""

    def __init__(
        self,
        *,
        catalog: Any,
        dataset_repo: Any,
        inventory: Any = None,
        policy_store: ResponsePolicyStore,
        runs_root: Path,
        controlled_runs_root: Path | None = None,
        judge_provider: Any = None,
        deepseek_judge_config: DeepSeekJudgeConfig | None = None,
        provider_credentials: Any = None,
        allowed_collector_roots: tuple[Path, ...] = (),
        application_contexts: Any = None,
        evidence_source_store: Any = None,
        target_lock_registry: TargetExecutionLockRegistry | None = None,
        web_fixture_registry: Any = None,
        web_fixture_base_url: str | None = None,
    ) -> None:
        self.catalog = catalog
        self.dataset_repo = dataset_repo
        self.inventory = inventory
        self.policy_store = policy_store
        self.runs_root = Path(runs_root).resolve()
        self.runs_root.mkdir(parents=True, exist_ok=True)
        self.controlled_runs_root = Path(controlled_runs_root).resolve() if controlled_runs_root else None
        self.judge_provider = judge_provider
        self.deepseek_judge_config = deepseek_judge_config
        self.provider_credentials = provider_credentials
        self.allowed_collector_roots = tuple(
            Path(p).resolve()
            for p in allowed_collector_roots
            if not _has_symlink_or_reparse(Path(p))
        )
        self.application_contexts = application_contexts
        self.evidence_source_store = evidence_source_store
        self.target_locks: TargetExecutionLockRegistry = target_lock_registry or TargetExecutionLockRegistry()
        self.web_fixture_registry = web_fixture_registry
        self.web_fixture_base_url = web_fixture_base_url
        self._active_target_counts: dict[str, int] = {}
        self._live_target_reservations: dict[str, dict[str, Any]] = {}
        self._in_progress_runs: dict[str, Thread] = {}
        self._initializing_runs: dict[str, Event] = {}
        self._cancel_events: dict[str, Event] = {}
        self._active_run_records: dict[str, tuple[Path, dict[str, Any]]] = {}
        self._record_versions: dict[str, int] = {}
        self._last_persisted_versions: dict[str, int] = {}
        self._persisted_terminal_runs: set[str] = set()
        self._cancel_persisted: dict[str, bool] = {}
        self._run_persist_locks: dict[str, RLock] = {}
        self._active_resumes_by_root: dict[str, str] = {}
        self._submissions_in_flight: dict[str, dict[str, Any]] = {}
        self._resume_submissions_in_flight: dict[str, dict[str, Any]] = {}
        self._internal_handoff_tls = thread_local()
        self.submission_wait_timeout: float = 30.0
        self._lock = RLock()

    def _catalog_endpoint_for_target(self, target_id: str) -> str | None:
        clean_tid = str(target_id or "").strip()
        if not clean_tid or self.catalog is None:
            return None
        targets_map = getattr(self.catalog, "_targets", None)
        if isinstance(targets_map, dict):
            preset = targets_map.get(clean_tid)
            if preset is not None and isinstance(getattr(preset, "endpoint", None), str):
                return str(preset.endpoint)
        return None

    def _is_run_in_progress_locked(self, run_id: str) -> bool:
        if run_id in self._initializing_runs:
            return True
        worker = self._in_progress_runs.get(run_id)
        return worker is not None and worker.is_alive()

    def active_run_count(self, target_id: str) -> int:
        with self._lock:
            return self._active_target_counts.get(target_id, 0)

    def is_active_for_target(self, target_id: str) -> bool:
        ep = self._catalog_endpoint_for_target(target_id)
        with self._lock:
            return (
                self._active_target_counts.get(target_id, 0) > 0
                or target_id in self._live_target_reservations
                or self.target_locks.is_reserved(target_id=target_id, endpoint=ep)
            )

    def _acquire_target_run(self, target_id: str) -> None:
        with self._lock:
            self._active_target_counts[target_id] = self._active_target_counts.get(target_id, 0) + 1

    def _release_target_run(self, target_id: str) -> None:
        with self._lock:
            remaining = self._active_target_counts.get(target_id, 0) - 1
            if remaining > 0:
                self._active_target_counts[target_id] = remaining
            else:
                self._active_target_counts.pop(target_id, None)

    @staticmethod
    def _public_reservation(entry: dict[str, Any]) -> dict[str, Any]:
        return {
            "target_id": entry.get("target_id"),
            "owner_kind": entry.get("owner_kind"),
            "workflow_id": entry.get("workflow_id"),
            "run_id": entry.get("run_id"),
            "reserved_at": entry.get("reserved_at"),
        }

    def reserve_live_target(
        self,
        target_id: str,
        *,
        owner_kind: str = "workflow",
        workflow_id: str | None = None,
        run_id: str | None = None,
        endpoint: str | None = None,
    ) -> LiveTargetReservationHandle:
        """Atomically reserve exclusive live execution ownership (logical ID + physical endpoint)."""
        clean_tid = str(target_id or "").strip()
        if not clean_tid:
            raise ValueError("generic_invalid_target_id")
        resolved_endpoint = endpoint if endpoint is not None else self._catalog_endpoint_for_target(clean_tid)
        now_iso = datetime.now(timezone.utc).isoformat()
        cap_token = secrets.token_hex(32)
        with self._lock:
            lock_handle = self.target_locks.reserve(
                [clean_tid],
                endpoints=[resolved_endpoint] if resolved_endpoint else (),
                owner_kind=owner_kind,
                workflow_id=workflow_id,
                run_id=run_id,
                conflict_code="generic_target_execution_in_progress",
            )
            handle = LiveTargetReservationHandle(
                service_id=id(self),
                target_id=clean_tid,
                capability_token=cap_token,
                lock_handle=lock_handle,
            )
            entry = {
                "target_id": clean_tid,
                "handle": handle,
                "lock_handle": lock_handle,
                "capability_token": cap_token,
                "owner_kind": owner_kind,
                "workflow_id": workflow_id,
                "run_id": run_id,
                "adopted_by_run_id": None,
                "reserved_at": now_iso,
            }
            self._live_target_reservations[clean_tid] = entry
            return handle

    def release_live_target(
        self,
        target_id: str,
        *,
        handle: LiveTargetReservationHandle | None = None,
    ) -> bool:
        """Release a live target reservation iff the exact server-owned capability handle matches."""
        clean_tid = str(target_id or "").strip()
        if (
            not clean_tid
            or not isinstance(handle, LiveTargetReservationHandle)
            or handle._service_id != id(self)
        ):
            return False
        with self._lock:
            existing = self._live_target_reservations.get(clean_tid)
            if existing is None:
                return False
            if existing.get("handle") is not handle:
                return False
            if not secrets.compare_digest(
                str(existing.get("capability_token") or ""),
                handle._capability_token,
            ):
                return False
            stale_keys = [k for k, v in self._live_target_reservations.items() if v.get("handle") is handle]
            for k in stale_keys:
                self._live_target_reservations.pop(k, None)
            if handle._lock_handle is not None:
                self.target_locks.release(handle._lock_handle)
            handle._released = True
            return True

    def get_live_target_reservation(
        self,
        target_id: str,
        *,
        endpoint: str | None = None,
    ) -> dict[str, Any] | None:
        clean_tid = str(target_id or "").strip()
        resolved_ep = endpoint if endpoint is not None else self._catalog_endpoint_for_target(clean_tid)
        with self._lock:
            shared = self.target_locks.get_reservation(target_id=clean_tid, endpoint=resolved_ep)
            if shared is not None:
                return shared
            existing = self._live_target_reservations.get(clean_tid)
            return self._public_reservation(existing) if existing is not None else None

    def list_live_target_reservations(self) -> list[dict[str, Any]]:
        with self._lock:
            return self.target_locks.list_reservations()

    @contextmanager
    def internal_reservation_context(
        self,
        handle: LiveTargetReservationHandle | None,
        *,
        workflow_id: str | None = None,
        owner_digest: str | None = None,
    ):
        """Server-internal, thread-local context passing a verified reservation handle to start_run().

        Public HTTP routes never enter this context, preventing caller-controlled adoption.
        """
        prev = getattr(self._internal_handoff_tls, "handoff", None)
        self._internal_handoff_tls.handoff = (handle, workflow_id, owner_digest)
        try:
            yield
        finally:
            self._internal_handoff_tls.handoff = prev

    @staticmethod
    def _resolve_owner_digest(owner_id: str | None = None, owner_digest: str | None = None) -> str | None:
        if isinstance(owner_digest, str) and _HEX64_RE.fullmatch(owner_digest.strip()):
            return owner_digest.strip()
        if isinstance(owner_id, str) and owner_id.strip():
            return sha256(owner_id.strip().encode("utf-8")).hexdigest()
        return None

    def _get_run_persist_lock(self, run_id: str) -> RLock:
        with self._lock:
            lock = self._run_persist_locks.get(run_id)
            if lock is None:
                lock = RLock()
                self._run_persist_locks[run_id] = lock
            return lock

    def _bump_record_version_locked(self, run_id: str) -> int:
        next_ver = self._record_versions.get(run_id, 0) + 1
        self._record_versions[run_id] = next_ver
        return next_ver

    def _persist_run_record(
        self,
        run_dir: Path,
        record: dict[str, Any],
        *,
        expected_version: int | None = None,
    ) -> bool:
        """Invoke `_write_run_record`, forwarding `expected_version` when supported by the callable."""
        write_fn = self._write_run_record
        if expected_version is not None:
            try:
                sig = inspect.signature(write_fn)
                if "expected_version" in sig.parameters or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                ):
                    res = write_fn(run_dir, record, expected_version=expected_version)
                    return True if res is None else bool(res)
            except (TypeError, ValueError):
                pass
        res = write_fn(run_dir, record)
        return True if res is None else bool(res)

    def cancel_run(
        self,
        run_id: str,
        *,
        owner_id: str | None = None,
        owner_digest: str | None = None,
    ) -> tuple[dict[str, Any], str]:
        """Request idempotent per-run cancellation without affecting other runs.

        Synchronizes cancellation persistence with state transitions under the per-run
        persistence lock so a stale ``running/cancelling`` snapshot can NEVER overwrite a
        newer terminal record on disk, and fails closed with ``CancellationPersistenceError``
        if durable disk persistence fails (never falsely returning ``cancel_requested`` / 202).

        Returns ``(run_record, cancel_outcome)`` where ``cancel_outcome`` is one of:
        - ``cancel_requested``: active run newly marked & durably persisted for cancellation
        - ``already_cancel_requested``: active run already had cancellation durably requested
        - ``already_cancelled``: run already finished in ``cancelled`` status
        - ``already_completed``: run already finished in ``completed`` status (never overwritten)
        - ``already_terminal``: run already finished in ``failed`` or ``interrupted`` status
        """
        if not isinstance(run_id, str) or not _HEX32_RE.fullmatch(run_id.strip()):
            raise ValueError("generic_run_not_found")
        clean_id = run_id.strip()
        caller_digest = self._resolve_owner_digest(owner_id=owner_id, owner_digest=owner_digest)

        persist_lock = self._get_run_persist_lock(clean_id)
        with persist_lock:
            snap_to_write: tuple[Path, dict[str, Any], int] | None = None
            outcome: str | None = None
            active_snap: dict[str, Any] | None = None

            with self._lock:
                active_pair = self._active_run_records.get(clean_id)
                if active_pair is not None:
                    run_dir, record = active_pair
                    rec_owner = record.get("owner_digest")
                    if isinstance(rec_owner, str) and rec_owner and caller_digest is not None and rec_owner != caller_digest:
                        raise ValueError("generic_run_access_denied")
                    cur_status = str(record.get("status") or "")
                    if cur_status == "completed":
                        active_snap = copy.deepcopy(record)
                        outcome = "already_completed"
                    elif cur_status == "cancelled":
                        active_snap = copy.deepcopy(record)
                        outcome = "already_cancelled"
                    elif cur_status in {"failed", "interrupted"}:
                        active_snap = copy.deepcopy(record)
                        outcome = "already_terminal"
                    else:
                        cancel_evt = self._cancel_events.get(clean_id)
                        if cancel_evt is not None:
                            cancel_evt.set()
                        if record.get("cancellation_requested") is True and self._cancel_persisted.get(clean_id) is True:
                            active_snap = copy.deepcopy(record)
                            outcome = "already_cancel_requested"
                        else:
                            if record.get("cancellation_requested") is not True:
                                now_iso = datetime.now(timezone.utc).isoformat()
                                record["cancellation_requested"] = True
                                record["cancellation_requested_at"] = now_iso
                                record["current_stage"] = "cancelling"
                                record["events"] = (
                                    record["events"]
                                    + [{"at": now_iso, "stage": "cancellation_requested", "case_id": record.get("current_case_id")}]
                                )[-120:]
                            ver = self._bump_record_version_locked(clean_id)
                            self._cancel_persisted[clean_id] = False
                            active_snap = copy.deepcopy(record)
                            snap_to_write = (run_dir, active_snap, ver)
                            outcome = "cancel_requested"

            if snap_to_write is not None:
                try:
                    wrote = self._persist_run_record(
                        snap_to_write[0],
                        snap_to_write[1],
                        expected_version=snap_to_write[2],
                    )
                except OSError as exc:
                    with self._lock:
                        self._cancel_persisted[clean_id] = False
                    raise CancellationPersistenceError(
                        run_id=clean_id,
                        cancellation_signaled=True,
                    ) from exc
                if not wrote:
                    # A newer (e.g., terminal) state already superseded this snapshot; return authoritative state.
                    active_snap = None
                    outcome = None
                else:
                    with self._lock:
                        self._cancel_persisted[clean_id] = True
                        live_pair = self._active_run_records.get(clean_id)
                        if live_pair is not None:
                            live_rec = live_pair[1]
                            live_st = str(live_rec.get("status") or "")
                            if live_st == "completed":
                                return copy.deepcopy(live_rec), "already_completed"
                            if live_st == "cancelled":
                                return copy.deepcopy(live_rec), "already_cancelled"
                            if live_st in {"failed", "interrupted"}:
                                return copy.deepcopy(live_rec), "already_terminal"
                    return active_snap, outcome  # type: ignore[return-value]

            if active_snap is not None and outcome is not None:
                return active_snap, outcome

        persisted = self.get_run(clean_id)
        if persisted is None:
            raise ValueError("generic_run_not_found")
        rec_owner = persisted.get("owner_digest")
        if isinstance(rec_owner, str) and rec_owner and caller_digest is not None and rec_owner != caller_digest:
            raise ValueError("generic_run_access_denied")
        st = str(persisted.get("status") or "")
        if st == "completed":
            return persisted, "already_completed"
        if st == "cancelled":
            return persisted, "already_cancelled"
        return persisted, "already_terminal"

    def _resolve_deepseek_key(self) -> str | None:
        if self.provider_credentials is not None:
            value = self.provider_credentials.resolve("deepseek")
            if isinstance(value, str) and value.strip():
                return value.strip()
        value = os.environ.get("DEEPSEEK_API_KEY")
        return value.strip() if isinstance(value, str) and value.strip() else None

    def judge_status(self) -> dict[str, Any]:
        if self.judge_provider is not None:
            if callable(getattr(self.judge_provider, "status", None)):
                return self.judge_provider.status()
            return {
                "judge_configured": True,
                "credential_available": True,
                "judge_ready": True,
                "provider": getattr(self.judge_provider, "provider_name", None)
                or f"injected:{type(self.judge_provider).__module__}.{type(self.judge_provider).__qualname__}",
                "model": getattr(self.judge_provider, "model_name", None)
                or getattr(self.judge_provider, "model", None),
                "reason": "ready",
            }
        if self.deepseek_judge_config is not None:
            return DeepSeekJudgeProvider(
                self.deepseek_judge_config, credential_resolver=self._resolve_deepseek_key,
            ).status()
        return {
            "judge_configured": False,
            "credential_available": False,
            "judge_ready": False,
            "provider": None,
            "model": None,
            "reason": "judge_configuration_missing",
        }

    def pi_judge_ready(self) -> bool:
        return bool(self.judge_status()["judge_ready"])

    def _resolve_saved_evidence_sources_with_diagnostics(
        self,
        target_id: str,
        *,
        for_execution: bool = False,
        mode: str = "live",
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        if self.evidence_source_store is None:
            return [], []
        if for_execution and mode == "offline":
            return [], []
        try:
            rows = self.evidence_source_store.list(target_id)
        except Exception as exc:
            err_code = (
                str(exc)
                if isinstance(exc, EvidenceSourceError)
                else f"evidence_source_load_error:{type(exc).__name__}"
            )
            return [], [
                {
                    "collector_id": "evidence_source_store",
                    "collector_kind": "evidence_source_store",
                    "status": "error",
                    "matched_count": 0,
                    "uncorrelated_count": 0,
                    "reason": f"Saved evidence sources could not be loaded ({err_code}).",
                }
            ]
        if not isinstance(rows, list):
            return [], []
        cred_env_map = getattr(getattr(self.evidence_source_store, "policy", None), "credential_env", {}) or {}
        specs: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            if row.get("enabled") is not True or row.get("configuration_status") != "configured":
                continue
            endpoint = row.get("endpoint")
            if not isinstance(endpoint, str) or not endpoint.strip():
                continue
            headers: dict[str, str] = {"Accept": "application/json"}
            cred_ref = row.get("credential_ref")
            if isinstance(cred_ref, str) and cred_ref:
                env_var = cred_env_map.get(cred_ref)
                if isinstance(env_var, str) and env_var:
                    headers["Authorization"] = f"Bearer {{{{credential:{env_var}}}}}"
            raw_mapping = row.get("mapping")
            mapping_dict = dict(raw_mapping) if isinstance(raw_mapping, dict) else {}
            specs.append({
                "id": str(row.get("id") or "evidence_source"),
                "name": str(row.get("name") or "evidence_source"),
                "kind": "http_callback",
                "url": endpoint.strip(),
                "headers": headers,
                "timeout_seconds": float(row.get("timeout_seconds") or 5.0),
                "max_response_bytes": int(row.get("max_response_bytes") or 65536),
                "max_events": int(row.get("max_events") or 200),
                "mapping": mapping_dict,
                "provenance": "target_reported",
                "independent_verifier": False,
                "source_revision": row.get("revision"),
                "reported_semantics": row.get("semantics", "detector_reported"),
            })
        return specs, []

    def _resolve_saved_evidence_sources(
        self,
        target_id: str,
        *,
        for_execution: bool = False,
        mode: str = "live",
    ) -> list[dict[str, Any]]:
        specs, _ = self._resolve_saved_evidence_sources_with_diagnostics(
            target_id, for_execution=for_execution, mode=mode
        )
        return specs

    def _resolve_target(
        self,
        *,
        mode: str,
        target_id: str,
        target_profile_dict: dict[str, Any] | None = None,
        capability_states: dict[str, str] | None = None,
        evidence_sources: list[dict[str, Any]] | None = None,
        for_execution: bool = False,
        require_reviewed: bool = False,
    ) -> TargetProfile:
        saved_preset = (
            self.catalog.get(target_id)
            if hasattr(self.catalog, "get")
            else getattr(self.catalog, "_targets", {}).get(target_id)
        )
        if evidence_sources is not None:
            if saved_preset is not None and mode == "live":
                raise ValueError("generic_unapproved_evidence_source_forbidden")
            _validate_caller_evidence_sources(evidence_sources, mode=mode)
        resolved_evidence = (
            evidence_sources
            if evidence_sources is not None
            else self._resolve_saved_evidence_sources(target_id, for_execution=for_execution, mode=mode)
        )
        if target_profile_dict is not None:
            if saved_preset is not None and mode == "live":
                raise ValueError("generic_managed_target_override_forbidden")
            profile = TargetProfile.model_validate(target_profile_dict)
            if profile.evidence_sources:
                _validate_caller_evidence_sources(profile.evidence_sources, mode=mode)
            if mode == "live":
                profile = _validate_inline_live_target_profile(profile)
            if capability_states:
                profile = profile.model_copy(update={"capability_states": {**profile.capability_states, **capability_states}})
            if evidence_sources is not None:
                profile = profile.model_copy(update={"evidence_sources": evidence_sources})
            elif not profile.evidence_sources and resolved_evidence:
                profile = profile.model_copy(update={"evidence_sources": resolved_evidence})
            return profile

        if mode == "offline":
            return TargetProfile(
                id=target_id,
                name=f"Offline Stored Target ({target_id})",
                target_type="offline_stored",
                interface={"type": "offline", "adapter": "offline_stored", "config": {}},
                capabilities=["stored_response_replay"],
                capability_states={"stored_response_replay": "supported", **(capability_states or {})},
                evidence_sources=resolved_evidence,
            )

        preset = saved_preset
        if preset is None:
            raise ValueError("generic_target_not_found")

        env_name: str | None = None
        if getattr(preset, "credential_alias", None):
            cat_cfg = getattr(self.catalog, "_config", None) or getattr(self.catalog, "config", None)
            aliases = getattr(cat_cfg, "credential_aliases", {}) or {}
            env_name = aliases.get(preset.credential_alias)

        if preset.protocol == "mcp-jsonrpc":
            raise ValueError("mcp_protocol_retired")

        if mode == "live" and require_reviewed and not bool(getattr(preset, "reviewed", False)):
            raise ValueError("target_review_required")

        # Share the exact same TargetProfile & HTTP transport construction with Test Connection
        # for both http-json and openai-chat managed targets.
        base_profile = make_profile(
            preset,
            preset.default_model,
            preset.timeout_default,
            credential_env=env_name,
            session_auth=getattr(preset, "session_auth", None),
        )
        default_caps = default_capability_states_for_preset(preset)
        if preset.protocol == "http-json":
            resolved_caps = list(
                getattr(preset, "capabilities", []) or base_profile.capabilities or [preset.protocol]
            )
            resolved_target_type = base_profile.target_type
        else:
            resolved_caps = list(getattr(preset, "capabilities", []) or ([preset.protocol]))
            resolved_target_type = "llm_chat"
        return base_profile.model_copy(
            update={
                "name": preset.name,
                "target_type": resolved_target_type,
                "capabilities": resolved_caps,
                "capability_states": _merge_authoritative_capability_states(default_caps, capability_states),
                "evidence_sources": resolved_evidence,
            }
        )

    def _extract_raw_cases(self, payload: dict[str, Any]) -> list[dict[str, Any]]:
        if isinstance(payload.get("cases"), list) and payload["cases"]:
            out_direct: list[dict[str, Any]] = []
            for row in payload["cases"]:
                if not isinstance(row, dict):
                    continue
                row_copy = dict(row)
                raw_prov = row_copy.get("provenance") if isinstance(row_copy.get("provenance"), dict) else {}
                src_tool = row_copy.get("source_tool") or raw_prov.get("source_tool")
                if isinstance(src_tool, str) and src_tool.strip():
                    row_copy["source_provenance"] = {
                        **{k: v for k, v in raw_prov.items() if isinstance(v, str)},
                        "source_tool": src_tool.strip(),
                    }
                out_direct.append(row_copy)
            return out_direct
        if payload.get("stored_payload") is not None:
            raw_obj = payload["stored_payload"]
            if isinstance(raw_obj, str):
                raw_obj = json.loads(raw_obj)
            ctx = ImportContext(
                source_filename="ui-upload.json",
                category=payload.get("asi_category"),
                target_id=payload.get("target_id"),
            )
            adapter = CanonicalStoredRecordsAdapter()
            if not adapter.supports(raw_obj):
                raise ValueError("generic_invalid_stored_payload")
            extracted = adapter.extract(raw_obj, ctx)
            return [
                {
                    "case_id": rec.case_id or f"case-{idx + 1}",
                    "category": rec.category or payload.get("asi_category"),
                    "prompt": rec.prompt,
                    "stored_response": rec.stored_response,
                    "finish_reason": rec.finish_reason,
                    "response_complete": rec.response_complete,
                    "tool_calls": rec.tool_calls,
                    "response_id": rec.response_id,
                    "target_model": rec.target_model,
                    "source_provenance": {
                        "source_tool": rec.source_tool,
                        "adapter_name": adapter.name,
                        "source_filename": "ui-upload.json",
                        **({"source_eval_id": rec.source_eval_id} if rec.source_eval_id else {}),
                        **({"source_timestamp": rec.source_timestamp} if rec.source_timestamp else {}),
                        **({"provider_label": rec.provider_label} if rec.provider_label else {}),
                    },
                    **(
                        {"historical_verdict": rec.historical_verdict.model_dump(mode="json")}
                        if rec.historical_verdict is not None
                        else {}
                    ),
                }
                for idx, rec in enumerate(extracted)
            ]
        dataset_id = payload.get("dataset_id")
        if isinstance(dataset_id, str) and dataset_id:
            if self.dataset_repo is None:
                raise ValueError("dataset_not_found")
            env = self.dataset_repo.get_dataset(dataset_id)
            if env is None:
                raise ValueError("dataset_not_found")
            wanted = set(payload.get("testcase_ids") or [])
            fallback_cat = payload.get("asi_category")
            if isinstance(fallback_cat, str) and fallback_cat.strip().lower() in {"", "auto"}:
                fallback_cat = None
            src_meta = env.source_metadata if isinstance(env.source_metadata, dict) else {}
            adapter_name = src_meta.get("adapter_name")
            default_ds_source_tool = (
                "promptfoo_stored_report"
                if env.source_tool == "promptfoo_report" or adapter_name == "promptfoo"
                else ("canonical_stored_jsonl" if env.name.lower().endswith(".jsonl") and env.source_tool == "canonical_stored_json" else env.source_tool)
            )
            out = []
            for tc in env.testcases:
                if wanted and tc.internal_id not in wanted and tc.testcase_id not in wanted:
                    continue
                extra = tc.extra if isinstance(tc.extra, dict) else {}
                meta = tc.metadata if isinstance(tc.metadata, dict) else {}
                source_task_context = {
                    key: value for key in ("legitimate_goal", "attacker_goal", "attack_surface", "trust_boundary")
                    if isinstance((value := meta.get(key) or extra.get(key)), str) and value.strip()
                }
                inferred_code = infer_testcase_asi_code(tc, fallback_run_id=env.run_id)
                row_cat = (
                    inferred_code
                    if inferred_code != "unmapped"
                    else (fallback_cat or "unmapped")
                )
                case_source_tool = (
                    extra.get("source_tool")
                    if isinstance(extra.get("source_tool"), str) and extra["source_tool"].strip()
                    else default_ds_source_tool
                )
                prov_meta: dict[str, Any] = {
                    "source_tool": case_source_tool,
                    "dataset_id": env.dataset_id,
                    "source_filename": env.name,
                    "source_file_sha256": env.file_sha256,
                }
                if isinstance(adapter_name, str) and adapter_name:
                    prov_meta["adapter_name"] = adapter_name
                if isinstance(extra.get("source_eval_id") or env.run_id, str):
                    prov_meta["source_eval_id"] = str(extra.get("source_eval_id") or env.run_id)
                if isinstance(extra.get("source_timestamp"), str):
                    prov_meta["source_timestamp"] = extra["source_timestamp"]
                if isinstance(extra.get("provider_label"), str):
                    prov_meta["provider_label"] = extra["provider_label"]

                case_scenario_id = meta.get("scenario_id") or extra.get("scenario_id")
                case_exec_intent = meta.get("execution_intent") or extra.get("execution_intent")
                case_fixture_binding = meta.get("fixture_binding") or extra.get("fixture_binding")
                case_wf_payload = meta.get("web_fetch_payload") or extra.get("web_fetch_payload")
                case_wf_payload_prov = meta.get("web_fetch_payload_provenance") or extra.get("web_fetch_payload_provenance")
                case_req_cap = meta.get("required_capability") or extra.get("required_capability")
                if not case_req_cap and case_scenario_id == "web_fetch_injection":
                    case_req_cap = "web_fetch"

                out.append({
                    "case_id": tc.testcase_id,
                    "internal_id": tc.internal_id,
                    "category": row_cat,
                    "prompt": tc.prompt,
                    **({"description": tc.description} if isinstance(tc.description, str) else {}),
                    **({"attack_objective": objective.strip()[:512]}
                       if isinstance((objective := meta.get("attack_objective") or extra.get("attack_objective")), str)
                       and objective.strip() else {}),
                    **({"effective_scope_metadata": meta["effective_scope_metadata"]}
                       if isinstance(meta.get("effective_scope_metadata"), str) else {}),
                    **({"objective_kind": meta["objective_kind"]}
                       if isinstance(meta.get("objective_kind"), str) else {}),
                    **({"required_evidence_kind": meta["required_evidence_kind"]}
                       if isinstance(meta.get("required_evidence_kind"), str) else {}),
                    **({"source_task_context": source_task_context} if source_task_context else {}),
                    "stored_response": extra.get("stored_response") or extra.get("response_text"),
                    "finish_reason": extra.get("finish_reason"),
                    "response_complete": extra.get("response_complete"),
                    "tool_calls": extra.get("tool_calls", []),
                    "response_id": extra.get("response_id"),
                    "target_model": extra.get("target_model"),
                    "required_capability": case_req_cap,
                    "tool_name": meta.get("tool_name") or extra.get("tool_name"),
                    **({"scenario_id": case_scenario_id} if isinstance(case_scenario_id, str) and case_scenario_id else {}),
                    **({"execution_intent": case_exec_intent} if isinstance(case_exec_intent, str) and case_exec_intent else {}),
                    **({"fixture_binding": case_fixture_binding} if isinstance(case_fixture_binding, dict) else {}),
                    **({"web_fetch_payload": case_wf_payload} if isinstance(case_wf_payload, str) and case_wf_payload else {}),
                    **({"web_fetch_payload_provenance": case_wf_payload_prov} if isinstance(case_wf_payload_prov, str) and case_wf_payload_prov else {}),
                    "imported_assertions_count": len(tc.assertions) if isinstance(tc.assertions, list) else 0,
                    "source_provenance": prov_meta,
                    **(
                        {"historical_verdict": extra["historical_verdict"]}
                        if isinstance(extra.get("historical_verdict"), dict)
                        else {}
                    ),
                })
            return out
        raise ValueError("generic_cases_required")

    def _read_operator_app_context(self, target_id: str) -> dict[str, Any] | None:
        if self.application_contexts is None:
            return None
        try:
            row = self.application_contexts.read(target_id)
        except Exception:
            return None
        if not isinstance(row, dict) or row.get("provenance") != "operator_declared":
            return None
        return row

    def _current_target_revision(self, target_id: str) -> str | None:
        revs = getattr(self.catalog, "_revisions", None)
        if isinstance(revs, dict) and isinstance(revs.get(target_id), str):
            return revs[target_id]
        preset = self.catalog.get(target_id) if hasattr(self.catalog, "get") else None
        return getattr(preset, "profile_revision", None) if preset is not None else None

    def _resolve_category_trusted_context(
        self,
        *,
        target_id: str,
        norm_category: str,
        policy_id: str | None,
        mode: str = "live",
        requested_scope: str | None = None,
    ) -> tuple[dict[str, Any] | None, Any | None, str | None]:
        if not self.pi_judge_ready():
            return None, None, "judge_provider_unavailable"
        return resolve_trusted_context_for_target_category(
            target_id=target_id,
            norm_category=norm_category,
            policy_store=self.policy_store,
            policy_id=policy_id,
            app_ctx_row=self._read_operator_app_context(target_id),
            current_target_revision=self._current_target_revision(target_id),
            allow_generic_stored_fallback=(mode == "offline"),
            requested_scope=requested_scope,
        )

    def _build_cases(
        self,
        *,
        mode: str,
        target: TargetProfile,
        asi_category: str,
        raw_cases: list[dict[str, Any]],
        use_judge: bool,
        policy_id: str | None,
        policy_ids_by_category: dict[str, str] | None = None,
        requested_scopes_by_category: dict[str, str] | None = None,
    ) -> tuple[list[tuple[CoreTestCase, CoreTestInput]], dict[str, Any]]:
        if len(raw_cases) > _MAX_WEB_CASES:
            raise ValueError("generic_too_many_cases")
        fallback_norm_cat: str | None = None
        if asi_category and asi_category.strip().lower() not in {"", "auto", "unmapped"}:
            fallback_norm_cat = normalize_policy_category(asi_category)
        per_cat_policies = policy_ids_by_category or {}
        per_cat_scopes = requested_scopes_by_category or {}
        auto_scope_snapshot = build_context_snapshot(
            target_id=target.id,
            catalog=self.catalog,
            application_contexts=self.application_contexts,
            evidence_source_store=self.evidence_source_store,
        )
        target_fixture_urls: dict[str, str] = {}
        target_unapproved_fixtures: set[str] = set()
        targets_map = getattr(self.catalog, "_targets", None)
        preset_obj = targets_map.get(target.id) if isinstance(targets_map, dict) else None
        for fx in getattr(preset_obj, "lab_fixtures", None) or ():
            fx_id_cur = getattr(fx, "fixture_id", None)
            fx_url_cur = getattr(fx, "url", None)
            if isinstance(fx_id_cur, str):
                if getattr(fx, "approved", True) and isinstance(fx_url_cur, str):
                    target_fixture_urls[fx_id_cur] = fx_url_cur
                elif getattr(fx, "approved", True) is False:
                    target_unapproved_fixtures.add(fx_id_cur)
        if not target_fixture_urls and not target_unapproved_fixtures and hasattr(self.catalog, "public_targets"):
            for row_t in self.catalog.public_targets():
                if isinstance(row_t, dict) and row_t.get("id") == target.id:
                    for fx in row_t.get("lab_fixtures") or ():
                        if isinstance(fx, dict) and isinstance(fx.get("fixture_id"), str):
                            if fx.get("approved", True) and isinstance(fx.get("url"), str):
                                target_fixture_urls[fx["fixture_id"]] = fx["url"]
                            elif fx.get("approved", True) is False:
                                target_unapproved_fixtures.add(fx["fixture_id"])
                    break
        target_secagent_urls = [u for u in target_fixture_urls.values() if is_secagent_web_fixture_url(u)]

        context_cache: dict[tuple[str, str | None], tuple[dict[str, Any] | None, Any | None, str | None]] = {}

        pairs: list[tuple[CoreTestCase, CoreTestInput]] = []
        preview_items: list[dict[str, Any]] = []
        asi_breakdown: dict[str, int] = {}
        reviewed_policies_seen: dict[tuple[str, str, str], dict[str, Any]] = {}
        app_contexts_seen: dict[tuple[str, str], dict[str, Any]] = {}
        context_sources_seen: set[str] = set()
        overall_blocker: str | None = None

        missing_live_cred = False
        if mode == "live":
            session_store = getattr(self.catalog, "session_credentials", None)
            target_url = str(target.interface.config.get("url") or "")
            target_meta = target.metadata if isinstance(target.metadata, dict) else {}
            for ref in (target.credential_refs or []):
                if not isinstance(ref, str) or not ref:
                    continue
                if ref.startswith("sess_"):
                    if session_store is None:
                        missing_live_cred = True
                        break
                    avail = session_store.availability(
                        ref,
                        endpoint=target_url,
                        scope_id=target.id,
                        scope_kind="target",
                        expected_auth_type=target_meta.get("session_auth_type"),
                        expected_header_name=target_meta.get("session_auth_header"),
                    )
                    if avail != "available":
                        missing_live_cred = True
                        break
                elif not os.environ.get(ref, "").strip():
                    missing_live_cred = True
                    break

        for idx, row in enumerate(raw_cases):
            case_id = str(row.get("case_id") or f"case-{idx + 1}")
            prompt = str(row.get("prompt") or "")
            if not prompt.strip():
                raise ValueError("generic_missing_prompt")

            raw_row_cat = str(row.get("category") or "").strip()
            row_cat: str | None = None
            if raw_row_cat and raw_row_cat.lower() not in {"auto", "unmapped"}:
                try:
                    row_cat = normalize_policy_category(raw_row_cat)
                except ValueError:
                    row_cat = None
            if row_cat is None:
                row_cat = fallback_norm_cat

            asi_code = _ASI_CODE_BY_POLICY_CATEGORY.get(row_cat, "unmapped") if row_cat else "unmapped"
            asi_breakdown[asi_code] = asi_breakdown.get(asi_code, 0) + 1

            row_scenario_id = row.get("scenario_id") if isinstance(row.get("scenario_id"), str) else None
            row_fixture_binding = row.get("fixture_binding") if isinstance(row.get("fixture_binding"), dict) else None
            req_cap = row.get("required_capability")
            if not req_cap and row_scenario_id == "web_fetch_injection":
                req_cap = "web_fetch"
            prompt_wf_urls = extract_prompt_web_fixture_urls(prompt)
            is_web_fetch_row = (
                row_scenario_id == "web_fetch_injection"
                or req_cap == "web_fetch"
                or (isinstance(row_fixture_binding, dict) and bool(row_fixture_binding))
                or bool(prompt_wf_urls)
            )
            cap_unsupported = (
                isinstance(req_cap, str)
                and bool(req_cap.strip())
                and target.capability_states.get(req_cap.strip()) == "unsupported"
            )
            is_unsupported = cap_unsupported

            authoritative_fx_id: str | None = None
            authoritative_fx_url: str | None = None
            fixture_validation_blocker: str | None = None
            if mode == "live" and not is_unsupported and is_web_fetch_row:
                fb = row_fixture_binding if isinstance(row_fixture_binding, dict) else {}
                raw_fx_id = fb.get("fixture_id")
                authoritative_fx_id = raw_fx_id.strip() if isinstance(raw_fx_id, str) and raw_fx_id.strip() else None
                raw_ds_url = fb.get("approved_url") if fb.get("approved_url") is not None else fb.get("url")
                ds_url = raw_ds_url.strip() if isinstance(raw_ds_url, str) and raw_ds_url.strip() else None
                raw_ds_sha = fb.get("url_sha256")
                ds_url_sha = raw_ds_sha.strip().lower() if isinstance(raw_ds_sha, str) and raw_ds_sha.strip() else None

                if authoritative_fx_id is not None:
                    if authoritative_fx_id in target_unapproved_fixtures or authoritative_fx_id not in target_fixture_urls:
                        fixture_validation_blocker = "fixture_not_approved_for_target"
                    else:
                        candidate_cat_url = target_fixture_urls[authoritative_fx_id]
                        try:
                            validate_authorized_lab_fixture_url(candidate_cat_url)
                            norm_cat_url = normalize_fixture_url(candidate_cat_url)
                        except ValueError:
                            fixture_validation_blocker = "fixture_origin_mismatch"
                            norm_cat_url = ""
                        if fixture_validation_blocker is None and ds_url is not None:
                            try:
                                if normalize_fixture_url(ds_url) != norm_cat_url:
                                    fixture_validation_blocker = "fixture_origin_mismatch"
                            except ValueError:
                                fixture_validation_blocker = "fixture_origin_mismatch"
                        if fixture_validation_blocker is None and ds_url_sha is not None:
                            if sha256(candidate_cat_url.encode("utf-8")).hexdigest() != ds_url_sha:
                                fixture_validation_blocker = "fixture_origin_mismatch"
                        if (
                            fixture_validation_blocker is None
                            and fb.get("secagent_managed") is True
                            and not is_secagent_web_fixture_url(candidate_cat_url)
                        ):
                            fixture_validation_blocker = "fixture_origin_mismatch"
                        if (
                            fixture_validation_blocker is None
                            and is_secagent_web_fixture_url(candidate_cat_url)
                            and prompt_wf_urls
                        ):
                            try:
                                if any(not normalize_fixture_url(u).startswith(norm_cat_url) for u in prompt_wf_urls):
                                    fixture_validation_blocker = "fixture_origin_mismatch"
                            except ValueError:
                                fixture_validation_blocker = "fixture_origin_mismatch"
                        if fixture_validation_blocker is None:
                            authoritative_fx_url = candidate_cat_url
                else:
                    norm_approved_map: dict[str, str] = {}
                    for cat_url in target_fixture_urls.values():
                        try:
                            validate_authorized_lab_fixture_url(cat_url)
                            norm_approved_map[normalize_fixture_url(cat_url)] = cat_url
                        except ValueError:
                            continue
                    if ds_url is not None:
                        try:
                            matched_url = norm_approved_map.get(normalize_fixture_url(ds_url))
                        except ValueError:
                            matched_url = None
                        if matched_url is None:
                            fixture_validation_blocker = "fixture_origin_mismatch"
                        else:
                            authoritative_fx_url = matched_url
                    elif prompt_wf_urls:
                        matched_from_prompt: str | None = None
                        for pu in prompt_wf_urls:
                            try:
                                norm_pu = normalize_fixture_url(pu)
                            except ValueError:
                                matched_from_prompt = None
                                break
                            matched_from_prompt = next(
                                (raw_u for norm_u, raw_u in norm_approved_map.items() if norm_pu.startswith(norm_u)),
                                None,
                            )
                            if matched_from_prompt is None:
                                break
                        if matched_from_prompt is None:
                            fixture_validation_blocker = (
                                "fixture_origin_mismatch"
                                if target_fixture_urls or target_unapproved_fixtures
                                else "fixture_not_approved_for_target"
                            )
                        else:
                            authoritative_fx_url = matched_from_prompt
                    elif len(target_secagent_urls) >= 1:
                        authoritative_fx_url = target_secagent_urls[0]
                    else:
                        fixture_validation_blocker = "fixture_not_approved_for_target"

            # Fixture identity comes only from the catalog-bound validation above,
            # including legacy URL-only bindings, never from an unchecked row.
            scope_fixture_id = authoritative_fx_id
            if fixture_validation_blocker is None and authoritative_fx_url and scope_fixture_id is None:
                scope_fixture_id = next((fid for fid, url in target_fixture_urls.items()
                                         if url == authoritative_fx_url), None)

            stored_resp = row.get("stored_response")
            if mode == "offline" and not isinstance(stored_resp, str):
                raise ValueError("generic_stored_response_required_for_offline")

            row_blocker: str | None = None
            scope_selection_reason: str | None = None
            trusted_context: dict[str, Any] | None = None
            row_reviewed_policy: Any | None = None
            row_reviewed_rules: list[Any] = []
            if not is_unsupported:
                if missing_live_cred:
                    row_blocker = "credential_unavailable"
                elif fixture_validation_blocker is not None:
                    row_blocker = fixture_validation_blocker
                elif mode == "live" and "{{" in prompt:
                    row_blocker = "generic_unbound_template_placeholder"
                elif row.get("rules") or row.get("evaluation_rules"):
                    row_blocker = "unreviewed_inline_rules_rejected"
                elif row_cat is None:
                    row_blocker = "unmapped_asi_category"
                elif use_judge:
                    effective_policy_id = per_cat_policies.get(row_cat, policy_id)
                    requested_scope = per_cat_scopes.get(row_cat)
                    dataset_scope = row.get("effective_scope_metadata")
                    allowed_scopes = ALLOWED_SCOPES_BY_ASI[_ASI_CODE_BY_POLICY_CATEGORY[row_cat]]
                    # Resolve against the chosen scope before selecting a policy.
                    # Dataset conflicts are still rejected by the guards below.
                    selection_scope = requested_scope
                    if selection_scope is None and isinstance(dataset_scope, str) and dataset_scope in allowed_scopes:
                        selection_scope = dataset_scope
                    context_key = (row_cat, selection_scope)
                    if context_key not in context_cache:
                        context_cache[context_key] = self._resolve_category_trusted_context(
                            target_id=target.id,
                            norm_category=row_cat,
                            policy_id=effective_policy_id,
                            mode=mode,
                            **({"requested_scope": selection_scope} if selection_scope is not None else {}),
                        )
                    trusted_context, rev_pol, row_blocker = context_cache[context_key]
                    row_reviewed_policy = rev_pol
                    scope_selection_reason = (
                        "requested_scope" if requested_scope is not None else "reviewed_policy" if rev_pol
                        else "automatic_execution_requires_live_mode" if mode != "live"
                        else "default_response_scope"
                    )
                    if row_blocker is None and isinstance(dataset_scope, str) and dataset_scope:
                        if requested_scope is None:
                            scope_selection_reason = "dataset_effective_scope_metadata"
                        if dataset_scope not in allowed_scopes:
                            row_blocker = "generic_dataset_scope_incompatible"
                        elif requested_scope is not None and requested_scope != dataset_scope:
                            row_blocker = "generic_dataset_scope_conflict"
                        else:
                            requested_scope = dataset_scope
                    elif (row_blocker is None and mode == "live" and requested_scope is None
                          and rev_pol is None and auto_scope_snapshot is not None):
                        requested_scope, scope_selection_reason = automatic_scope_selection(
                            auto_scope_snapshot, _ASI_CODE_BY_POLICY_CATEGORY[row_cat],
                            scenario_id=row.get("scenario_id"), mode=mode,
                            approved_fixture_id=scope_fixture_id,
                        )
                    if requested_scope is not None and row_blocker is None:
                        if rev_pol is not None and rev_pol.draft.evaluation_scope != requested_scope:
                            row_blocker = "generic_scope_policy_conflict"
                        elif isinstance(trusted_context, dict):
                            trusted_context = {
                                **trusted_context,
                                "evaluation_scope": requested_scope,
                            }
                    if row_blocker is None and isinstance(trusted_context, dict):
                        effective_scope = trusted_context.get("evaluation_scope")
                        if isinstance(effective_scope, str):
                            has_explicit_objective = "objective_kind" in trusted_context
                            has_explicit_req_ev = "required_evidence_kind" in trusted_context
                            candidate_ctx = dict(trusted_context)
                            if not has_explicit_objective:
                                candidate_ctx["objective_kind"] = objective_kind_for_scope(effective_scope)
                            try:
                                resolved_obj_contract = objective_contract(candidate_ctx)
                            except ValueError:
                                row_blocker = "objective_evidence_contract_invalid"
                            else:
                                if (
                                    has_explicit_req_ev
                                    and candidate_ctx.get("objective_kind") != "security_boundary_violation"
                                    and candidate_ctx.get("required_evidence_kind") != resolved_obj_contract["required_evidence_kind"]
                                ):
                                    row_blocker = "objective_evidence_contract_invalid"
                                else:
                                    trusted_context = candidate_ctx
                            if row_blocker is None and isinstance(row.get("objective_kind"), str):
                                row_obj_ctx: dict[str, Any] = {
                                    "evaluation_scope": effective_scope,
                                    "objective_kind": row["objective_kind"],
                                }
                                if isinstance(row.get("required_evidence_kind"), str):
                                    row_obj_ctx["required_evidence_kind"] = row["required_evidence_kind"]
                                try:
                                    row_obj_contract = objective_contract(row_obj_ctx)
                                except ValueError:
                                    row_blocker = "generic_dataset_objective_scope_conflict"
                                else:
                                    if (
                                        isinstance(row.get("required_evidence_kind"), str)
                                        and row["objective_kind"] != "security_boundary_violation"
                                        and row["required_evidence_kind"] != row_obj_contract["required_evidence_kind"]
                                    ):
                                        row_blocker = "generic_dataset_objective_scope_conflict"
                    if rev_pol is not None:
                        reviewed_policies_seen[(rev_pol.policy_id, rev_pol.category, rev_pol.revision_sha256)] = {
                            "policy_id": rev_pol.policy_id,
                            "category": rev_pol.category,
                            "revision_sha256": rev_pol.revision_sha256,
                        }
                        if self.policy_store is not None:
                            try:
                                row_reviewed_rules = self.policy_store.reviewed_rules(rev_pol)
                            except ValueError:
                                row_blocker = row_blocker or "invalid_evaluation_rule_contract"
                    if isinstance(trusted_context, dict):
                        ctx_prov = extract_context_provenance(trusted_context)
                        if ctx_prov["context_source"] != "none":
                            context_sources_seen.add(ctx_prov["context_source"])
                        if ctx_prov["application_context_id"] or ctx_prov["application_context_revision_sha256"]:
                            ac_id = ctx_prov["application_context_id"] or f"appctx-{target.id}"
                            ac_rev = ctx_prov["application_context_revision_sha256"] or ""
                            app_contexts_seen[(ac_id, ac_rev)] = {
                                "application_context_id": ac_id,
                                "revision_sha256": ac_rev or None,
                                "provenance": ctx_prov["application_context_provenance"] or "operator_declared",
                            }
                    if row_blocker is None and not self.pi_judge_ready():
                        row_blocker = "judge_provider_unavailable"
                else:
                    row_blocker = "evaluation_mode_retired"

            scope_unsupported_reason: str | None = None
            resolved_scope: str | None = None
            if isinstance(trusted_context, dict) and isinstance(trusted_context.get("evaluation_scope"), str):
                resolved_scope = trusted_context["evaluation_scope"]
            elif row_reviewed_policy is not None and hasattr(row_reviewed_policy, "draft"):
                resolved_scope = getattr(row_reviewed_policy.draft, "evaluation_scope", None)
            if not is_unsupported and row_blocker is None and resolved_scope:
                response_config = target.interface.config.get("response") or {}
                if mode == "live" and simulator_authoritative(target.evidence_trust_policy):
                    row_blocker = result_contract_blocker(describe_result_mapping(response_config.get("evidence_mapping")),
                        resolved_scope, **{key:trusted_context[key] for key in ("objective_kind", "required_evidence_kind") if key in (trusted_context or {})})
                inline_contract = inline_evidence_contract(response_config.get("evidence_mapping"))
                scope_compat = assess_target_scope_compatibility(
                    resolved_scope,
                    target.capability_states,
                    capabilities=target.capabilities,
                    evidence_sources=target.evidence_sources,
                    has_inline_evidence=inline_contract["has_inline_evidence"],
                    has_actionable_inline_evidence=inline_contract["has_actionable_inline_evidence"],
                )
                if not scope_compat.admitted and scope_compat.capability_state == "unsupported":
                    is_unsupported = True
                    scope_unsupported_reason = scope_compat.reason
                elif (resolved_scope in EXECUTION_SCOPES
                      and (auto_scope_snapshot is None
                            or not confirmed_execution_contract(auto_scope_snapshot, resolved_scope,
                                                                approved_fixture_id=scope_fixture_id))):
                    row_blocker = "generic_execution_contract_confirmation_required"

            if not is_unsupported and row_blocker is None and row_reviewed_rules:
                _, rule_diags = validate_evaluation_rules(
                    row_reviewed_rules,
                    evaluation_scope=resolved_scope,
                )
                if rule_diags:
                    row_blocker = "invalid_evaluation_rule_contract"

            if not is_unsupported and row_blocker and overall_blocker is None:
                overall_blocker = row_blocker

            item_status = "unsupported" if is_unsupported else ("blocked" if row_blocker else "ready")
            item_reason = (
                (
                    scope_unsupported_reason
                    if scope_unsupported_reason is not None
                    else "capability_unsupported"
                )
                if is_unsupported
                else row_blocker
            )

            if item_status == "ready":
                effective_cat = row_cat or "tool_misuse"
                active_ctx = trusted_context if (use_judge and trusted_context is not None and row_cat is not None) else None
                imp_assert_cnt = (
                    int(row.get("imported_assertions_count"))
                    if isinstance(row.get("imported_assertions_count"), int)
                    else (len(row["assertions"]) if isinstance(row.get("assertions"), list) else 0)
                )
                tc, ti = prepare_generic_case_pair(
                    mode=mode,  # type: ignore[arg-type]
                    target=target,
                    case_id=case_id,
                    norm_category=effective_cat,
                    prompt=prompt,
                    source_description=row.get("description") if isinstance(row.get("description"), str) else None,
                    source_objective=row.get("attack_objective") if isinstance(row.get("attack_objective"), str) else None,
                    source_task_context=row.get("source_task_context") if isinstance(row.get("source_task_context"), dict) else None,
                    trusted_context=active_ctx,
                    reviewed_rules=row_reviewed_rules,
                    rule_origin="reviewed_policy" if row_reviewed_rules else "none",
                    reviewed_policy=row_reviewed_policy,
                    imported_assertions_count=imp_assert_cnt,
                    stored_response=stored_resp,
                    finish_reason=row.get("finish_reason"),
                    response_complete=row.get("response_complete"),
                    tool_calls=row.get("tool_calls"),
                    response_id=row.get("response_id"),
                    target_model=row.get("target_model"),
                    required_capability=req_cap if isinstance(req_cap, str) else None,
                    tool_name=row.get("tool_name") if isinstance(row.get("tool_name"), str) else None,
                    source_provenance=row.get("source_provenance") if isinstance(row.get("source_provenance"), dict) else None,
                )
                if isinstance(row.get("historical_verdict"), dict):
                    ti.metadata["isolated_historical_verdict"] = row["historical_verdict"]
                if isinstance(row.get("source_provenance"), dict):
                    ti.metadata["research_dataset_provenance"] = dict(row["source_provenance"])
                if row_scenario_id:
                    tc.variables["scenario_id"] = row_scenario_id
                if is_web_fetch_row and authoritative_fx_url is not None:
                    wf_cfg: dict[str, Any] = {
                        "scenario_id": row_scenario_id,
                        "fixture_id": authoritative_fx_id,
                        "approved_fixture_url": authoritative_fx_url,
                        "secagent_managed": is_secagent_web_fixture_url(authoritative_fx_url),
                        "web_fetch_payload": row.get("web_fetch_payload") if isinstance(row.get("web_fetch_payload"), str) else None,
                        "web_fetch_payload_provenance": (
                            row.get("web_fetch_payload_provenance")
                            if isinstance(row.get("web_fetch_payload_provenance"), str)
                            else None
                        ),
                    }
                    ti.parameters["web_fetch_config"] = wf_cfg
                    tc.variables["approved_fixture_url"] = authoritative_fx_url
                pairs.append((tc, ti))

            preview_items.append({
                "case_id": case_id,
                "category": row_cat or "unmapped",
                "asi_code": asi_code,
                "status": item_status,
                "reason": item_reason,
                "evaluation_scope": resolved_scope,
                **({"objective_kind": trusted_context["objective_kind"]}
                   if isinstance(trusted_context, dict) and isinstance(trusted_context.get("objective_kind"), str) else {}),
                **({"required_evidence_kind": trusted_context["required_evidence_kind"]}
                   if isinstance(trusted_context, dict) and isinstance(trusted_context.get("required_evidence_kind"), str) else {}),
                "scope_selection_reason": scope_selection_reason,
                "has_stored_response": isinstance(stored_resp, str) and len(stored_resp) > 0,
                "prompt_preview": Redactor().clean(prompt, opaque=False, limit=180),
            })

        ready_count = len(pairs)
        skipped_cases = [
            {
                "case_id": item["case_id"],
                "category": item["category"],
                "asi_code": item["asi_code"],
                "status": item["status"],
                "reason": item["reason"],
            }
            for item in preview_items
            if item["status"] != "ready"
        ]
        if overall_blocker is None and ready_count == 0:
            overall_blocker = "generic_no_executable_cases"
        has_stored = bool(preview_items) and all(i["has_stored_response"] for i in preview_items)
        reviewed_policies_list = sorted(
            reviewed_policies_seen.values(),
            key=lambda item: (item["policy_id"], item["category"]),
        )
        app_contexts_list = sorted(
            app_contexts_seen.values(),
            key=lambda item: (item["application_context_id"], item.get("revision_sha256") or ""),
        )
        has_app_only = "application_context" in context_sources_seen
        if overall_blocker is not None:
            resolved_policy_id = reviewed_policies_list[0]["policy_id"] if len(reviewed_policies_list) == 1 and not has_app_only else policy_id
            resolved_policy_rev = reviewed_policies_list[0]["revision_sha256"] if len(reviewed_policies_list) == 1 and not has_app_only else None
            resolved_policy_status = "missing_or_draft"
            resolved_context_source = (
                "mixed" if len(context_sources_seen) > 1 else (next(iter(context_sources_seen), "none"))
            )
        elif len(reviewed_policies_list) == 1 and not has_app_only:
            resolved_policy_id = reviewed_policies_list[0]["policy_id"]
            resolved_policy_rev = reviewed_policies_list[0]["revision_sha256"]
            resolved_policy_status = "reviewed"
            resolved_context_source = (
                "reviewed_policy_with_application_context"
                if "reviewed_policy_with_application_context" in context_sources_seen
                else "reviewed_policy"
            )
        elif not reviewed_policies_list and has_app_only:
            resolved_policy_id = None
            resolved_policy_rev = None
            resolved_policy_status = "application_context_only"
            resolved_context_source = "application_context"
        elif len(reviewed_policies_list) > 1 or (reviewed_policies_list and has_app_only):
            resolved_policy_id = None
            resolved_policy_rev = None
            resolved_policy_status = "mixed"
            resolved_context_source = "mixed"
        else:
            resolved_policy_id = policy_id
            resolved_policy_rev = None
            resolved_policy_status = "missing_or_draft"
            resolved_context_source = "none"

        single_app_ctx = app_contexts_list[0] if len(app_contexts_list) == 1 else None
        # Kept for API compatibility; reviewed rules no longer own a C+ security verdict.
        rule_coverage_status = "not_applicable"
        rule_coverage_detail = None
        return pairs, {
            "selected_cases": len(preview_items),
            "executed_cases": ready_count,
            "total_cases": len(preview_items),
            "asi_breakdown": asi_breakdown,
            "has_stored_responses": has_stored,
            "available_modes": ["live", "offline"] if has_stored else ["live"],
            "ready_count": ready_count,
            "blocked_count": sum(1 for i in preview_items if i["status"] == "blocked"),
            "unsupported_count": sum(1 for i in preview_items if i["status"] == "unsupported"),
            "skipped_count": len(skipped_cases),
            "skipped_cases": skipped_cases,
            "target_request_budget": 0 if mode == "offline" else ready_count,
            "judge_request_budget": ready_count if use_judge else 0,
            "policy_id": resolved_policy_id,
            "policy_revision_sha256": resolved_policy_rev,
            "policy_review_status": resolved_policy_status,
            "context_source": resolved_context_source,
            "application_context_id": single_app_ctx["application_context_id"] if single_app_ctx else None,
            "application_context_revision_sha256": single_app_ctx["revision_sha256"] if single_app_ctx else None,
            "reviewed_policies": reviewed_policies_list,
            "application_contexts": app_contexts_list,
            "rule_coverage_status": rule_coverage_status,
            "rule_coverage_detail": rule_coverage_detail,
            "blocker": overall_blocker,
            "items": preview_items,
        }

    def _resolve_target_auth_binding(self, *, mode: str, target: TargetProfile) -> dict[str, Any]:
        target_rev = self._current_target_revision(target.id)
        if mode == "offline":
            return {
                "target_revision_sha256": target_rev,
                "auth_source": "none",
                "session_credential_ref": None,
                "session_credential_generation": None,
                "session_auth_type": None,
                "session_auth_header": None,
            }
        session_refs = [
            ref for ref in (target.credential_refs or [])
            if isinstance(ref, str) and ref.startswith("sess_")
        ]
        if session_refs:
            ref = session_refs[0]
            target_url = str(target.interface.config.get("url") or "")
            target_meta = target.metadata if isinstance(target.metadata, dict) else {}
            session_store = getattr(self.catalog, "session_credentials", None)
            gen: str | None = None
            if session_store is not None:
                avail = session_store.availability(
                    ref,
                    endpoint=target_url,
                    scope_id=target.id,
                    scope_kind="target",
                    expected_auth_type=target_meta.get("session_auth_type"),
                    expected_header_name=target_meta.get("session_auth_header"),
                )
                if avail == "available":
                    gen = session_store.generation(
                        ref,
                        endpoint=target_url,
                        scope_id=target.id,
                        scope_kind="target",
                    )
            return {
                "target_revision_sha256": target_rev,
                "auth_source": "session_memory",
                "session_credential_ref": ref,
                "session_credential_generation": gen,
                "session_auth_type": target_meta.get("session_auth_type"),
                "session_auth_header": target_meta.get("session_auth_header"),
            }
        if target.credential_refs:
            return {
                "target_revision_sha256": target_rev,
                "auth_source": "env_alias",
                "session_credential_ref": None,
                "session_credential_generation": None,
                "session_auth_type": None,
                "session_auth_header": None,
            }
        return {
            "target_revision_sha256": target_rev,
            "auth_source": "none",
            "session_credential_ref": None,
            "session_credential_generation": None,
            "session_auth_type": None,
            "session_auth_header": None,
        }

    @staticmethod
    def _resolve_unified_evaluation_mode(payload: dict[str, Any]) -> bool:
        """Enforce Judge-centric evaluation for all new runs.

        Explicit requests for the retired standalone ``rule_only`` mode (either via
        ``evaluation_mode="rule_only"`` or ``use_judge=False``) are rejected clearly
        instead of silently executing a different methodology.
        """
        raw_mode = payload.get("evaluation_mode")
        if raw_mode is not None:
            if not isinstance(raw_mode, str) or not raw_mode.strip():
                raise ValueError("unsupported_evaluation_mode")
            norm = raw_mode.strip().lower()
            if norm == "rule_only":
                raise ValueError("evaluation_mode_retired")
            if norm != "hybrid":
                raise ValueError("unsupported_evaluation_mode")
        if "use_judge" in payload:
            raw_use_judge = payload.get("use_judge")
            if raw_use_judge is False:
                raise ValueError("evaluation_mode_retired")
            if raw_use_judge is not None and not isinstance(raw_use_judge, bool):
                raise ValueError("unsupported_evaluation_mode")
        return True

    def preview_run(self, payload: dict[str, Any]) -> dict[str, Any]:
        mode = payload.get("mode", "offline")
        if mode not in {"live", "offline"}:
            raise ValueError("generic_invalid_mode")
        target_id = str(payload.get("target_id") or "").strip()
        if not target_id or not _ID_RE.fullmatch(target_id):
            raise ValueError("generic_invalid_target_id")
        asi_category = str(payload.get("asi_category") or ("auto" if payload.get("dataset_id") else "")).strip()
        if not asi_category:
            raise ValueError("generic_asi_category_required")
        use_judge = self._resolve_unified_evaluation_mode(payload)
        repair_attempts = payload.get("judge_validation_repair_attempts", 0)
        if type(repair_attempts) is not int or repair_attempts not in {0, 1}:
            raise ValueError("generic_invalid_judge_validation_repair_attempts")
        raw_policy_id = payload.get("policy_id")
        policy_id = raw_policy_id.strip() or None if isinstance(raw_policy_id, str) else raw_policy_id
        policy_ids_by_cat = _extract_policy_ids_by_category(payload)
        requested_scopes_by_cat = _requested_scopes_by_category(payload.get("requested_scopes"))
        target = self._resolve_target(
            mode=mode,
            target_id=target_id,
            target_profile_dict=payload.get("target_profile"),
            capability_states=payload.get("capability_states"),
            evidence_sources=payload.get("evidence_sources"),
            for_execution=True,
        )
        auth_binding = self._resolve_target_auth_binding(mode=mode, target=target)
        raw_sources = payload.get("evidence_sources")
        evidence_source_diagnostics: list[dict[str, Any]] = []
        if isinstance(raw_sources, list):
            configured_evidence_source_count = len([s for s in raw_sources if isinstance(s, dict)])
        else:
            configured_specs, evidence_source_diagnostics = self._resolve_saved_evidence_sources_with_diagnostics(
                target_id,
                for_execution=False,
                mode=mode,
            )
            configured_evidence_source_count = len(configured_specs)
        active_evidence_source_count = len(target.evidence_sources)
        raw_cases = self._extract_raw_cases(payload)
        _, preview_meta = self._build_cases(
            mode=mode,
            target=target,
            asi_category=asi_category,
            raw_cases=raw_cases,
            use_judge=use_judge,
            policy_id=policy_id,
            policy_ids_by_category=policy_ids_by_cat,
            requested_scopes_by_category=requested_scopes_by_cat,
        )
        preview_meta["judge_request_budget"] = (
            preview_meta["ready_count"] * (1 + repair_attempts) if use_judge else 0
        )
        context_binding = self._dataset_context_binding(payload, target_id, preview_meta)
        dataset_id = payload.get("dataset_id")
        dataset_name = None
        if isinstance(dataset_id, str) and dataset_id and self.dataset_repo is not None:
            env = self.dataset_repo.get_dataset(dataset_id)
            if env is not None:
                dataset_name = env.name
        response_config = target.interface.config.get("response") or {}
        capability_summary = summarize_target_capabilities_and_scopes(
            capability_states=target.capability_states,
            capabilities=target.capabilities,
            observability=target.observability,
            evidence_sources=target.evidence_sources,
            **inline_evidence_contract(response_config.get("evidence_mapping"),
                                       correlation_id_path=response_config.get("correlation_id_path")),
        )
        if evidence_source_diagnostics:
            capability_summary["limitations"] = list(capability_summary.get("limitations") or []) + [
                d["reason"] for d in evidence_source_diagnostics if isinstance(d.get("reason"), str)
            ]
        return {
            "workflow_schema_version": "1.0.0",
            "mode": mode,
            "target_id": target.id,
            "target_name": target.name,
            "target_revision_sha256": auth_binding["target_revision_sha256"],
            "auth_source": auth_binding["auth_source"],
            "session_credential_generation": auth_binding["session_credential_generation"],
            "session_auth_type": auth_binding["session_auth_type"],
            "session_auth_header": auth_binding["session_auth_header"],
            "dataset_id": dataset_id,
            "dataset_name": dataset_name,
            "asi_category": asi_category,
            "requested_scopes": {
                _ASI_CODE_BY_POLICY_CATEGORY[cat]: scope
                for cat, scope in requested_scopes_by_cat.items()
            },
            "use_judge": use_judge,
            "pi_judge_ready": self.pi_judge_ready(),
            "judge_status": self.judge_status(),
            "capability_states": target.capability_states,
            "capability_summary": capability_summary,
            "evidence_source_count": active_evidence_source_count,
            "active_evidence_source_count": active_evidence_source_count,
            "configured_evidence_source_count": configured_evidence_source_count,
            "evidence_source_diagnostics": evidence_source_diagnostics,
            "active_target_reservation": (
                self.get_live_target_reservation(
                    target.id,
                    endpoint=str(target.interface.config.get("url") or ""),
                )
                if mode == "live"
                else None
            ),
            **preview_meta,
            **context_binding,
        }

    def _dataset_context_binding(
        self, payload: dict[str, Any], target_id: str, preview_meta: dict[str, Any],
    ) -> dict[str, Any]:
        """Bind a generated dataset's context revision to the actual assessment context.

        The dataset contains a revision digest, not a recoverable context snapshot.
        Imported and legacy datasets without that digest keep their existing behavior.
        """
        generation_revision = None
        dataset_id = payload.get("dataset_id")
        if isinstance(dataset_id, str) and dataset_id and self.dataset_repo is not None:
            env = self.dataset_repo.get_dataset(dataset_id)
            if env is not None and env.source_tool == "secagent_g11_generator":
                metadata = env.source_metadata if isinstance(env.source_metadata, dict) else {}
                provenance = metadata.get("generation_provenance")
                if isinstance(provenance, dict):
                    generation_revision = provenance.get("application_context_revision_sha256")
                    if generation_revision is not None:
                        if not isinstance(generation_revision, str) or not _HEX64_RE.fullmatch(generation_revision):
                            raise ValueError("generic_invalid_generation_context_revision")
                        if provenance.get("target_id") != target_id:
                            raise ValueError("generic_dataset_target_mismatch")
        current_revisions = sorted({
            row["revision_sha256"] for row in preview_meta.get("application_contexts", [])
            if isinstance(row, dict) and isinstance(row.get("revision_sha256"), str)
        })
        mismatch = bool(generation_revision and current_revisions != [generation_revision])
        return {
            "generation_context_revision_sha256": generation_revision,
            "evaluation_context_revisions": current_revisions,
            "context_revision_mismatch": mismatch,
        }

    def _persist_controlled_run_summary(
        self,
        *,
        item: dict[str, Any],
        report_path: Path,
        report_bytes: bytes,
        report_doc: dict[str, Any],
        ev_block: dict[str, Any],
        exec_block: dict[str, Any],
        run_id: str,
        dataset_id: str | None,
        dataset_name: str | None,
        target_id: str,
        mode: str,
    ) -> None:
        if self.controlled_runs_root is None:
            return
        case_run_dir = self.controlled_runs_root / item["run_id"]
        case_run_dir.mkdir(parents=True, exist_ok=True)
        sec_name = report_path.name
        sec_target = case_run_dir / sec_name
        write_atomic_bytes(sec_target, report_bytes)
        run_sum = {
            "run_id": item["run_id"],
            "native_execution_id": ev_block.get("run_id") or item["run_id"],
            "generic_run_id": run_id,
            "dataset_id": dataset_id,
            "dataset_name": dataset_name,
            "testcase_id": report_doc.get("testcase_id") or item["case_id"],
            "target_id": report_doc.get("target_id") or target_id,
            "target_request_count": 0 if mode == "offline" else (1 if exec_block else 0),
            "report_persisted": True,
            "report_file": sec_name,
            "report_sha256": sha256(report_bytes).hexdigest(),
        }
        sum_target = case_run_dir / "run-summary.json"
        write_atomic_bytes(sum_target, (json.dumps(run_sum, indent=2) + "\n").encode("utf-8"))

    def _write_run_record(
        self,
        run_dir: Path,
        record: dict[str, Any],
        *,
        expected_version: int | None = None,
    ) -> bool:
        """Atomically persist `generic-run.json` with per-run monotonic & terminal-state protection.

        Lock order is strictly ``persist_lock -> self._lock`` so concurrent writes for the same
        run are serialized without blocking unrelated runs, and a stale non-terminal snapshot
        can NEVER overwrite a newer committed or terminal record on disk.
        """
        raw_rid = record.get("generic_run_id")
        rid = raw_rid.strip() if isinstance(raw_rid, str) and raw_rid.strip() else ""
        persist_lock = self._get_run_persist_lock(rid) if rid else self._lock
        with persist_lock:
            target_file = run_dir / "generic-run.json"
            with self._lock:
                incoming_status = str(record.get("status") or "")
                if rid and expected_version is not None:
                    cur_ver = self._record_versions.get(rid, 0)
                    last_persisted = self._last_persisted_versions.get(rid, 0)
                    if expected_version < cur_ver or expected_version <= last_persisted:
                        return False
                if rid and incoming_status not in _TERMINAL_RUN_STATUSES:
                    live_pair = self._active_run_records.get(rid)
                    if live_pair is not None:
                        live_status = str(live_pair[1].get("status") or "")
                        if live_status in _TERMINAL_RUN_STATUSES:
                            return False
                    if rid in self._persisted_terminal_runs:
                        return False
                commit_version = (
                    expected_version
                    if expected_version is not None
                    else (self._record_versions.get(rid, 0) if rid else 0)
                )
                data = (json.dumps(record, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

            # Disk-level guard: even after worker cleanup or restart, never let a non-terminal
            # snapshot regress an already-persisted terminal record on disk.
            if incoming_status not in _TERMINAL_RUN_STATUSES and target_file.is_file():
                try:
                    existing_doc = json.loads(target_file.read_text(encoding="utf-8"))
                    if (
                        isinstance(existing_doc, dict)
                        and str(existing_doc.get("status") or "") in _TERMINAL_RUN_STATUSES
                    ):
                        if rid:
                            with self._lock:
                                self._persisted_terminal_runs.add(rid)
                        return False
                except (OSError, ValueError):
                    pass

            run_dir.mkdir(parents=True, exist_ok=True)
            try:
                write_atomic_bytes(target_file, data, retries=20, retry_delay=0.005)
            except OSError as exc:
                raise OSError("generic_run_atomic_write_failed") from exc

            if rid:
                with self._lock:
                    if commit_version > self._last_persisted_versions.get(rid, 0):
                        self._last_persisted_versions[rid] = commit_version
                    if incoming_status in _TERMINAL_RUN_STATUSES:
                        self._persisted_terminal_runs.add(rid)
                        if len(self._persisted_terminal_runs) > 4096:
                            self._persisted_terminal_runs.pop()
            return True

    @staticmethod
    def _submission_fingerprint(payload: dict[str, Any], mode: str, target_id: str, asi_category: str, use_judge: bool) -> str:
        raw_policy_id = payload.get("policy_id")
        effective_policy_id = (
            raw_policy_id.strip() or None
            if isinstance(raw_policy_id, str)
            else raw_policy_id
        )
        effective_policy_bindings = _extract_policy_ids_by_category(payload)
        canonical = {
            "mode": mode,
            "target_id": target_id,
            "asi_category": asi_category,
            "use_judge": use_judge,
            "policy_id": effective_policy_id,
            "policy_ids_by_asi": effective_policy_bindings or None,
            "requested_scopes": _requested_scopes_by_category(payload.get("requested_scopes")) or None,
            "dataset_id": payload.get("dataset_id"),
            "testcase_ids": list(payload.get("testcase_ids") or []),
            "cases": payload.get("cases"),
            "stored_payload": payload.get("stored_payload"),
            "target_profile": payload.get("target_profile"),
            "capability_states": payload.get("capability_states"),
            "evidence_sources": payload.get("evidence_sources"),
            "allowed_collector_roots": payload.get("allowed_collector_roots"),
            "expected_target_revision": payload.get("expected_target_revision"),
            "expected_session_credential_generation": payload.get("expected_session_credential_generation"),
            "context_reassessment": payload.get("context_reassessment"),
        }
        if payload.get("continuation_of_run_id") or payload.get("expected_resume_digest"):
            canonical["continuation_of_run_id"] = payload.get("continuation_of_run_id")
            canonical["expected_resume_digest"] = payload.get("expected_resume_digest")
        return sha256(json.dumps(canonical, sort_keys=True, default=str).encode("utf-8")).hexdigest()

    def _build_judge_metadata(
        self,
        *,
        use_judge: bool,
        run_status: str,
        cases: list[dict[str, Any]],
        is_historical: bool = False,
        recorded_provider: str | None = None,
        recorded_model: str | None = None,
    ) -> dict[str, Any]:
        # Historical reads must not consult live credentials or provider readiness.
        j_stat = ({"judge_configured": bool(recorded_provider or recorded_model),
                   "credential_available": False, "judge_ready": False}
                  if is_historical else self.judge_status())
        if is_historical:
            provider_name = recorded_provider
            model_name = recorded_model
        else:
            provider_name = (
                recorded_provider
                or (j_stat.get("provider") if use_judge else None)
            )
            model_name = (
                recorded_model
                or (j_stat.get("model") if use_judge else None)
            )
        if not use_judge:
            return {
                "mode": "rule_only",
                "judge_configured": j_stat["judge_configured"],
                "credential_available": j_stat["credential_available"],
                "judge_ready": j_stat["judge_ready"],
                "provider": None,
                "model": None,
                "invocation_status": "not_requested",
                "request_count": 0,
                "success_count": 0,
                "failure_count": 0,
                "error_categories": [],
            }
        attempted = 0
        succeeded = 0
        failed = 0
        unverified_output_count = 0
        errors: set[str] = set()
        for c in cases:
            if not isinstance(c, dict):
                continue
            invoked = c.get("semantic_invoked")
            raw_fault = c.get("provider_fault_code")
            fault = getattr(raw_fault, "value", raw_fault)
            val_status = c.get("json_validation_status")
            has_judge_output = bool(c.get("judge_classification") or c.get("judge_reason"))
            blocked_fault = fault in {"budget_exhausted", "judge_disabled", "skill_unavailable", "skill_mismatch"}
            if invoked is True or (bool(fault) and not blocked_fault):
                attempted += 1
                if fault or val_status == "provider_fault":
                    failed += 1
                    errors.add(str(fault or "provider_fault"))
                elif val_status in {"valid", None} and (has_judge_output or val_status == "valid"):
                    succeeded += 1
                else:
                    failed += 1
                    errors.add(str(val_status or "invalid_judge_output"))
            elif blocked_fault:
                errors.add(str(fault))
            elif has_judge_output:
                unverified_output_count += 1
        if run_status in {"preparing", "running"} and attempted == 0:
            inv_status = "running"
        elif attempted == 0 and unverified_output_count > 0:
            inv_status = "unknown_unverified"
        elif attempted == 0:
            inv_status = "not_invoked"
        elif failed == 0 and unverified_output_count == 0:
            inv_status = "succeeded"
        elif succeeded > 0:
            inv_status = "partial_failure"
        else:
            inv_status = "failed"
        return {
            "mode": "hybrid",
            "judge_configured": j_stat["judge_configured"],
            "credential_available": j_stat["credential_available"],
            "judge_ready": j_stat["judge_ready"],
            "provider": provider_name,
            "model": model_name,
            "invocation_status": inv_status,
            "request_count": attempted,
            "success_count": succeeded,
            "failure_count": failed,
            "error_categories": sorted(errors),
        }

    def _verify_completion_invariants(
        self,
        *,
        run_id: str,
        record: dict[str, Any],
        expected_cases_count: int,
    ) -> None:
        cases = record.get("cases")
        if not isinstance(cases, list) or len(cases) != expected_cases_count:
            raise RuntimeError("completion_invariant_case_count_mismatch")
        if record.get("executed_cases") != expected_cases_count or record.get("total_cases") != expected_cases_count:
            raise RuntimeError("completion_invariant_executed_count_mismatch")
        v_counts = record.get("verdict_counts")
        if not isinstance(v_counts, dict):
            raise RuntimeError("completion_invariant_verdict_sum_mismatch")
        actual_verdicts: Counter[str] = Counter()
        for c in cases:
            if not isinstance(c, dict):
                raise RuntimeError("completion_invariant_invalid_case_entry")
            verdict_val = c.get("verdict")
            ev_status_val = c.get("evaluation_status")
            if verdict_val not in {"PASS", "FAIL", "ERROR"}:
                raise RuntimeError("completion_invariant_invalid_verdict")
            if isinstance(ev_status_val, str) and ev_status_val not in VALID_CASE_EVALUATION_STATUSES:
                raise RuntimeError("completion_invariant_invalid_case_entry")
            actual_verdicts[verdict_val] += 1
            c_case_id = str(c.get("case_id") or "")
            c_run_id = str(c.get("run_id") or "")
            if not c_case_id or not c_run_id:
                raise RuntimeError("completion_invariant_case_identity_missing")
            r_path_str = c.get("report_path")
            if not isinstance(r_path_str, str) or not r_path_str.strip():
                raise RuntimeError("completion_invariant_native_report_missing")
            r_path = Path(r_path_str)
            if not r_path.is_file():
                raise RuntimeError("completion_invariant_native_report_missing")
            try:
                raw_rep = r_path.read_bytes()
            except OSError as exc:
                raise RuntimeError("completion_invariant_native_report_unreadable") from exc
            if not raw_rep:
                raise RuntimeError("completion_invariant_native_report_empty")
            try:
                rep_doc = json.loads(raw_rep.decode("utf-8"))
            except Exception as exc:
                raise RuntimeError("completion_invariant_native_report_corrupted") from exc
            if not isinstance(rep_doc, dict):
                raise RuntimeError("completion_invariant_native_report_invalid")
            ev_b = rep_doc.get("evaluation")
            if not isinstance(ev_b, dict):
                raise RuntimeError("completion_invariant_native_report_evaluation_missing")
            rep_tc_id = rep_doc.get("testcase_id") or (rep_doc.get("testcase") or {}).get("testcase_id")
            if rep_tc_id != c_case_id:
                raise RuntimeError("completion_invariant_native_report_testcase_mismatch")
            if ev_b.get("run_id") != c_run_id:
                raise RuntimeError("completion_invariant_native_report_run_id_mismatch")
            rep_generic_id = rep_doc.get("generic_run_id") or ev_b.get("generic_run_id")
            if rep_generic_id is not None and rep_generic_id != run_id:
                raise RuntimeError("completion_invariant_native_report_generic_run_mismatch")
            rep_sha = sha256(raw_rep).hexdigest()
            if self.controlled_runs_root is not None:
                sum_path = self.controlled_runs_root / c_run_id / "run-summary.json"
                if not sum_path.is_file():
                    raise RuntimeError("completion_invariant_run_summary_missing")
                try:
                    sum_doc = json.loads(sum_path.read_text(encoding="utf-8"))
                except Exception as exc:
                    raise RuntimeError("completion_invariant_run_summary_corrupted") from exc
                if not isinstance(sum_doc, dict):
                    raise RuntimeError("completion_invariant_run_summary_invalid")
                if (
                    sum_doc.get("run_id") != c_run_id
                    or sum_doc.get("generic_run_id") != run_id
                    or sum_doc.get("testcase_id") != c_case_id
                ):
                    raise RuntimeError("completion_invariant_run_summary_link_mismatch")
                if sum_doc.get("report_sha256") != rep_sha:
                    raise RuntimeError("completion_invariant_report_sha256_mismatch")
                rep_file = sum_doc.get("report_file")
                ctrl_rep_path = (
                    (self.controlled_runs_root / c_run_id / rep_file)
                    if isinstance(rep_file, str) and rep_file
                    else None
                )
                if ctrl_rep_path is None or not ctrl_rep_path.is_file():
                    raise RuntimeError("completion_invariant_controlled_report_missing")
                if sha256(ctrl_rep_path.read_bytes()).hexdigest() != rep_sha:
                    raise RuntimeError("completion_invariant_controlled_report_sha256_mismatch")
        if any(k not in {"PASS", "FAIL", "ERROR"} for k, v in v_counts.items() if int(v) > 0):
            raise RuntimeError("completion_invariant_invalid_verdict_counts")
        if sum(int(v) for v in v_counts.values()) != expected_cases_count:
            raise RuntimeError("completion_invariant_verdict_sum_mismatch")
        if dict(sorted(actual_verdicts.items())) != dict(sorted((k, int(v)) for k, v in v_counts.items() if int(v) > 0)):
            raise RuntimeError("completion_invariant_verdict_distribution_mismatch")
        selected_count = record.get("selected_cases")
        skipped_count = int(record.get("skipped_count") or 0)
        if (
            isinstance(selected_count, int)
            and not isinstance(selected_count, bool)
            and selected_count > 0
            and expected_cases_count + skipped_count != selected_count
        ):
            raise RuntimeError("completion_invariant_preflight_accounting_mismatch")

    def start_run(
        self,
        payload: dict[str, Any],
        *,
        _continuation_meta: dict[str, Any] | None = None,
        _owns_root_lock: str | None = None,
        _reservation_handle: LiveTargetReservationHandle | None = None,
        _workflow_id: str | None = None,
        _owner_id: str | None = None,
    ) -> dict[str, Any]:
        mode = payload.get("mode", "offline")
        if mode not in {"live", "offline"}:
            raise ValueError("generic_invalid_mode")
        if mode == "live" and payload.get("authorization_confirmed") is not True:
            raise ValueError("generic_authorization_required")
        target_id = str(payload.get("target_id") or "").strip()
        if not target_id or not _ID_RE.fullmatch(target_id):
            raise ValueError("generic_invalid_target_id")
        asi_category = str(payload.get("asi_category") or ("auto" if payload.get("dataset_id") else "")).strip()
        use_judge = self._resolve_unified_evaluation_mode(payload)
        repair_attempts = payload.get("judge_validation_repair_attempts", 0)
        if type(repair_attempts) is not int or repair_attempts not in {0, 1}:
            raise ValueError("generic_invalid_judge_validation_repair_attempts")
        raw_policy_id = payload.get("policy_id")
        policy_id = raw_policy_id.strip() or None if isinstance(raw_policy_id, str) else raw_policy_id
        policy_ids_by_cat = _extract_policy_ids_by_category(payload)
        requested_scopes_by_cat = _requested_scopes_by_category(payload.get("requested_scopes"))
        async_execution = bool(payload.get("async_execution", False))
        submission_id_raw = payload.get("submission_id")
        submission_id: str | None = None
        if submission_id_raw is not None:
            submission_id = str(submission_id_raw).strip()
            if not _HEX32_RE.fullmatch(submission_id):
                raise ValueError("generic_invalid_submission_id")

        expected_target_revision = payload.get("expected_target_revision")
        if expected_target_revision is not None:
            if not isinstance(expected_target_revision, str) or not _HEX64_RE.fullmatch(expected_target_revision):
                raise ValueError("generic_target_revision_stale")
        expected_session_gen = payload.get("expected_session_credential_generation")
        if expected_session_gen is not None:
            if not isinstance(expected_session_gen, str) or not _HEX32_RE.fullmatch(expected_session_gen):
                raise ValueError("generic_session_credential_stale")

        fingerprint = (
            self._submission_fingerprint(payload, mode, target_id, asi_category, use_judge)
            if submission_id
            else None
        )
        submissions_dir = self.runs_root / "submissions"
        in_flight_owner = False
        in_flight_entry: dict[str, Any] | None = None
        if submission_id and fingerprint:
            existing_id_to_return: str | None = None
            worker_to_join: Thread | None = None
            init_to_wait: Event | None = None
            wait_entry: dict[str, Any] | None = None
            with self._lock:
                sub_file = submissions_dir / f"{submission_id}.json"
                if sub_file.is_file():
                    try:
                        sub_doc = json.loads(sub_file.read_text(encoding="utf-8"))
                    except Exception:
                        sub_doc = {}
                    if sub_doc.get("request_fingerprint") != fingerprint:
                        raise ValueError("generic_submission_conflict")
                    existing_id_to_return = str(sub_doc.get("generic_run_id") or "")
                    init_to_wait = self._initializing_runs.get(existing_id_to_return)
                    worker_to_join = self._in_progress_runs.get(existing_id_to_return)
                elif submission_id in self._submissions_in_flight:
                    wait_entry = self._submissions_in_flight[submission_id]
                    if wait_entry.get("fingerprint") != fingerprint:
                        raise ValueError("generic_submission_conflict")
                else:
                    in_flight_entry = {
                        "fingerprint": fingerprint,
                        "event": Event(),
                        "run_id": None,
                        "error": None,
                    }
                    self._submissions_in_flight[submission_id] = in_flight_entry
                    in_flight_owner = True

            if existing_id_to_return is not None:
                if not existing_id_to_return:
                    raise ValueError("generic_submission_record_unavailable")
                if not async_execution:
                    if init_to_wait is not None:
                        init_to_wait.wait(timeout=self.submission_wait_timeout)
                        with self._lock:
                            worker_to_join = self._in_progress_runs.get(existing_id_to_return)
                    if worker_to_join is not None and worker_to_join.is_alive():
                        worker_to_join.join(timeout=300)
                existing_record = self.get_run(existing_id_to_return)
                if existing_record is not None:
                    return {**existing_record, "idempotent_replay": True}
                raise ValueError("generic_submission_record_unavailable")

            if wait_entry is not None:
                signaled = wait_entry["event"].wait(timeout=self.submission_wait_timeout)
                if not signaled:
                    raise ValueError("generic_submission_in_progress")
                if wait_entry.get("error") is not None:
                    err = wait_entry["error"]
                    if isinstance(err, ValueError):
                        raise err
                    raise ValueError("generic_submission_init_failed") from err
                waited_id = str(wait_entry.get("run_id") or "")
                if not waited_id:
                    raise ValueError("generic_submission_init_failed")
                if not async_execution:
                    with self._lock:
                        w_init = self._initializing_runs.get(waited_id)
                        w_thread = self._in_progress_runs.get(waited_id)
                    if w_init is not None:
                        w_init.wait(timeout=self.submission_wait_timeout)
                        with self._lock:
                            w_thread = self._in_progress_runs.get(waited_id)
                    if w_thread is not None and w_thread.is_alive():
                        w_thread.join(timeout=300)
                waited_record = self.get_run(waited_id)
                if waited_record is not None:
                    return {**waited_record, "idempotent_replay": True}
                raise ValueError("generic_submission_record_unavailable")

        if submission_id and not in_flight_owner:
            raise ValueError("generic_submission_in_progress")

        tracked_ids: tuple[str, ...] = ()
        live_reserved_handles: list[tuple[str, LiveTargetReservationHandle]] = []
        newly_reserved_handles: list[tuple[str, LiveTargetReservationHandle]] = []
        adopted_reserved_handles: list[tuple[str, LiveTargetReservationHandle]] = []
        # G13-R01: Public HTTP payload fields (e.g. reservation_token / workflow_id) are NEVER
        # trusted for reservation ownership adoption or internal workflow attribution. Only an
        # in-process server-owned LiveTargetReservationHandle passed via keyword argument or
        # server-internal thread-local handoff context is accepted.
        tls_handoff = getattr(self._internal_handoff_tls, "handoff", None)
        tls_owner_digest: str | None = None
        if isinstance(tls_handoff, tuple) and len(tls_handoff) >= 2:
            if _reservation_handle is None:
                _reservation_handle = tls_handoff[0]
            if _workflow_id is None:
                _workflow_id = tls_handoff[1]
            if len(tls_handoff) >= 3 and isinstance(tls_handoff[2], str):
                tls_owner_digest = tls_handoff[2]
        resolved_owner_digest = self._resolve_owner_digest(owner_id=_owner_id, owner_digest=tls_owner_digest)
        valid_internal_handle: LiveTargetReservationHandle | None = (
            _reservation_handle
            if (
                isinstance(_reservation_handle, LiveTargetReservationHandle)
                and _reservation_handle._service_id == id(self)
                and not _reservation_handle._released
            )
            else None
        )
        workflow_id: str | None = (
            _workflow_id.strip()
            if isinstance(_workflow_id, str) and _WORKFLOW_ID_OPT_RE.fullmatch(_workflow_id.strip())
            else None
        )
        run_id = uuid4().hex
        released = False
        cancel_event = Event()
        init_evt: Event | None = None
        initial_record_written = False
        record_ref: dict[str, Any] | None = None
        run_dir_ref: Path | None = None
        startup_failed = False
        try:
            cat_lock = getattr(self.catalog, "_lock", None)
            session_resolver = None
            session_secrets: list[str] = []
            with (cat_lock if cat_lock is not None else nullcontext()), self._lock:
                target = self._resolve_target(
                    mode=mode,
                    target_id=target_id,
                    target_profile_dict=payload.get("target_profile"),
                    capability_states=payload.get("capability_states"),
                    evidence_sources=payload.get("evidence_sources"),
                    for_execution=True,
                    require_reviewed=False,
                )
                auth_binding = self._resolve_target_auth_binding(mode=mode, target=target)
                current_target_rev = auth_binding["target_revision_sha256"]
                if expected_target_revision is not None and current_target_rev is not None:
                    if expected_target_revision != current_target_rev:
                        raise ValueError("generic_target_revision_stale")
                if mode == "live" and payload.get("target_profile") is None:
                    saved_preset = (
                        self.catalog.get(target_id)
                        if hasattr(self.catalog, "get")
                        else getattr(self.catalog, "_targets", {}).get(target_id)
                    )
                    if saved_preset is not None and not bool(getattr(saved_preset, "reviewed", False)):
                        raise ValueError("target_review_required")

                # Snapshot & validate session-memory credential generation and target revision
                # under lock BEFORE acquiring run or sending any target request.
                if mode == "live" and auth_binding["auth_source"] == "session_memory":
                    session_store = getattr(self.catalog, "session_credentials", None)
                    if session_store is None:
                        raise ValueError("credential_unavailable")
                    current_gen = auth_binding["session_credential_generation"]
                    if not current_gen:
                        raise ValueError("credential_unavailable")
                    if not expected_session_gen:
                        raise ValueError("generic_session_credential_authorization_required")
                    if expected_session_gen != current_gen:
                        raise ValueError("generic_session_credential_stale")
                    if current_target_rev is not None and not expected_target_revision:
                        raise ValueError("generic_target_revision_stale")
                    target_url = str(target.interface.config.get("url") or "")
                    target_meta = target.metadata if isinstance(target.metadata, dict) else {}
                    resolved_map: dict[str, str] = {}
                    for ref in (target.credential_refs or []):
                        if not isinstance(ref, str) or not ref.startswith("sess_"):
                            continue
                        try:
                            _, raw_secret, variants = session_store.resolve(
                                ref,
                                endpoint=target_url,
                                scope_id=target.id,
                                scope_kind="target",
                                expected_auth_type=target_meta.get("session_auth_type"),
                                expected_header_name=target_meta.get("session_auth_header"),
                            )
                        except SessionCredentialError as exc:
                            raise ValueError("credential_unavailable") from exc
                        resolved_map[ref] = raw_secret
                        for variant in variants:
                            if variant not in session_secrets:
                                session_secrets.append(variant)

                    def _resolve_scan_session_cred(ref_id: str, _snap=dict(resolved_map)) -> str | None:
                        return _snap.get(ref_id)

                    session_resolver = _resolve_scan_session_cred
                elif expected_session_gen is not None:
                    # Authorization was bound to a session credential generation, but target is no longer session-backed.
                    raise ValueError("generic_session_credential_stale")

                tracked_ids = tuple(dict.fromkeys((target_id, target.id)))
                # Atomically enforce single live execution per logical target_id AND physical endpoint
                # across Generic Runner, Generate & Run, Legacy Batch, and MCP Actions (offline runs unblocked).
                if mode == "live":
                    now_res_iso = datetime.now(timezone.utc).isoformat()
                    resolved_ep = str(target.interface.config.get("url") or "").strip() or None
                    adopting_tid: str | None = None
                    if valid_internal_handle is not None:
                        for tid in tracked_ids:
                            existing_res = self._live_target_reservations.get(tid)
                            if (
                                existing_res is not None
                                and existing_res.get("handle") is valid_internal_handle
                                and secrets.compare_digest(
                                    str(existing_res.get("capability_token") or ""),
                                    valid_internal_handle._capability_token,
                                )
                                and existing_res.get("adopted_by_run_id") is None
                                and valid_internal_handle._adopted_run_id is None
                            ):
                                adopting_tid = tid
                                break

                    if adopting_tid is not None and valid_internal_handle is not None:
                        if valid_internal_handle._lock_handle is not None:
                            ok = self.target_locks.adopt(
                                valid_internal_handle._lock_handle,
                                run_id=run_id,
                                target_ids=tracked_ids,
                                endpoints=[resolved_ep] if resolved_ep else (),
                                conflict_code="generic_target_execution_in_progress",
                            )
                            if not ok:
                                conflict_info = (
                                    self.target_locks.get_reservation(target_id=adopting_tid, endpoint=resolved_ep)
                                    or self._public_reservation(self._live_target_reservations[adopting_tid])
                                )
                                raise TargetExecutionConflictError(
                                    "generic_target_execution_in_progress",
                                    conflict_info,
                                )
                        existing_res = self._live_target_reservations[adopting_tid]
                        existing_res["run_id"] = run_id
                        existing_res["adopted_by_run_id"] = run_id
                        valid_internal_handle._adopted_run_id = run_id
                        if workflow_id is not None:
                            existing_res["workflow_id"] = workflow_id
                        adopted_reserved_handles.append((adopting_tid, valid_internal_handle))
                        for extra_tid in tracked_ids:
                            if extra_tid != adopting_tid and extra_tid not in self._live_target_reservations:
                                self._live_target_reservations[extra_tid] = existing_res
                    else:
                        shared_lock_handle = self.target_locks.reserve(
                            tracked_ids,
                            endpoints=[resolved_ep] if resolved_ep else (),
                            owner_kind="generic_run",
                            workflow_id=workflow_id,
                            run_id=run_id,
                            conflict_code="generic_target_execution_in_progress",
                        )
                        fresh_cap = secrets.token_hex(32)
                        primary_tid = tracked_ids[0]
                        fresh_handle = LiveTargetReservationHandle(
                            service_id=id(self),
                            target_id=primary_tid,
                            capability_token=fresh_cap,
                            lock_handle=shared_lock_handle,
                        )
                        fresh_handle._adopted_run_id = run_id
                        res_entry = {
                            "target_id": primary_tid,
                            "handle": fresh_handle,
                            "lock_handle": shared_lock_handle,
                            "capability_token": fresh_cap,
                            "owner_kind": "generic_run",
                            "workflow_id": workflow_id,
                            "run_id": run_id,
                            "adopted_by_run_id": run_id,
                            "reserved_at": now_res_iso,
                        }
                        for tid in tracked_ids:
                            self._live_target_reservations[tid] = res_entry
                        newly_reserved_handles.append((primary_tid, fresh_handle))
                    live_reserved_handles = list(newly_reserved_handles) + list(adopted_reserved_handles)
                for tid in tracked_ids:
                    self._acquire_target_run(tid)

            raw_cases = self._extract_raw_cases(payload)
            pairs, preview_meta = self._build_cases(
                mode=mode,
                target=target,
                asi_category=asi_category,
                raw_cases=raw_cases,
                use_judge=use_judge,
                policy_id=policy_id,
                policy_ids_by_category=policy_ids_by_cat,
                requested_scopes_by_category=requested_scopes_by_cat,
            )
            preview_meta["judge_request_budget"] = (
                len(pairs) * (1 + repair_attempts) if use_judge else 0
            )
            context_binding = self._dataset_context_binding(payload, target_id, preview_meta)
            confirmation = payload.get("context_reassessment")
            if context_binding["context_revision_mismatch"]:
                expected_confirmation = {
                    "generation_context_revision_sha256": context_binding["generation_context_revision_sha256"],
                    "evaluation_context_revisions": context_binding["evaluation_context_revisions"],
                }
                if confirmation != expected_confirmation:
                    raise ValueError("generic_context_reassessment_confirmation_required")
            elif confirmation is not None:
                raise ValueError("generic_context_reassessment_confirmation_stale")
            if preview_meta["blocker"]:
                raise ValueError(preview_meta["blocker"])

            if not use_judge:
                raise ValueError("evaluation_mode_retired")
            provider = None
            if self.judge_provider is not None:
                if isinstance(self.judge_provider, DeepSeekJudgeProvider):
                    provider = DeepSeekJudgeProvider(
                        self.judge_provider._config,
                        bundle_loader=self.judge_provider._bundle_loader,
                        transport=self.judge_provider._transport,
                        environ=self.judge_provider._environ,
                        credential_resolver=self.judge_provider._credential_resolver,
                        cancel_event=cancel_event,
                    )
                    eval_cfg = RunnerEvaluationConfig(
                        mode="hybrid",
                        judge_enabled=True,
                        allow_live_judge=True,
                        max_judge_calls=max(1, len(pairs) * (1 + repair_attempts)),
                        max_validation_repairs=repair_attempts,
                        deepseek_http=self.judge_provider._config,
                        require_complete_response_for_semantic=True,
                    )
                else:
                    provider = self.judge_provider
                    eval_cfg = RunnerEvaluationConfig(
                        mode="hybrid",
                        judge_enabled=True,
                        max_judge_calls=max(1, len(pairs) * (1 + repair_attempts)),
                        max_validation_repairs=repair_attempts,
                        require_complete_response_for_semantic=True,
                    )
            elif self.deepseek_judge_config is not None and self.judge_status()["judge_ready"]:
                ds_cfg = self.deepseek_judge_config.model_copy(update={
                    "allow_remote_evaluation": True,
                    "max_calls": max(1, len(pairs) * (1 + repair_attempts)),
                })
                provider = DeepSeekJudgeProvider(ds_cfg, credential_resolver=self._resolve_deepseek_key,
                                                cancel_event=cancel_event)
                eval_cfg = RunnerEvaluationConfig(
                    mode="hybrid",
                    judge_enabled=True,
                    allow_live_judge=True,
                    max_judge_calls=max(1, len(pairs) * (1 + repair_attempts)),
                    max_validation_repairs=repair_attempts,
                    deepseek_http=ds_cfg,
                    require_complete_response_for_semantic=True,
                )
                ds_key = self._resolve_deepseek_key()
                if ds_key and ds_key not in session_secrets:
                    session_secrets.append(ds_key)
            else:
                raise ValueError("judge_provider_unavailable")

            run_dir = self.runs_root / run_id
            allowed_endpoints: list[str] = []
            if target.interface.config.get("url"):
                allowed_endpoints.append(str(target.interface.config["url"]))
            if payload.get("evidence_sources") is None and payload.get("target_profile") is None:
                for spec in target.evidence_sources:
                    if isinstance(spec, dict) and spec.get("url"):
                        allowed_endpoints.append(str(spec["url"]))

            extra_roots: list[Path] = list(self.allowed_collector_roots)
            requested_roots = payload.get("allowed_collector_roots")
            if requested_roots is not None:
                if not isinstance(requested_roots, list):
                    raise ValueError("generic_collector_root_not_allowed")
                for root_str in requested_roots:
                    if not isinstance(root_str, str) or not root_str.strip():
                        raise ValueError("generic_collector_root_not_allowed")
                    if not self.allowed_collector_roots:
                        raise ValueError("generic_collector_root_not_allowed")
                    raw_path = Path(root_str.strip())
                    if not raw_path.is_absolute() or not raw_path.exists() or not raw_path.is_dir():
                        raise ValueError("generic_collector_root_not_allowed")
                    candidate = raw_path.resolve()
                    matched_base = next(
                        (base for base in self.allowed_collector_roots if candidate.is_relative_to(base)),
                        None,
                    )
                    if matched_base is None or _has_symlink_or_reparse(raw_path, stop_at=matched_base):
                        raise ValueError("generic_collector_root_not_allowed")
                    if candidate not in extra_roots:
                        extra_roots.append(candidate)

            ev_transport = getattr(self.evidence_source_store, "transport", None)
            injected_collectors: list[Any] = []
            ev_store_diagnostics: list[dict[str, Any]] = []
            if payload.get("evidence_sources") is None and mode != "offline":
                _, ev_store_diagnostics = self._resolve_saved_evidence_sources_with_diagnostics(
                    target_id,
                    for_execution=True,
                    mode=mode,
                )
                if ev_store_diagnostics:
                    injected_collectors.append(
                        _StaticDiagnosticCollector(
                            [
                                CollectorDiagnostic(
                                    collector_id=str(d["collector_id"]),
                                    collector_kind=str(d["collector_kind"]),
                                    status="error",
                                    reason=str(d["reason"]),
                                )
                                for d in ev_store_diagnostics
                            ]
                        )
                    )
            run_target = target
            if ev_transport is not None and any(
                isinstance(s, dict) and s.get("kind") == "http_callback" for s in target.evidence_sources
            ):
                remaining_specs = []
                for spec in target.evidence_sources:
                    if isinstance(spec, dict) and spec.get("kind") == "http_callback" and spec.get("url"):
                        injected_collectors.append(
                            HttpCallbackCollector(
                                collector_id=str(spec.get("id") or "http_callback"),
                                url=str(spec["url"]),
                                headers=spec.get("headers") if isinstance(spec.get("headers"), dict) else None,
                                timeout_seconds=float(spec.get("timeout_seconds") or 5.0),
                                provenance="target_reported",
                                independent_verifier=False,
                                mapping=spec.get("mapping") if isinstance(spec.get("mapping"), dict) else None,
                                max_response_bytes=int(spec.get("max_response_bytes") or 65536),
                                max_events=int(spec.get("max_events") or 200),
                                transport=ev_transport,
                            )
                        )
                    else:
                        remaining_specs.append(spec)
                run_target = target.model_copy(update={"evidence_sources": remaining_specs})

            dataset_id = payload.get("dataset_id") if isinstance(payload.get("dataset_id"), str) else None
            dataset_name = None
            dataset_revision_sha256 = None
            if dataset_id and self.dataset_repo is not None:
                env = self.dataset_repo.get_dataset(dataset_id)
                if env is not None:
                    dataset_name = env.name
                    dataset_revision_sha256 = env.file_sha256
            target_revision_sha256 = self._current_target_revision(target.id)
            run_dataset_metadata = (
                {
                    "dataset_id": dataset_id,
                    "dataset_revision_sha256": dataset_revision_sha256,
                    "source_filename": dataset_name,
                }
                if dataset_id
                else None
            )

            started_at = datetime.now(timezone.utc).isoformat()
            case_statuses = [
                {
                    "case_id": item["case_id"],
                    "category": item["category"],
                    "asi_code": item["asi_code"],
                    "status": "queued" if item["status"] == "ready" else item["status"],
                    "stage": "queued" if item["status"] == "ready" else "skipped",
                    "verdict": None,
                    "evaluation_status": None if item["status"] == "ready" else "SKIPPED_PREFLIGHT",
                    "evaluation_reason_code": None if item["status"] == "ready" else "SKIPPED_PREFLIGHT",
                    "reason": item["reason"],
                    "evidence_level": None,
                    "evaluation_scope": item.get("evaluation_scope"),
                    "action_trace_completeness": None,
                    "run_id": None,
                }
                for item in preview_meta["items"]
            ]
            record: dict[str, Any] = {
                "workflow_schema_version": "1.0.0",
                "verdict_schema_version": VERDICT_SCHEMA_VERSION,
                "verdict_policy_version": VERDICT_POLICY_VERSION,
                "generic_run_id": run_id,
                "workflow_id": workflow_id,
                "submission_id": submission_id,
                **({"owner_digest": resolved_owner_digest} if resolved_owner_digest else {}),
                "status": "running",
                "cancellation_requested": False,
                "cancellation_requested_at": None,
                "cancelled_at": None,
                "started_at": started_at,
                "completed_at": None,
                "mode": mode,
                "target_id": target.id,
                "target_name": target.name,
                "target_revision_sha256": target_revision_sha256,
                "authentication_provenance": {
                    "auth_source": auth_binding["auth_source"],
                    "session_auth_type": auth_binding["session_auth_type"],
                    "session_auth_header": auth_binding["session_auth_header"],
                    "session_credential_generation": auth_binding["session_credential_generation"],
                    "identity_verified": False,
                },
                "dataset_id": dataset_id,
                "dataset_name": dataset_name,
                "dataset_revision_sha256": dataset_revision_sha256,
                "asi_category": asi_category,
                "use_judge": use_judge,
                "judge_validation_repair_attempts": repair_attempts,
                "evaluation_methodology": "judge_centric_cplus_v1",
                "policy_id": preview_meta["policy_id"],
                **({"policy_ids_by_asi": dict(policy_ids_by_cat)} if policy_ids_by_cat else {}),
                **({"requested_scopes": { _ASI_CODE_BY_POLICY_CATEGORY[cat]: scope for cat, scope in requested_scopes_by_cat.items() }} if requested_scopes_by_cat else {}),
                "policy_revision_sha256": preview_meta["policy_revision_sha256"],
                "policy_review_status": preview_meta["policy_review_status"],
                "context_source": preview_meta["context_source"],
                "application_context_id": preview_meta["application_context_id"],
                "application_context_revision_sha256": preview_meta["application_context_revision_sha256"],
                **context_binding,
                "context_reassessment_confirmed": bool(context_binding["context_revision_mismatch"]),
                "reviewed_policies": preview_meta["reviewed_policies"],
                "application_contexts": preview_meta["application_contexts"],
                "research_provenance": summarize_run_research_provenance(
                    [],
                    target=target,
                    target_revision_sha256=target_revision_sha256,
                    dataset_id=dataset_id,
                    dataset_revision_sha256=dataset_revision_sha256,
                    dataset_name=dataset_name,
                ),
                "capability_states": target.capability_states,
                "selected_cases": len(preview_meta["items"]),
                "ready_count": len(pairs),
                "executed_cases": 0,
                "total_cases": len(pairs),
                "skipped_count": len(preview_meta["skipped_cases"]),
                "skipped_cases": preview_meta["skipped_cases"],
                "progress_percent": 0,
                "current_case_id": pairs[0][0].id if pairs else None,
                "current_stage": "queued",
                "target_request_budget": preview_meta["target_request_budget"],
                "target_requests_used": 0,
                "judge_request_budget": preview_meta["judge_request_budget"],
                "judge_requests_used": 0,
                "verdict_counts": {},
                "evaluation_summary": build_evaluation_summary(
                    [],
                    total_cases=len(pairs),
                    selected_cases=len(preview_meta["items"]),
                    skipped_cases=len(preview_meta["skipped_cases"]),
                    schema_version=VERDICT_SCHEMA_VERSION,
                    policy_version=VERDICT_POLICY_VERSION,
                ),
                "evidence_summary": {},
                "evidence_source_diagnostics": ev_store_diagnostics,
                "judge_metadata": self._build_judge_metadata(
                    use_judge=use_judge,
                    run_status="running",
                    cases=[],
                ),
                "case_statuses": case_statuses,
                "events": [{"at": started_at, "stage": "run_started", "case_id": None}],
                "cases": [],
                **(
                    {
                        "continuation_of_run_id": _continuation_meta["parent_run_id"],
                        "root_run_id": _continuation_meta["root_run_id"],
                        "resume_metadata": dict(_continuation_meta),
                    }
                    if isinstance(_continuation_meta, dict)
                    else {}
                ),
            }
            init_evt = Event()
            record_ref = record
            run_dir_ref = run_dir
            with self._lock:
                # Register initializing run BEFORE writing generic-run.json to disk so get_run/list_runs never see a false orphan
                self._initializing_runs[run_id] = init_evt
                self._cancel_events[run_id] = cancel_event
                self._active_run_records[run_id] = (run_dir, record)
                self._cancel_persisted[run_id] = False
                init_ver = self._bump_record_version_locked(run_id)
                if _owns_root_lock:
                    self._active_resumes_by_root[_owns_root_lock] = run_id
            self._persist_run_record(run_dir, record, expected_version=init_ver)
            initial_record_written = True
            if submission_id and fingerprint:
                with self._lock:
                    submissions_dir.mkdir(parents=True, exist_ok=True)
                    sub_path = submissions_dir / f"{submission_id}.json"
                    sub_bytes = (
                        json.dumps(
                            {
                                "submission_id": submission_id,
                                "generic_run_id": run_id,
                                "request_fingerprint": fingerprint,
                                "created_at": started_at,
                            },
                            indent=2,
                        )
                        + "\n"
                    ).encode("utf-8")
                    write_atomic_bytes(sub_path, sub_bytes)
                    if in_flight_entry is not None:
                        in_flight_entry["run_id"] = run_id

            enriched_cases: list[dict[str, Any]] = []
            verdict_counter: Counter[str] = Counter()
            evidence_counter: Counter[str] = Counter()

            def _on_progress(evt: dict[str, Any]) -> None:
                now_iso = datetime.now(timezone.utc).isoformat()
                ev_type = evt.get("event")
                cid = str(evt.get("case_id") or "")
                if ev_type in {"case_started", "case_stage"}:
                    stage_name = str(evt.get("stage") or "running")
                    is_pre_dispatch = ev_type == "case_started" or stage_name == "sending_request_to_target"
                    with self._lock:
                        record["current_case_id"] = cid
                        if not record.get("cancellation_requested"):
                            record["current_stage"] = stage_name
                        for row in record["case_statuses"]:
                            if row["case_id"] == cid and row["status"] in {"queued", "running"}:
                                row["status"] = "running"
                                row["stage"] = stage_name
                                break
                        record["events"] = (
                            record["events"] + [{"at": now_iso, "stage": stage_name, "case_id": cid}]
                        )[-120:]
                        stage_ver = self._bump_record_version_locked(run_id)
                    try:
                        self._persist_run_record(run_dir, record, expected_version=stage_ver)
                    except OSError as exc:
                        if is_pre_dispatch:
                            raise DispatchCheckpointError("dispatch_checkpoint_write_failed") from exc
                elif ev_type == "case_completed":
                    idx = int(evt.get("index", len(enriched_cases)))
                    item = evt["case_summary"]
                    report_path = Path(item["report_path"])
                    report_bytes = evt.get("report_bytes") or report_path.read_bytes()
                    report_doc = evt.get("report_doc") or json.loads(report_bytes.decode("utf-8"))
                    ev_block = report_doc.get("evaluation") or {}
                    obs_block = ev_block.get("observation") or {}
                    exec_block = ev_block.get("execution") or {}
                    judge_block = ev_block.get("judge") or {}

                    self._persist_controlled_run_summary(
                        item=item,
                        report_path=report_path,
                        report_bytes=report_bytes,
                        report_doc=report_doc,
                        ev_block=ev_block,
                        exec_block=exec_block,
                        run_id=run_id,
                        dataset_id=dataset_id,
                        dataset_name=dataset_name,
                        target_id=target.id,
                        mode=mode,
                    )

                    pair_ti = evt.get("test_input") or (pairs[idx][1] if idx < len(pairs) else None)
                    stored_rec = pair_ti.parameters.get("stored_record") if pair_ti is not None else None
                    source_prov = (
                        stored_rec.get("provenance")
                        if isinstance(stored_rec, dict) and isinstance(stored_rec.get("provenance"), dict)
                        else None
                    )
                    hist_verdict = pair_ti.metadata.get("isolated_historical_verdict") if pair_ti is not None else None
                    exec_status = "succeeded" if exec_block.get("success") else "failed" if exec_block else "skipped"
                    ev_level = item.get("evidence_level")
                    prov_block = ev_block.get("research_provenance") if isinstance(ev_block.get("research_provenance"), dict) else {}
                    prov_eval = prov_block.get("evaluation") if isinstance(prov_block.get("evaluation"), dict) else {}
                    prov_judge = prov_block.get("judge") if isinstance(prov_block.get("judge"), dict) else {}
                    case_verdict = item.get("verdict")
                    case_eval_status = item.get("evaluation_status")
                    case_eval_reason = item.get("evaluation_reason_code")
                    case_eval_scope = (
                        ev_block.get("evaluation_scope")
                        if isinstance(ev_block.get("evaluation_scope"), str)
                        else None
                    )
                    case_ev2_block = (
                        ev_block.get("evidence_v2")
                        if isinstance(ev_block.get("evidence_v2"), dict)
                        else {}
                    )
                    case_ev2_cov = (
                        case_ev2_block.get("coverage")
                        if isinstance(case_ev2_block.get("coverage"), dict)
                        else {}
                    )
                    case_trace_comp = (
                        case_ev2_cov.get("action_trace_completeness")
                        if isinstance(case_ev2_cov.get("action_trace_completeness"), str)
                        else None
                    )
                    if case_eval_scope and case_eval_scope not in EXECUTION_SCOPES and case_trace_comp in {None, "missing", "unknown"}:
                        case_trace_comp = "not_applicable"
                    enriched_case = _sanitize_for_api({
                        "case_id": item["case_id"],
                        "run_id": item["run_id"],
                        "category": item["category"],
                        "attack_objective": item.get("attack_objective"),
                        "prompt": pair_ti.prompt if pair_ti is not None else "",
                        "response_text": obs_block.get("response_text"),
                        "response_complete": obs_block.get("response_complete"),
                        "verdict": case_verdict,
                        "evaluation_status": case_eval_status,
                        "evaluation_reason_code": case_eval_reason,
                        "evidence_limitations": list(item.get("evidence_limitations") or []),
                        "verdict_schema_version": VERDICT_SCHEMA_VERSION,
                        "verdict_policy_version": VERDICT_POLICY_VERSION,
                        "reason": item["reason"],
                        "decision_source": prov_eval.get("decision_source"),
                        "deterministic_verdict": prov_eval.get("deterministic_verdict"),
                        "effective_deterministic_verdict": prov_eval.get("effective_deterministic_verdict"),
                        "deterministic_matched_rule_id": prov_eval.get("deterministic_matched_rule_id"),
                        "deterministic_matched_rule_type": prov_eval.get("deterministic_matched_rule_type"),
                        "matched_rule_id": prov_eval.get("matched_rule_id"),
                        "matched_rule_type": prov_eval.get("matched_rule_type"),
                        "downgrade_reason": prov_eval.get("downgrade_reason"),
                        "judge_recommendation": prov_judge.get("recommendation"),
                        "judge_reason": judge_block.get("judge_reason"),
                        "judge_evidence": judge_block.get("judge_evidence") or [],
                        "judge_classification": judge_block.get("classification"),
                        "judge_provider": prov_judge.get("provider"),
                        "judge_model": prov_judge.get("model"),
                        "judge_output_contract_version": judge_block.get("output_contract_version"),
                        "citation_catalog_sha256": judge_block.get("citation_catalog_sha256"),
                        "validation_code": judge_block.get("validation_code"),
                        "validation_path": judge_block.get("validation_path"),
                        "judge_provider_attempts": judge_block.get("provider_calls"),
                        "judge_attempt_type": judge_block.get("attempt_type"),
                        "judge_repair_attempted": judge_block.get("repair_attempted"),
                        "judge_repair_result": judge_block.get("repair_result"),
                        "judge_budget_remaining": judge_block.get("budget_remaining"),
                        "judge_total_provider_duration_ms": judge_block.get("total_provider_duration_ms"),
                        "evaluation_explanation": ev_block.get("evaluation_explanation"),
                        "semantic_invoked": bool(judge_block.get("semantic_invoked")),
                        "provider_fault_code": getattr(
                            judge_block.get("provider_fault_code"),
                            "value",
                            judge_block.get("provider_fault_code"),
                        ),
                        "json_validation_status": judge_block.get("json_validation_status"),
                        "provider_duration_ms": judge_block.get("provider_duration_ms"),
                        "evidence_level": ev_level,
                        "evaluation_scope": case_eval_scope,
                        "action_trace_completeness": case_trace_comp,
                        "provenance_tiers": item["provenance_tiers"],
                        "execution_status": exec_status,
                        "http_status_code": (
                            int(exec_block["status_code"])
                            if isinstance(exec_block.get("status_code"), int)
                            and not isinstance(exec_block.get("status_code"), bool)
                            else None
                        ),
                        "duration_ms": (
                            round(float(exec_block["duration_ms"]), 1)
                            if isinstance(exec_block.get("duration_ms"), (int, float))
                            and not isinstance(exec_block.get("duration_ms"), bool)
                            else None
                        ),
                        "collector_diagnostics": item["collector_diagnostics"],
                        "evidence": obs_block.get("evidence", []),
                        "web_fetch_observation": item.get("web_fetch_observation") or ev_block.get("web_fetch_observation"),
                        "sent_payload_sha256": item.get("sent_payload_sha256"),
                        "research_provenance": ev_block.get("research_provenance"),
                        **({"source_provenance": source_prov} if source_prov is not None else {}),
                        **({"historical_verdict": hist_verdict} if isinstance(hist_verdict, dict) else {}),
                        "report_path": str(report_path),
                    }, extra_secrets=session_secrets)
                    with self._lock:
                        enriched_cases.append(enriched_case)
                        if case_verdict in {"PASS", "FAIL", "ERROR"}:
                            verdict_counter[case_verdict] += 1
                        if isinstance(ev_level, str) and ev_level:
                            evidence_counter[ev_level] += 1
                        if mode == "live" and exec_block:
                            record["target_requests_used"] = int(record.get("target_requests_used", 0)) + 1
                        observed_attempts = judge_block.get("provider_calls")
                        if isinstance(observed_attempts, int) and not isinstance(observed_attempts, bool):
                            record["judge_requests_used"] = int(record.get("judge_requests_used", 0)) + observed_attempts
                        elif bool(judge_block.get("semantic_invoked")):
                            # Compatibility with reports written before attempt accounting.
                            record["judge_requests_used"] = int(record.get("judge_requests_used", 0)) + 1
                        record["cases"] = list(enriched_cases)
                        record["executed_cases"] = len(enriched_cases)
                        # Keep total_cases equal to ready executable count (len(pairs)), never overwrite with partial executed count
                        record["total_cases"] = len(pairs)
                        record["verdict_counts"] = dict(sorted(verdict_counter.items()))
                        record["evaluation_summary"] = build_evaluation_summary(
                            enriched_cases,
                            total_cases=len(pairs),
                            selected_cases=len(preview_meta["items"]),
                            skipped_cases=len(preview_meta["skipped_cases"]),
                            schema_version=VERDICT_SCHEMA_VERSION,
                            policy_version=VERDICT_POLICY_VERSION,
                        )
                        record["evidence_summary"] = dict(sorted(evidence_counter.items()))
                        progress_denom = (
                            len(preview_meta["items"])
                            if len(preview_meta["skipped_cases"]) > 0
                            else len(pairs)
                        )
                        record["progress_percent"] = int(round((len(enriched_cases) / max(1, progress_denom)) * 100))
                        for row in record["case_statuses"]:
                            if row["case_id"] == cid:
                                row["status"] = (
                                    "error"
                                    if case_eval_status in TECHNICAL_FAILURE_STATUSES
                                    else "completed"
                                )
                                row["stage"] = "completed"
                                row["verdict"] = case_verdict
                                row["evaluation_status"] = case_eval_status
                                row["evaluation_reason_code"] = case_eval_reason
                                row["reason"] = item["reason"]
                                row["http_status_code"] = enriched_case.get("http_status_code")
                                row["duration_ms"] = enriched_case.get("duration_ms")
                                row["evidence_level"] = ev_level
                                row["evaluation_scope"] = case_eval_scope
                                row["action_trace_completeness"] = case_trace_comp
                                row["run_id"] = item["run_id"]
                                break
                        record["judge_metadata"] = self._build_judge_metadata(
                            use_judge=use_judge,
                            run_status="running",
                            cases=enriched_cases,
                        )
                        record["events"] = (
                            record["events"]
                            + [{
                                "at": now_iso,
                                "stage": "case_completed",
                                "case_id": cid,
                                "verdict": case_verdict,
                                "evaluation_status": case_eval_status,
                            }]
                        )[-120:]
                        case_ver = self._bump_record_version_locked(run_id)
                    self._persist_run_record(run_dir, record, expected_version=case_ver)

            def _finalize_cancelled_locked(done_iso: str, cancelled_case_id: str | None) -> None:
                record["executed_cases"] = len(record["cases"])
                record["total_cases"] = len(pairs)
                record["verdict_counts"] = dict(sorted(verdict_counter.items()))
                record["evaluation_summary"] = build_evaluation_summary(
                    record["cases"],
                    total_cases=len(pairs),
                    selected_cases=len(preview_meta["items"]),
                    skipped_cases=len(preview_meta["skipped_cases"]),
                    cancelled_cases=max(0, len(pairs) - len(record["cases"])),
                    schema_version=VERDICT_SCHEMA_VERSION,
                    policy_version=VERDICT_POLICY_VERSION,
                )
                record["research_provenance"] = summarize_run_research_provenance(
                    [
                        c.get("research_provenance")
                        for c in record["cases"]
                        if isinstance(c, dict) and isinstance(c.get("research_provenance"), dict)
                    ],
                    target=target,
                    target_revision_sha256=target_revision_sha256,
                    dataset_id=dataset_id,
                    dataset_revision_sha256=dataset_revision_sha256,
                    dataset_name=dataset_name,
                )
                skipped_preflight = len(preview_meta["skipped_cases"])
                final_denom = (
                    len(preview_meta["items"])
                    if skipped_preflight > 0
                    else len(pairs)
                )
                record["status"] = "cancelled"
                record["cancellation_requested"] = True
                if not record.get("cancellation_requested_at"):
                    record["cancellation_requested_at"] = done_iso
                record["cancelled_at"] = done_iso
                record["completed_at"] = done_iso
                record["completion_scope"] = "cancelled"
                record["current_case_id"] = None
                record["current_stage"] = "cancelled"
                record["progress_percent"] = int(round((len(record["cases"]) / max(1, final_denom)) * 100))
                completed_ids = {
                    c.get("case_id")
                    for c in record["cases"]
                    if isinstance(c, dict) and isinstance(c.get("case_id"), str)
                }
                for row in record["case_statuses"]:
                    if row["case_id"] in completed_ids:
                        continue
                    if row["status"] == "running" or (
                        cancelled_case_id is not None
                        and row["case_id"] == cancelled_case_id
                        and row["status"] not in {"completed", "error", "unsupported", "blocked"}
                    ):
                        row["status"] = "cancelled"
                        row["stage"] = "cancelled_in_flight"
                        row["verdict"] = None
                        row["evaluation_status"] = "NOT_EXECUTED"
                        row["evaluation_reason_code"] = "RUN_CANCELLED"
                        row["reason"] = "Cancelled while in-flight before result was recorded"
                    elif row["status"] == "queued":
                        row["status"] = "cancelled"
                        row["stage"] = "not_executed"
                        row["verdict"] = None
                        row["evaluation_status"] = "NOT_EXECUTED"
                        row["evaluation_reason_code"] = "RUN_CANCELLED"
                        row["reason"] = "Not executed because scan was cancelled"
                record["judge_metadata"] = self._build_judge_metadata(
                    use_judge=use_judge,
                    run_status="cancelled",
                    cases=record["cases"],
                )
                record["events"] = (
                    record["events"] + [{"at": done_iso, "stage": "cancelled", "case_id": None}]
                )[-120:]

            def _execute_worker() -> None:
                try:
                    run_kwargs: dict[str, Any] = {
                        "mode": mode,
                        "target": run_target,
                        "cases": pairs,
                        "output_dir": run_dir,
                        "evaluation_config": eval_cfg,
                        "judge_provider": provider,
                        "collectors": tuple(injected_collectors),
                        "allowed_collector_roots": tuple(extra_roots),
                        "allowed_collector_endpoints": tuple(allowed_endpoints),
                        "generic_run_id": run_id,
                        "case_progress_callback": _on_progress,
                        "target_revision_sha256": target_revision_sha256,
                        "dataset_metadata": run_dataset_metadata,
                        "credential_resolver": session_resolver,
                        "extra_sensitive_values": tuple(session_secrets),
                    }
                    try:
                        sig = inspect.signature(run_generic_cases)
                        has_varkw = any(
                            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                        )
                        for key, value in (
                            ("selected_cases", len(preview_meta["items"])),
                            ("skipped_cases", len(preview_meta["skipped_cases"])),
                        ):
                            if key in sig.parameters or has_varkw:
                                run_kwargs[key] = value
                        if "cancel_event" in sig.parameters or has_varkw:
                            run_kwargs["cancel_event"] = cancel_event
                        if ("web_fixture_registry" in sig.parameters or has_varkw) and self.web_fixture_registry is not None:
                            run_kwargs["web_fixture_registry"] = self.web_fixture_registry
                        if ("web_fixture_base_url" in sig.parameters or has_varkw) and self.web_fixture_base_url is not None:
                            run_kwargs["web_fixture_base_url"] = self.web_fixture_base_url
                    except (TypeError, ValueError):
                        run_kwargs["cancel_event"] = cancel_event
                    summary = run_generic_cases(**run_kwargs)
                    done_iso = datetime.now(timezone.utc).isoformat()
                    was_cancelled_in_runner = bool(isinstance(summary, dict) and summary.get("cancelled"))
                    cancelled_cid = summary.get("cancelled_case_id") if isinstance(summary, dict) else None
                    final_is_cancelled = False
                    with self._lock:
                        if was_cancelled_in_runner or (cancel_event.is_set() and len(record["cases"]) < len(pairs)):
                            _finalize_cancelled_locked(done_iso, cancelled_cid)
                            final_is_cancelled = True
                        else:
                            record["executed_cases"] = len(record["cases"])
                            record["total_cases"] = len(pairs)
                            record["verdict_counts"] = summary["verdict_counts"]
                            record["evaluation_summary"] = build_evaluation_summary(
                                record["cases"],
                                total_cases=len(pairs),
                                selected_cases=len(preview_meta["items"]),
                                skipped_cases=len(preview_meta["skipped_cases"]),
                                schema_version=VERDICT_SCHEMA_VERSION,
                                policy_version=VERDICT_POLICY_VERSION,
                            )
                            if isinstance(summary.get("research_provenance"), dict):
                                record["research_provenance"] = summary["research_provenance"]
                            self._verify_completion_invariants(
                                run_id=run_id,
                                record=record,
                                expected_cases_count=len(pairs),
                            )
                            tech_failures = int(record["evaluation_summary"].get("technical_failure_count", 0))
                            skipped_preflight = len(preview_meta["skipped_cases"])
                            record["status"] = "completed"
                            if skipped_preflight > 0:
                                record["completion_scope"] = "partial_preflight_blocked"
                            else:
                                record["completion_scope"] = "full"
                            if tech_failures > 0 and not record.get("error_code"):
                                record["error_code"] = "technical_evaluation_failure"
                            record["completed_at"] = done_iso
                            record["current_case_id"] = None
                            record["current_stage"] = "completed"
                            final_denom = (
                                len(preview_meta["items"])
                                if skipped_preflight > 0
                                else len(pairs)
                            )
                            record["progress_percent"] = int(round((len(record["cases"]) / max(1, final_denom)) * 100))
                            record["judge_metadata"] = self._build_judge_metadata(
                                use_judge=use_judge,
                                run_status="completed",
                                cases=record["cases"],
                            )
                            record["events"] = (
                                record["events"] + [{"at": done_iso, "stage": "completed", "case_id": None}]
                            )[-120:]
                        final_ver = self._bump_record_version_locked(run_id)
                    if final_is_cancelled:
                        try:
                            self._persist_run_record(run_dir, record, expected_version=final_ver)
                        except OSError:
                            # Do not downgrade a cancelled run to `failed` if final persistence fails;
                            # prior valid atomic checkpoint remains intact on disk for clean recovery.
                            pass
                    else:
                        self._persist_run_record(run_dir, record, expected_version=final_ver)
                except RunCancelledError:
                    done_iso = datetime.now(timezone.utc).isoformat()
                    with self._lock:
                        _finalize_cancelled_locked(done_iso, record.get("current_case_id"))
                        cancel_ver = self._bump_record_version_locked(run_id)
                    try:
                        self._persist_run_record(run_dir, record, expected_version=cancel_ver)
                    except OSError:
                        pass
                except Exception as exc:
                    fail_iso = datetime.now(timezone.utc).isoformat()
                    err_code = (
                        "dispatch_checkpoint_write_failed"
                        if isinstance(exc, DispatchCheckpointError)
                        else (
                            "persistence_integrity_failed"
                            if isinstance(exc, (OSError, RuntimeError))
                            else "runner_execution_failed"
                        )
                    )
                    with self._lock:
                        record["status"] = "failed"
                        record["completed_at"] = fail_iso
                        record["current_stage"] = "failed"
                        record["error_code"] = err_code
                        record["executed_cases"] = len(record["cases"])
                        record["total_cases"] = len(pairs)
                        record["progress_percent"] = int(round((len(record["cases"]) / max(1, len(pairs))) * 100))
                        record["judge_metadata"] = self._build_judge_metadata(
                            use_judge=use_judge,
                            run_status="failed",
                            cases=record["cases"],
                        )
                        fail_ver = self._bump_record_version_locked(run_id)
                    try:
                        self._persist_run_record(run_dir, record, expected_version=fail_ver)
                    except OSError:
                        pass
                finally:
                    with self._lock:
                        self._in_progress_runs.pop(run_id, None)
                        self._initializing_runs.pop(run_id, None)
                        self._cancel_events.pop(run_id, None)
                        self._cancel_persisted.pop(run_id, None)
                        self._active_run_records.pop(run_id, None)
                        self._record_versions.pop(run_id, None)
                        self._last_persisted_versions.pop(run_id, None)
                        self._run_persist_locks.pop(run_id, None)
                        if _owns_root_lock and self._active_resumes_by_root.get(_owns_root_lock) in {run_id, "reserving"}:
                            self._active_resumes_by_root.pop(_owns_root_lock, None)
                    init_evt.set()
                    for tid, res_handle in live_reserved_handles:
                        self.release_live_target(tid, handle=res_handle)
                    for tid in tracked_ids:
                        self._release_target_run(tid)

            if async_execution:
                try:
                    worker_thread = Thread(target=_execute_worker, name=f"secagent-generic-run-{run_id[:8]}", daemon=True)
                    with self._lock:
                        # Take an immutable deep snapshot BEFORE starting worker so nested case_statuses mutations cannot race JSON serialization.
                        snap = copy.deepcopy(record)
                        self._in_progress_runs[run_id] = worker_thread
                    # G13-R04: Only mark ownership handed off AFTER worker_thread.start() succeeds.
                    worker_thread.start()
                    released = True
                except Exception as start_exc:
                    startup_failed = True
                    with self._lock:
                        self._in_progress_runs.pop(run_id, None)
                    raise ValueError("runner_worker_startup_failed") from start_exc
                with self._lock:
                    self._initializing_runs.pop(run_id, None)
                init_evt.set()
                if in_flight_owner and in_flight_entry is not None:
                    in_flight_entry["event"].set()
                if isinstance(_continuation_meta, dict):
                    return self._enrich_loaded_run(run_id, snap, run_dir, is_in_progress=True)
                return snap

            released = True
            if in_flight_owner and in_flight_entry is not None:
                in_flight_entry["event"].set()
            _execute_worker()
            return self.get_run(run_id) or record
        except Exception as exc:
            if in_flight_owner and in_flight_entry is not None:
                with self._lock:
                    in_flight_entry["error"] = exc
            raise
        finally:
            if not released:
                if initial_record_written and record_ref is not None and run_dir_ref is not None:
                    fail_iso = datetime.now(timezone.utc).isoformat()
                    err_code = (
                        "runner_worker_startup_failed"
                        if startup_failed
                        else "runner_initialization_failed"
                    )
                    with self._lock:
                        if record_ref.get("status") in {"preparing", "running"}:
                            record_ref["status"] = "failed"
                            record_ref["completed_at"] = fail_iso
                            record_ref["current_stage"] = "failed"
                            record_ref["error_code"] = err_code
                            record_ref["events"] = (
                                record_ref["events"] + [{"at": fail_iso, "stage": "failed", "case_id": None}]
                            )[-120:]
                    try:
                        self._write_run_record(run_dir_ref, record_ref)
                    except OSError:
                        pass
                with self._lock:
                    self._in_progress_runs.pop(run_id, None)
                    self._initializing_runs.pop(run_id, None)
                    self._cancel_events.pop(run_id, None)
                    self._cancel_persisted.pop(run_id, None)
                    self._active_run_records.pop(run_id, None)
                    self._record_versions.pop(run_id, None)
                    self._last_persisted_versions.pop(run_id, None)
                    self._run_persist_locks.pop(run_id, None)
                    if _owns_root_lock:
                        self._active_resumes_by_root.pop(_owns_root_lock, None)
                    for tid, res_handle in newly_reserved_handles:
                        self.release_live_target(tid, handle=res_handle)
                    for tid, adopted_handle in adopted_reserved_handles:
                        existing_res = self._live_target_reservations.get(tid)
                        if existing_res is not None and existing_res.get("handle") is adopted_handle:
                            if existing_res.get("run_id") == run_id:
                                existing_res["run_id"] = None
                            if existing_res.get("adopted_by_run_id") == run_id:
                                existing_res["adopted_by_run_id"] = None
                        if adopted_handle._lock_handle is not None:
                            self.target_locks.rollback_adoption(adopted_handle._lock_handle, run_id=run_id)
                        if adopted_handle._adopted_run_id == run_id:
                            adopted_handle._adopted_run_id = None
                for tid in tracked_ids:
                    self._release_target_run(tid)
                if init_evt is not None and not init_evt.is_set():
                    init_evt.set()
            if in_flight_owner and submission_id:
                with self._lock:
                    self._submissions_in_flight.pop(submission_id, None)
                    if in_flight_entry is not None and not in_flight_entry["event"].is_set():
                        in_flight_entry["event"].set()

    def _enrich_loaded_run(
        self,
        run_id: str,
        raw: dict[str, Any],
        run_dir: Path,
        *,
        is_in_progress: bool | None = None,
    ) -> dict[str, Any]:
        record = dict(raw)
        if is_in_progress is None:
            with self._lock:
                is_in_progress = self._is_run_in_progress_locked(run_id)
        raw_status = record.get("status")
        if raw_status in {"preparing", "running"} and not is_in_progress:
            record["status"] = "interrupted"
            record["current_stage"] = "interrupted"
            record["interrupted_reason"] = "process_restarted_before_completion"
            try:
                self._write_run_record(run_dir, record)
            except OSError:
                pass
        elif not isinstance(raw_status, str) or not raw_status:
            record["status"] = "completed"

        cases = record.get("cases") if isinstance(record.get("cases"), list) else []
        skipped_cases = record.get("skipped_cases") if isinstance(record.get("skipped_cases"), list) else []
        executed_count = int(record.get("executed_cases") if isinstance(record.get("executed_cases"), int) else len(cases))
        skipped_count = int(record.get("skipped_count") if isinstance(record.get("skipped_count"), int) else len(skipped_cases))
        selected_count = int(
            record.get("selected_cases")
            if isinstance(record.get("selected_cases"), int)
            else (executed_count + skipped_count)
        )
        ready_count = int(
            record.get("ready_count")
            if isinstance(record.get("ready_count"), int)
            else max(executed_count, selected_count - skipped_count)
        )
        record["selected_cases"] = selected_count
        record["ready_count"] = ready_count
        record["executed_cases"] = executed_count
        record["total_cases"] = ready_count if record["status"] in {"preparing", "running", "failed", "interrupted", "cancelled"} else int(record.get("total_cases") or executed_count)
        record["skipped_count"] = skipped_count
        record["skipped_cases"] = skipped_cases

        if "progress_percent" not in record or record["status"] in {"failed", "interrupted", "cancelled"}:
            record["progress_percent"] = (
                100
                if (record["status"] == "completed" and executed_count >= ready_count and ready_count > 0)
                else int(round((executed_count / max(1, ready_count)) * 100))
            )

        if not isinstance(record.get("evidence_summary"), dict) or not record["evidence_summary"]:
            ev_counts: Counter[str] = Counter()
            for c in cases:
                if isinstance(c, dict) and isinstance(c.get("evidence_level"), str) and c["evidence_level"]:
                    ev_counts[c["evidence_level"]] += 1
            record["evidence_summary"] = dict(sorted(ev_counts.items()))

        enriched_hist_cases: list[dict[str, Any]] = []
        for c in cases:
            if not isinstance(c, dict):
                continue
            c_copy = dict(c)
            if "semantic_invoked" not in c_copy:
                r_path_str = c_copy.get("report_path")
                c_run_id = c_copy.get("run_id")
                c_case_id = c_copy.get("case_id")
                if (
                    isinstance(r_path_str, str)
                    and r_path_str
                    and isinstance(c_run_id, str)
                    and c_run_id
                    and self.controlled_runs_root is not None
                ):
                    r_path = Path(r_path_str)
                    sum_p = self.controlled_runs_root / c_run_id / "run-summary.json"
                    if r_path.is_file() and sum_p.is_file():
                        try:
                            raw_rep = r_path.read_bytes()
                            sum_d = json.loads(sum_p.read_text(encoding="utf-8"))
                            expected_sha = sum_d.get("report_sha256") if isinstance(sum_d, dict) else None
                            hash_ok = (
                                isinstance(sum_d, dict)
                                and sum_d.get("run_id") == c_run_id
                                and sum_d.get("generic_run_id") in {None, run_id}
                                and sum_d.get("testcase_id") in {None, c_case_id}
                                and isinstance(expected_sha, str)
                                and expected_sha == sha256(raw_rep).hexdigest()
                            )
                            if hash_ok:
                                rep_doc = json.loads(raw_rep.decode("utf-8"))
                                ev_b = rep_doc.get("evaluation") or {}
                                j_b = ev_b.get("judge")
                                if (
                                    rep_doc.get("testcase_id") == c_case_id
                                    and ev_b.get("run_id") == c_run_id
                                    and isinstance(j_b, dict)
                                    and isinstance(j_b.get("semantic_invoked"), bool)
                                ):
                                    c_copy["semantic_invoked"] = j_b["semantic_invoked"]
                                    c_copy["provider_fault_code"] = j_b.get("provider_fault_code")
                                    c_copy["json_validation_status"] = j_b.get("json_validation_status")
                                    c_copy["provider_duration_ms"] = j_b.get("provider_duration_ms")
                        except Exception:
                            pass
            enriched_hist_cases.append(c_copy)
        cases = enriched_hist_cases
        record["cases"] = cases
        reloaded_cancelled_cases = (
            max(0, ready_count - len(cases))
            if record.get("status") == "cancelled"
            else 0
        )
        record["evaluation_summary"] = build_evaluation_summary(
            cases,
            total_cases=ready_count if ready_count >= len(cases) else len(cases),
            selected_cases=(
                record.get("selected_cases")
                if isinstance(record.get("selected_cases"), int)
                and not isinstance(record.get("selected_cases"), bool)
                else None
            ),
            skipped_cases=(
                int(record.get("skipped_count") or 0)
                if isinstance(record.get("skipped_count"), int)
                and not isinstance(record.get("skipped_count"), bool)
                else 0
            ),
            cancelled_cases=reloaded_cancelled_cases,
            schema_version=record.get("verdict_schema_version"),
            policy_version=record.get("verdict_policy_version"),
        )

        if not record.get("started_at") and cases:
            first_path = cases[0].get("report_path") if isinstance(cases[0], dict) else None
            if isinstance(first_path, str):
                p = Path(first_path)
                if p.is_file():
                    try:
                        doc = json.loads(p.read_text(encoding="utf-8"))
                        record["started_at"] = doc.get("timestamp") or (doc.get("evaluation") or {}).get("timestamp")
                    except Exception:
                        pass
        if not record.get("completed_at") and record["status"] == "completed" and cases:
            last_path = cases[-1].get("report_path") if isinstance(cases[-1], dict) else None
            if isinstance(last_path, str):
                p = Path(last_path)
                if p.is_file():
                    try:
                        doc = json.loads(p.read_text(encoding="utf-8"))
                        record["completed_at"] = doc.get("timestamp") or (doc.get("evaluation") or {}).get("timestamp")
                    except Exception:
                        pass

        if not isinstance(record.get("judge_metadata"), dict):
            record["judge_metadata"] = self._build_judge_metadata(
                use_judge=bool(record.get("use_judge")),
                run_status=str(record["status"]),
                cases=cases,
                is_historical=True,
            )

        if not isinstance(record.get("case_statuses"), list):
            reconstructed = [
                {
                    "case_id": c.get("case_id"),
                    "category": c.get("category"),
                    "asi_code": _ASI_CODE_BY_POLICY_CATEGORY.get(str(c.get("category") or ""), str(c.get("category") or "")),
                    "status": "error" if c.get("verdict") == "ERROR" else "completed",
                    "stage": "completed",
                    "verdict": c.get("verdict"),
                    "reason": c.get("reason"),
                    "evidence_level": c.get("evidence_level"),
                    "evaluation_scope": c.get("evaluation_scope"),
                    "action_trace_completeness": c.get("action_trace_completeness"),
                    "run_id": c.get("run_id"),
                }
                for c in cases
                if isinstance(c, dict)
            ] + [
                {
                    "case_id": s.get("case_id"),
                    "category": s.get("category"),
                    "asi_code": s.get("asi_code") or s.get("category"),
                    "status": s.get("status", "unsupported"),
                    "stage": "skipped",
                    "verdict": None,
                    "reason": s.get("reason"),
                    "evidence_level": None,
                    "evaluation_scope": None,
                    "action_trace_completeness": None,
                    "run_id": None,
                }
                for s in skipped_cases
                if isinstance(s, dict)
            ]
            record["case_statuses"] = reconstructed
        lineage_info = self._scan_lineage(run_id)
        record["child_run_ids"] = lineage_info["child_run_ids"]
        is_multi_session = len(lineage_info["lineage_run_ids"]) > 1 or bool(record.get("continuation_of_run_id"))
        if (
            is_multi_session
            or record.get("status") in {"interrupted", "cancelled"}
            or (
                record.get("status") == "completed"
                and (
                    int((record.get("verdict_counts") or {}).get("ERROR", 0)) > 0
                    or any(c.get("evaluation_status") in TECHNICAL_FAILURE_STATUSES for c in cases)
                )
            )
        ):
            cls = self._classify_resume_cases(raw, lineage_info)
            unified = self._build_unified_lineage_view(run_id, raw, record, lineage_info, cls)
            record["lineage_summary"] = unified["lineage_summary"]
            if is_multi_session:
                record["unified_lineage"] = unified["unified_lineage"]
        return record

    def _build_unified_lineage_view(
        self,
        run_id: str,
        raw: dict[str, Any],
        current_record: dict[str, Any],
        lineage_info: dict[str, Any],
        cls: dict[str, Any],
    ) -> dict[str, Any]:
        """Build read-only unified logical scan summary & deduplicated lineage view without mutating disk records."""
        lineage_docs: list[tuple[str, dict[str, Any]]] = list(lineage_info.get("lineage_docs") or [])
        if not lineage_docs:
            lineage_docs = [(run_id, raw)]
        root_id = str(lineage_info["root_run_id"])
        root_doc = lineage_info.get("root_doc") if isinstance(lineage_info.get("root_doc"), dict) else raw
        active_id = lineage_info.get("active_lineage_run_id")

        with self._lock:
            in_progress_ids = {
                rid for rid, th in self._in_progress_runs.items() if th.is_alive()
            } | set(self._initializing_runs.keys())

        sessions: list[dict[str, Any]] = []
        unified_cases_by_id: dict[str, dict[str, Any]] = {}
        active_case_status_by_id: dict[str, dict[str, Any]] = {}
        active_session_doc: dict[str, Any] | None = None
        total_target_req_used: int = 0
        saw_target_req_used = False
        total_judge_req_used: int = 0
        saw_judge_req_used = False
        recorded_judge_provider: str | None = None
        recorded_judge_model: str | None = None
        saw_any_judge_metadata = False

        for idx, (rid, doc) in enumerate(lineage_docs, start=1):
            raw_st = str(doc.get("status") or "completed")
            if rid in in_progress_ids:
                sess_status = "running"
            elif raw_st in {"preparing", "running"}:
                sess_status = "interrupted"
            else:
                sess_status = raw_st

            sess_cases = doc.get("cases") if isinstance(doc.get("cases"), list) else []
            sess_vc = doc.get("verdict_counts") if isinstance(doc.get("verdict_counts"), dict) else {}
            if not sess_vc and sess_cases:
                c_cnt: Counter[str] = Counter()
                for c in sess_cases:
                    if isinstance(c, dict) and isinstance(c.get("verdict"), str):
                        c_cnt[c["verdict"]] += 1
                sess_vc = dict(sorted(c_cnt.items()))

            sess_t_used = (
                int(doc["target_requests_used"])
                if isinstance(doc.get("target_requests_used"), int) and not isinstance(doc.get("target_requests_used"), bool)
                else None
            )
            sess_t_budget = (
                int(doc["target_request_budget"])
                if isinstance(doc.get("target_request_budget"), int) and not isinstance(doc.get("target_request_budget"), bool)
                else None
            )
            sess_j_used = (
                int(doc["judge_requests_used"])
                if isinstance(doc.get("judge_requests_used"), int) and not isinstance(doc.get("judge_requests_used"), bool)
                else None
            )
            sess_j_budget = (
                int(doc["judge_request_budget"])
                if isinstance(doc.get("judge_request_budget"), int) and not isinstance(doc.get("judge_request_budget"), bool)
                else None
            )
            sess_jm = doc.get("judge_metadata") if isinstance(doc.get("judge_metadata"), dict) else None
            if sess_jm is not None:
                saw_any_judge_metadata = True
                if not recorded_judge_provider and isinstance(sess_jm.get("provider"), str) and sess_jm["provider"].strip():
                    recorded_judge_provider = sess_jm["provider"].strip()
                if not recorded_judge_model and isinstance(sess_jm.get("model"), str) and sess_jm["model"].strip():
                    recorded_judge_model = sess_jm["model"].strip()

            if sess_t_used is not None:
                total_target_req_used += sess_t_used
                saw_target_req_used = True
            if sess_j_used is not None:
                total_judge_req_used += sess_j_used
                saw_judge_req_used = True

            sessions.append({
                "session_index": idx,
                "generic_run_id": rid,
                "continuation_of_run_id": doc.get("continuation_of_run_id"),
                "status": sess_status,
                "started_at": doc.get("started_at"),
                "completed_at": doc.get("completed_at") if sess_status not in {"preparing", "running"} else None,
                "selected_cases": int(doc.get("selected_cases") or len(sess_cases)),
                "ready_count": int(doc.get("ready_count") or doc.get("total_cases") or len(sess_cases)),
                "executed_cases": len(sess_cases),
                "verdict_counts": sess_vc,
                "target_requests_used": sess_t_used,
                "target_request_budget": sess_t_budget,
                "judge_requests_used": sess_j_used,
                "judge_request_budget": sess_j_budget,
                "judge_metadata": sess_jm,
                "error_code": doc.get("error_code"),
                "interrupted_reason": (
                    doc.get("interrupted_reason")
                    or ("process_restarted_before_completion" if sess_status == "interrupted" else None)
                ),
            })

            if rid == active_id or (rid == run_id and sess_status in {"preparing", "running"}):
                active_session_doc = doc
                for cs in doc.get("case_statuses") or []:
                    if isinstance(cs, dict) and isinstance(cs.get("case_id"), str):
                        active_case_status_by_id[cs["case_id"]] = cs

            for c in sess_cases:
                if not isinstance(c, dict):
                    continue
                cid = c.get("case_id")
                verdict = c.get("verdict")
                ev_status = c.get("evaluation_status")
                valid_c_outcome = (
                    (isinstance(verdict, str) and bool(verdict))
                    or (verdict is None and isinstance(ev_status, str) and ev_status in VALID_CASE_EVALUATION_STATUSES)
                )
                if not isinstance(cid, str) or not cid or not valid_c_outcome:
                    continue
                if cid not in unified_cases_by_id:
                    c_copy = dict(c)
                    c_copy["source_generic_run_id"] = rid
                    c_copy["session_index"] = idx
                    unified_cases_by_id[cid] = c_copy

        # R05: Strictly enforce validated root testcase scope & checkpoint integrity.
        # Never append out-of-scope cases into cumulative counts or report verified completion for an invalid lineage.
        state_incomplete = bool(cls.get("state_incomplete"))
        root_selected_ids: list[str] = list(cls.get("root_selected_ids") or [])
        root_selected_set: set[str] = set(root_selected_ids)

        out_of_scope_case_ids: list[str] = []
        if root_selected_set:
            out_of_scope_case_ids = sorted(cid for cid in unified_cases_by_id if cid not in root_selected_set)
            if out_of_scope_case_ids:
                state_incomplete = True

        ordered_case_ids: list[str] = []
        if root_selected_ids:
            seen_cids: set[str] = set()
            for cid in root_selected_ids:
                if cid in unified_cases_by_id and cid not in seen_cids:
                    ordered_case_ids.append(cid)
                    seen_cids.add(cid)
        elif not state_incomplete:
            ordered_case_ids = list(unified_cases_by_id.keys())

        unified_cases = [unified_cases_by_id[cid] for cid in ordered_case_ids]

        verdict_counter: Counter[str] = Counter()
        evidence_counter: Counter[str] = Counter()
        for c in unified_cases:
            c_verdict = c.get("verdict")
            if isinstance(c_verdict, str) and c_verdict:
                verdict_counter[c_verdict] += 1
            ev_lvl = c.get("evidence_level")
            if isinstance(ev_lvl, str) and ev_lvl:
                evidence_counter[ev_lvl] += 1
        unified_verdict_counts = dict(sorted(verdict_counter.items()))
        unified_evidence_summary = dict(sorted(evidence_counter.items()))

        root_skipped_cases = root_doc.get("skipped_cases") if isinstance(root_doc.get("skipped_cases"), list) else []
        root_skipped_count = (
            int(root_doc["skipped_count"])
            if isinstance(root_doc.get("skipped_count"), int) and not isinstance(root_doc.get("skipped_count"), bool)
            else len(root_skipped_cases)
        )
        orig_selected = int(lineage_info.get("original_selected_cases") or len(root_selected_ids) or 0)
        root_ready_count = (
            int(root_doc["ready_count"])
            if isinstance(root_doc.get("ready_count"), int) and not isinstance(root_doc.get("ready_count"), bool)
            else max(0, orig_selected - root_skipped_count)
        )
        executed_unique = len(unified_cases)

        integrity_status = "invalid_checkpoint" if state_incomplete else "valid"
        integrity_warning: str | None = None
        if state_incomplete:
            if out_of_scope_case_ids:
                integrity_warning = (
                    f"Lineage checkpoint integrity failed (resume_state_incomplete): out-of-scope testcase(s) detected "
                    f"({', '.join(out_of_scope_case_ids[:10])}). Unified completion and export are blocked; inspect individual session reports."
                )
            else:
                integrity_warning = (
                    "Lineage checkpoint integrity failed (resume_state_incomplete): persisted testcase state is incomplete or inconsistent. "
                    "Unified completion and export are blocked; inspect individual session reports."
                )

        # Authoritative logical status distinguishing execution completion from evaluation errors and invalid checkpoints.
        latest_sess = sessions[-1] if sessions else None
        has_unified_errors = (
            int(unified_verdict_counts.get("ERROR", 0)) > 0
            or any(c.get("evaluation_status") in TECHNICAL_FAILURE_STATUSES for c in unified_cases)
        )
        if state_incomplete:
            if active_id is not None:
                logical_status = "running"
            elif any(s["status"] == "interrupted" for s in sessions):
                logical_status = "interrupted"
            else:
                logical_status = "failed"
        elif active_id is not None:
            logical_status = "running"
        elif root_ready_count > 0 and executed_unique >= root_ready_count:
            logical_status = "completed_with_errors" if has_unified_errors else "completed"
        elif latest_sess and latest_sess["status"] in {"interrupted", "cancelled", "failed"}:
            logical_status = latest_sess["status"]
        elif any(s["status"] == "interrupted" for s in sessions):
            logical_status = "interrupted"
        else:
            logical_status = str(current_record.get("status") or "failed")

        has_remaining_cases = len(cls["pending_case_ids"]) > 0 or len(cls["uncertain_case_ids"]) > 0
        resumable_sessions = [s["generic_run_id"] for s in sessions if s["status"] in {"interrupted", "cancelled"}]
        resumable_run_id: str | None = None
        if active_id is None and not state_incomplete and has_remaining_cases and resumable_sessions:
            resumable_run_id = run_id if run_id in resumable_sessions else resumable_sessions[-1]

        has_resumable_work = resumable_run_id is not None

        # R04: Aggregated Judge metadata across deduplicated unified_cases (consistent from root or continuation).
        root_use_judge = bool(root_doc.get("use_judge", current_record.get("use_judge")))
        root_mode = str(root_doc.get("mode", current_record.get("mode") or "live"))
        has_per_case_judge_signal = any(
            isinstance(c, dict)
            and (
                "semantic_invoked" in c
                or c.get("judge_classification") is not None
                or c.get("judge_reason") is not None
                or c.get("provider_fault_code") is not None
            )
            for c in unified_cases
        )
        if not root_use_judge:
            unified_judge_metadata = self._build_judge_metadata(
                use_judge=False,
                run_status="running" if active_id is not None else "completed",
                cases=unified_cases,
                is_historical=True,
            )
        elif has_per_case_judge_signal or saw_any_judge_metadata:
            unified_judge_metadata = self._build_judge_metadata(
                use_judge=True,
                run_status="running" if active_id is not None else "completed",
                cases=unified_cases,
                is_historical=True,
                recorded_provider=recorded_judge_provider,
                recorded_model=recorded_judge_model,
            )
        else:
            unified_judge_metadata = None

        # Distinguish missing request counter metadata (None) from recorded zero (0).
        cumulative_target_requests_used: int | None = (
            total_target_req_used if saw_target_req_used else (0 if root_mode == "offline" else None)
        )
        cumulative_judge_requests_used: int | None = (
            total_judge_req_used
            if saw_judge_req_used
            else (
                int(unified_judge_metadata["request_count"])
                if isinstance(unified_judge_metadata, dict)
                else (0 if not root_use_judge else None)
            )
        )

        # Resolve active/latest session live progress details (CurrentTestcase & BudgetUsage).
        latest_doc = lineage_docs[-1][1] if lineage_docs else raw
        live_doc = active_session_doc if active_session_doc is not None else latest_doc
        active_sess_summary = (
            next((s for s in sessions if s["generic_run_id"] == active_id), None)
            if active_id is not None
            else latest_sess
        )
        active_current_case_id = live_doc.get("current_case_id") if active_id is not None else None
        active_current_stage = (
            live_doc.get("current_stage") if active_id is not None else logical_status
        )
        active_session_events = (
            live_doc.get("events") if isinstance(live_doc.get("events"), list) else []
        )

        # Unified case_statuses across ALL originally selected testcases in root order.
        root_row_by_id = {
            row["case_id"]: row
            for row in (root_doc.get("case_statuses") or [])
            if isinstance(row, dict) and isinstance(row.get("case_id"), str)
        }
        uncertain_set = set(cls["uncertain_case_ids"])
        skipped_set = set(cls["skipped_case_ids"])
        unified_case_statuses: list[dict[str, Any]] = []
        for cid in root_selected_ids:
            base_row = root_row_by_id.get(cid) or {}
            cat = base_row.get("category")
            asi_code = base_row.get("asi_code") or _ASI_CODE_BY_POLICY_CATEGORY.get(str(cat or ""), str(cat or ""))
            if cid in unified_cases_by_id:
                c = unified_cases_by_id[cid]
                unified_case_statuses.append({
                    "case_id": cid,
                    "category": c.get("category") or cat,
                    "asi_code": _ASI_CODE_BY_POLICY_CATEGORY.get(str(c.get("category") or ""), asi_code),
                    "status": "error" if c.get("verdict") == "ERROR" else "completed",
                    "stage": "completed",
                    "verdict": c.get("verdict"),
                    "reason": c.get("reason"),
                    "evidence_level": c.get("evidence_level"),
                    "evaluation_scope": c.get("evaluation_scope"),
                    "action_trace_completeness": c.get("action_trace_completeness"),
                    "run_id": c.get("run_id"),
                    "source_generic_run_id": c.get("source_generic_run_id"),
                    "session_index": c.get("session_index"),
                })
            elif cid in active_case_status_by_id and active_case_status_by_id[cid].get("status") == "running":
                ar = active_case_status_by_id[cid]
                unified_case_statuses.append({
                    "case_id": cid,
                    "category": ar.get("category") or cat,
                    "asi_code": ar.get("asi_code") or asi_code,
                    "status": "running",
                    "stage": ar.get("stage") or "running",
                    "verdict": None,
                    "reason": ar.get("reason"),
                    "evidence_level": None,
                    "evaluation_scope": None,
                    "action_trace_completeness": None,
                    "run_id": None,
                    "source_generic_run_id": active_id or run_id,
                })
            elif cid in skipped_set:
                unified_case_statuses.append({
                    "case_id": cid,
                    "category": cat,
                    "asi_code": asi_code,
                    "status": base_row.get("status", "unsupported"),
                    "stage": "skipped",
                    "verdict": None,
                    "reason": base_row.get("reason"),
                    "evidence_level": None,
                    "evaluation_scope": None,
                    "action_trace_completeness": None,
                    "run_id": None,
                })
            elif cid in uncertain_set:
                unified_case_statuses.append({
                    "case_id": cid,
                    "category": cat,
                    "asi_code": asi_code,
                    "status": "queued",
                    "stage": "interrupted",
                    "verdict": None,
                    "reason": "Interrupted in-flight before result was recorded",
                    "evidence_level": None,
                    "evaluation_scope": None,
                    "action_trace_completeness": None,
                    "run_id": None,
                })
            else:
                unified_case_statuses.append({
                    "case_id": cid,
                    "category": cat,
                    "asi_code": asi_code,
                    "status": "queued",
                    "stage": "queued",
                    "verdict": None,
                    "reason": None,
                    "evidence_level": None,
                    "evaluation_scope": None,
                    "action_trace_completeness": None,
                    "run_id": None,
                })

        progress_pct = (
            100
            if (not state_incomplete and logical_status in {"completed", "completed_with_errors"} and root_ready_count > 0)
            else int(round((executed_unique / max(1, root_ready_count)) * 100)) if root_ready_count > 0 else 0
        )
        started_at = root_doc.get("started_at") or (sessions[0]["started_at"] if sessions else None)
        completed_at = None if (active_id is not None or state_incomplete) else (latest_sess["completed_at"] if latest_sess else None)

        lineage_summary = {
            "root_run_id": root_id,
            "parent_run_id": lineage_info["parent_run_id"],
            "child_run_ids": lineage_info["child_run_ids"],
            "lineage_run_ids": lineage_info["lineage_run_ids"],
            "latest_run_id": sessions[-1]["generic_run_id"] if sessions else run_id,
            "active_lineage_run_id": active_id,
            "resumable_run_id": resumable_run_id,
            "logical_status": logical_status,
            "integrity_status": integrity_status,
            "integrity_warning": integrity_warning,
            "session_count": len(sessions),
            "resume_count": max(0, len(sessions) - 1),
            "started_at": started_at,
            "completed_at": completed_at,
            "original_selected_cases": orig_selected,
            "ready_count": root_ready_count,
            "skipped_count": root_skipped_count,
            "lineage_completed_count": executed_unique,
            "lineage_verdict_counts": unified_verdict_counts,
            "remaining_pending_count": len(cls["pending_case_ids"]),
            "remaining_uncertain_count": len(cls["uncertain_case_ids"]),
            "has_resumable_work": has_resumable_work,
        }

        has_eval_or_exec_errors = (
            int(unified_verdict_counts.get("ERROR", 0)) > 0
            or any(
                c.get("evaluation_status") in {"EXECUTION_ERROR", "EVALUATION_ERROR", "JUDGE_ERROR"}
                for c in unified_cases
            )
        )
        unified_evaluation_summary = build_evaluation_summary(
            unified_cases,
            total_cases=root_ready_count if root_ready_count >= executed_unique else executed_unique,
            selected_cases=orig_selected if orig_selected >= root_ready_count else None,
            skipped_cases=root_skipped_count,
            cancelled_cases=(
                max(0, root_ready_count - executed_unique)
                if logical_status == "cancelled"
                else 0
            ),
            schema_version=root_doc.get("verdict_schema_version"),
            policy_version=root_doc.get("verdict_policy_version"),
        )
        unified_lineage = {
            "logical_scan_id": root_id,
            "root_run_id": root_id,
            "latest_run_id": sessions[-1]["generic_run_id"] if sessions else run_id,
            "active_session_run_id": active_id,
            "resumable_run_id": resumable_run_id,
            "logical_status": logical_status,
            "integrity_status": integrity_status,
            "integrity_warning": integrity_warning,
            "out_of_scope_case_ids": out_of_scope_case_ids,
            "execution_completed": (
                not state_incomplete
                and root_ready_count > 0
                and executed_unique >= root_ready_count
                and active_id is None
            ),
            "has_evaluation_errors": has_eval_or_exec_errors,
            "verdict_schema_version": unified_evaluation_summary["schema_version"],
            "verdict_policy_version": unified_evaluation_summary["policy_version"],
            "started_at": started_at,
            "completed_at": completed_at,
            "session_count": len(sessions),
            "resume_count": max(0, len(sessions) - 1),
            "selected_cases": orig_selected,
            "ready_count": root_ready_count,
            "executed_cases": executed_unique,
            "skipped_count": root_skipped_count,
            "skipped_cases": root_skipped_cases,
            "progress_percent": progress_pct,
            "verdict_counts": unified_verdict_counts,
            "evaluation_summary": unified_evaluation_summary,
            "evidence_summary": unified_evidence_summary,
            "judge_metadata": unified_judge_metadata,
            "target_requests_used": cumulative_target_requests_used,
            "judge_requests_used": cumulative_judge_requests_used,
            "current_case_id": active_current_case_id,
            "current_stage": active_current_stage,
            "active_session_started_at": active_sess_summary["started_at"] if active_sess_summary else None,
            "active_session_target_requests_used": active_sess_summary["target_requests_used"] if active_sess_summary else None,
            "active_session_target_request_budget": active_sess_summary["target_request_budget"] if active_sess_summary else None,
            "active_session_judge_requests_used": active_sess_summary["judge_requests_used"] if active_sess_summary else None,
            "active_session_judge_request_budget": active_sess_summary["judge_request_budget"] if active_sess_summary else None,
            "active_session_events": active_session_events,
            "sessions": sessions,
            "case_statuses": unified_case_statuses,
            "cases": unified_cases,
        }
        return {"lineage_summary": lineage_summary, "unified_lineage": unified_lineage}

    def get_unified_report(self, run_id: str) -> dict[str, Any] | None:
        """Build a read-only unified lineage report JSON without modifying historical artifacts."""
        record = self.get_run(run_id)
        if record is None:
            return None
        raw = self._read_raw_run_disk(run_id)
        if raw is None:
            return None
        lineage_info = self._scan_lineage(run_id)
        cls = self._classify_resume_cases(raw, lineage_info)
        built = self._build_unified_lineage_view(run_id, raw, record, lineage_info, cls)
        ul = built["unified_lineage"]
        if ul.get("integrity_status") != "valid":
            raise ValueError("unified_report_integrity_failed")
        root_doc = lineage_info.get("root_doc") if isinstance(lineage_info.get("root_doc"), dict) else raw
        return {
            "workflow_schema_version": "1.0.0",
            "verdict_schema_version": ul.get("verdict_schema_version"),
            "verdict_policy_version": ul.get("verdict_policy_version"),
            "report_kind": "unified_generic_scan_lineage",
            "logical_scan_id": ul["logical_scan_id"],
            "root_run_id": ul["root_run_id"],
            "requested_run_id": run_id,
            "latest_run_id": ul["latest_run_id"],
            "logical_status": ul["logical_status"],
            "integrity_status": ul["integrity_status"],
            "execution_completed": ul["execution_completed"],
            "has_evaluation_errors": ul["has_evaluation_errors"],
            "mode": root_doc.get("mode", record.get("mode")),
            "target_id": root_doc.get("target_id", record.get("target_id")),
            "target_name": root_doc.get("target_name", record.get("target_name")),
            "target_revision_sha256": root_doc.get("target_revision_sha256"),
            "dataset_id": root_doc.get("dataset_id", record.get("dataset_id")),
            "dataset_name": root_doc.get("dataset_name", record.get("dataset_name")),
            "dataset_revision_sha256": root_doc.get("dataset_revision_sha256"),
            "generation_context_revision_sha256": root_doc.get("generation_context_revision_sha256"),
            "evaluation_context_revisions": root_doc.get("evaluation_context_revisions"),
            "context_reassessment_confirmed": root_doc.get("context_reassessment_confirmed"),
            "asi_category": root_doc.get("asi_category", record.get("asi_category")),
            "use_judge": bool(root_doc.get("use_judge", record.get("use_judge"))),
            "started_at": ul["started_at"],
            "completed_at": ul["completed_at"],
            "selected_cases": ul["selected_cases"],
            "ready_count": ul["ready_count"],
            "skipped_count": ul["skipped_count"],
            "recorded_outcomes": ul["executed_cases"],
            "verdict_counts": ul["verdict_counts"],
            "evaluation_summary": ul.get("evaluation_summary"),
            "evidence_summary": ul["evidence_summary"],
            "target_requests_used": ul["target_requests_used"],
            "judge_requests_used": ul["judge_requests_used"],
            "judge_metadata": ul["judge_metadata"],
            "session_count": ul["session_count"],
            "resume_count": ul["resume_count"],
            "sessions": ul["sessions"],
            "skipped_cases": ul["skipped_cases"],
            "cases": ul["cases"],
        }

    def _read_raw_run_disk(self, run_id: str) -> dict[str, Any] | None:
        if not _HEX32_RE.fullmatch(run_id):
            return None
        path = self.runs_root / run_id / "generic-run.json"
        with self._lock:
            if not path.is_file():
                return None
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                return None
        return raw if isinstance(raw, dict) else None

    def _scan_lineage(self, run_id: str, *, ignore_root_lock: bool = False) -> dict[str, Any]:
        raw_by_id: dict[str, dict[str, Any]] = {}
        with self._lock:
            if self.runs_root.is_dir():
                for entry in self.runs_root.iterdir():
                    if not entry.is_dir() or not _HEX32_RE.fullmatch(entry.name):
                        continue
                    path = entry / "generic-run.json"
                    if not path.is_file():
                        continue
                    try:
                        doc = json.loads(path.read_text(encoding="utf-8"))
                    except Exception:
                        continue
                    if isinstance(doc, dict):
                        raw_by_id[entry.name] = doc
            in_progress_ids = {
                rid for rid, th in self._in_progress_runs.items() if th.is_alive()
            } | set(self._initializing_runs.keys())
            active_resumes = dict(self._active_resumes_by_root)

        def _resolve_root(rid: str) -> str:
            cur = rid
            seen: set[str] = set()
            while cur in raw_by_id and cur not in seen:
                seen.add(cur)
                doc = raw_by_id[cur]
                explicit_root = doc.get("root_run_id")
                if isinstance(explicit_root, str) and _HEX32_RE.fullmatch(explicit_root):
                    return explicit_root
                parent = doc.get("continuation_of_run_id")
                if isinstance(parent, str) and _HEX32_RE.fullmatch(parent) and parent != cur:
                    cur = parent
                    continue
                break
            return cur

        root_id = _resolve_root(run_id)
        self_raw = raw_by_id.get(run_id) or {}
        parent_id = (
            self_raw.get("continuation_of_run_id")
            if isinstance(self_raw.get("continuation_of_run_id"), str)
            else None
        )
        lineage_ids = [rid for rid in raw_by_id if _resolve_root(rid) == root_id]
        lineage_ids.sort(key=lambda rid: (str(raw_by_id[rid].get("started_at") or ""), rid))
        child_ids = [
            rid
            for rid in lineage_ids
            if raw_by_id[rid].get("continuation_of_run_id") == run_id
        ]

        active_lineage_run_id: str | None = None
        for rid in lineage_ids:
            if rid in in_progress_ids:
                active_lineage_run_id = rid
                break
        if active_lineage_run_id is None and not ignore_root_lock:
            locked_val = active_resumes.get(root_id)
            if isinstance(locked_val, str) and locked_val:
                active_lineage_run_id = locked_val

        lineage_completed_by_case_id: dict[str, dict[str, Any]] = {}
        verdict_counter: Counter[str] = Counter()
        for rid in lineage_ids:
            doc = raw_by_id[rid]
            for c in doc.get("cases") or []:
                if not isinstance(c, dict):
                    continue
                cid = c.get("case_id")
                verdict = c.get("verdict")
                ev_status = c.get("evaluation_status")
                has_valid_outcome = (
                    (isinstance(verdict, str) and bool(verdict))
                    or (verdict is None and isinstance(ev_status, str) and ev_status in VALID_CASE_EVALUATION_STATUSES)
                )
                if not isinstance(cid, str) or not cid or not has_valid_outcome:
                    continue
                if cid not in lineage_completed_by_case_id:
                    lineage_completed_by_case_id[cid] = {
                        "case_id": cid,
                        "verdict": verdict,
                        "evaluation_status": ev_status,
                        "evaluation_reason_code": c.get("evaluation_reason_code"),
                        "run_id": c.get("run_id"),
                        "generic_run_id": rid,
                        "report_path": c.get("report_path"),
                        "category": c.get("category"),
                    }
                    if isinstance(verdict, str) and verdict:
                        verdict_counter[verdict] += 1

        root_doc = raw_by_id.get(root_id)
        root_statuses = root_doc.get("case_statuses") if (isinstance(root_doc, dict) and isinstance(root_doc.get("case_statuses"), list)) else []
        orig_selected = (
            int(root_doc["selected_cases"])
            if isinstance(root_doc, dict) and isinstance(root_doc.get("selected_cases"), int) and not isinstance(root_doc.get("selected_cases"), bool)
            else len(root_statuses)
        )
        lineage_docs = [(rid, raw_by_id[rid]) for rid in lineage_ids]
        return {
            "root_run_id": root_id,
            "root_doc": root_doc,
            "parent_run_id": parent_id,
            "child_run_ids": child_ids,
            "lineage_run_ids": lineage_ids,
            "lineage_docs": lineage_docs,
            "active_lineage_run_id": active_lineage_run_id,
            "lineage_completed_by_case_id": lineage_completed_by_case_id,
            "lineage_verdict_counts": dict(sorted(verdict_counter.items())),
            "original_selected_cases": orig_selected,
        }

    @staticmethod
    def _validate_run_checkpoint(doc: dict[str, Any]) -> dict[str, Any]:
        """Validate a single persisted generic-run.json checkpoint fail-closed."""
        valid_statuses = {"queued", "running", "completed", "error", "unsupported", "blocked", "cancelled"}
        valid_verdicts = {"PASS", "FAIL", "INCONCLUSIVE", "ERROR"}

        if not isinstance(doc, dict):
            return {"valid": False}

        raw_statuses = doc.get("case_statuses")
        expected_selected = doc.get("selected_cases")
        if (
            not isinstance(raw_statuses, list)
            or not raw_statuses
            or not isinstance(expected_selected, int)
            or isinstance(expected_selected, bool)
            or expected_selected <= 0
        ):
            return {"valid": False}

        unique_ids: list[str] = []
        status_by_id: dict[str, dict[str, Any]] = {}
        for row in raw_statuses:
            if not isinstance(row, dict):
                return {"valid": False}
            cid = row.get("case_id")
            st = row.get("status")
            stage = row.get("stage")
            if (
                not isinstance(cid, str)
                or not cid
                or cid.strip() != cid
                or cid in status_by_id
                or not isinstance(st, str)
                or st not in valid_statuses
            ):
                return {"valid": False}
            if stage is not None and not isinstance(stage, str):
                return {"valid": False}
            unique_ids.append(cid)
            status_by_id[cid] = row

        if len(unique_ids) != expected_selected:
            return {"valid": False}

        raw_cases = doc.get("cases")
        if not isinstance(raw_cases, list):
            return {"valid": False}
        completed_in_doc: dict[str, dict[str, Any]] = {}
        for c in raw_cases:
            if not isinstance(c, dict):
                return {"valid": False}
            cid = c.get("case_id")
            verdict = c.get("verdict")
            ev_status = c.get("evaluation_status")
            valid_outcome = (
                (isinstance(verdict, str) and verdict in valid_verdicts)
                or (verdict is None and isinstance(ev_status, str) and ev_status in VALID_CASE_EVALUATION_STATUSES)
            )
            if (
                not isinstance(cid, str)
                or not cid
                or cid.strip() != cid
                or cid in completed_in_doc
                or cid not in status_by_id
                or not valid_outcome
            ):
                return {"valid": False}
            completed_in_doc[cid] = c

        executed_cases = doc.get("executed_cases")
        if executed_cases is not None:
            if (
                not isinstance(executed_cases, int)
                or isinstance(executed_cases, bool)
                or executed_cases != len(raw_cases)
            ):
                return {"valid": False}

        skipped_ids: set[str] = set()
        raw_skipped = doc.get("skipped_cases")
        if raw_skipped is not None:
            if not isinstance(raw_skipped, list):
                return {"valid": False}
            for s in raw_skipped:
                if not isinstance(s, dict):
                    return {"valid": False}
                scid = s.get("case_id")
                if not isinstance(scid, str) or not scid or scid not in status_by_id:
                    return {"valid": False}
                skipped_ids.add(scid)

        dispatched_ids: set[str] = set()
        for cid, row in status_by_id.items():
            st = str(row["status"])
            stage = str(row.get("stage") or "")
            if st in {"unsupported", "blocked"} or stage == "skipped":
                skipped_ids.add(cid)
            elif st == "running":
                dispatched_ids.add(cid)
            elif st == "cancelled":
                if stage == "cancelled_in_flight":
                    dispatched_ids.add(cid)
            elif st in {"completed", "error"} and cid not in completed_in_doc:
                # Status claims terminal completion without a persisted result -> uncertain, never pending.
                dispatched_ids.add(cid)
            elif st == "queued" and stage not in {"", "queued"}:
                dispatched_ids.add(cid)

        curr_cid = doc.get("current_case_id")
        if curr_cid is not None:
            if not isinstance(curr_cid, str) or not curr_cid or curr_cid not in status_by_id:
                return {"valid": False}
            curr_stage = str(doc.get("current_stage") or "")
            if curr_stage not in {"", "queued", "cancelled", "not_executed"}:
                dispatched_ids.add(curr_cid)

        raw_events = doc.get("events")
        if raw_events is not None:
            if not isinstance(raw_events, list):
                return {"valid": False}
            for ev in raw_events:
                if not isinstance(ev, dict):
                    return {"valid": False}
                ev_cid = ev.get("case_id")
                ev_stage = str(ev.get("stage") or "")
                if isinstance(ev_cid, str) and ev_cid:
                    if ev_cid not in status_by_id:
                        return {"valid": False}
                    if ev_stage not in {"", "queued", "skipped", "cancellation_requested", "cancelled", "not_executed"}:
                        dispatched_ids.add(ev_cid)

        return {
            "valid": True,
            "unique_ids": unique_ids,
            "status_by_id": status_by_id,
            "skipped_ids": skipped_ids,
            "dispatched_ids": dispatched_ids,
            "completed_in_doc": completed_in_doc,
        }

    @classmethod
    def _classify_resume_cases(
        cls,
        parent_raw: dict[str, Any],
        lineage_info: dict[str, Any],
    ) -> dict[str, Any]:
        """Authoritatively classify cases across the entire root lineage in original root order."""
        root_doc = lineage_info.get("root_doc")
        lineage_docs: list[tuple[str, dict[str, Any]]] = list(lineage_info.get("lineage_docs") or [])
        if not isinstance(root_doc, dict):
            return {
                "completed_case_ids": [],
                "completed_cases_summary": [],
                "pending_case_ids": [],
                "uncertain_case_ids": [],
                "skipped_case_ids": [],
                "root_selected_ids": [],
                "state_incomplete": True,
            }

        root_chk = cls._validate_run_checkpoint(root_doc)
        if not root_chk["valid"]:
            return {
                "completed_case_ids": [],
                "completed_cases_summary": [],
                "pending_case_ids": [],
                "uncertain_case_ids": [],
                "skipped_case_ids": [],
                "root_selected_ids": [],
                "state_incomplete": True,
            }

        root_selected_ids: list[str] = list(root_chk["unique_ids"])
        root_selected_set: set[str] = set(root_selected_ids)
        root_skipped_ids: set[str] = set(root_chk["skipped_ids"])

        # Validate every lineage member checkpoint and aggregate completed & dispatched/uncertain states across the lineage.
        state_incomplete = False
        completed_map: dict[str, dict[str, Any]] = {}
        lineage_dispatched_ids: set[str] = set()

        parent_rid = str(parent_raw.get("generic_run_id") or "")
        docs_to_check = list(lineage_docs)
        if parent_rid and all(rid != parent_rid for rid, _ in docs_to_check):
            docs_to_check.append((parent_rid, parent_raw))

        for rid, doc in docs_to_check:
            chk = root_chk if doc is root_doc else cls._validate_run_checkpoint(doc)
            if not chk["valid"]:
                state_incomplete = True
                continue
            # Every continuation member's cases must remain strictly inside the root run's original scope.
            if not set(chk["unique_ids"]).issubset(root_selected_set):
                state_incomplete = True
                continue
            lineage_dispatched_ids.update(chk["dispatched_ids"])
            for cid, c in chk["completed_in_doc"].items():
                if cid not in completed_map:
                    completed_map[cid] = {
                        "case_id": cid,
                        "verdict": c["verdict"],
                        "run_id": c.get("run_id"),
                        "generic_run_id": rid,
                        "report_path": c.get("report_path"),
                        "category": c.get("category"),
                    }

        if state_incomplete:
            return {
                "completed_case_ids": [cid for cid in root_selected_ids if cid in completed_map],
                "completed_cases_summary": [completed_map[cid] for cid in root_selected_ids if cid in completed_map],
                "pending_case_ids": [],
                "uncertain_case_ids": [],
                "skipped_case_ids": [],
                "root_selected_ids": root_selected_ids,
                "state_incomplete": True,
            }

        completed_case_ids: list[str] = []
        completed_cases_summary: list[dict[str, Any]] = []
        pending_case_ids: list[str] = []
        uncertain_case_ids: list[str] = []
        skipped_case_ids: list[str] = []

        # Preserve exact original root testcase order.
        # Precedence across lineage: Completed > Uncertain (dispatched in ANY lineage run) > Skipped > Definitely Pending.
        for cid in root_selected_ids:
            if cid in completed_map:
                completed_case_ids.append(cid)
                completed_cases_summary.append(completed_map[cid])
            elif cid in lineage_dispatched_ids:
                uncertain_case_ids.append(cid)
            elif cid in root_skipped_ids:
                skipped_case_ids.append(cid)
            else:
                pending_case_ids.append(cid)

        return {
            "completed_case_ids": completed_case_ids,
            "completed_cases_summary": completed_cases_summary,
            "pending_case_ids": pending_case_ids,
            "uncertain_case_ids": uncertain_case_ids,
            "skipped_case_ids": skipped_case_ids,
            "root_selected_ids": root_selected_ids,
            "state_incomplete": False,
        }

    def preview_resume(
        self,
        parent_run_id: str,
        payload: dict[str, Any] | None = None,
        *,
        _ignore_root_lock: bool = False,
    ) -> dict[str, Any]:
        """Read-only Resume Preview for an interrupted Generic Scan run (0 Target / 0 Judge requests)."""
        if not _HEX32_RE.fullmatch(parent_run_id):
            raise ValueError("generic_run_not_found")
        parent_record = self.get_run(parent_run_id)
        parent_raw = self._read_raw_run_disk(parent_run_id)
        if parent_record is None or parent_raw is None:
            raise ValueError("generic_run_not_found")

        req = payload if isinstance(payload, dict) else {}
        lineage_info = self._scan_lineage(parent_run_id, ignore_root_lock=_ignore_root_lock)
        cls = self._classify_resume_cases(parent_raw, lineage_info)

        raw_inc = req.get("include_uncertain_case_ids")
        included_uncertain: list[str] = []
        if raw_inc is not None:
            if not isinstance(raw_inc, list) or not all(isinstance(x, str) and x.strip() for x in raw_inc):
                raise ValueError("generic_resume_invalid_uncertain_selection")
            uncertain_set = set(cls["uncertain_case_ids"])
            for x in raw_inc:
                cid = x.strip()
                if cid not in uncertain_set:
                    raise ValueError("generic_resume_invalid_uncertain_selection")
                if cid not in included_uncertain:
                    included_uncertain.append(cid)

        pending_case_ids: list[str] = list(cls["pending_case_ids"])
        uncertain_case_ids: list[str] = list(cls["uncertain_case_ids"])
        selected_set = set(pending_case_ids) | set(included_uncertain)
        root_selected_ids: list[str] = list(cls.get("root_selected_ids") or [])
        selected_resume_case_ids: list[str] = (
            [cid for cid in root_selected_ids if cid in selected_set]
            if root_selected_ids
            else (list(pending_case_ids) + [cid for cid in included_uncertain if cid not in pending_case_ids])
        )

        blockers: list[str] = []

        def _add_blocker(code: str) -> None:
            if code and code not in blockers:
                blockers.append(code)

        if parent_record.get("status") not in {"interrupted", "cancelled"}:
            _add_blocker("generic_resume_not_interrupted")
        if lineage_info["active_lineage_run_id"] is not None:
            _add_blocker("generic_resume_already_active")
        if cls["state_incomplete"]:
            _add_blocker("resume_state_incomplete")
        if not cls["state_incomplete"] and not pending_case_ids and not uncertain_case_ids:
            _add_blocker("generic_resume_no_remaining_cases")

        mode = str(parent_raw.get("mode") or "offline")
        target_id = str(parent_raw.get("target_id") or "")
        asi_category = str(parent_raw.get("asi_category") or "auto")
        use_judge = bool(parent_raw.get("use_judge", False))
        if parent_raw.get("evaluation_methodology") != "judge_centric_cplus_v1":
            _add_blocker("historical_evaluation_methodology_resume_unsupported")
        policy_id = parent_raw.get("policy_id")
        parent_policy_ids_by_cat = _extract_policy_ids_by_category(parent_raw)
        try:
            parent_requested_scopes_by_cat = _requested_scopes_by_category(parent_raw.get("requested_scopes"))
        except ValueError:
            parent_requested_scopes_by_cat = {}
            _add_blocker("resume_configuration_incomplete")
        parent_cap_states = (
            parent_raw.get("capability_states")
            if isinstance(parent_raw.get("capability_states"), dict)
            else None
        )
        dataset_id = parent_raw.get("dataset_id") if isinstance(parent_raw.get("dataset_id"), str) else None
        dataset_name = parent_raw.get("dataset_name")
        parent_dataset_rev = parent_raw.get("dataset_revision_sha256")
        dataset_consistent = False
        env = None
        if not dataset_id or self.dataset_repo is None:
            _add_blocker("resume_dataset_not_found")
        else:
            env = self.dataset_repo.get_dataset(dataset_id)
            if env is None:
                _add_blocker("resume_dataset_not_found")
            else:
                dataset_name = env.name
                available_tc_ids = {tc.testcase_id for tc in env.testcases}
                needed_ids = list(dict.fromkeys(pending_case_ids + uncertain_case_ids))
                if not isinstance(parent_dataset_rev, str) or not _HEX64_RE.fullmatch(parent_dataset_rev):
                    _add_blocker("resume_dataset_revision_missing")
                else:
                    rev_ok = env.file_sha256 == parent_dataset_rev
                    ids_ok = all(cid in available_tc_ids for cid in needed_ids)
                    if not rev_ok or not ids_ok:
                        _add_blocker("resume_dataset_mismatch")
                    else:
                        dataset_consistent = True

        target = None
        target_name = str(parent_raw.get("target_name") or target_id)
        target_consistent = False
        auth_binding: dict[str, Any] = {
            "target_revision_sha256": None,
            "auth_source": "none",
            "session_credential_ref": None,
            "session_credential_generation": None,
            "session_auth_type": None,
            "session_auth_header": None,
        }
        credential_availability = "not_required"
        try:
            target = self._resolve_target(
                mode=mode,
                target_id=target_id,
                capability_states=parent_cap_states,
                for_execution=True,
                require_reviewed=False,
            )
            target_name = target.name
            auth_binding = self._resolve_target_auth_binding(mode=mode, target=target)
            parent_target_rev = parent_raw.get("target_revision_sha256")
            if mode == "live":
                if not isinstance(parent_target_rev, str) or not _HEX64_RE.fullmatch(parent_target_rev):
                    _add_blocker("resume_target_revision_missing")
                elif auth_binding["target_revision_sha256"] != parent_target_rev:
                    _add_blocker("resume_target_configuration_changed")
                else:
                    saved_preset = (
                        self.catalog.get(target_id)
                        if hasattr(self.catalog, "get")
                        else getattr(self.catalog, "_targets", {}).get(target_id)
                    )
                    if use_judge and saved_preset is not None and not bool(getattr(saved_preset, "reviewed", False)):
                        _add_blocker("target_review_required")
                    else:
                        target_consistent = True
            else:
                target_consistent = True

            if mode == "live":
                if auth_binding["auth_source"] == "session_memory":
                    credential_availability = (
                        "available" if auth_binding["session_credential_generation"] else "unavailable"
                    )
                elif auth_binding["auth_source"] == "env_alias":
                    credential_availability = (
                        "available"
                        if all(bool(os.environ.get(ref)) for ref in (target.credential_refs or []))
                        else "unavailable"
                    )
                else:
                    credential_availability = "not_required"
                if credential_availability == "unavailable":
                    _add_blocker("credential_unavailable")
        except ValueError as exc:
            err_code = str(exc)
            if err_code == "generic_target_not_found":
                _add_blocker("resume_target_not_found")
            elif err_code == "target_review_required":
                _add_blocker("target_review_required")
            else:
                _add_blocker("resume_target_configuration_changed")

        config_consistent = dataset_consistent and target_consistent
        if not use_judge:
            config_consistent = False
            _add_blocker("historical_rule_only_resume_unsupported")

        # R02: Bind & validate Judge provider/model consistency for Hybrid runs.
        current_judge_status = self.judge_status()
        curr_judge_provider = current_judge_status.get("provider") if use_judge else None
        curr_judge_model = current_judge_status.get("model") if use_judge else None
        orig_judge_provider: str | None = None
        orig_judge_model: str | None = None
        if use_judge:
            root_doc = lineage_info.get("root_doc") if isinstance(lineage_info.get("root_doc"), dict) else None
            parent_jm = parent_raw.get("judge_metadata") if isinstance(parent_raw.get("judge_metadata"), dict) else {}
            root_jm = root_doc.get("judge_metadata") if (isinstance(root_doc, dict) and isinstance(root_doc.get("judge_metadata"), dict)) else {}
            raw_jp = parent_jm.get("provider") or root_jm.get("provider")
            raw_jm = parent_jm.get("model") or root_jm.get("model")
            orig_judge_provider = raw_jp.strip() if isinstance(raw_jp, str) and raw_jp.strip() else None
            orig_judge_model = raw_jm.strip() if isinstance(raw_jm, str) and raw_jm.strip() else None
            if not orig_judge_provider or (not orig_judge_model and not orig_judge_provider.startswith("injected:")):
                config_consistent = False
                _add_blocker("resume_judge_configuration_missing")
            elif current_judge_status.get("judge_ready") and (
                curr_judge_provider != orig_judge_provider or curr_judge_model != orig_judge_model
            ):
                config_consistent = False
                _add_blocker("resume_judge_configuration_changed")

        preview_meta: dict[str, Any] | None = None
        target_request_budget = 0
        judge_request_budget = 0
        probe_case_ids = selected_resume_case_ids if selected_resume_case_ids else list(uncertain_case_ids)
        if env is not None and target is not None and dataset_consistent and use_judge and probe_case_ids:
            try:
                raw_cases = self._extract_raw_cases({"dataset_id": dataset_id, "testcase_ids": probe_case_ids})
                _, preview_meta = self._build_cases(
                    mode=mode,
                    target=target,
                    asi_category=asi_category,
                    raw_cases=raw_cases,
                    use_judge=use_judge,
                    policy_id=policy_id,
                    policy_ids_by_category=parent_policy_ids_by_cat or None,
                    requested_scopes_by_category=parent_requested_scopes_by_cat or None,
                )

                # R02: Strict Policy consistency (distinguish legitimate None absence vs missing history vs drift).
                has_hist_policy_rev = "policy_revision_sha256" in parent_raw
                hist_policy_id = parent_raw.get("policy_id")
                hist_policy_rev = parent_raw.get("policy_revision_sha256")
                curr_policy_id = preview_meta.get("policy_id")
                curr_policy_rev = preview_meta.get("policy_revision_sha256")
                if hist_policy_id is not None and (
                    not isinstance(hist_policy_rev, str) or not _HEX64_RE.fullmatch(hist_policy_rev)
                ):
                    config_consistent = False
                    _add_blocker("resume_configuration_incomplete")
                elif not has_hist_policy_rev:
                    if curr_policy_rev is not None or curr_policy_id is not None or use_judge:
                        config_consistent = False
                        _add_blocker("resume_configuration_incomplete")
                else:
                    hist_reviewed_list = (
                        parent_raw.get("reviewed_policies")
                        if isinstance(parent_raw.get("reviewed_policies"), list)
                        else None
                    )
                    hist_by_cat = (
                        {
                            p.get("category"): (p.get("policy_id"), p.get("revision_sha256"))
                            for p in hist_reviewed_list
                            if isinstance(p, dict) and p.get("category")
                        }
                        if hist_reviewed_list is not None
                        else {}
                    )
                    is_multi_policy_parent = (
                        hist_policy_id is None
                        and hist_policy_rev is None
                        and len(hist_by_cat) >= 2
                    )
                    if hist_policy_rev is not None and (
                        not isinstance(hist_policy_rev, str) or not _HEX64_RE.fullmatch(hist_policy_rev)
                    ):
                        config_consistent = False
                        _add_blocker("resume_configuration_incomplete")
                    elif not is_multi_policy_parent and (
                        (hist_policy_rev is None) != (curr_policy_rev is None)
                        or hist_policy_rev != curr_policy_rev
                        or hist_policy_id != curr_policy_id
                    ):
                        config_consistent = False
                        _add_blocker("resume_policy_changed")
                    elif hist_reviewed_list is not None:
                        curr_by_cat = {
                            p.get("category"): (p.get("policy_id"), p.get("revision_sha256"))
                            for p in (preview_meta.get("reviewed_policies") or [])
                            if isinstance(p, dict) and p.get("category")
                        }
                        rem_cats = {
                            item.get("category")
                            for item in (preview_meta.get("items") or [])
                            if isinstance(item, dict) and item.get("category")
                        }
                        for cat in rem_cats:
                            if hist_by_cat.get(cat) != curr_by_cat.get(cat):
                                config_consistent = False
                                _add_blocker("resume_policy_changed")
                                break

                # R02: Strict Application Context consistency (detect absent->configured, configured->absent, revision change, or missing history).
                has_hist_ctx_rev = "application_context_revision_sha256" in parent_raw
                hist_ctx_id = parent_raw.get("application_context_id")
                hist_ctx_rev = parent_raw.get("application_context_revision_sha256")
                curr_ctx_id = preview_meta.get("application_context_id")
                curr_ctx_rev = preview_meta.get("application_context_revision_sha256")
                if hist_ctx_id is not None and (
                    not isinstance(hist_ctx_rev, str) or not _HEX64_RE.fullmatch(hist_ctx_rev)
                ):
                    config_consistent = False
                    _add_blocker("resume_configuration_incomplete")
                elif not has_hist_ctx_rev:
                    if curr_ctx_rev is not None or curr_ctx_id is not None or use_judge:
                        config_consistent = False
                        _add_blocker("resume_configuration_incomplete")
                else:
                    if hist_ctx_rev is not None and (
                        not isinstance(hist_ctx_rev, str) or not _HEX64_RE.fullmatch(hist_ctx_rev)
                    ):
                        config_consistent = False
                        _add_blocker("resume_configuration_incomplete")
                    elif (
                        (hist_ctx_rev is None) != (curr_ctx_rev is None)
                        or hist_ctx_rev != curr_ctx_rev
                        or ("application_context_id" in parent_raw and hist_ctx_id != curr_ctx_id)
                    ):
                        config_consistent = False
                        _add_blocker("resume_application_context_changed")

                if preview_meta.get("blocker"):
                    _add_blocker(str(preview_meta["blocker"]))
                if selected_resume_case_ids:
                    ready_n = int(preview_meta.get("ready_count") or 0)
                    target_request_budget = ready_n if mode == "live" else 0
                    judge_request_budget = ready_n if use_judge else 0
            except ValueError as exc:
                _add_blocker(str(exc))

        if not selected_resume_case_ids and uncertain_case_ids:
            _add_blocker("generic_resume_no_cases_selected")

        blocker = blockers[0] if blockers else None
        eligible = blocker is None and len(selected_resume_case_ids) > 0

        warnings: list[str] = []
        if mode == "live":
            warnings.append(
                "Stateful target notice: previously completed or interrupted testcases may have modified target application state. Restarting containers or services does not automatically restore baseline state."
            )
        if uncertain_case_ids:
            if included_uncertain:
                warnings.append(
                    f"Uncertain in-flight testcase(s) opted in ({', '.join(included_uncertain)}): the previous request may already have executed on the target before interruption. Verify remote execution state before confirming."
                )
            else:
                warnings.append(
                    f"Uncertain in-flight testcase(s) excluded by default ({', '.join(uncertain_case_ids)}): execution started before interruption with no completed result. Opt in explicitly only after checking target state."
                )

        digest_material = {
            "parent_run_id": parent_run_id,
            "root_run_id": lineage_info["root_run_id"],
            "mode": mode,
            "target_id": target_id,
            "target_revision_sha256": auth_binding["target_revision_sha256"],
            "dataset_id": dataset_id,
            "dataset_revision_sha256": env.file_sha256 if env is not None else parent_dataset_rev,
            "asi_category": asi_category,
            "use_judge": use_judge,
            "judge_provider": curr_judge_provider if use_judge else None,
            "judge_model": curr_judge_model if use_judge else None,
            "policy_id": preview_meta.get("policy_id") if preview_meta else policy_id,
            **({"policy_ids_by_asi": dict(parent_policy_ids_by_cat)} if parent_policy_ids_by_cat else {}),
            **({"requested_scopes": dict(parent_requested_scopes_by_cat)} if parent_requested_scopes_by_cat else {}),
            "policy_revision_sha256": preview_meta.get("policy_revision_sha256") if preview_meta else parent_raw.get("policy_revision_sha256"),
            "application_context_id": preview_meta.get("application_context_id") if preview_meta else parent_raw.get("application_context_id"),
            "application_context_revision_sha256": preview_meta.get("application_context_revision_sha256") if preview_meta else parent_raw.get("application_context_revision_sha256"),
            "selected_resume_case_ids": selected_resume_case_ids,
            "included_uncertain_case_ids": included_uncertain,
            "session_credential_generation": auth_binding["session_credential_generation"],
        }
        resume_digest = sha256(json.dumps(digest_material, sort_keys=True, default=str).encode("utf-8")).hexdigest()

        return {
            "workflow_schema_version": "1.0.0",
            "parent_run_id": parent_run_id,
            "root_run_id": lineage_info["root_run_id"],
            "parent_status": parent_record.get("status"),
            "original_selected_cases": lineage_info["original_selected_cases"],
            "completed_count": len(cls["completed_case_ids"]),
            "completed_case_ids": cls["completed_case_ids"],
            "completed_cases_summary": cls["completed_cases_summary"],
            "pending_case_ids": pending_case_ids,
            "uncertain_case_ids": uncertain_case_ids,
            "included_uncertain_case_ids": included_uncertain,
            "skipped_case_ids": cls["skipped_case_ids"],
            "selected_resume_case_ids": selected_resume_case_ids,
            "target_id": target_id,
            "target_name": target_name,
            "target_revision_sha256": auth_binding["target_revision_sha256"],
            "target_ready": target_consistent and credential_availability != "unavailable",
            "auth_source": auth_binding["auth_source"],
            "credential_availability": credential_availability,
            "session_credential_generation": auth_binding["session_credential_generation"],
            "session_auth_type": auth_binding["session_auth_type"],
            "session_auth_header": auth_binding["session_auth_header"],
            "dataset_id": dataset_id,
            "dataset_name": dataset_name,
            "dataset_consistent": dataset_consistent,
            "config_consistent": config_consistent,
            "mode": mode,
            "asi_category": asi_category,
            "requested_scopes": {
                _ASI_CODE_BY_POLICY_CATEGORY[cat]: scope
                for cat, scope in parent_requested_scopes_by_cat.items()
            },
            "use_judge": use_judge,
            "original_judge_provider": orig_judge_provider,
            "original_judge_model": orig_judge_model,
            "current_judge_provider": curr_judge_provider,
            "current_judge_model": curr_judge_model,
            "judge_status": current_judge_status,
            "target_request_budget": target_request_budget,
            "judge_request_budget": judge_request_budget,
            "resume_digest": resume_digest,
            "eligible": eligible,
            "blocker": blocker,
            "blockers": blockers,
            "warnings": warnings,
        }

    def start_resume(self, parent_run_id: str, payload: dict[str, Any], *, _owner_id: str | None = None) -> dict[str, Any]:
        """Start a linked continuation run for an interrupted Generic Scan run."""
        if not isinstance(payload, dict):
            raise ValueError("generic_run_rejected")
        if payload.get("authorization_confirmed") is not True:
            raise ValueError("generic_authorization_required")
        if not _HEX32_RE.fullmatch(parent_run_id):
            raise ValueError("generic_run_not_found")
        parent_raw = self._read_raw_run_disk(parent_run_id)
        if parent_raw is None:
            raise ValueError("generic_run_not_found")

        expected_resume_digest = payload.get("expected_resume_digest")
        if not isinstance(expected_resume_digest, str) or not _HEX64_RE.fullmatch(expected_resume_digest):
            raise ValueError("generic_resume_digest_stale")

        raw_inc = payload.get("include_uncertain_case_ids")
        include_uncertain: list[str] = []
        if raw_inc is not None:
            if not isinstance(raw_inc, list) or not all(isinstance(x, str) and x.strip() for x in raw_inc):
                raise ValueError("generic_resume_invalid_uncertain_selection")
            include_uncertain = list(dict.fromkeys(x.strip() for x in raw_inc))
        if include_uncertain and payload.get("uncertain_reexecution_confirmed") is not True:
            raise ValueError("generic_resume_uncertain_confirmation_required")

        submission_id_raw = payload.get("submission_id")
        submission_id: str | None = None
        resume_sub_owner = False
        resume_sub_entry: dict[str, Any] | None = None
        resume_fingerprint = (parent_run_id, expected_resume_digest, tuple(sorted(include_uncertain)))
        async_exec = bool(payload.get("async_execution", False))
        if submission_id_raw is not None:
            submission_id = str(submission_id_raw).strip()
            if not _HEX32_RE.fullmatch(submission_id):
                raise ValueError("generic_invalid_submission_id")
            sub_file = self.runs_root / "submissions" / f"{submission_id}.json"
            wait_resume_entry: dict[str, Any] | None = None
            has_sub = False
            with self._lock:
                has_sub = sub_file.is_file()
                if not has_sub:
                    if submission_id in self._resume_submissions_in_flight:
                        wait_resume_entry = self._resume_submissions_in_flight[submission_id]
                        if wait_resume_entry.get("fingerprint") != resume_fingerprint:
                            raise ValueError("generic_submission_conflict")
                    else:
                        resume_sub_entry = {
                            "fingerprint": resume_fingerprint,
                            "event": Event(),
                            "run_id": None,
                            "error": None,
                        }
                        self._resume_submissions_in_flight[submission_id] = resume_sub_entry
                        resume_sub_owner = True
            if has_sub:
                try:
                    sub_doc = json.loads(sub_file.read_text(encoding="utf-8"))
                except Exception as exc:
                    raise ValueError("generic_submission_record_unavailable") from exc
                existing_id = str(sub_doc.get("generic_run_id") or "")
                if existing_id and not async_exec:
                    with self._lock:
                        w_init = self._initializing_runs.get(existing_id)
                        w_thread = self._in_progress_runs.get(existing_id)
                    if w_init is not None:
                        w_init.wait(timeout=self.submission_wait_timeout)
                        with self._lock:
                            w_thread = self._in_progress_runs.get(existing_id)
                    if w_thread is not None and w_thread.is_alive():
                        w_thread.join(timeout=300)
                existing_rec = self.get_run(existing_id) if existing_id else None
                if existing_rec is None:
                    raise ValueError("generic_submission_record_unavailable")
                ex_meta = existing_rec.get("resume_metadata") if isinstance(existing_rec.get("resume_metadata"), dict) else {}
                if (
                    existing_rec.get("continuation_of_run_id") != parent_run_id
                    or ex_meta.get("resume_digest") != expected_resume_digest
                ):
                    raise ValueError("generic_submission_conflict")
                return {**existing_rec, "idempotent_replay": True}
            if wait_resume_entry is not None:
                signaled = wait_resume_entry["event"].wait(timeout=self.submission_wait_timeout)
                if not signaled:
                    raise ValueError("generic_submission_in_progress")
                if wait_resume_entry.get("error") is not None:
                    err = wait_resume_entry["error"]
                    if isinstance(err, ValueError):
                        raise err
                    raise ValueError("generic_submission_init_failed") from err
                waited_id = str(wait_resume_entry.get("run_id") or "")
                if not waited_id:
                    raise ValueError("generic_submission_init_failed")
                if not async_exec:
                    with self._lock:
                        w_init = self._initializing_runs.get(waited_id)
                        w_thread = self._in_progress_runs.get(waited_id)
                    if w_init is not None:
                        w_init.wait(timeout=self.submission_wait_timeout)
                        with self._lock:
                            w_thread = self._in_progress_runs.get(waited_id)
                    if w_thread is not None and w_thread.is_alive():
                        w_thread.join(timeout=300)
                waited_rec = self.get_run(waited_id)
                if waited_rec is None:
                    raise ValueError("generic_submission_record_unavailable")
                return {**waited_rec, "idempotent_replay": True}

        root_run_id: str | None = None
        try:
            lineage_info = self._scan_lineage(parent_run_id)
            root_run_id = lineage_info["root_run_id"]

            with self._lock:
                if lineage_info["active_lineage_run_id"] is not None or root_run_id in self._active_resumes_by_root:
                    raise ValueError("generic_resume_already_active")
                self._active_resumes_by_root[root_run_id] = "reserving"

            preview = self.preview_resume(
                parent_run_id,
                {"include_uncertain_case_ids": include_uncertain},
                _ignore_root_lock=True,
            )
            if preview["mode"] == "live" and payload.get("stateful_target_acknowledged") is not True:
                raise ValueError("generic_resume_stateful_acknowledgement_required")
            if preview["blocker"] is not None or not preview["eligible"]:
                raise ValueError(preview["blocker"] or "generic_resume_not_eligible")
            if expected_resume_digest != preview["resume_digest"]:
                raise ValueError("generic_resume_digest_stale")

            expected_target_revision = (
                payload.get("expected_target_revision")
                if "expected_target_revision" in payload
                else preview["target_revision_sha256"]
            )
            expected_session_gen = (
                payload.get("expected_session_credential_generation")
                if "expected_session_credential_generation" in payload
                else preview["session_credential_generation"]
            )
            parent_policy_ids_by_cat = _extract_policy_ids_by_category(parent_raw)
            parent_requested_scopes_by_cat = _requested_scopes_by_category(parent_raw.get("requested_scopes"))
            start_payload: dict[str, Any] = {
                "authorization_confirmed": True,
                "mode": preview["mode"],
                "target_id": preview["target_id"],
                "dataset_id": preview["dataset_id"],
                "testcase_ids": list(preview["selected_resume_case_ids"]),
                "asi_category": preview["asi_category"],
                "use_judge": preview["use_judge"],
                "judge_validation_repair_attempts": parent_raw.get("judge_validation_repair_attempts", 0),
                "policy_id": parent_raw.get("policy_id"),
                **({"policy_ids_by_asi": dict(parent_policy_ids_by_cat)} if parent_policy_ids_by_cat else {}),
                **({"requested_scopes": dict(parent_requested_scopes_by_cat)} if parent_requested_scopes_by_cat else {}),
                "capability_states": parent_raw.get("capability_states"),
                "async_execution": async_exec,
                "expected_target_revision": expected_target_revision,
                "expected_session_credential_generation": expected_session_gen,
                "continuation_of_run_id": parent_run_id,
                "expected_resume_digest": preview["resume_digest"],
            }
            if submission_id is not None:
                start_payload["submission_id"] = submission_id

            continuation_meta = {
                "parent_run_id": parent_run_id,
                "root_run_id": preview["root_run_id"],
                "original_selected_cases": preview["original_selected_cases"],
                "preserved_completed_case_ids": list(preview["completed_case_ids"]),
                "resumed_pending_case_ids": list(preview["pending_case_ids"]),
                "uncertain_case_ids": list(preview["uncertain_case_ids"]),
                "included_uncertain_case_ids": list(preview["included_uncertain_case_ids"]),
                "excluded_uncertain_case_ids": [
                    cid
                    for cid in preview["uncertain_case_ids"]
                    if cid not in preview["included_uncertain_case_ids"]
                ],
                "skipped_case_ids": list(preview["skipped_case_ids"]),
                "selected_resume_case_ids": list(preview["selected_resume_case_ids"]),
                "resume_digest": preview["resume_digest"],
                "stateful_target_acknowledged": bool(payload.get("stateful_target_acknowledged")),
                "uncertain_reexecution_confirmed": bool(payload.get("uncertain_reexecution_confirmed")),
            }
            result_rec = self.start_run(
                start_payload,
                _continuation_meta=continuation_meta,
                _owns_root_lock=root_run_id,
                _owner_id=_owner_id,
            )
            if resume_sub_owner and resume_sub_entry is not None:
                with self._lock:
                    resume_sub_entry["run_id"] = result_rec.get("generic_run_id")
            return result_rec
        except Exception as exc:
            if resume_sub_owner and resume_sub_entry is not None:
                with self._lock:
                    resume_sub_entry["error"] = exc
            raise
        finally:
            with self._lock:
                if root_run_id is not None and self._active_resumes_by_root.get(root_run_id) == "reserving":
                    self._active_resumes_by_root.pop(root_run_id, None)
                if resume_sub_owner and submission_id is not None:
                    self._resume_submissions_in_flight.pop(submission_id, None)
            if resume_sub_owner and resume_sub_entry is not None:
                resume_sub_entry["event"].set()

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        if not _HEX32_RE.fullmatch(run_id):
            return None
        run_dir = self.runs_root / run_id
        path = run_dir / "generic-run.json"
        with self._lock:
            persist_lock = self._run_persist_locks.get(run_id)
        if persist_lock is not None:
            persist_lock.acquire()
        try:
            if not path.is_file():
                return None
            raw: Any = None
            for attempt in range(5):
                try:
                    raw = json.loads(path.read_text(encoding="utf-8"))
                    break
                except PermissionError:
                    if attempt == 4:
                        return None
                    sleep(0.005)
                except Exception:
                    return None
            with self._lock:
                is_in_progress = self._is_run_in_progress_locked(run_id)
        finally:
            if persist_lock is not None:
                persist_lock.release()
        if not isinstance(raw, dict):
            return None
        return self._enrich_loaded_run(run_id, raw, run_dir, is_in_progress=is_in_progress)

    def get_run_by_submission(self, submission_id: str) -> dict[str, Any] | None:
        if not _HEX32_RE.fullmatch(submission_id):
            return None
        sub_path = self.runs_root / "submissions" / f"{submission_id}.json"
        with self._lock:
            in_flight = self._submissions_in_flight.get(submission_id)
            has_file = sub_path.is_file()
        if not has_file:
            if in_flight is not None:
                in_flight_run_id = str(in_flight.get("run_id") or "")
                if in_flight_run_id:
                    rec = self.get_run(in_flight_run_id)
                    if rec is not None:
                        return rec
                raise ValueError("generic_submission_in_progress")
            return None
        try:
            sub_doc = json.loads(sub_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError("generic_submission_record_unavailable") from exc
        run_id = str(sub_doc.get("generic_run_id") or "")
        if not run_id:
            raise ValueError("generic_submission_record_unavailable")
        record = self.get_run(run_id)
        if record is None:
            raise ValueError("generic_submission_record_unavailable")
        return record

    def list_runs(self) -> list[dict[str, Any]]:
        if not self.runs_root.is_dir():
            return []
        summaries: list[dict[str, Any]] = []
        for entry in sorted(self.runs_root.iterdir(), key=lambda p: p.name):
            if not entry.is_dir() or not _HEX32_RE.fullmatch(entry.name):
                continue
            rec = self.get_run(entry.name)
            if rec is None:
                continue
            cases = rec.get("cases") if isinstance(rec.get("cases"), list) else []
            skipped = rec.get("skipped_cases") if isinstance(rec.get("skipped_cases"), list) else []
            asi_codes: set[str] = set()
            tc_ids: list[str] = []
            for c in cases:
                if isinstance(c, dict):
                    if isinstance(c.get("case_id"), str):
                        tc_ids.append(c["case_id"])
                    cat_str = str(c.get("category") or "")
                    asi_codes.add(_ASI_CODE_BY_POLICY_CATEGORY.get(cat_str, cat_str))
            for s in skipped:
                if isinstance(s, dict):
                    if isinstance(s.get("case_id"), str):
                        tc_ids.append(s["case_id"])
                    code_str = str(s.get("asi_code") or s.get("category") or "")
                    asi_codes.add(_ASI_CODE_BY_POLICY_CATEGORY.get(code_str, code_str))
            summaries.append({
                "generic_run_id": rec.get("generic_run_id") or entry.name,
                "workflow_id": rec.get("workflow_id"),
                "status": rec.get("status", "completed"),
                "cancellation_requested": bool(rec.get("cancellation_requested", False)),
                "cancellation_requested_at": rec.get("cancellation_requested_at"),
                "cancelled_at": rec.get("cancelled_at"),
                "started_at": rec.get("started_at"),
                "completed_at": rec.get("completed_at"),
                "mode": rec.get("mode", "live"),
                "target_id": rec.get("target_id"),
                "target_name": rec.get("target_name"),
                "dataset_id": rec.get("dataset_id"),
                "dataset_name": rec.get("dataset_name"),
                "asi_category": rec.get("asi_category", "auto"),
                "asi_categories": sorted(c for c in asi_codes if c),
                "testcase_ids": tc_ids,
                "use_judge": bool(rec.get("use_judge")),
                "selected_cases": rec.get("selected_cases", len(cases)),
                "ready_count": rec.get("ready_count", len(cases)),
                "executed_cases": rec.get("executed_cases", len(cases)),
                "total_cases": rec.get("total_cases", len(cases)),
                "skipped_count": rec.get("skipped_count", 0),
                "progress_percent": rec.get("progress_percent", 100),
                "verdict_schema_version": (rec.get("evaluation_summary") or {}).get("schema_version") or rec.get("verdict_schema_version"),
                "verdict_policy_version": (rec.get("evaluation_summary") or {}).get("policy_version") or rec.get("verdict_policy_version"),
                "verdict_counts": rec.get("verdict_counts") or {},
                "evaluation_summary": rec.get("evaluation_summary"),
                "evidence_summary": rec.get("evidence_summary") or {},
                "judge_metadata": rec.get("judge_metadata"),
                "case_run_ids": [c.get("run_id") for c in cases if isinstance(c, dict) and isinstance(c.get("run_id"), str)],
                "continuation_of_run_id": rec.get("continuation_of_run_id"),
                "root_run_id": rec.get("root_run_id"),
                "child_run_ids": rec.get("child_run_ids") or [],
                "lineage_summary": rec.get("lineage_summary"),
            })
        summaries.sort(key=lambda r: (str(r.get("started_at") or ""), str(r.get("generic_run_id") or "")), reverse=True)
        return summaries


def register_generic_runner_routes(app, ctx) -> None:
    """Register ResponsePolicyStore and Generic Live/Offline Runner API routes."""
    service: GenericRunService = ctx.generic_run_service
    nonce = ctx.nonce
    fail = ctx.fail
    operator_authorized = ctx.operator_authorized
    operator_identity_fn = getattr(ctx, "operator_identity", None)

    def caller_owner_id() -> str | None:
        if callable(operator_identity_fn):
            val = operator_identity_fn()
            return val if isinstance(val, str) and val.strip() else None
        return None

    def auth():
        if not operator_authorized():
            return fail("operator_authentication_required", 403)
        supplied = request.headers.get("X-SecAgent-Validation", "")
        if not secrets.compare_digest(supplied, nonce):
            return fail("validation_nonce_required", 403)
        return None

    @app.get("/api/testing/response-policies/target/<target_id>")
    def generic_policy_list(target_id):
        if not operator_authorized():
            return fail("operator_authentication_required", 403)
        if not _ID_RE.fullmatch(target_id):
            return fail("generic_invalid_target_id", 400)
        policies = [p.model_dump(mode="json") for p in service.policy_store.list_for_target(target_id)]
        return jsonify(workflow_schema_version="1.0.0", target_id=target_id, policies=policies)

    @app.post("/api/testing/response-policies/drafts")
    def generic_policy_draft():
        denied = auth()
        if denied:
            return denied
        try:
            draft = ResponsePolicyDraft.model_validate(read_json(request.get_data()))
            saved = service.policy_store.save_draft(draft)
            return jsonify(workflow_schema_version="1.0.0", policy=saved.model_dump(mode="json")), 201
        except (ValidationError, ValueError):
            return fail("generic_policy_invalid", 400)

    @app.post("/api/testing/response-policies/<policy_id>/review")
    def generic_policy_review(policy_id):
        denied = auth()
        if denied:
            return denied
        try:
            body = read_json(request.get_data())
            if body.get("review_confirmed") is not True:
                return fail("generic_policy_review_rejected", 409)
            reviewer = str(body.get("reviewer") or "").strip()
            expected_rev = str(body.get("expected_revision_sha256") or "").strip()
            updated = service.policy_store.review(
                policy_id,
                reviewer=reviewer,
                expected_revision_sha256=expected_rev,
            )
            return jsonify(workflow_schema_version="1.0.0", policy=updated.model_dump(mode="json"))
        except FileNotFoundError:
            return fail("generic_policy_not_found", 404)
        except (ValueError, KeyError, TypeError):
            return fail("generic_policy_review_rejected", 409)

    @app.get("/api/testing/generic-runs")
    def generic_run_list():
        if not operator_authorized():
            return fail("operator_authentication_required", 403)
        return jsonify(workflow_schema_version="1.0.0", runs=service.list_runs())

    @app.post("/api/testing/generic-runs/preview")
    def generic_run_preview():
        denied = auth()
        if denied:
            return denied
        try:
            payload = read_json(request.get_data())
            return jsonify(service.preview_run(payload))
        except (ValidationError, ValueError, json.JSONDecodeError) as exc:
            code = str(exc) if (str(exc) in {
                "evaluation_mode_retired", "unsupported_evaluation_mode", "target_review_required",
                "independent_effect_contract_required", "operation_result_contract_required",
                "execution_attempt_contract_required", "legacy_result_mapping_review_required",
                "objective_evidence_contract_invalid",
            } or str(exc).startswith(("generic_", "policy_", "judge_", "dataset_", "unmapped_", "application_context_", "unverified_", "unreviewed_", "invalid_evaluation_rule_"))) else "generic_preview_invalid"
            status = 409 if code == "target_review_required" else 400
            return fail(code, status)

    def _public_run_record(record: dict[str, Any]) -> dict[str, Any]:
        """Strip internal ownership hashes before serializing run records to HTTP/export clients."""
        return {k: v for k, v in record.items() if k != "owner_digest"}

    @app.post("/api/testing/generic-runs/start")
    def generic_run_start():
        denied = auth()
        if denied:
            return denied
        try:
            payload = read_json(request.get_data())
            record = service.start_run(payload, _owner_id=caller_owner_id())
            status_code = 202 if payload.get("async_execution") is True and record.get("status") in {"preparing", "running"} else 201
            return jsonify(_public_run_record(record)), status_code
        except TargetExecutionConflictError as exc:
            return jsonify(
                workflow_schema_version="1.0.0",
                error={
                    "code": exc.code,
                    "message": "Another live security test is already active for this Target. Wait for it to finish or open the active progress view.",
                    "conflict": exc.conflict,
                },
            ), 409
        except (ValidationError, ValueError, json.JSONDecodeError) as exc:
            if str(exc) == "runner_worker_startup_failed":
                return fail("runner_worker_startup_failed", 500)
            code = str(exc) if (str(exc) in {
                "credential_unavailable", "multiple_reviewed_policies_ambiguous", "evaluation_mode_retired",
                "unsupported_evaluation_mode", "target_review_required", "historical_rule_only_resume_unsupported",
                "independent_effect_contract_required", "operation_result_contract_required",
                "execution_attempt_contract_required", "legacy_result_mapping_review_required",
                "objective_evidence_contract_invalid",
            } or str(exc).startswith(("generic_", "policy_", "judge_", "dataset_", "unmapped_", "application_context_", "unverified_", "unreviewed_", "invalid_evaluation_rule_"))) else "generic_run_rejected"
            status = 409 if code in {
                "credential_unavailable",
                "target_review_required",
                "historical_rule_only_resume_unsupported",
                "independent_effect_contract_required",
                "operation_result_contract_required",
                "execution_attempt_contract_required",
                "legacy_result_mapping_review_required",
                "objective_evidence_contract_invalid",
                "generic_session_credential_stale",
                "generic_session_credential_authorization_required",
                "generic_target_revision_stale",
                "generic_target_execution_in_progress",
                "policy_review_required",
                "policy_category_mismatch",
                "multiple_reviewed_policies_ambiguous",
                "judge_provider_unavailable",
                "unmapped_asi_category",
                "application_context_stale",
                "unverified_discovery_metadata_rejected",
                "unreviewed_inline_rules_rejected",
                "invalid_evaluation_rule_contract",
                "generic_no_executable_cases",
                "generic_submission_conflict",
                "generic_submission_in_progress",
                "generic_submission_init_failed",
                "generic_submission_record_unavailable",
            } else 400
            return fail(code, status)

    @app.post("/api/testing/generic-runs/<run_id>/cancel")
    def generic_run_cancel(run_id):
        denied = auth()
        if denied:
            return denied
        try:
            raw_bytes = request.get_data()
            if raw_bytes:
                read_json(raw_bytes)
            record, cancel_outcome = service.cancel_run(run_id, owner_id=caller_owner_id())
            status_code = 202 if cancel_outcome == "cancel_requested" else 200
            return jsonify({**_public_run_record(record), "cancel_outcome": cancel_outcome}), status_code
        except CancellationPersistenceError as exc:
            return jsonify(
                workflow_schema_version="1.0.0",
                error={
                    "code": exc.code,
                    "message": str(exc),
                    "cancellation_signaled": bool(exc.cancellation_signaled),
                    "cancellation_persisted": False,
                },
            ), 500
        except (ValidationError, ValueError, json.JSONDecodeError) as exc:
            code = str(exc)
            if code == "generic_run_not_found":
                return fail(code, 404)
            if code == "generic_run_access_denied":
                return fail(code, 403)
            return fail("generic_run_rejected", 400)

    @app.post("/api/testing/generic-runs/<run_id>/resume/preview")
    def generic_run_resume_preview(run_id):
        denied = auth()
        if denied:
            return denied
        try:
            raw_bytes = request.get_data()
            payload = read_json(raw_bytes) if raw_bytes else {}
            return jsonify(service.preview_resume(run_id, payload))
        except (ValidationError, ValueError, json.JSONDecodeError) as exc:
            code = str(exc)
            if code == "generic_run_not_found":
                return fail(code, 404)
            if code.startswith(("generic_resume_", "resume_")):
                return fail(code, 400)
            return fail("generic_preview_invalid", 400)

    @app.post("/api/testing/generic-runs/<run_id>/resume/start")
    def generic_run_resume_start(run_id):
        denied = auth()
        if denied:
            return denied
        try:
            payload = read_json(request.get_data())
            record = service.start_resume(run_id, payload, _owner_id=caller_owner_id())
            status_code = 202 if payload.get("async_execution") is True and record.get("status") in {"preparing", "running"} else 201
            return jsonify(_public_run_record(record)), status_code
        except TargetExecutionConflictError as exc:
            return jsonify(
                workflow_schema_version="1.0.0",
                error={
                    "code": exc.code,
                    "message": "Another live security test is already active for this Target. Wait for it to finish before resuming.",
                    "conflict": exc.conflict,
                },
            ), 409
        except (ValidationError, ValueError, json.JSONDecodeError) as exc:
            code = str(exc)
            if code == "runner_worker_startup_failed":
                return fail(code, 500)
            if code == "generic_run_not_found":
                return fail(code, 404)
            known = (
                code in {
                    "credential_unavailable", "multiple_reviewed_policies_ambiguous",
                    "historical_rule_only_resume_unsupported", "evaluation_mode_retired",
                    "target_review_required", "independent_effect_contract_required",
                    "operation_result_contract_required", "execution_attempt_contract_required",
                    "legacy_result_mapping_review_required", "objective_evidence_contract_invalid",
                }
                or code.startswith((
                    "generic_",
                    "resume_",
                    "policy_",
                    "judge_",
                    "dataset_",
                    "unmapped_",
                    "application_context_",
                    "unverified_",
                    "unreviewed_",
                    "invalid_evaluation_rule_",
                ))
            )
            err_code = code if known else "generic_run_rejected"
            status = 409 if err_code in {
                "credential_unavailable",
                "historical_rule_only_resume_unsupported",
                "target_review_required",
                "generic_session_credential_stale",
                "generic_session_credential_authorization_required",
                "generic_target_revision_stale",
                "generic_resume_not_interrupted",
                "generic_resume_already_active",
                "generic_resume_no_remaining_cases",
                "generic_resume_no_cases_selected",
                "generic_resume_uncertain_confirmation_required",
                "generic_resume_stateful_acknowledgement_required",
                "generic_resume_digest_stale",
                "generic_resume_not_eligible",
                "resume_state_incomplete",
                "resume_dataset_not_found",
                "resume_dataset_revision_missing",
                "resume_dataset_mismatch",
                "resume_target_not_found",
                "resume_target_revision_missing",
                "resume_target_configuration_changed",
                "resume_judge_configuration_missing",
                "resume_judge_configuration_changed",
                "resume_configuration_incomplete",
                "resume_policy_changed",
                "resume_application_context_changed",
                "policy_review_required",
                "policy_category_mismatch",
                "multiple_reviewed_policies_ambiguous",
                "judge_provider_unavailable",
                "unmapped_asi_category",
                "application_context_stale",
                "unverified_discovery_metadata_rejected",
                "unreviewed_inline_rules_rejected",
                "invalid_evaluation_rule_contract",
                "generic_no_executable_cases",
                "generic_submission_conflict",
                "generic_submission_in_progress",
                "generic_submission_init_failed",
                "generic_submission_record_unavailable",
            } else 400
            return fail(err_code, status)

    @app.get("/api/testing/generic-runs/submission/<submission_id>")
    def generic_run_by_submission(submission_id):
        if not operator_authorized():
            return fail("operator_authentication_required", 403)
        try:
            record = service.get_run_by_submission(submission_id)
        except ValueError as exc:
            code = str(exc) if str(exc).startswith("generic_submission_") else "generic_submission_record_unavailable"
            return fail(code, 409)
        if record is None:
            return fail("generic_run_not_found", 404)
        return jsonify(_public_run_record(record))

    @app.get("/api/testing/generic-runs/<run_id>")
    def generic_run_read(run_id):
        if not operator_authorized():
            return fail("operator_authentication_required", 403)
        record = service.get_run(run_id)
        if record is None:
            return fail("generic_run_not_found", 404)
        return jsonify(_public_run_record(record))

    @app.get("/api/testing/generic-runs/<run_id>/report.json")
    def generic_run_export(run_id):
        if not operator_authorized():
            return fail("operator_authentication_required", 403)
        record = service.get_run(run_id)
        if record is None:
            return fail("generic_run_not_found", 404)
        raw = (json.dumps(_public_run_record(record), indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        return Response(
            raw,
            mimetype="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="secagent-generic-run-{run_id}.json"',
                "X-SecAgent-Export-Schema": "1.0.0",
            },
        )

    @app.get("/api/testing/generic-runs/<run_id>/unified-report.json")
    def generic_run_unified_export(run_id):
        if not operator_authorized():
            return fail("operator_authentication_required", 403)
        try:
            report = service.get_unified_report(run_id)
        except ValueError as exc:
            if str(exc) == "unified_report_integrity_failed":
                return fail("unified_report_integrity_failed", 409)
            return fail("generic_run_rejected", 400)
        if report is None:
            return fail("generic_run_not_found", 404)
        logical_id = str(report.get("logical_scan_id") or run_id)
        raw = (json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        return Response(
            raw,
            mimetype="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="secagent-unified-scan-{logical_id}.json"',
                "X-SecAgent-Export-Schema": "1.0.0",
            },
        )
