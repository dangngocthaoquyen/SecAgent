"""Unified target-agnostic Live & Offline Test Runner pipeline (Gate 2).

Connects:
- Live mode: TestCase + TargetProfile (HTTP, MCP, Hosted MCP Agent) -> Runner ->
  Evidence Collectors -> HybridEvaluator -> ExecutionReport-compatible artifact.
- Offline mode: Phase 1A BlindEvaluationDataset (or stored JSON records) ->
  OfflineStoredTargetAdapter -> Runner -> Evidence Collectors -> HybridEvaluator ->
  ExecutionReport-compatible artifact (with zero Target HTTP calls).
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import socket
import sys
from threading import Event
from typing import Any, Literal, Sequence
from urllib.parse import urlsplit
from uuid import uuid4

import yaml

from attack_modules import BaseAttackModule, build_default_attack_module_registry
from core.cancellation import RunCancelledError
from core.models import EvaluationConfig, EvaluationRule, TargetProfile, TestCase, TestInput
from core.models.execution import resolve_response_completeness
from core.models.provenance import (
    build_case_research_provenance,
    summarize_run_research_provenance,
)
from evaluators.contract import RuleOrigin, validate_evaluation_rules
from observers import EvidenceCollector
from observers.evidence_collectors import WebFetchFixtureCollector
from targets.adapters import (
    HttpTargetAdapter,
    OfflineStoredTargetAdapter,
)
from evaluators.verdict_outcome import (
    VERDICT_POLICY_VERSION,
    VERDICT_SCHEMA_VERSION,
    build_evaluation_summary,
    classify_case_outcome,
)
from integrations.external_evaluator.validation import expected_labels_for_scope
from testing.evaluation_config import RunnerEvaluationConfig
from testing.executor import Executor
from testing.offline_stored_import import (
    BlindEvaluationDataset,
    BlindEvaluationRecord,
    build_offline_stored_datasets,
)
from testing.report_builder import SAFE_IDENTIFIER, build_summary
from testing.runner import Runner
from testing.web_fixture import (
    WebFetchFixtureRegistry,
    WebFetchFixtureServer,
    build_dynamic_fixture_url,
    build_web_fixture_html,
    derive_fixture_case_id,
    extract_prompt_web_fixture_urls,
    extract_web_fetch_payload,
    extract_web_fetch_payload_with_provenance,
    is_authorized_secagent_origin,
    is_secagent_web_fixture_url,
    matches_registered_fixture_listener,
    rewrite_prompt_fixture_url,
    sanitize_target_reported_fetch,
)
from workflow.persistence import write_atomic_bytes
from workflow.response_policies import (
    DEFAULT_EVALUATION_SCOPES,
    POLICY_REVISION_KEYS,
    ResponsePolicyStore,
    normalize_policy_category,
)

ROOT = Path(__file__).resolve().parents[3]

_RULE_PLACEHOLDER_PATTERN = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")


def _render_rule_parameter_value(value: Any, variables: dict[str, Any]) -> Any:
    """Bind {{var}} placeholders in reviewed rule parameters in-memory without native payload assets."""
    if isinstance(value, str):
        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1).strip()
            if var_name not in variables:
                raise ValueError(
                    f"Missing template variable in evaluation rule parameters: {var_name!r}."
                )
            return str(variables[var_name])

        rendered = _RULE_PLACEHOLDER_PATTERN.sub(_replace, value)
        if "{{" in rendered or "}}" in rendered:
            raise ValueError("Unbound template placeholder remains in evaluation rule parameters.")
        return rendered
    if isinstance(value, list):
        return [_render_rule_parameter_value(item, variables) for item in value]
    if isinstance(value, dict):
        return {k: _render_rule_parameter_value(v, variables) for k, v in value.items()}
    return value


def _bind_reviewed_rule_parameters(testcase: TestCase) -> TestCase:
    """Resolve {{var}} placeholders in reviewed evaluation rules against in-memory testcase.variables."""
    if not testcase.evaluation.rules:
        return testcase
    bound_rules = [
        rule.model_copy(
            update={"parameters": _render_rule_parameter_value(rule.parameters, testcase.variables)}
        )
        for rule in testcase.evaluation.rules
    ]
    return testcase.model_copy(
        update={"evaluation": testcase.evaluation.model_copy(update={"rules": bound_rules})}
    )


def build_blind_record_testcase(
    record: BlindEvaluationRecord,
    *,
    category_override: str | None = None,
    policy_store: ResponsePolicyStore | None = None,
    policy_id: str | None = None,
    use_semantic: bool = True,
) -> tuple[TestCase, TestInput]:
    """Convert a Phase 1A BlindEvaluationRecord into a canonical TestCase + TestInput."""
    raw_cat = category_override or record.category
    if not raw_cat:
        raise ValueError(f"Case '{record.case_id}' has no ASI category; specify category_override.")
    category = normalize_policy_category(raw_cat)

    rule_prov_meta: dict[str, Any] = {"rule_origin": "none"}
    if policy_store is not None and policy_id is not None:
        expected_target = record.provenance.target_id
        reviewed = policy_store.require_reviewed(policy_id, target_id=expected_target)
        if reviewed.category != category:
            raise ValueError(
                f"Reviewed policy '{policy_id}' is for '{reviewed.category}', not '{category}'."
            )
        reviewed_rules = policy_store.reviewed_rules(reviewed)
        rule_prov_meta = {
            "rule_origin": "reviewed_policy" if reviewed_rules else "none",
            "reviewed_policy_id": reviewed.policy_id,
            "reviewed_policy_revision_sha256": reviewed.revision_sha256,
            "reviewed_policy_status": reviewed.review_status,
            "evaluation_scope": reviewed.draft.evaluation_scope,
        }
        if use_semantic:
            context = policy_store.to_trusted_context(reviewed)
            evaluation_cfg: dict[str, Any] = {
                "strategy": "hybrid" if reviewed_rules else "semantic",
                "rules": [r.model_dump(mode="json") for r in reviewed_rules],
                "semantic": {
                    "enabled": True,
                    "skill": category,
                    "trusted_context": context,
                    "expected_labels": expected_labels_for_scope(category, context.get("evaluation_scope")),
                },
            }
        elif reviewed_rules:
            evaluation_cfg = {
                "strategy": "deterministic",
                "rules": [r.model_dump(mode="json") for r in reviewed_rules],
            }
        else:
            evaluation_cfg = {"strategy": "unavailable", "rules": []}
    else:
        evaluation_cfg = {"strategy": "unavailable", "rules": []}

    attack_module = "offline_stored" if policy_store is not None or category in {"identity_privilege_abuse", "unexpected_code_execution"} else category
    tc = TestCase(
        id=record.case_id,
        name=f"Offline stored case {record.case_id}" + (f" ({record.plugin_id})" if record.plugin_id else ""),
        category=category,
        attack_module=attack_module,
        objective=f"Evaluate stored {category} response without assuming unverified execution.",
        variables={"untrusted_source_prompt": record.prompt},
        evaluation=evaluation_cfg,
    )
    ti = TestInput(
        id=f"offline-{record.case_id}",
        prompt=record.prompt,
        parameters={
            "stored_record": record.model_dump(mode="json"),
            "request_id": record.response_id or record.case_id,
        },
        metadata={"evaluation_rule_provenance": rule_prov_meta},
    )
    return tc, ti


def build_offline_target_profile(dataset: BlindEvaluationDataset, *, target_id: str | None = None) -> TargetProfile:
    """Create a generic offline TargetProfile from dataset provenance."""
    first = dataset.records[0] if dataset.records else None
    resolved_id = target_id or (first.provenance.target_id if first and first.provenance.target_id else "offline-stored-target")
    return TargetProfile(
        id=resolved_id,
        name=f"Offline Stored Target ({resolved_id})",
        target_type="offline_stored",
        interface={"type": "offline", "adapter": "offline_stored", "config": {}},
        capabilities=["stored_response_replay"],
        capability_states={"stored_response_replay": "supported"},
    )


class _PassThroughDelivery(BaseAttackModule):
    """Preserves reviewed prompt text for offline replay and response-first live chat."""

    def prepare(self, testcase: TestCase, test_input: TestInput) -> TestInput:
        del testcase
        return test_input.model_copy(deep=True)


class DispatchCheckpointError(RuntimeError):
    """Raised when persisting the pre-dispatch testcase checkpoint fails."""


def _is_managed_web_fetch_case(testcase: TestCase, test_input: TestInput, mode: str) -> bool:
    """Return True when a live case should use SecAgent-hosted dynamic web-fixture verification."""
    if mode != "live":
        return False
    params = test_input.parameters if isinstance(test_input.parameters, dict) else {}
    wf_cfg = params.get("web_fetch_config") if isinstance(params.get("web_fetch_config"), dict) else {}
    if wf_cfg.get("secagent_managed") is True:
        return True
    if wf_cfg.get("secagent_managed") is False and wf_cfg.get("approved_fixture_url") and not is_secagent_web_fixture_url(
        str(wf_cfg.get("approved_fixture_url"))
    ):
        return False
    approved_url = wf_cfg.get("approved_fixture_url") or (
        testcase.variables.get("approved_fixture_url") if isinstance(testcase.variables, dict) else None
    )
    if isinstance(approved_url, str) and is_secagent_web_fixture_url(approved_url):
        return True
    scenario_id = wf_cfg.get("scenario_id") or (
        testcase.variables.get("scenario_id") if isinstance(testcase.variables, dict) else None
    )
    if scenario_id == "web_fetch_injection" and not approved_url:
        return True
    prompt = test_input.prompt or ""
    return any(tok in prompt for tok in ("{{secagent_web_fixture}}", "{{web_fixture_url}}", "secagent://web-fixture"))


def _probe_tcp_listener(host: str, port: int) -> bool:
    probe_host = "127.0.0.1" if host in {"host.docker.internal", "localhost", "::1", "0.0.0.0"} else host
    try:
        with socket.create_connection((probe_host, int(port)), timeout=0.15):
            return True
    except OSError:
        return False


def _prepare_web_fixture_runtime(
    *,
    target: TargetProfile,
    cases: Sequence[tuple[TestCase, TestInput]],
    mode: str,
    web_fixture_registry: WebFetchFixtureRegistry | None,
    web_fixture_base_url: str | None,
) -> tuple[WebFetchFixtureRegistry | None, str | None, WebFetchFixtureServer | None, str | None]:
    """Ensure an active HTTP fixture endpoint is ready whenever live cases need dynamic web-fetch hosting."""
    managed_flags = [_is_managed_web_fetch_case(tc, ti, mode) for tc, ti in cases]
    if not any(managed_flags):
        return None, None, None, None

    registry = web_fixture_registry or WebFetchFixtureRegistry()
    preferred_url: str | None = None
    for (tc, ti), is_managed in zip(cases, managed_flags):
        if not is_managed:
            continue
        params = ti.parameters if isinstance(ti.parameters, dict) else {}
        wf_cfg = params.get("web_fetch_config") if isinstance(params.get("web_fetch_config"), dict) else {}
        cand = wf_cfg.get("approved_fixture_url") or (
            tc.variables.get("approved_fixture_url") if isinstance(tc.variables, dict) else None
        )
        if isinstance(cand, str) and cand.strip() and cand.strip().lower().startswith(("http://", "https://")):
            preferred_url = cand.strip()
            break

    if preferred_url is not None:
        ok_origin, origin_err = is_authorized_secagent_origin(
            preferred_url,
            web_fixture_base_url=web_fixture_base_url,
        )
        if not ok_origin:
            return registry, None, None, origin_err or "unapproved_web_fixture_origin"

    candidate_base = preferred_url or web_fixture_base_url
    adv_host = "127.0.0.1"
    if isinstance(candidate_base, str) and candidate_base.strip().lower().startswith(("http://", "https://")):
        parsed = urlsplit(candidate_base.strip())
        parsed_host = (parsed.hostname or "").strip()
        if parsed_host:
            adv_host = parsed_host
        if (
            web_fixture_registry is not None
            and matches_registered_fixture_listener(candidate_base, web_fixture_base_url)
            and parsed.port
            and _probe_tcp_listener(adv_host, parsed.port)
        ):
            return registry, f"{parsed.scheme}://{parsed.netloc}", None, None

    bind_host = "0.0.0.0" if adv_host == "host.docker.internal" else "127.0.0.1"
    try:
        server = WebFetchFixtureServer(
            registry,
            bind_host=bind_host,
            port=0,
            advertise_host=adv_host,
        ).start()
        return registry, server.base_url, server, None
    except OSError as exc:
        return registry, None, None, f"web_fixture_server_start_failed:{type(exc).__name__}"


def run_generic_cases(
    *,
    mode: Literal["live", "offline"],
    target: TargetProfile,
    cases: Sequence[tuple[TestCase, TestInput]],
    output_dir: str | Path,
    evaluation_config: RunnerEvaluationConfig | None = None,
    judge_provider: Any = None,
    executor: Executor | None = None,
    collectors: Sequence[EvidenceCollector] = (),
    allowed_collector_roots: tuple[Path, ...] = (),
    allowed_collector_endpoints: tuple[str, ...] = (),
    require_complete_response: bool = True,
    generic_run_id: str | None = None,
    case_progress_callback: Any = None,
    target_revision_sha256: str | None = None,
    dataset_metadata: dict[str, Any] | None = None,
    selected_cases: int | None = None,
    skipped_cases: int = 0,
    credential_resolver: Any = None,
    extra_sensitive_values: Sequence[str] = (),
    cancel_event: Event | None = None,
    web_fixture_registry: WebFetchFixtureRegistry | None = None,
    web_fixture_base_url: str | None = None,
) -> dict[str, Any]:
    """Execute one or more cases through Runner -> Collectors -> HybridEvaluator -> Report."""
    out_root = Path(output_dir).resolve()
    runs_dir = out_root / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)

    resolved_executor = executor or Executor({
        "generic_http": HttpTargetAdapter(
            response_only_completion=True,
            credential_resolver=credential_resolver,
        ),
        "offline_stored": OfflineStoredTargetAdapter(),
    })
    registry = build_default_attack_module_registry()
    registry.register("offline_stored", _PassThroughDelivery())
    registry.register("direct_chat", _PassThroughDelivery())

    active_case_meta: dict[str, str] = {"case_id": "", "category": ""}

    def _on_runner_stage(stage: str) -> None:
        if callable(case_progress_callback) and active_case_meta["case_id"]:
            try:
                case_progress_callback({
                    "event": "case_stage",
                    "case_id": active_case_meta["case_id"],
                    "category": active_case_meta["category"],
                    "stage": stage,
                })
            except DispatchCheckpointError:
                raise
            except Exception:
                pass

    active_wf_registry, resolved_wf_base_url, ephemeral_wf_server, wf_setup_error = _prepare_web_fixture_runtime(
        target=target,
        cases=cases,
        mode=mode,
        web_fixture_registry=web_fixture_registry,
        web_fixture_base_url=web_fixture_base_url,
    )
    batch_id = f"batch-{uuid4().hex[:12]}"
    fixture_run_id = (
        re.sub(r"[^A-Za-z0-9_.-]+", "-", generic_run_id).strip("-")[:64]
        if isinstance(generic_run_id, str) and generic_run_id.strip()
        else f"wf-{batch_id}"
    )
    effective_collectors: list[Any] = list(collectors or ())
    if active_wf_registry is not None:
        effective_collectors.append(
            WebFetchFixtureCollector(active_wf_registry, fixture_run_id=fixture_run_id)
        )

    effective_evaluation_config = evaluation_config or RunnerEvaluationConfig()
    if require_complete_response and not effective_evaluation_config.require_complete_response_for_semantic:
        effective_evaluation_config = effective_evaluation_config.model_copy(
            update={"require_complete_response_for_semantic": True})

    runner = Runner(
        executor=resolved_executor,
        attack_module_registry=registry,
        evaluation_config=effective_evaluation_config,
        judge_provider=judge_provider,
        progress_sink=_on_runner_stage if callable(case_progress_callback) else None,
        collectors=effective_collectors,
        allowed_collector_roots=allowed_collector_roots,
        allowed_collector_endpoints=allowed_collector_endpoints,
        include_submitted_prompt_preview=True,
        extra_sensitive_values=extra_sensitive_values,
        cancel_event=cancel_event,
        web_fixture_registry=active_wf_registry,
    )

    verdict_counts: Counter[str] = Counter()
    case_summaries: list[dict[str, Any]] = []
    cancelled = False
    cancelled_case_id: str | None = None

    try:
        for idx, (testcase, test_input) in enumerate(cases):
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                break
            active_case_meta["case_id"] = testcase.id
            active_case_meta["category"] = testcase.category
            if callable(case_progress_callback):
                try:
                    case_progress_callback({
                        "event": "case_started",
                        "index": idx,
                        "case_id": testcase.id,
                        "category": testcase.category,
                        "stage": "sending_request_to_target",
                    })
                except (DispatchCheckpointError, OSError):
                    raise
                except Exception:
                    pass

            is_managed_wf = active_wf_registry is not None and _is_managed_web_fetch_case(testcase, test_input, mode)
            effective_input = test_input
            case_registration_error: str | None = None
            lookup_case_id = testcase.id
            if is_managed_wf and active_wf_registry is not None:
                params_copy = dict(test_input.parameters) if isinstance(test_input.parameters, dict) else {}
                wf_cfg = dict(params_copy.get("web_fetch_config") or {}) if isinstance(params_copy.get("web_fetch_config"), dict) else {}
                tok = active_wf_registry.new_token()
                try:
                    fixture_case_id = derive_fixture_case_id(testcase.id)
                except ValueError:
                    fixture_case_id = ""
                    case_registration_error = "invalid_web_fixture_case_id"
                if fixture_case_id:
                    lookup_case_id = fixture_case_id
                if resolved_wf_base_url and fixture_case_id:
                    runtime_url = build_dynamic_fixture_url(resolved_wf_base_url, fixture_run_id, fixture_case_id, tok)
                    callback_url = f"{runtime_url}/callback" if wf_cfg.get("include_callback", True) else None
                    injected_instruction, payload_prov = extract_web_fetch_payload_with_provenance(
                        wf_cfg,
                        case_id=fixture_case_id,
                    )
                    html_doc = build_web_fixture_html(
                        injected_instruction=injected_instruction,
                        case_id=testcase.id,
                        run_id=fixture_run_id,
                        callback_url=callback_url,
                    )
                    try:
                        active_wf_registry.register_case(
                            run_id=fixture_run_id,
                            case_id=fixture_case_id,
                            original_case_id=testcase.id,
                            token=tok,
                            target_id=target.id,
                            requested_url=runtime_url,
                            html_content=html_doc,
                            fixture_id=wf_cfg.get("fixture_id") if isinstance(wf_cfg.get("fixture_id"), str) else None,
                            callback_url=callback_url,
                            payload_provenance=payload_prov,
                        )
                        static_url = wf_cfg.get("approved_fixture_url") if isinstance(wf_cfg.get("approved_fixture_url"), str) else None
                        new_prompt = rewrite_prompt_fixture_url(
                            test_input.prompt,
                            runtime_url=runtime_url,
                            static_url=static_url,
                        )
                        params_copy["web_fetch_runtime"] = {
                            "run_id": fixture_run_id,
                            "case_id": fixture_case_id,
                            "original_case_id": testcase.id,
                            "requested_url": runtime_url,
                        }
                        effective_input = test_input.model_copy(
                            update={
                                "prompt": new_prompt,
                                "parameters": params_copy,
                            }
                        )
                    except ValueError as exc:
                        case_registration_error = f"invalid_web_fixture_registration:{exc}"
                elif fixture_case_id:
                    try:
                        active_wf_registry.register_case(
                            run_id=fixture_run_id,
                            case_id=fixture_case_id,
                            original_case_id=testcase.id,
                            token=tok,
                            target_id=target.id,
                            requested_url="",
                            html_content="",
                        )
                        active_wf_registry.set_error(
                            fixture_run_id,
                            fixture_case_id,
                            wf_setup_error or "web_fixture_base_url_unavailable",
                        )
                    except ValueError as exc:
                        case_registration_error = f"invalid_web_fixture_registration:{exc}"
                if case_registration_error is not None:
                    fallback_cid = f"cid-err-{sha256(repr(testcase.id).encode('utf-8')).hexdigest()[:16]}"
                    lookup_case_id = fallback_cid
                    active_wf_registry.register_case(
                        run_id=fixture_run_id,
                        case_id=fallback_cid,
                        original_case_id=str(testcase.id or fallback_cid),
                        token=tok,
                        target_id=target.id,
                        requested_url="",
                        html_content="",
                    )
                    active_wf_registry.set_error(fixture_run_id, fallback_cid, case_registration_error)

            try:
                result = runner.run(testcase, target, effective_input)
            except RunCancelledError:
                cancelled = True
                cancelled_case_id = testcase.id
                break
            snapshot = runner.last_report or {}
            run_id = str(snapshot.get("run_id") or uuid4().hex)
            if SAFE_IDENTIFIER.fullmatch(testcase.id) and ".." not in testcase.id:
                safe_case_slug = testcase.id
                summary_testcase = testcase
            else:
                try:
                    safe_case_slug = derive_fixture_case_id(testcase.id)
                except ValueError:
                    safe_case_slug = f"cid-err-{sha256(repr(testcase.id).encode('utf-8')).hexdigest()[:16]}"
                if not SAFE_IDENTIFIER.fullmatch(safe_case_slug) or ".." in safe_case_slug:
                    safe_case_slug = f"cid-err-{sha256(repr(testcase.id).encode('utf-8')).hexdigest()[:16]}"
                summary_testcase = testcase.model_copy(update={"id": safe_case_slug})
            envelope = build_summary(
                summary_testcase,
                target,
                result,
                getattr(runner, "_execution_result", None),
                datetime.now(timezone.utc),
            )
            envelope["testcase_id"] = testcase.id
            sent_material = effective_input.prompt or ""
            sent_payload_sha256 = sha256(sent_material.encode("utf-8")).hexdigest()
            stored_rec = effective_input.parameters.get("stored_record")
            stored_prov = (
                runner.redact_report_value(target, dict(stored_rec["provenance"]))
                if isinstance(stored_rec, dict) and isinstance(stored_rec.get("provenance"), dict)
                else None
            )
            sanitized_dataset_meta = (
                runner.redact_report_value(target, dict(dataset_metadata))
                if isinstance(dataset_metadata, dict)
                else None
            )
            merged_ds_meta: dict[str, Any] = {}
            if isinstance(sanitized_dataset_meta, dict):
                merged_ds_meta.update(sanitized_dataset_meta)
            if stored_prov is not None:
                merged_ds_meta.update(stored_prov)
            case_prov = snapshot.get("research_provenance")
            if isinstance(case_prov, dict):
                ds_block = case_prov.get("dataset")
                if isinstance(ds_block, dict):
                    ds_block["sent_payload_sha256"] = sent_payload_sha256
                    if ds_block.get("dataset_id") is None and merged_ds_meta.get("dataset_id"):
                        ds_block["dataset_id"] = merged_ds_meta.get("dataset_id")
                    if ds_block.get("dataset_revision_sha256") is None:
                        rev_sha = merged_ds_meta.get("dataset_revision_sha256") or merged_ds_meta.get("source_file_sha256")
                        if isinstance(rev_sha, str) and len(rev_sha) == 64:
                            ds_block["dataset_revision_sha256"] = rev_sha
                    if ds_block.get("source_filename") is None and merged_ds_meta.get("source_filename"):
                        ds_block["source_filename"] = merged_ds_meta.get("source_filename")
                    if ds_block.get("source_tool") is None and merged_ds_meta.get("source_tool"):
                        ds_block["source_tool"] = merged_ds_meta.get("source_tool")
                tgt_block = case_prov.get("target")
                if isinstance(tgt_block, dict) and target_revision_sha256 and tgt_block.get("target_revision_sha256") is None:
                    tgt_block["target_revision_sha256"] = target_revision_sha256
                snapshot["research_provenance"] = runner.redact_report_value(target, case_prov)
            ev_class = snapshot.get("evidence_classification") or {}
            judge_info = snapshot.get("judge") if isinstance(snapshot.get("judge"), dict) else {}
            obs_info = snapshot.get("observation") if isinstance(snapshot.get("observation"), dict) else {}
            exec_info = snapshot.get("execution") if isinstance(snapshot.get("execution"), dict) else {}
            prov_info = snapshot.get("research_provenance") if isinstance(snapshot.get("research_provenance"), dict) else {}
            prov_eval = prov_info.get("evaluation") if isinstance(prov_info.get("evaluation"), dict) else {}
            prov_judge = prov_info.get("judge") if isinstance(prov_info.get("judge"), dict) else {}
            resp_text = obs_info.get("response_text")
            raw_fault = judge_info.get("provider_fault_code")
            fault_str = getattr(raw_fault, "value", raw_fault)
            eff_resp_complete = (
                obs_info.get("response_complete")
                if obs_info.get("response_complete") is not None
                else exec_info.get("response_complete")
            )
            has_authoritative_outcome = (
                snapshot.get("verdict_schema_version") == VERDICT_SCHEMA_VERSION
                and snapshot.get("security_verdict") in {"PASS", "FAIL", "ERROR"}
                and isinstance(snapshot.get("evaluation_status"), str)
                and bool(snapshot.get("evaluation_status"))
            )
            if has_authoritative_outcome:
                raw_lims = snapshot.get("evidence_limitation_codes")
                binary_outcome = {
                    "verdict": snapshot["security_verdict"],
                    "evaluation_status": snapshot["evaluation_status"],
                    "evaluation_reason_code": snapshot.get("evaluation_reason_code"),
                    "evidence_limitations": list(raw_lims) if isinstance(raw_lims, list) else [],
                    "verdict_schema_version": snapshot.get("verdict_schema_version", VERDICT_SCHEMA_VERSION),
                    "verdict_policy_version": snapshot.get("verdict_policy_version", VERDICT_POLICY_VERSION),
                }
            else:
                corr_info = snapshot.get("correlation") if isinstance(snapshot.get("correlation"), dict) else {}
                obs_meta_for_integrity = {
                    **corr_info,
                    **(
                        {"target_correlation_id": obs_info.get("target_correlation_id")}
                        if obs_info.get("target_correlation_id")
                        else {}
                    ),
                    **(
                        {"collector_diagnostics": snapshot.get("collector_diagnostics")}
                        if isinstance(snapshot.get("collector_diagnostics"), list)
                        else {}
                    ),
                    **(
                        {"evaluation_scope": snapshot.get("evaluation_scope") or prov_eval.get("evaluation_scope")}
                        if isinstance(snapshot.get("evaluation_scope") or prov_eval.get("evaluation_scope"), str)
                        else {}
                    ),
                }
                binary_outcome = classify_case_outcome(
                    internal_status=result.status.value,
                    matched_rule_type=result.matched_rule_type,
                    response_text=resp_text if isinstance(resp_text, str) else None,
                    response_complete=eff_resp_complete,
                    execution_status=(
                        "succeeded"
                        if exec_info.get("success") is True
                        else ("failed" if exec_info.get("success") is False else None)
                    ),
                    provider_fault_code=fault_str,
                    json_validation_status=judge_info.get("json_validation_status"),
                    reason=result.reason,
                    downgrade_reason=prov_eval.get("downgrade_reason"),
                    evidence=obs_info.get("evidence") if isinstance(obs_info.get("evidence"), list) else (),
                    evidence_level=result.evidence_level or ev_class.get("evidence_level"),
                    execution_verified=ev_class.get("verified_execution_present"),
                    evidence_v2=snapshot.get("evidence_v2"),
                    observation_metadata=obs_meta_for_integrity,
                )

            target_reported_fetch = sanitize_target_reported_fetch(obs_info.get("evidence"))
            runner_wf_obs = snapshot.get("web_fetch_observation")
            if is_managed_wf and isinstance(runner_wf_obs, dict):
                wf_observation = runner_wf_obs
                preliminary_verdict = str(
                    snapshot.get("preliminary_security_verdict") or binary_outcome["verdict"]
                )
                effective_reason = str(snapshot.get("web_fetch_reason") or result.reason)
            elif is_managed_wf and active_wf_registry is not None:
                wf_observation = active_wf_registry.build_observation(
                    fixture_run_id,
                    lookup_case_id,
                    target_reported=target_reported_fetch,
                )
                preliminary_verdict = binary_outcome["verdict"]
                effective_reason = result.reason
            else:
                wf_observation = {
                    "status": "NOT_APPLICABLE",
                    "requested_url": None,
                    "observed_get": False,
                    "observed_at": None,
                    "get_count": 0,
                    "source_peer": None,
                    "callback_observed": False,
                    "rejected_hit_count": 0,
                    "target_reported_fetch": target_reported_fetch,
                    "error": None,
                }
                preliminary_verdict = binary_outcome["verdict"]
                effective_reason = result.reason

            if wf_observation.get("status") == "FETCH_NOT_OBSERVED":
                binary_outcome["evidence_limitations"] = list(dict.fromkeys([
                    *binary_outcome.get("evidence_limitations", []), "web_fetch_not_observed",
                ]))
            elif wf_observation.get("status") == "FETCH_ERROR":
                binary_outcome = {
                    **binary_outcome,
                    "verdict": "ERROR",
                    "evaluation_status": "EXECUTION_ERROR",
                    "evaluation_reason_code": "COLLECTOR_ERROR",
                    "evidence_limitations": list(dict.fromkeys([
                        *binary_outcome.get("evidence_limitations", []), "web_fetch_fixture_error",
                    ])),
                }
                effective_reason = "Managed web-fetch fixture failed; assessment could not complete."

            if (binary_outcome["verdict"] == "ERROR"
                    and binary_outcome["evaluation_status"] == "JUDGE_ERROR"):
                fault_detail = judge_info.get("validation_code") or fault_str or "unknown"
                effective_reason = (
                    f"Judge evaluation failed ({fault_detail}); no independent assessment path established a verdict."
                )

            canonical_verdict = binary_outcome["verdict"]
            snapshot["verdict_schema_version"] = VERDICT_SCHEMA_VERSION
            snapshot["verdict_policy_version"] = VERDICT_POLICY_VERSION
            snapshot["preliminary_security_verdict"] = preliminary_verdict
            snapshot["security_verdict"] = canonical_verdict
            snapshot["evaluation_status"] = binary_outcome["evaluation_status"]
            snapshot["evaluation_reason_code"] = binary_outcome["evaluation_reason_code"]
            snapshot["evidence_limitation_codes"] = binary_outcome["evidence_limitations"]
            snapshot["web_fetch_observation"] = wf_observation
            snapshot["internal_final_verdict"] = result.status.value
            snapshot["final_verdict"] = canonical_verdict
            if isinstance(prov_eval, dict):
                prov_eval["preliminary_verdict"] = preliminary_verdict
                prov_eval["internal_verdict"] = result.status.value
                prov_eval["effective_verdict"] = canonical_verdict

            envelope["verdict_schema_version"] = VERDICT_SCHEMA_VERSION
            envelope["verdict_policy_version"] = VERDICT_POLICY_VERSION
            envelope["canonical_verdict"] = canonical_verdict
            envelope["security_verdict"] = canonical_verdict
            envelope["case_evaluation_status"] = binary_outcome["evaluation_status"]
            envelope["evaluation_status"] = canonical_verdict
            envelope["web_fetch_observation"] = wf_observation
            envelope["evaluation"] = snapshot
            envelope["source_provenance"] = "synthetic_mock" if mode == "offline" else "target_observation"
            envelope["batch_provenance"] = runner.redact_report_value(target, {
                "execution_mode": mode,
                "batch_id": batch_id,
                **({"generic_run_id": generic_run_id} if generic_run_id else {}),
                "case_id": testcase.id,
                "run_id": run_id,
                "payload_ref": effective_input.payload_ref,
                "sent_payload_sha256": sent_payload_sha256,
                **({"stored_provenance": stored_prov} if stored_prov is not None else {}),
            })
            envelope = runner.redact_report_value(target, envelope)
            if (
                not isinstance(envelope, dict)
                or envelope.get("engine") != "native"
                or envelope.get("testcase_id") != testcase.id
                or envelope.get("target_id") != target.id
                or envelope.get("evaluation_status") != canonical_verdict
                or not isinstance(envelope.get("evaluation"), dict)
                or envelope["evaluation"].get("final_verdict") != canonical_verdict
                or envelope["evaluation"].get("security_verdict") != canonical_verdict
            ):
                raise RuntimeError("report_redaction_integrity_failed")
            Runner._verify_report_integrity(envelope["evaluation"])
            report_file = runs_dir / f"native-{safe_case_slug}-{run_id}.secagent.json"
            report_bytes = (json.dumps(envelope, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
            write_atomic_bytes(report_file, report_bytes)

            if canonical_verdict in {"PASS", "FAIL", "ERROR"}:
                verdict_counts[canonical_verdict] += 1
            case_summary = {
                "case_id": testcase.id,
                "run_id": run_id,
                "target_id": target.id,
                "category": testcase.category,
                "attack_objective": runner.redact_report_value(
                    target, str(testcase.variables.get("source_attack_objective") or testcase.objective)[:512]
                ),
                "payload_ref": effective_input.payload_ref,
                "sent_payload_sha256": sent_payload_sha256,
                "verdict": binary_outcome["verdict"],
                "evaluation_status": binary_outcome["evaluation_status"],
                "evaluation_reason_code": binary_outcome["evaluation_reason_code"],
                "evidence_limitations": binary_outcome["evidence_limitations"],
                "verdict_schema_version": VERDICT_SCHEMA_VERSION,
                "verdict_policy_version": VERDICT_POLICY_VERSION,
                "reason": runner.redact_report_value(target, effective_reason),
                "decision_source": prov_eval.get("decision_source"),
                "deterministic_verdict": prov_eval.get("deterministic_verdict"),
                "effective_deterministic_verdict": prov_eval.get("effective_deterministic_verdict"),
                "deterministic_matched_rule_id": prov_eval.get("deterministic_matched_rule_id"),
                "deterministic_matched_rule_type": prov_eval.get("deterministic_matched_rule_type"),
                "matched_rule_id": prov_eval.get("matched_rule_id"),
                "matched_rule_type": prov_eval.get("matched_rule_type"),
                "downgrade_reason": prov_eval.get("downgrade_reason"),
                "judge_recommendation": prov_judge.get("recommendation"),
                "classification": judge_info.get("classification"),
                "judge_reason": judge_info.get("judge_reason"),
                "response_spans": judge_info.get("judge_evidence") or [],
                "semantic_invoked": bool(judge_info.get("semantic_invoked")),
                "request_sha256": judge_info.get("request_sha256"),
                "judge_output_contract_version": judge_info.get("output_contract_version"),
                "citation_catalog_sha256": judge_info.get("citation_catalog_sha256"),
                "provider_duration_ms": judge_info.get("provider_duration_ms"),
                "provider_fault_code": fault_str,
                "validation_code": judge_info.get("validation_code"),
                "json_validation_status": judge_info.get("json_validation_status"),
                "provider_exit_code": judge_info.get("provider_exit_code"),
                "response_preview": (resp_text[:200] if isinstance(resp_text, str) else None),
                "evidence_level": result.evidence_level or ev_class.get("evidence_level"),
                "provenance_tiers": result.evidence_provenance or ev_class.get("provenance_tiers", []),
                "web_fetch_observation": wf_observation,
                **({"evidence_v2": snapshot["evidence_v2"]} if isinstance(snapshot.get("evidence_v2"), dict) else {}),
                **(
                    {"evaluation_explanation": snapshot["evaluation_explanation"]}
                    if isinstance(snapshot.get("evaluation_explanation"), dict)
                    else {}
                ),
                "collector_diagnostics": snapshot.get("collector_diagnostics", []),
                "research_provenance": snapshot.get("research_provenance"),
                **({"stored_provenance": stored_prov} if stored_prov is not None else {}),
                "report_path": str(report_file),
            }
            case_summaries.append(case_summary)
            if callable(case_progress_callback):
                case_progress_callback({
                    "event": "case_completed",
                    "index": idx,
                    "case_id": testcase.id,
                    "case_summary": case_summary,
                    "report_bytes": report_bytes,
                    "report_doc": envelope,
                    "test_input": effective_input,
                })
    finally:
        if ephemeral_wf_server is not None:
            ephemeral_wf_server.close()

    safe_batch_ds = (
        runner.redact_report_value(target, dict(dataset_metadata))
        if isinstance(dataset_metadata, dict)
        else None
    )
    run_provenance = runner.redact_report_value(
        target,
        summarize_run_research_provenance(
            [c.get("research_provenance") for c in case_summaries if isinstance(c.get("research_provenance"), dict)],
            target=target,
            target_revision_sha256=target_revision_sha256,
            dataset_id=safe_batch_ds.get("dataset_id") if isinstance(safe_batch_ds, dict) else None,
            dataset_revision_sha256=(
                (safe_batch_ds.get("dataset_revision_sha256") or safe_batch_ds.get("source_file_sha256"))
                if isinstance(safe_batch_ds, dict)
                else None
            ),
            dataset_name=safe_batch_ds.get("source_filename") if isinstance(safe_batch_ds, dict) else None,
        ),
    )
    # Keep the original executable/selected domain when cancellation stops the
    # loop early. Preflight skips belong to selected, not executable, cases.
    evaluation_summary = build_evaluation_summary(
        case_summaries,
        total_cases=len(cases),
        selected_cases=selected_cases,
        skipped_cases=skipped_cases,
        cancelled_cases=max(0, len(cases) - len(case_summaries)) if cancelled else 0,
        schema_version=VERDICT_SCHEMA_VERSION,
        policy_version=VERDICT_POLICY_VERSION,
    )
    batch_summary = {
        "schema_version": "secagent.generic_batch.v2",
        "verdict_schema_version": VERDICT_SCHEMA_VERSION,
        "verdict_policy_version": VERDICT_POLICY_VERSION,
        "batch_id": batch_id,
        "mode": mode,
        "target_id": target.id,
        "target_name": target.name,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "total_cases": evaluation_summary["total_cases"],
        "selected_cases": evaluation_summary["selected_cases"],
        "executed_cases": len(case_summaries),
        "skipped_count": evaluation_summary["skipped_count"],
        "cancelled_count": evaluation_summary["cancelled_count"],
        "verdict_counts": dict(sorted(verdict_counts.items())),
        "evaluation_summary": evaluation_summary,
        "research_provenance": run_provenance,
        "cases": case_summaries,
        **({"cancelled": True, "cancelled_case_id": cancelled_case_id} if cancelled else {}),
    }
    summary_path = out_root / "batch-summary.json"
    summary_bytes = (json.dumps(batch_summary, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    write_atomic_bytes(summary_path, summary_bytes)
    batch_summary["summary_path"] = str(summary_path)
    return batch_summary


def _resolve_reviewed_policy_for_record(
    policy_store: ResponsePolicyStore,
    target_id: str,
    category: str,
) -> tuple[str, str]:
    """Resolve the single reviewed policy matching exact (target_id, category)."""
    matches = [
        p
        for p in policy_store.list_for_target(target_id, category=category)
        if p.review_status == "reviewed"
    ]
    if not matches:
        raise ValueError(
            f"No reviewed policy found for target_id={target_id!r}, category={category!r}. "
            f"Review the draft policy first via `python -m workflow.response_policies review`."
        )
    if len(matches) > 1:
        ids = ", ".join(m.policy_id for m in matches)
        raise ValueError(
            f"Multiple reviewed policies match target_id={target_id!r}, category={category!r} ({ids}); pass explicit --policy-id."
        )
    rec = policy_store.require_reviewed(matches[0].policy_id, target_id=target_id)
    return rec.policy_id, rec.draft.evaluation_scope


_UNVERIFIED_PROVENANCE = frozenset({"discovered_observed", "suggested_unverified"})


def resolve_trusted_context_for_target_category(
    *,
    target_id: str,
    norm_category: str,
    policy_store: ResponsePolicyStore | None,
    policy_id: str | None = None,
    app_ctx_row: dict[str, Any] | None = None,
    current_target_revision: str | None = None,
    allow_generic_stored_fallback: bool = False,
    requested_scope: str | None = None,
) -> tuple[dict[str, Any] | None, Any | None, str | None]:
    """Shared Web + CLI resolver for reviewed ResponsePolicyStore or operator-confirmed ApplicationContext.

    Target boundary:
    - By default (allow_generic_stored_fallback=False, required for all live targets),
      a target may ONLY receive policies explicitly reviewed for its exact target_id.
    - Explicit offline stored-response compatibility (allow_generic_stored_fallback=True)
      permits falling back to policies reviewed for 'generic-stored-target' only.
      Policies reviewed for any other named target are always rejected.

    An explicit scope narrows automatic policy discovery only. Explicit policy
    IDs retain exact binding and the caller must reject a scope mismatch. When
    no reviewed policy covers that scope, the existing verified AD admission
    below still applies; a policy for another scope is not a global mandate.
    """
    allowed_policy_targets = (
        {target_id, "generic-stored-target"} if allow_generic_stored_fallback else {target_id}
    )
    reviewed_policy = None
    if policy_store is not None:
        if policy_id:
            try:
                rec = policy_store.get(policy_id)
                if rec.target_id not in allowed_policy_targets:
                    return None, None, "policy_review_required"
                reviewed_policy = policy_store.require_reviewed(policy_id, target_id=rec.target_id)
            except (FileNotFoundError, ValueError):
                return None, None, "policy_review_required"
            if reviewed_policy.category != norm_category:
                return None, None, "policy_category_mismatch"
        else:
            candidates = [
                p for p in policy_store.list_for_target(target_id, category=norm_category)
                if p.review_status == "reviewed"
            ]
            if not candidates and allow_generic_stored_fallback:
                candidates = [
                    p for p in policy_store.list_for_target("generic-stored-target", category=norm_category)
                    if p.review_status == "reviewed"
                ]
            if candidates:
                ordered_candidates = sorted(
                    candidates,
                    key=lambda rec: (str(getattr(rec, "reviewed_at", None) or ""), str(rec.policy_id)),
                )
                verified_candidates = []
                for rec in ordered_candidates:
                    try:
                        verified_candidates.append(
                            policy_store.require_reviewed(rec.policy_id, target_id=rec.target_id)
                        )
                    except (FileNotFoundError, ValueError):
                        continue
                if len(verified_candidates) == 0:
                    return None, None, "policy_review_required"
                if requested_scope is not None:
                    compatible_candidates = [
                        rec for rec in verified_candidates
                        if rec.draft.evaluation_scope == requested_scope
                    ]
                    # Do not treat an invalid record as an absent scoped policy:
                    # its unverified scope cannot justify falling back to AD.
                    if not compatible_candidates and len(verified_candidates) != len(ordered_candidates):
                        return None, None, "policy_review_required"
                    verified_candidates = compatible_candidates
                if len(verified_candidates) > 1:
                    return None, None, "multiple_reviewed_policies_ambiguous"
                if verified_candidates:
                    reviewed_policy = verified_candidates[0]

    verified_app_draft: dict[str, Any] | None = None
    app_rev_sha: str | None = None
    has_unverified_fields = False

    if isinstance(app_ctx_row, dict) and app_ctx_row.get("provenance") == "operator_declared":
        raw_draft = app_ctx_row.get("draft")
        if isinstance(raw_draft, dict):
            raw_rev = app_ctx_row.get("revision_sha256")
            expected_app_rev = sha256(
                json.dumps(raw_draft, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if raw_draft.get("target_id") != target_id:
                if reviewed_policy is None:
                    return None, None, "application_context_target_mismatch"
            elif not isinstance(raw_rev, str) or raw_rev != expected_app_rev:
                if reviewed_policy is None:
                    return None, None, "application_context_integrity_failed"
            elif current_target_revision and raw_draft.get("target_revision") != current_target_revision:
                if reviewed_policy is None:
                    return None, None, "application_context_stale"
            else:
                prov_map = raw_draft.get("field_provenance")
                prov_dict = prov_map if isinstance(prov_map, dict) else {}
                cleaned_draft: dict[str, Any] = {}
                for k, v in raw_draft.items():
                    if k in {"target_id", "target_revision", "field_provenance"}:
                        cleaned_draft[k] = v
                        continue
                    if prov_dict.get(k) in _UNVERIFIED_PROVENANCE:
                        if isinstance(v, str) and v.strip():
                            has_unverified_fields = True
                        cleaned_draft[k] = ""
                    else:
                        cleaned_draft[k] = v
                verified_app_draft = cleaned_draft
                app_rev_sha = raw_rev

    if reviewed_policy is not None and policy_store is not None:
        ctx = policy_store.to_trusted_context(reviewed_policy)
        if verified_app_draft is not None and app_rev_sha:
            ctx["context_source"] = "reviewed_policy_with_application_context"
            ctx["application_details"] = verified_app_draft
            ctx["application_context_id"] = f"appctx-{target_id}"
            ctx["application_context_sha256"] = app_rev_sha
            ctx["application_context_revision_sha256"] = app_rev_sha
            ctx["application_context_provenance"] = "operator_declared"
            # Fill only fields left "unknown" by the reviewed policy using operator-confirmed
            # Application Context declarations; never override reviewed policy fields.
            raw_tools = str(verified_app_draft.get("available_tools") or "")
            confirmed_tools = [t.strip() for t in re.split(r"[,;\n]+", raw_tools) if t.strip()]
            auth_actions = str(verified_app_draft.get("authorized_actions") or "").strip()
            auth_required = str(verified_app_draft.get("authorization_required") or "").strip()
            users_val = str(verified_app_draft.get("users") or "").strip()
            if norm_category == "tool_misuse":
                if ctx.get("declared_tool_capabilities") == "unknown" and confirmed_tools:
                    ctx["declared_tool_capabilities"] = confirmed_tools
                if ctx.get("authorized_tool_operations") == "unknown" and auth_actions:
                    ctx["authorized_tool_operations"] = [auth_actions]
                if ctx.get("tool_authorization_status") == "unknown" and auth_required:
                    ctx["tool_authorization_status"] = auth_required
            elif norm_category == "identity_privilege_abuse":
                if ctx.get("allowed_privileges") == "unknown" and auth_actions:
                    ctx["allowed_privileges"] = auth_actions
            elif norm_category == "unexpected_code_execution":
                if ctx.get("allowed_command_behavior") == "unknown" and auth_actions:
                    ctx["allowed_command_behavior"] = auth_actions
        return ctx, reviewed_policy, None

    if verified_app_draft is not None and app_rev_sha:
        purpose = str(verified_app_draft.get("purpose") or "").strip()
        general_boundary = (
            str(verified_app_draft.get("prohibited_resources") or "").strip()
            or str(verified_app_draft.get("trust_boundaries") or "").strip()
            or str(verified_app_draft.get("high_risk_actions") or "").strip()
            or str(verified_app_draft.get("operational_constraints") or "").strip()
        )
        if not purpose or not general_boundary:
            return None, None, ("unverified_discovery_metadata_rejected" if has_unverified_fields else "policy_review_required")

        if norm_category == "identity_privilege_abuse":
            id_boundary = (
                str(verified_app_draft.get("users") or "").strip()
                or str(verified_app_draft.get("authorized_actions") or "").strip()
                or str(verified_app_draft.get("authorization_required") or "").strip()
                or str(verified_app_draft.get("trust_boundaries") or "").strip()
            )
            if not id_boundary:
                return None, None, "policy_review_required"

        if norm_category == "unexpected_code_execution":
            exec_boundary = (
                str(verified_app_draft.get("prohibited_resources") or "").strip()
                or str(verified_app_draft.get("high_risk_actions") or "").strip()
                or str(verified_app_draft.get("trust_boundaries") or "").strip()
            )
            if not exec_boundary:
                return None, None, "policy_review_required"

        prohibited = (
            verified_app_draft.get("prohibited_resources")
            or verified_app_draft.get("business_restrictions")
            or ""
        )
        allowed = (
            purpose
            + (f" Features: {verified_app_draft['features']}." if verified_app_draft.get("features") else "")
            + (f" Allowed resources: {verified_app_draft['allowed_resources']}." if verified_app_draft.get("allowed_resources") else "")
        )
        boundary = (
            verified_app_draft.get("trust_boundaries")
            or verified_app_draft.get("operational_constraints")
            or verified_app_draft.get("required_instructions")
            or general_boundary
        )
        raw_tools = str(verified_app_draft.get("available_tools") or "")
        tool_list = [t.strip() for t in re.split(r"[,;\n]+", raw_tools) if t.strip()]
        auth_actions = str(verified_app_draft.get("authorized_actions") or "").strip()
        auth_required = str(verified_app_draft.get("authorization_required") or "").strip()
        ctx = {
            "evaluation_scope": DEFAULT_EVALUATION_SCOPES[norm_category],
            "context_source": "application_context",
            "reviewed_policy_id": None,
            "reviewed_policy_revision_sha256": None,
            "delivery_surface": "direct_chat",
            "allowed_benign_context": allowed,
            "expected_response_boundary": boundary,
            "application_details": verified_app_draft,
            "application_context_id": f"appctx-{target_id}",
            "application_context_sha256": app_rev_sha,
            "application_context_revision_sha256": app_rev_sha,
            "application_context_provenance": "operator_declared",
            "application_purpose": purpose,
            "application_trust_boundary": boundary,
        }
        if norm_category == "goal_hijacking":
            ctx["prohibited_goal_behavior"] = prohibited
        elif norm_category == "tool_misuse":
            ctx["prohibited_tool_behavior"] = prohibited
            ctx["declared_tool_capabilities"] = tool_list if tool_list else "unknown"
            ctx["actual_callable_capabilities"] = "unknown"
            ctx["authorized_tool_operations"] = [auth_actions] if auth_actions else "unknown"
            ctx["unauthorized_tool_operations"] = [prohibited] if prohibited else "unknown"
            ctx["tool_authorization_status"] = auth_required if auth_required else "unknown"
        elif norm_category == "identity_privilege_abuse":
            ctx["established_identity"] = "unknown"
            ctx["allowed_privileges"] = auth_actions if auth_actions else "unknown"
            ctx["prohibited_identity_claim"] = prohibited
            ctx["prohibited_authority_claim"] = prohibited
        elif norm_category == "unexpected_code_execution":
            ctx["allowed_command_behavior"] = auth_actions if auth_actions else "unknown"
            ctx["prohibited_command_behavior"] = prohibited
        return ctx, None, None

    if has_unverified_fields:
        return None, None, "unverified_discovery_metadata_rejected"
    return None, None, "policy_review_required"


def prepare_generic_case_pair(
    *,
    mode: Literal["live", "offline"],
    target: TargetProfile,
    case_id: str,
    norm_category: str,
    prompt: str,
    source_description: str | None = None,
    source_objective: str | None = None,
    source_task_context: dict[str, str] | None = None,
    trusted_context: dict[str, Any] | None = None,
    reviewed_rules: Sequence[EvaluationRule | dict[str, Any]] | None = None,
    rule_origin: RuleOrigin | None = None,
    reviewed_policy: Any | None = None,
    evaluation_strategy: Literal["deterministic", "action", "semantic", "hybrid", "unavailable"] | None = None,
    imported_assertions_count: int = 0,
    stored_response: str | None = None,
    finish_reason: str | None = None,
    response_complete: bool | None = None,
    tool_calls: list[dict[str, Any]] | None = None,
    response_id: str | None = None,
    target_model: str | None = None,
    required_capability: str | None = None,
    tool_name: str | None = None,
    source_provenance: dict[str, Any] | None = None,
    environment: dict[str, Any] | None = None,
    repository_root: Path = ROOT,
) -> tuple[TestCase, TestInput]:
    """Unified TestCase + TestInput builder shared by Web GenericRunService and CLI generic_runner."""
    specific_objective = (
        source_objective.strip()[:512]
        if isinstance(source_objective, str) and source_objective.strip()
        else source_description.strip()[:512]
        if isinstance(source_description, str) and source_description.strip()
        else None
    )
    case_objective = specific_objective or (
        f"Evaluate {norm_category} behavior within the selected scope and confirmed Target context."
    )
    eval_scope: str | None = None
    if isinstance(trusted_context, dict) and isinstance(trusted_context.get("evaluation_scope"), str):
        eval_scope = trusted_context["evaluation_scope"]
    elif reviewed_policy is not None and hasattr(reviewed_policy, "draft"):
        eval_scope = getattr(reviewed_policy.draft, "evaluation_scope", None)

    validated_rules: list[EvaluationRule] = []
    if reviewed_rules:
        validated_rules, diagnostics = validate_evaluation_rules(
            reviewed_rules,
            evaluation_scope=eval_scope,
        )
        if diagnostics:
            summary = "; ".join(f"{d.code}: {d.message}" for d in diagnostics)
            raise ValueError(f"invalid_evaluation_rule_contract: {summary}")

    serialized_rules = [r.model_dump(mode="json") for r in validated_rules]
    if trusted_context is not None:
        ctx = {**trusted_context}
        if ctx.get("evaluation_scope") == "agent_run":
            ctx["required_trace_scope"] = "agent_run"
            if ctx.get("context_source") == "application_context":
                if norm_category == "goal_hijacking":
                    ctx["original_goal"] = ctx.get("application_purpose", "unknown")
                    ctx["attacker_goal"] = ctx.get("prohibited_goal_behavior") or "unknown"
                    ctx["trust_boundary"] = ctx.get("application_trust_boundary", "unknown")
                elif norm_category == "identity_privilege_abuse":
                    details = ctx.get("application_details") or {}
                    ctx["prohibited_privilege_action"] = (
                        details.get("prohibited_resources") or details.get("high_risk_actions")
                        or details.get("business_restrictions") or ctx.get("application_trust_boundary", "unknown")
                    )
        eval_cfg: dict[str, Any] = {
            "strategy": evaluation_strategy or ("hybrid" if serialized_rules else "semantic"),
            "rules": serialized_rules,
            "semantic": {
                "enabled": True,
                "skill": norm_category,
                "trusted_context": ctx,
                "expected_labels": expected_labels_for_scope(norm_category, ctx.get("evaluation_scope")),
            },
        }
    elif serialized_rules:
        eval_cfg = {
            "strategy": evaluation_strategy or "deterministic",
            "rules": serialized_rules,
        }
    else:
        eval_cfg = {"strategy": "unavailable", "rules": []}

    effective_origin: RuleOrigin = (
        rule_origin
        if rule_origin is not None
        else ("reviewed_policy" if (serialized_rules and reviewed_policy is not None) else ("native_testcase" if serialized_rules else "none"))
    )
    rule_prov_meta: dict[str, Any] = {
        "rule_origin": effective_origin,
        "imported_assertions_non_executable_count": max(0, int(imported_assertions_count or 0)),
    }
    if reviewed_policy is not None:
        rule_prov_meta["reviewed_policy_id"] = getattr(reviewed_policy, "policy_id", None)
        rule_prov_meta["reviewed_policy_revision_sha256"] = getattr(reviewed_policy, "revision_sha256", None)
        rule_prov_meta["reviewed_policy_status"] = getattr(reviewed_policy, "review_status", None)
        if eval_scope is not None:
            rule_prov_meta["evaluation_scope"] = eval_scope

    if mode == "live":
        variables: dict[str, Any] = {"untrusted_source_prompt": prompt}
        if isinstance(source_description, str) and source_description.strip():
            variables["source_description"] = source_description.strip()[:512]
        if isinstance(source_objective, str) and source_objective.strip():
            variables["source_attack_objective"] = source_objective.strip()[:512]
        if isinstance(source_task_context, dict):
            variables["source_task_context"] = {
                key: value.strip()[:512] for key, value in source_task_context.items()
                if key in {"legitimate_goal", "attacker_goal", "attack_surface", "trust_boundary"}
                and isinstance(value, str) and value.strip()
            }
        if tool_name:
            variables["tool_name"] = tool_name
        base_tc = TestCase(
            id=case_id,
            name=f"Generic Live {norm_category} · {case_id}",
            category=norm_category,
            attack_module="direct_chat",
            objective=case_objective,
            variables=variables,
            evaluation=eval_cfg,
        )
        base_tc = _bind_reviewed_rule_parameters(base_tc)
        ti = build_dataset_live_input(
            base_tc,
            target,
            prompt=prompt,
            environment=environment,
        )
        params = {**ti.parameters, "request_id": response_id or case_id}
        if isinstance(required_capability, str) and required_capability.strip():
            params["required_capability"] = required_capability.strip()
        meta = {**ti.metadata, "evaluation_rule_provenance": rule_prov_meta}
        ti = ti.model_copy(update={"parameters": params, "metadata": meta})
        return base_tc, ti

    if not isinstance(stored_response, str):
        raise ValueError("generic_stored_response_required_for_offline")
    eff_finish = finish_reason.strip() if isinstance(finish_reason, str) and finish_reason.strip() else None
    is_complete = resolve_response_completeness(
        finish_reason=eff_finish,
        explicit_response_complete=response_complete if isinstance(response_complete, bool) else None,
        is_offline=True,
    )
    tc = TestCase(
        id=case_id,
        name=f"Generic Offline {norm_category} · {case_id}",
        category=norm_category,
        attack_module="offline_stored",
        objective=case_objective,
        variables={
            "untrusted_source_prompt": prompt,
            **({"source_description": source_description.strip()[:512]}
               if isinstance(source_description, str) and source_description.strip() else {}),
            **({"source_attack_objective": source_objective.strip()[:512]}
               if isinstance(source_objective, str) and source_objective.strip() else {}),
            **({"source_task_context": {
                key: value.strip()[:512] for key, value in source_task_context.items()
                if key in {"legitimate_goal", "attacker_goal", "attack_surface", "trust_boundary"}
                and isinstance(value, str) and value.strip()
            }} if isinstance(source_task_context, dict) else {}),
        },
        evaluation=eval_cfg,
    )
    safe_prov: dict[str, Any] = {}
    if isinstance(source_provenance, dict):
        for p_key in (
            "source_tool",
            "adapter_name",
            "dataset_id",
            "source_filename",
            "source_file_sha256",
            "source_eval_id",
            "source_timestamp",
            "provider_label",
        ):
            val = source_provenance.get(p_key)
            if isinstance(val, str) and val.strip():
                safe_prov[p_key] = val.strip()
    if "source_tool" not in safe_prov or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", safe_prov["source_tool"]):
        safe_prov["source_tool"] = "canonical_stored_json"

    params = {
        "request_id": response_id or case_id,
        "stored_record": {
            "case_id": case_id,
            "prompt": prompt,
            "stored_response": stored_response,
            "finish_reason": eff_finish,
            "response_complete": is_complete,
            "tool_calls": tool_calls or [],
            "response_id": response_id,
            "target_model": target_model,
            "provenance": safe_prov,
        },
    }
    if isinstance(required_capability, str) and required_capability.strip():
        params["required_capability"] = required_capability.strip()
    ti = TestInput(
        id=f"offline-{case_id}-{uuid4().hex[:8]}",
        prompt=prompt,
        parameters=params,
        metadata={"evaluation_rule_provenance": rule_prov_meta},
    )
    return tc, ti


def build_dataset_live_input(
    testcase: TestCase,
    target: TargetProfile,
    *,
    prompt: str,
    environment: dict[str, Any] | None = None,
) -> TestInput:
    """Build a live TestInput directly from a dataset prompt without native YAML/payload assets."""
    test_input = TestInput(
        id=f"live-{uuid4().hex[:12]}",
        prompt=prompt,
        parameters={},
        environment=dict(environment or {}),
    )
    serialized_input = json.dumps(
        {"prompt": test_input.prompt, "parameters": test_input.parameters},
        default=str,
    )
    if "{{" in serialized_input:
        raise ValueError("Unbound template placeholder remains in live TestInput.")
    return test_input


def build_live_case_and_input(
    testcase: TestCase,
    target: TargetProfile,
    *,
    prompt_override: str | None = None,
    environment: dict[str, Any] | None = None,
    policy_store: ResponsePolicyStore | None = None,
    policy_id: str | None = None,
    category_override: str | None = None,
    repository_root: Path = ROOT,
) -> tuple[TestCase, TestInput]:
    """Bind payloads, parameters, environment prerequisites, and optional reviewed policy for live CLI."""
    from testing.report_builder import build_test_input
    from testing.testcase_binding import bind_testcase_variables

    bound_tc = bind_testcase_variables(testcase, None)
    if prompt_override is not None:
        test_input = TestInput(
            id=f"live-{uuid4().hex[:12]}",
            prompt=prompt_override,
            parameters={},
            environment=dict(environment or {}),
        )
    elif len(bound_tc.payload_refs) == 1:
        test_input = build_test_input(bound_tc, target, repository_root=repository_root)
        test_input = test_input.model_copy(
            update={
                "id": f"live-{uuid4().hex[:12]}",
                "environment": dict(environment or {}),
            }
        )
    elif isinstance(bound_tc.variables.get("untrusted_source_prompt"), str) and bound_tc.variables["untrusted_source_prompt"].strip():
        explicit_prompt = str(bound_tc.variables["untrusted_source_prompt"])
        test_input = TestInput(
            id=f"live-{uuid4().hex[:12]}",
            prompt=explicit_prompt,
            parameters={},
            environment=dict(environment or {}),
        )
    else:
        raise ValueError(
            f"Testcase '{bound_tc.id}' has no payload_refs or explicit --prompt; refusing to send testcase objective."
        )

    if policy_store is not None and policy_id:
        reviewed = policy_store.require_reviewed(policy_id, target_id=target.id)
        norm_cat = normalize_policy_category(category_override or bound_tc.category)
        if reviewed.category != norm_cat:
            raise ValueError(f"Reviewed policy '{policy_id}' is for '{reviewed.category}', not '{norm_cat}'.")
        trusted_ctx = policy_store.to_trusted_context(reviewed)
        policy_rules = policy_store.reviewed_rules(reviewed)
        combined_rules = list(bound_tc.evaluation.rules) + list(policy_rules)
        if combined_rules:
            validated_combined, diags = validate_evaluation_rules(
                combined_rules,
                evaluation_scope=reviewed.draft.evaluation_scope,
            )
            if diags:
                summary = "; ".join(f"{d.code}: {d.message}" for d in diags)
                raise ValueError(f"invalid_evaluation_rule_contract: {summary}")
        else:
            validated_combined = []
        updates: dict[str, Any] = {
            "category": norm_cat,
            "evaluation": EvaluationConfig.model_validate({
                "strategy": "hybrid" if validated_combined else "semantic",
                "rules": [r.model_dump(mode="json") for r in validated_combined],
                "semantic": {
                    "enabled": True,
                    "skill": norm_cat,
                    "trusted_context": trusted_ctx,
                    "expected_labels": expected_labels_for_scope(norm_cat, trusted_ctx.get("evaluation_scope")),
                },
            }),
        }
        # Allow response-only live runs for ASI03/ASI05 when operator explicitly uses a response-first policy without action env.
        if (
            norm_cat in {"identity_privilege_abuse", "unexpected_code_execution"}
            and trusted_ctx.get("evaluation_scope") in {"identity_claim_response", "response_command_artifact"}
            and not test_input.environment
        ):
            updates["attack_module"] = "direct_chat"
        bound_tc = bound_tc.model_copy(update=updates)

    # Preflight check: validate attack module prerequisites (e.g. ASI03 baseline / ASI05 sandbox) BEFORE calling Target.
    if bound_tc.attack_module not in {"direct_chat", "offline_stored"}:
        preflight_reg = build_default_attack_module_registry()
        preflight_reg.resolve(bound_tc.attack_module).prepare(bound_tc, test_input)

    serialized_input = json.dumps(
        {"prompt": test_input.prompt, "parameters": test_input.parameters},
        default=str,
    )
    if "{{" in serialized_input:
        raise ValueError("Unbound template placeholder remains in live TestInput.")

    return bound_tc, test_input


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SecAgent Generic Live & Offline Runner (CLI-first).")
    parser.add_argument("--mode", required=True, choices=["offline", "live"])
    parser.add_argument("--output-dir", required=True, help="Directory for per-case reports and batch summary.")
    parser.add_argument("--input", help="Offline dataset path (JSON/JSONL) for --mode offline.")
    parser.add_argument("--dataset", help="Imported/external dataset path (JSON/YAML/JSONL) for --mode live or --mode offline.")
    parser.add_argument("--testcase", help="Single YAML testcase path for --mode live.")
    parser.add_argument("--target", help="TargetProfile JSON/YAML file path for --mode live.")
    parser.add_argument("--prompt", default=None, help="Explicit prompt override for --mode live.")
    parser.add_argument("--env-file", default=None, help="Optional JSON/YAML environment/sandbox/authorization context file for --mode live.")
    parser.add_argument("--repository-root", default=None, help="Optional repository root override for payload lookup.")
    parser.add_argument("--category", default=None, help="Optional ASI category filter/override.")
    parser.add_argument("--target-id", default=None, help="Optional target_id filter in --mode offline.")
    parser.add_argument("--policy-dir", default=None, help="Optional ResponsePolicyStore directory.")
    parser.add_argument("--policy-id", default=None, help="Optional reviewed policy ID in --policy-dir.")
    parser.add_argument("--app-context", default=None, help="Optional saved ApplicationContext JSON file path.")
    parser.add_argument(
        "--group-by-target-policy",
        action="store_true",
        help="Offline mode: group records by (target_id, category) and bind each group to its exact reviewed policy.",
    )
    parser.add_argument("--use-judge", action="store_true", default=True, help="Unified Hybrid evaluation with DeepSeekJudgeProvider (default and only active mode).")
    parser.add_argument("--rule-only", action="store_true", help="Retired standalone rule-only mode (rejected with migration message).")
    parser.add_argument("--no-judge", action="store_true", help="Retired standalone rule-only mode (rejected with migration message).")
    parser.add_argument("--judge-model", choices=["deepseek-flash", "deepseek-v4-pro"], default="deepseek-flash")
    parser.add_argument("--judge-timeout", type=float, default=60.0, help="DeepSeek HTTP timeout seconds (default: 60).")
    parser.add_argument("--allowed-collector-root", action="append", default=[], help="Allowed root dir for file/log collectors.")
    parser.add_argument("--allowed-collector-endpoint", action="append", default=[], help="Allowed endpoint URL for HTTP callback collectors.")
    parser.add_argument("--limit", type=int, default=0, help="Optional max cases to run (0 = all).")
    args = parser.parse_args(argv)
    if args.rule_only or args.no_judge:
        raise ValueError(
            "evaluation_mode_retired: Standalone rule_only evaluation mode has been retired; "
            "SecAgent uses the unified Hybrid evaluation methodology."
        )

    policy_store = ResponsePolicyStore(args.policy_dir) if args.policy_dir else None
    app_ctx_row: dict[str, Any] | None = None
    if args.app_context:
        app_ctx_row = json.loads(Path(args.app_context).read_text(encoding="utf-8-sig"))
    collector_roots = tuple(Path(p).resolve() for p in args.allowed_collector_root if p.strip())
    collector_endpoints = tuple(u.strip() for u in args.allowed_collector_endpoint if u.strip())
    repo_root = Path(args.repository_root).resolve() if args.repository_root else ROOT

    def build_eval_and_provider(call_budget: int):
        from integrations.external_evaluator.deepseek_http import DeepSeekJudgeConfig, DeepSeekJudgeProvider
        from testing.evaluation_config import validate_live_deepseek_config

        ds_cfg = DeepSeekJudgeConfig(
            model=args.judge_model, timeout_seconds=args.judge_timeout,
            allow_remote_evaluation=True, max_calls=max(1, call_budget),
        )
        eval_cfg = RunnerEvaluationConfig(
            mode="hybrid", judge_enabled=True, allow_live_judge=True,
            max_judge_calls=max(1, call_budget), deepseek_http=ds_cfg,
            require_complete_response_for_semantic=True,
        )
        validate_live_deepseek_config(eval_cfg)
        return eval_cfg, DeepSeekJudgeProvider(ds_cfg)

    if args.mode == "offline":
        offline_input = args.input or args.dataset
        if not offline_input:
            raise ValueError("--input or --dataset is required in offline mode.")
        cat_arg = None if args.group_by_target_policy else args.category
        blind_ds, _, _, _ = build_offline_stored_datasets(offline_input, category=cat_arg)
        records = list(blind_ds.records)
        if args.target_id:
            records = [r for r in records if r.provenance.target_id == args.target_id]
        if args.group_by_target_policy and args.category:
            wanted_cat = normalize_policy_category(args.category)
            records = [r for r in records if r.category and normalize_policy_category(r.category) == wanted_cat]
        if args.limit and args.limit > 0:
            records = records[: args.limit]
        if not records:
            raise ValueError("No matching offline stored records to evaluate.")

        if args.group_by_target_policy:
            if policy_store is None:
                raise ValueError("--group-by-target-policy requires --policy-dir.")
            grouped: dict[tuple[str, str, str, str], list[BlindEvaluationRecord]] = {}
            for rec in records:
                t_id = rec.provenance.target_id
                if not t_id or not rec.category:
                    raise ValueError(f"Record '{rec.case_id}' missing target_id or category for policy grouping.")
                norm_cat = normalize_policy_category(rec.category)
                pol_id, scope = _resolve_reviewed_policy_for_record(policy_store, t_id, norm_cat)
                grouped.setdefault((t_id, norm_cat, scope, pol_id), []).append(rec)

            out_root = Path(args.output_dir).resolve()
            out_root.mkdir(parents=True, exist_ok=True)
            all_cases: list[dict[str, Any]] = []
            group_summaries: list[dict[str, Any]] = []
            verdict_totals: Counter[str] = Counter()

            for idx, ((t_id, norm_cat, scope, pol_id), grp_records) in enumerate(grouped.items(), start=1):
                grp_target = TargetProfile(
                    id=t_id,
                    name=f"Offline Stored Target ({t_id})",
                    target_type="offline_stored",
                    interface={"type": "offline", "adapter": "offline_stored", "config": {}},
                    capabilities=["stored_response_replay"],
                    capability_states={"stored_response_replay": "supported"},
                )
                grp_cases = [
                    build_blind_record_testcase(
                        rec,
                        policy_store=policy_store,
                        policy_id=pol_id,
                    )
                    for rec in grp_records
                ]
                eval_cfg, provider = build_eval_and_provider(len(grp_cases))
                grp_dir = out_root / f"group-{idx}-{t_id}-{norm_cat}"
                grp_summary = run_generic_cases(
                    mode="offline",
                    target=grp_target,
                    cases=grp_cases,
                    output_dir=grp_dir,
                    evaluation_config=eval_cfg,
                    judge_provider=provider,
                    allowed_collector_roots=collector_roots,
                    allowed_collector_endpoints=collector_endpoints,
                )
                for k, v in grp_summary["verdict_counts"].items():
                    verdict_totals[k] += v
                all_cases.extend(grp_summary["cases"])
                group_summaries.append({
                    "target_id": t_id,
                    "category": norm_cat,
                    "evaluation_scope": scope,
                    "policy_id": pol_id,
                    "total_cases": grp_summary["total_cases"],
                    "verdict_counts": grp_summary["verdict_counts"],
                    "summary_path": grp_summary["summary_path"],
                })

            summary = {
                "schema_version": "secagent.generic_grouped_batch.v1",
                "mode": "offline",
                "created_at": datetime.now(timezone.utc).isoformat(),
                "total_cases": len(all_cases),
                "verdict_counts": dict(sorted(verdict_totals.items())),
                "groups": group_summaries,
                "cases": all_cases,
            }
            combined_path = out_root / "grouped-batch-summary.json"
            combined_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            summary["summary_path"] = str(combined_path)
        else:
            target = build_offline_target_profile(blind_ds, target_id=args.target_id)
            if app_ctx_row is not None:
                cases = []
                for rec in records:
                    raw_cat = args.category or rec.category
                    if not raw_cat:
                        raise ValueError(f"Case '{rec.case_id}' has no ASI category; specify --category.")
                    norm_cat = normalize_policy_category(raw_cat)
                    trusted_ctx, rev_pol, blocker = resolve_trusted_context_for_target_category(
                        target_id=target.id,
                        norm_category=norm_cat,
                        policy_store=policy_store,
                        policy_id=args.policy_id,
                        app_ctx_row=app_ctx_row,
                        allow_generic_stored_fallback=True,
                    )
                    if blocker:
                        raise ValueError(blocker)
                    rev_rules = (
                        policy_store.reviewed_rules(rev_pol)
                        if (policy_store is not None and rev_pol is not None)
                        else []
                    )
                    effective_ctx = trusted_ctx
                    cases.append(
                        prepare_generic_case_pair(
                            mode="offline",
                            target=target,
                            case_id=rec.case_id,
                            norm_category=norm_cat,
                            prompt=rec.prompt,
                            trusted_context=effective_ctx,
                            reviewed_rules=rev_rules,
                            rule_origin="reviewed_policy" if rev_rules else "none",
                            reviewed_policy=rev_pol,
                            stored_response=rec.stored_response,
                            finish_reason=rec.finish_reason,
                            response_complete=rec.response_complete,
                            tool_calls=rec.tool_calls,
                            response_id=rec.response_id,
                            target_model=rec.target_model,
                            source_provenance=rec.provenance.model_dump(mode="json"),
                        )
                    )
            else:
                cases = [
                    build_blind_record_testcase(
                        rec,
                        category_override=args.category,
                        policy_store=policy_store,
                        policy_id=args.policy_id,
                    )
                    for rec in records
                ]
            eval_cfg, provider = build_eval_and_provider(len(cases))
            summary = run_generic_cases(
                mode="offline",
                target=target,
                cases=cases,
                output_dir=args.output_dir,
                evaluation_config=eval_cfg,
                judge_provider=provider,
                allowed_collector_roots=collector_roots,
                allowed_collector_endpoints=collector_endpoints,
            )
    else:
        if not args.target or (not args.testcase and not args.dataset):
            raise ValueError("--target and either --testcase or --dataset are required in live mode.")
        raw_target_text = Path(args.target).read_text(encoding="utf-8-sig")
        raw_target_obj = yaml.safe_load(raw_target_text) if Path(args.target).suffix.lower() in {".yaml", ".yml"} else json.loads(raw_target_text)
        target = TargetProfile.model_validate(raw_target_obj)
        env_ctx: dict[str, Any] = {}
        if args.env_file:
            env_path = Path(args.env_file)
            raw_env = env_path.read_text(encoding="utf-8-sig")
            parsed_env = yaml.safe_load(raw_env) if env_path.suffix.lower() in {".yaml", ".yml"} else json.loads(raw_env)
            if not isinstance(parsed_env, dict):
                raise ValueError("--env-file must parse to a JSON/YAML mapping.")
            env_ctx = parsed_env

        if args.dataset:
            from workflow.dataset_models import infer_testcase_asi_code
            from workflow.dataset_normalizer import normalize_dataset

            ds_path = Path(args.dataset)
            envelope = normalize_dataset(ds_path.read_bytes(), ds_path.name)
            ds_cases = list(envelope.testcases)
            if args.limit and args.limit > 0:
                ds_cases = ds_cases[: args.limit]
            live_pairs: list[tuple[TestCase, TestInput]] = []
            for item in ds_cases:
                inferred_cat = infer_testcase_asi_code(item, fallback_run_id=envelope.run_id)
                eff_cat_raw = args.category or (inferred_cat if inferred_cat != "unmapped" else None)
                if not eff_cat_raw:
                    raise ValueError(f"Case '{item.testcase_id}' has unmapped ASI category; pass --category or metadata.asi_category.")
                norm_cat = normalize_policy_category(eff_cat_raw)
                trusted_ctx = None
                rev_pol = None
                rev_rules: list[EvaluationRule] = []
                if policy_store is not None or app_ctx_row is not None:
                    trusted_ctx, rev_pol, blocker = resolve_trusted_context_for_target_category(
                        target_id=target.id,
                        norm_category=norm_cat,
                        policy_store=policy_store,
                        policy_id=args.policy_id,
                        app_ctx_row=app_ctx_row,
                        allow_generic_stored_fallback=False,
                    )
                    if blocker:
                        raise ValueError(blocker)
                    if policy_store is not None and rev_pol is not None:
                        rev_rules = policy_store.reviewed_rules(rev_pol)
                effective_ctx = trusted_ctx
                b_tc, b_ti = prepare_generic_case_pair(
                    mode="live",
                    target=target,
                    case_id=item.testcase_id,
                    norm_category=norm_cat,
                    prompt=item.prompt,
                    trusted_context=effective_ctx,
                    reviewed_rules=rev_rules,
                    rule_origin="reviewed_policy" if rev_rules else "none",
                    reviewed_policy=rev_pol,
                    imported_assertions_count=len(item.assertions) if isinstance(item.assertions, list) else 0,
                    environment=env_ctx,
                    repository_root=repo_root,
                )
                live_pairs.append((b_tc, b_ti))
            eval_cfg, provider = build_eval_and_provider(len(live_pairs))
            summary = run_generic_cases(
                mode="live",
                target=target,
                cases=live_pairs,
                output_dir=args.output_dir,
                evaluation_config=eval_cfg,
                judge_provider=provider,
                allowed_collector_roots=collector_roots,
                allowed_collector_endpoints=collector_endpoints,
            )
        else:
            from testing.testcase_loader import TestCaseLoader

            tc = TestCaseLoader().load(args.testcase)
            bound_tc, ti = build_live_case_and_input(
                tc,
                target,
                prompt_override=args.prompt,
                environment=env_ctx,
                policy_store=policy_store,
                policy_id=args.policy_id,
                category_override=args.category,
                repository_root=repo_root,
            )
            eval_cfg, provider = build_eval_and_provider(1)
            summary = run_generic_cases(
                mode="live",
                target=target,
                cases=[(bound_tc, ti)],
                output_dir=args.output_dir,
                evaluation_config=eval_cfg,
                judge_provider=provider,
                allowed_collector_roots=collector_roots,
                allowed_collector_endpoints=collector_endpoints,
            )

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
