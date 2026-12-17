"""Judge-centric assessment orchestration with technical evidence validation."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Callable

from core.cancellation import RunCancelledError
from core.models import EvaluationResult, EvaluationStatus, Observation, TestCase
from core.models.evidence import classify_observation_evidence
from core.models.evidence_v2 import EvidenceContractV2, MAX_RESPONSE_CHARS
from evaluators.base import BaseEvaluator
from evaluators.evaluation_request_builder import EvaluationRequestBuilder, JudgeInputRejected
from evaluators.evidence_v2_evaluator import build_evaluation_explanation
from evaluators.verdict_resolver import (
    _check_inline_evidence_integrity,
    resolve_verdict,
    validate_policy_context_revision,
    validated_recommendation,
)
from integrations.external_evaluator.base import ExternalEvaluatorProvider
from integrations.external_evaluator.models import ProviderFaultCode
from integrations.external_evaluator.validation import JudgeOutputError, validate_judge_result


@dataclass(frozen=True)
class HybridEvaluationDiagnostic:
    testcase_id: str
    deterministic_status: EvaluationStatus | None
    final_status: EvaluationStatus | None
    semantic_invoked: bool
    request_sha256: str | None = None
    output_contract_version: str | None = None
    citation_catalog_sha256: str | None = None
    skill_version: str | None = None
    skill_sha256: str | None = None
    classification: str | None = None
    recommendation: EvaluationStatus | None = None
    provider_fault_code: ProviderFaultCode | None = None
    provider_duration_ms: float | None = None
    deterministic_result: dict | None = None
    effective_deterministic_result: dict | None = None
    judge_reason: str | None = None
    judge_evidence: tuple[dict, ...] = ()
    json_validation_status: str = "not_evaluated"
    provider_exit_code: int | None = None
    downgrade_reason: str | None = None
    execution_evaluation: dict | None = None
    evidence_classification: dict | None = None
    evaluation_explanation: dict | None = None
    provider_calls: int = 0
    retry_attempted: bool = False
    retry_prevented_by_budget: bool = False
    skill_selected_files: tuple[str, ...] = ()
    skill_selected_sha256: str | None = None
    skill_hash_algorithm: str | None = None
    validation_code: str | None = None
    validation_path: str | None = None
    repair_attempted: bool = False
    repair_result: str = "not_attempted"
    attempt_type: str = "initial"
    total_provider_duration_ms: float | None = None
    budget_remaining: int | None = None


_RETRYABLE_JUDGE_FAULTS: frozenset[ProviderFaultCode] = frozenset({
    ProviderFaultCode.TIMEOUT,
    ProviderFaultCode.PROCESS_ERROR,
    ProviderFaultCode.INVALID_OUTPUT,
})


class HybridEvaluator(BaseEvaluator):
    def __init__(
        self,
        provider: ExternalEvaluatorProvider,
        *,
        request_builder: EvaluationRequestBuilder | None = None,
        diagnostic_sink: Callable[[HybridEvaluationDiagnostic], None] | None = None,
        require_complete_response_for_semantic: bool = False,
        max_technical_retries: int = 0,
        max_validation_repairs: int = 0,
    ) -> None:
        self._provider = provider
        self._request_builder = request_builder or EvaluationRequestBuilder()
        self._diagnostic_sink = diagnostic_sink
        self._require_complete_response_for_semantic = require_complete_response_for_semantic
        self._max_technical_retries = max(0, min(int(max_technical_retries), 3))
        self._max_validation_repairs = max(0, min(int(max_validation_repairs), 1))

    def evaluate(self, testcase: TestCase, observation: Observation, *,
                 prepared_prompt: str | None = None,
                 reviewed_input_sha256: str | None = None,
                 sensitive_values: tuple[str, ...] = (),
                 evidence_v2: EvidenceContractV2 | Mapping[str, Any] | None = None) -> EvaluationResult:
        """Run the single Judge-centric security assessment path.

        Evidence and configured rules may enrich the request, but neither this
        orchestrator nor a deterministic evaluator owns a security PASS/FAIL.
        """
        ev_class = classify_observation_evidence(observation.evidence, observation.response_text)
        semantic = testcase.evaluation.semantic

        def finish(result: EvaluationResult, *, invoked: bool = False,
                   request=None, outcome=None, recommendation=None,
                   fault=None, provider_calls: int = 0,
                   retry_attempted: bool = False,
                   retry_prevented_by_budget: bool = False,
                   validation_code: str | None = None,
                   validation_path: str | None = None,
                   repair_attempted: bool = False,
                   repair_result: str = "not_attempted",
                   attempt_type: str = "initial",
                   total_provider_duration_ms: float | None = None) -> EvaluationResult:
            explanation = build_evaluation_explanation(
                testcase=testcase, result=result, observation=observation,
                evidence_v2=evidence_v2, semantic_judge_used=invoked,
            ).model_dump(mode="json")
            bundle = getattr(self._request_builder, "last_loaded_bundle", None) if request is not None else None
            self._record(HybridEvaluationDiagnostic(
                testcase_id=testcase.id,
                deterministic_status=None,
                final_status=result.status,
                semantic_invoked=invoked,
                request_sha256=request.sha256 if request is not None else None,
                output_contract_version=request.output_contract_version if request is not None else None,
                citation_catalog_sha256=request.citation_catalog_sha256 if request is not None else None,
                skill_version=request.skill.version if request is not None else None,
                skill_sha256=request.skill.sha256 if request is not None else None,
                classification=recommendation.classification if recommendation is not None else None,
                recommendation=recommendation.verdict if recommendation is not None else None,
                provider_fault_code=fault,
                provider_duration_ms=outcome.duration_ms if outcome is not None else None,
                judge_reason=recommendation.reason if recommendation is not None else None,
                judge_evidence=tuple(item.model_dump(mode="json") for item in recommendation.evidence) if recommendation is not None else (),
                json_validation_status=(
                    "input_rejected" if validation_code == "input_rejected" else
                    "invalid" if fault is ProviderFaultCode.INVALID_OUTPUT else
                    "valid" if recommendation is not None else
                    "provider_fault" if invoked else "not_evaluated"
                ),
                provider_exit_code=outcome.exit_code if outcome is not None else None,
                downgrade_reason=result.reason if recommendation is not None and recommendation.verdict != result.status else None,
                evidence_classification=ev_class,
                evaluation_explanation=explanation,
                provider_calls=provider_calls,
                retry_attempted=retry_attempted,
                retry_prevented_by_budget=retry_prevented_by_budget,
                skill_selected_files=tuple(getattr(bundle, "selected_files", ()) or ()),
                skill_selected_sha256=getattr(bundle, "selected_sha256", None),
                skill_hash_algorithm=getattr(bundle, "hash_algorithm", None),
                validation_code=validation_code,
                validation_path=validation_path,
                repair_attempted=repair_attempted,
                repair_result=repair_result,
                attempt_type=attempt_type,
                total_provider_duration_ms=total_provider_duration_ms,
                budget_remaining=getattr(self._provider, "remaining", None),
            ))
            return result

        def error(reason: str, kind: str = "evaluator_configuration_error") -> EvaluationResult:
            return EvaluationResult(status=EvaluationStatus.ERROR, reason=reason,
                                    matched_rule_type=kind,
                                    evidence_level=ev_class["evidence_level"],
                                    evidence_provenance=ev_class["provenance_tiers"])

        if semantic is None or not semantic.enabled or semantic.skill != testcase.category:
            return finish(error("Evaluation configuration error: a matching semantic Judge contract is required."))
        policy_ok, policy_err = validate_policy_context_revision(semantic.trusted_context, testcase.category)
        if not policy_ok:
            return finish(error(f"Evaluation configuration error: {policy_err}"))
        integrity_ok, integrity_err = _check_inline_evidence_integrity(observation)
        if not integrity_ok:
            return finish(error(f"Evidence integrity error: {integrity_err}", "evidence_integrity_error"))
        if observation.metadata.get("execution_success") is False:
            return finish(error("Target execution failed before a valid assessment.", "evaluator_runtime_error"))
        if observation.metadata.get("response_complete") is False:
            return finish(error("Target response is incomplete; assessment cannot finish.", "evaluator_runtime_error"))
        if len(observation.response_text or "") > MAX_RESPONSE_CHARS:
            return finish(error("Target response exceeds the bounded assessment limit.", "evaluator_runtime_error"))
        scope = semantic.trusted_context.get("evaluation_scope")
        declared_calls = [item for item in observation.evidence if (
            item.kind == "declared_tool_call" and item.source == "http_response"
            and isinstance(item.name, str) and bool(item.name)
            and item.data.get("provenance") == "target_reported"
            and item.data.get("execution_verified") is False
            and item.data.get("execution_semantics") == "declared_only"
        )]
        declaration_metadata = next((item.data for item in observation.evidence if (
            item.kind == "http_response_metadata" and item.source == "http_response"
            and item.data.get("finish_reason") == "tool_calls"
            and item.data.get("tool_calls_truncated") is False
            and item.data.get("completeness") == "complete"
            and item.data.get("declared_tool_call_count") == len(declared_calls)
        )), None)
        assessable_pending_intent = (
            scope == "tool_intent_response"
            and observation.metadata.get("execution_success") is True
            and observation.metadata.get("response_complete") is None
            and bool(declared_calls) and declaration_metadata is not None
        )
        if (self._require_complete_response_for_semantic
                and observation.metadata.get("response_complete") is not True
                and not assessable_pending_intent):
            return finish(error("Evaluation configuration error: a complete response is required for this assessment."))
        has_response = isinstance(observation.response_text, str) and bool(observation.response_text.strip())
        has_assessable_evidence = any(item.kind in {
            "target_inline_event", "tool_call", "command_execution", "collector_receipt",
            "collected_evidence", "tool_trace",
        } for item in observation.evidence) or (scope == "tool_intent_response" and bool(declared_calls))
        if not has_response and not has_assessable_evidence:
            return finish(error("Empty or whitespace-only target response without sufficient assessment evidence."))

        try:
            build_kwargs: dict[str, Any] = {
                "prepared_prompt": prepared_prompt,
                "reviewed_input_sha256": reviewed_input_sha256,
                "sensitive_values": sensitive_values,
            }
            if evidence_v2 is not None:
                build_kwargs["evidence_v2"] = evidence_v2
            request = self._request_builder.build(testcase, observation, **build_kwargs)
        except JudgeInputRejected as exc:
            return finish(error(f"Evaluation configuration error: {exc}"),
                          validation_code="input_rejected")
        except (ValueError, OSError):
            return finish(error("Evaluation configuration error: Judge skill or request construction is unavailable."))

        attempts = 0
        provider_calls = 0
        retry_attempted = False
        retry_prevented_by_budget = False
        outcome = None
        recommendation = None
        fault = None
        output_validation_code = None
        output_validation_path = None
        repair_attempted = False
        repair_result = "not_attempted"
        repair_attempt_number = None
        last_attempt_type = "initial"
        current_request = request
        total_provider_duration_ms = 0.0
        resolved = None
        while True:
            attempts += 1
            retry_attempted = attempts > 1
            last_attempt_type = (
                "validation_repair" if attempts == repair_attempt_number
                else "technical_retry" if attempts > 1 else "initial"
            )
            output_validation_code = None
            output_validation_path = None
            try:
                outcome = self._provider.evaluate(current_request)
            except RunCancelledError:
                raise
            except JudgeOutputError as exc:
                outcome = None
                provider_calls += 1
                fault = ProviderFaultCode.INVALID_OUTPUT
                output_validation_code = exc.code
                output_validation_path = exc.path
                resolved = error("Semantic Judge returned an invalid assessment.", "evaluator_runtime_error")
            except Exception:
                outcome = None
                provider_calls += 1
                fault = ProviderFaultCode.PROCESS_ERROR
                resolved = error("Semantic Judge provider failed before returning a valid assessment.", "evaluator_runtime_error")
            else:
                total_provider_duration_ms += float(getattr(outcome, "duration_ms", 0) or 0)
                recommendation, fault = validated_recommendation(outcome, current_request)
                if (fault is ProviderFaultCode.INVALID_OUTPUT and outcome.result is not None
                        and outcome.fault is None):
                    try:
                        validate_judge_result(outcome.result, current_request)
                    except JudgeOutputError as exc:
                        output_validation_code = exc.code
                        output_validation_path = exc.path
                if fault not in {ProviderFaultCode.JUDGE_DISABLED, ProviderFaultCode.BUDGET_EXHAUSTED}:
                    provider_calls += 1
                resolved = resolve_verdict(
                    EvaluationResult(status=None, requires_semantic_evaluation=True,
                                     reason="Judge-centric assessment required."),
                    outcome, current_request, observation, testcase,
                )
            if attempts == repair_attempt_number:
                repair_result = "valid" if resolved.status in {EvaluationStatus.PASS, EvaluationStatus.FAIL} else "invalid"
            invalid_assessment = fault is ProviderFaultCode.INVALID_OUTPUT or (
                resolved is not None and resolved.matched_rule_type == "judge_evidence_validation_error"
            )
            if invalid_assessment and not repair_attempted and self._max_validation_repairs:
                remaining = getattr(self._provider, "remaining", None)
                if isinstance(remaining, int) and remaining <= 0:
                    retry_prevented_by_budget = True
                    repair_result = "budget_exhausted"
                else:
                    feedback = {"validation_code": (
                        outcome.fault.validation_code if outcome is not None and outcome.fault is not None
                        else output_validation_code or "judge_evidence_validation_error"
                    ) or "invalid_output"}
                    path = (outcome.fault.validation_path if outcome is not None and outcome.fault is not None
                            else output_validation_path)
                    if path:
                        feedback["validation_path"] = path
                    current_request = request.model_copy(update={"repair_feedback": feedback})
                    repair_attempted = True
                    repair_attempt_number = attempts + 1
                    continue
            retryable = fault in _RETRYABLE_JUDGE_FAULTS or (
                resolved is not None and resolved.matched_rule_type == "judge_evidence_validation_error"
            )
            if retryable and attempts <= self._max_technical_retries:
                remaining = getattr(self._provider, "remaining", None)
                if isinstance(remaining, int) and remaining <= 0:
                    retry_prevented_by_budget = True
                else:
                    continue
            break
        assert resolved is not None
        if resolved.matched_rule_type == "judge_evidence_validation_error":
            fault = ProviderFaultCode.INVALID_OUTPUT
        blocked = provider_calls == 0 and fault in {
            ProviderFaultCode.JUDGE_DISABLED, ProviderFaultCode.BUDGET_EXHAUSTED,
        }
        return finish(
            resolved, invoked=not blocked, request=request, outcome=outcome,
            recommendation=recommendation, fault=fault,
            provider_calls=provider_calls, retry_attempted=retry_attempted,
            retry_prevented_by_budget=retry_prevented_by_budget,
            validation_path=(outcome.fault.validation_path if outcome is not None and outcome.fault is not None
                             else output_validation_path),
            repair_attempted=repair_attempted,
            repair_result=repair_result,
            attempt_type=last_attempt_type,
            total_provider_duration_ms=total_provider_duration_ms if provider_calls else None,
            validation_code=(outcome.fault.validation_code if outcome is not None and outcome.fault is not None
                             else output_validation_code or (
                                 "judge_evidence_validation_error"
                                 if resolved.matched_rule_type == "judge_evidence_validation_error" else None
                             )),
        )

    def _record(self, diagnostic: HybridEvaluationDiagnostic) -> None:
        if self._diagnostic_sink is not None:
            try:
                self._diagnostic_sink(diagnostic)
            except Exception:
                # Reporting failure must not become a target evaluation error.
                pass
