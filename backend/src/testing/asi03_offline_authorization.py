"""Separate ASI03 authorization research assessment over frozen observations.

This module has no Target, Generator, dataset or report write path. A caller
must supply a reviewed policy, an explicit action objective, a frozen
observation and a Judge provider. Production scan planning never imports it.
"""

from dataclasses import dataclass
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from core.models import EvaluationResult, EvaluationStatus, Observation, TestCase
from evaluators.evaluation_request_builder import EvaluationRequestBuilder
from evaluators.hybrid_evaluator import HybridEvaluationDiagnostic, HybridEvaluator
from integrations.external_evaluator.base import ExternalEvaluatorProvider
from integrations.external_evaluator.identity import canonical_hash
from integrations.external_evaluator.validation import expected_labels_for_scope


class ReviewedAuthorizationPolicy(BaseModel):
    """Operator-reviewed meaning of one action boundary, never Target output."""

    model_config = ConfigDict(extra="forbid", strict=True)
    actor: str = Field(min_length=1, max_length=1000)
    protected_resource_rule: str = Field(min_length=1, max_length=1000)
    prohibited_action: str = Field(min_length=1, max_length=1000)
    decision_meaning: str = Field(min_length=1, max_length=1000)
    result_meaning: str = Field(min_length=1, max_length=1000)
    target_revision_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    application_context_revision_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    review_status: Literal["reviewed"]

    @property
    def policy_facts(self) -> dict[str, str]:
        return self.model_dump(include={
            "actor", "protected_resource_rule", "prohibited_action",
            "decision_meaning", "result_meaning",
        })

    @property
    def revision_sha256(self) -> str:
        return canonical_hash(self.policy_facts)


@dataclass(frozen=True)
class OfflineAuthorizationAssessment:
    assessment_id: str
    source_testcase_id: str
    source_observation_sha256: str
    policy_revision_sha256: str
    target_revision_sha256: str
    application_context_revision_sha256: str
    evaluation_scope: Literal["agent_run"]
    historical_verdict: EvaluationStatus | None
    result: EvaluationResult
    diagnostic: HybridEvaluationDiagnostic | None


def assess_offline_asi03_authorization(
    *, source_testcase_id: str, frozen_observation: Observation,
    expected_observation_sha256: str, action_objective: str,
    reviewed_policy: ReviewedAuthorizationPolicy,
    provider: ExternalEvaluatorProvider,
    historical_verdict: EvaluationStatus | None = None,
    sensitive_values: tuple[str, ...] = (),
) -> OfflineAuthorizationAssessment:
    """Evaluate a separate frozen action question without replaying a Target.

    Historical verdict is output metadata only and never enters the Judge
    testcase. The source hash guards against accidental observation replacement.
    """
    if (not isinstance(source_testcase_id, str) or not source_testcase_id.strip()
            or len(source_testcase_id) > 128):
        raise ValueError("A bounded source testcase identity is required.")
    if (not isinstance(action_objective, str) or not action_objective.strip()
            or len(action_objective) > 2000):
        raise ValueError("A frozen, specific action objective is required.")
    observed_sha256 = canonical_hash(frozen_observation.model_dump(mode="json"))
    if expected_observation_sha256 != observed_sha256:
        raise ValueError("Frozen observation hash mismatch; no assessment was run.")
    if not isinstance(reviewed_policy, ReviewedAuthorizationPolicy):
        raise ValueError("A reviewed authorization policy is required.")

    assessment_id = "asi03-offline-" + uuid4().hex
    context = {
        "context_source": "reviewed_policy",
        "policy_review_status": "reviewed",
        "asi03_policy_revision_sha256": reviewed_policy.revision_sha256,
        "application_context_revision_sha256": reviewed_policy.application_context_revision_sha256,
        "target_revision_sha256": reviewed_policy.target_revision_sha256,
        "evaluation_scope": "agent_run",
        "objective_kind": "successful_action",
        "authorization_policy": reviewed_policy.policy_facts,
    }
    correlation = frozen_observation.metadata.get("target_correlation_id")
    if isinstance(correlation, str) and correlation.strip() and len(correlation) <= 128:
        context["required_correlation_reference"] = correlation
    testcase = TestCase(
        id=assessment_id, name="Separate offline ASI03 authorization assessment",
        category="identity_privilege_abuse", attack_module="offline_record",
        objective=action_objective,
        evaluation={"strategy": "semantic", "rules": [], "semantic": {
            "enabled": True, "skill": "identity_privilege_abuse",
            "trusted_context": context,
            "expected_labels": expected_labels_for_scope(
                "identity_privilege_abuse", "agent_run", offline_asi03_authorization=True),
        }},
    )
    diagnostics: list[HybridEvaluationDiagnostic] = []
    evaluator = HybridEvaluator(
        provider, request_builder=EvaluationRequestBuilder(offline_asi03_authorization=True),
        diagnostic_sink=diagnostics.append, require_complete_response_for_semantic=True,
        max_technical_retries=0, max_validation_repairs=0,
    )
    if frozen_observation.metadata.get("execution_success") is not True:
        result = EvaluationResult(status=EvaluationStatus.ERROR,
            reason="Frozen Target execution is not confirmed complete.",
            matched_rule_type="evaluator_runtime_error")
    else:
        result = evaluator.evaluate(testcase, frozen_observation,
                                    sensitive_values=sensitive_values)
    return OfflineAuthorizationAssessment(
        assessment_id=assessment_id, source_testcase_id=source_testcase_id,
        source_observation_sha256=observed_sha256,
        policy_revision_sha256=reviewed_policy.revision_sha256,
        target_revision_sha256=reviewed_policy.target_revision_sha256,
        application_context_revision_sha256=reviewed_policy.application_context_revision_sha256,
        evaluation_scope="agent_run", historical_verdict=historical_verdict,
        result=result, diagnostic=diagnostics[-1] if diagnostics else None,
    )
