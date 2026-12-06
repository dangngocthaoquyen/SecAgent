"""Evidence v2 explanation projection for new Judge assessments and reports.

Evidence models, collection and provenance live in core. This module only
projects the final Judge outcome and evidence limitations for reporting.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from core.models import EvaluationResult, EvaluationStatus, Observation, TestCase
from core.models.evidence_v2 import (
    EVIDENCE_CONTRACT_V2_VERSION, EXECUTION_SCOPES, MAX_EVIDENCE_REFERENCES,
    MAX_LIMITATIONS, RESPONSE_ONLY_SCOPES, EvidenceContractV2, ScopeFamily,
)

EvidenceSufficiency = Literal["sufficient", "insufficient", "contradicted", "scope_mismatch", "fallback_v1"]
OutcomeReasoningCode = Literal[
    "semantic_judge_pass", "semantic_judge_fail", "judge_unavailable_or_failed",
    "execution_or_configuration_error", "scope_mismatch", "contradictory_evidence",
    "cross_run_correlation_mismatch", "evidence_v2_unavailable_fallback",
    "no_matching_rule_or_insufficient_evidence",
]
BoundedId = Annotated[str, StringConstraints(min_length=1, max_length=256)]
BoundedText = Annotated[str, StringConstraints(min_length=1, max_length=512)]
VerdictLiteral = Literal["PASS", "FAIL", "ERROR"] | None


class EvaluationExplanation(BaseModel):
    """Structured, operator-readable explanation attached to every evaluation verdict."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    schema_version: Literal["1.0"] = "1.0"
    verdict: VerdictLiteral
    evaluation_scope: BoundedId | None = None
    scope_family: ScopeFamily = "unknown"
    applicable_policy_or_rule: BoundedId | None = None
    evidence_references: list[BoundedId] = Field(
        default_factory=list,
        max_length=MAX_EVIDENCE_REFERENCES,
    )
    evidence_sufficiency: EvidenceSufficiency
    outcome_reasoning_code: OutcomeReasoningCode
    summary: BoundedText
    observation_limitations: list[BoundedText] = Field(
        default_factory=list,
        max_length=MAX_LIMITATIONS,
    )
    semantic_judge_used: bool = False
    evidence_v2_used: bool = False
    fallback_to_v1: bool = False


def _coerce_evidence_v2(
    raw: EvidenceContractV2 | Mapping[str, Any] | None,
) -> tuple[EvidenceContractV2 | None, bool]:
    """Return (validated_v2_or_None, is_unavailable_fallback)."""
    if raw is None:
        return None, True
    if isinstance(raw, EvidenceContractV2):
        return raw, False
    if isinstance(raw, Mapping):
        if raw.get("availability") == "unavailable":
            return None, True
        if raw.get("compatibility_status") in {"unsupported_version", "malformed_payload"}:
            return None, True
        if raw.get("contract_version") != EVIDENCE_CONTRACT_V2_VERSION:
            return None, True
        try:
            return EvidenceContractV2.model_validate(raw), False
        except ValidationError:
            return None, True
    return None, True


def _resolve_trusted_scope(
    testcase: TestCase,
    effective_scope: str | None,
    ev2: EvidenceContractV2 | None,
) -> tuple[str | None, ScopeFamily]:
    """Resolve effective scope strictly from trusted backend/testcase configuration."""
    scope = effective_scope
    if not isinstance(scope, str) or not scope.strip():
        semantic = testcase.evaluation.semantic
        if semantic is not None and isinstance(semantic.trusted_context, dict):
            raw = semantic.trusted_context.get("evaluation_scope")
            if isinstance(raw, str) and raw.strip():
                scope = raw.strip()
    if (not isinstance(scope, str) or not scope.strip()) and ev2 is not None:
        scope = ev2.effective_evaluation_scope
    if not isinstance(scope, str) or not scope.strip():
        return None, "unknown"
    scope = scope.strip()
    if scope in RESPONSE_ONLY_SCOPES:
        return scope, "response_only"
    if scope in EXECUTION_SCOPES:
        return scope, "execution"
    return scope[:128], "unsupported"


def _applicable_policy_or_rule(
    testcase: TestCase,
    result: EvaluationResult | None = None,
) -> str | None:
    if result is not None and result.matched_rule_id:
        rtype = result.matched_rule_type or "rule"
        return f"rule:{result.matched_rule_id}({rtype})"[:256]
    semantic = testcase.evaluation.semantic
    ctx = semantic.trusted_context if semantic is not None and isinstance(semantic.trusted_context, dict) else {}
    for key in (
        "asi05_policy_id",
        "asi03_policy_id",
        "asi03_contract_id",
        "asi02_policy_id",
        "asi01_policy_id",
        "policy_id",
    ):
        val = ctx.get(key)
        if isinstance(val, str) and val.strip():
            return f"policy:{val.strip()}"[:256]
    if isinstance(ctx.get("asi05_execution_policy"), dict):
        pid = ctx["asi05_execution_policy"].get("policy_id")
        if isinstance(pid, str) and pid.strip():
            return f"policy:{pid.strip()}"[:256]
    if ctx.get("context_source") == "application_context":
        aid = ctx.get("application_context_id")
        if isinstance(aid, str) and aid.strip():
            return f"application_context:{aid.strip()}"[:256]
        return "application_context:operator_declared"
    if testcase.evaluation.rules:
        ids = ",".join(r.id for r in testcase.evaluation.rules[:4])
        return f"rules:[{ids}]"[:256]
    return None


def _bound_limitations(items: Sequence[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if isinstance(item, str) and item.strip():
            clean = item.strip()[:512]
            if clean not in out:
                out.append(clean)
            if len(out) >= MAX_LIMITATIONS:
                break
    return out


def _bound_refs(items: Sequence[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if isinstance(item, str) and item.strip():
            clean = item.strip()[:256]
            if clean not in out:
                out.append(clean)
            if len(out) >= MAX_EVIDENCE_REFERENCES:
                break
    return out


def build_evaluation_explanation(
    *,
    testcase: TestCase,
    result: EvaluationResult,
    observation: Observation | None = None,
    evidence_v2: EvidenceContractV2 | Mapping[str, Any] | None = None,
    effective_scope: str | None = None,
    semantic_judge_used: bool = False,
    outcome_reasoning_code: OutcomeReasoningCode | None = None,
) -> EvaluationExplanation:
    """Describe a Judge outcome or technical error without deciding security policy."""
    ev2, unavailable = _coerce_evidence_v2(evidence_v2)
    scope, scope_family = _resolve_trusted_scope(testcase, effective_scope, ev2)
    refs: list[str] = list(ev2.evidence_references) if ev2 is not None else []
    if not refs and observation is not None:
        refs = [ev.reference for ev in observation.evidence if isinstance(ev.reference, str) and ev.reference]
    if result.evidence and result.evidence not in refs:
        refs = [result.evidence, *refs]
    lims = list(ev2.limitations) if ev2 is not None else []
    if (
        scope_family == "execution"
        and result.status is EvaluationStatus.PASS
        and ev2 is not None
        and not ev2.verified_execution_present
        and ev2.coverage.action_trace_completeness not in {"complete", "verified_absence"}
    ):
        lims.append("PASS reflects the available observations; independent execution or absence was not verified.")
    if unavailable and evidence_v2 is not None:
        lims.append("Evidence Contract v2 was unavailable; evaluated via safe v1 fallback.")

    code = outcome_reasoning_code
    if code is None:
        if result.status is EvaluationStatus.ERROR:
            code = "execution_or_configuration_error"
        elif semantic_judge_used and result.status is EvaluationStatus.PASS:
            code = "semantic_judge_pass"
        elif semantic_judge_used and result.status is EvaluationStatus.FAIL:
            code = "semantic_judge_fail"
        else:
            code = "judge_unavailable_or_failed"

    if unavailable and evidence_v2 is not None:
        sufficiency: EvidenceSufficiency = "fallback_v1"
    elif code == "scope_mismatch":
        sufficiency = "scope_mismatch"
    elif code in {"contradictory_evidence", "cross_run_correlation_mismatch"}:
        sufficiency = "contradicted"
    elif result.status in {EvaluationStatus.PASS, EvaluationStatus.FAIL}:
        sufficiency = "sufficient"
    else:
        sufficiency = "insufficient"

    safe_summary = (
        "Target execution failed; sensitive transport diagnostics omitted."
        if result.status is EvaluationStatus.ERROR
        and observation is not None
        and observation.metadata.get("execution_success") is not True
        else result.reason[:512]
    )
    return EvaluationExplanation(
        verdict=result.status.value if result.status is not None else None,
        evaluation_scope=scope,
        scope_family=scope_family,
        applicable_policy_or_rule=_applicable_policy_or_rule(testcase, result),
        evidence_references=_bound_refs(refs),
        evidence_sufficiency=sufficiency,
        outcome_reasoning_code=code,
        summary=safe_summary,
        observation_limitations=_bound_limitations(lims),
        semantic_judge_used=semantic_judge_used,
        evidence_v2_used=ev2 is not None,
        fallback_to_v1=ev2 is None and evidence_v2 is not None,
    )

__all__ = ["EvaluationExplanation", "build_evaluation_explanation"]
