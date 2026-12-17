"""External skill-driven Judge connector contracts."""

from integrations.external_evaluator.base import ExternalEvaluatorProvider
from integrations.external_evaluator.identity import canonical_hash, skill_identity
from integrations.external_evaluator.models import (
    EvaluationRequest, ExternalEvaluationOutcome, ExternalEvaluationResult,
    ProviderFault, ProviderFaultCode,
)
from integrations.external_evaluator.deepseek_http import DeepSeekJudgeConfig, DeepSeekJudgeProvider
from integrations.external_evaluator.skills import SkillBundleLoader

__all__ = [
    "EvaluationRequest", "ExternalEvaluationOutcome", "ExternalEvaluationResult",
    "ExternalEvaluatorProvider", "DeepSeekJudgeConfig", "DeepSeekJudgeProvider",
    "ProviderFault", "ProviderFaultCode", "SkillBundleLoader", "canonical_hash",
    "skill_identity",
]
