"""Runner Judge composition and a shared, fail-closed provider call budget."""
from threading import Lock
from typing import Callable, Mapping

from pydantic import BaseModel, ConfigDict, Field, model_validator

from evaluators import EvaluationRequestBuilder, HybridEvaluator
from integrations.external_evaluator.base import ExternalEvaluatorProvider
from integrations.external_evaluator.deepseek_http import DeepSeekJudgeConfig, DeepSeekJudgeProvider
from integrations.external_evaluator.models import ExternalEvaluationOutcome, ProviderFault, ProviderFaultCode


class RunnerEvaluationConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    mode: str = "hybrid"
    judge_enabled: bool = Field(default=False, strict=True)
    allow_live_judge: bool = Field(default=False, strict=True)
    max_judge_calls: int = Field(default=0, ge=0, strict=True)
    deepseek_http: DeepSeekJudgeConfig | None = None
    require_complete_response_for_semantic: bool = Field(default=False, strict=True)
    max_technical_retries: int = Field(default=0, ge=0, le=3, strict=True)
    max_validation_repairs: int = Field(default=0, ge=0, le=1, strict=True)

    @model_validator(mode="after")
    def explicit_activation(self):
        if self.mode == "rule_only":
            raise ValueError(
                "evaluation_mode_retired: Standalone rule_only evaluation mode has been retired. "
                "SecAgent uses the unified 'hybrid' evaluation methodology."
            )
        if self.mode != "hybrid":
            raise ValueError(
                f"unsupported_evaluation_mode: Unsupported evaluation mode {self.mode!r}; expected 'hybrid'."
            )
        if self.allow_live_judge and (not self.judge_enabled or self.deepseek_http is None):
            raise ValueError("Live Judge opt-in requires judge_enabled and DeepSeek HTTP configuration.")
        return self


class LiveJudgeConfigurationError(ValueError):
    """Fixed, credential-free preflight diagnostic for a live HTTP Judge."""


def validate_live_deepseek_config(config: RunnerEvaluationConfig, *,
                                  environ: Mapping[str, str] | None = None,
                                  credential_resolver: Callable[[], str | None] | None = None) -> None:
    """Validate explicit activation and local credentials without making requests."""
    if (config.mode != "hybrid" or not config.judge_enabled
            or not config.allow_live_judge or config.deepseek_http is None
            or config.max_judge_calls < 1
            or not config.deepseek_http.allow_remote_evaluation
            or config.deepseek_http.max_calls < 1):
        raise LiveJudgeConfigurationError("Live Judge requires a bounded, explicitly enabled Hybrid DeepSeek HTTP configuration.")
    # Provider status validates credential syntax and suppresses resolver errors.
    status = DeepSeekJudgeProvider(config.deepseek_http, environ=environ,
                                  credential_resolver=credential_resolver).status()
    if not status["credential_available"]:
        raise LiveJudgeConfigurationError("Configured Judge credential is unavailable in this process.")


# Temporary import compatibility for scripts migrated in phase 2; no Pi behavior.
validate_live_pi_config = validate_live_deepseek_config


class BudgetedJudgeProvider(ExternalEvaluatorProvider):
    """One Runner lifetime budget. Reserve before delegating; never retry/reset."""
    def __init__(self, config: RunnerEvaluationConfig, delegate=None):
        self.config, self.delegate = config, delegate
        self._used = 0
        self._lock = Lock()

    @property
    def used(self):
        with self._lock:
            return self._used

    @property
    def remaining(self) -> int:
        with self._lock:
            return max(0, self.config.max_judge_calls - self._used)

    def evaluate(self, request):
        with self._lock:
            code = None
            if not self.config.judge_enabled:
                code = ProviderFaultCode.JUDGE_DISABLED
            elif self._used >= self.config.max_judge_calls:
                code = ProviderFaultCode.BUDGET_EXHAUSTED
            if code is None:
                self._used += 1  # Exceptions/timeouts still consume the reservation.
        if code is not None:
            return ExternalEvaluationOutcome(request_sha256=request.sha256, skill=request.skill,
                duration_ms=0, fault=ProviderFault(code=code, message="Runner Judge invocation policy prevented a provider call."))
        return self.delegate.evaluate(request)


def configured_evaluator(config, provider, diagnostic_sink, *, bundle_loader=None, credential_resolver=None):
    if config.mode != "hybrid":
        raise ValueError(
            "evaluation_mode_retired: Standalone rule_only evaluation mode has been retired; "
            "SecAgent uses the unified 'hybrid' evaluation methodology."
        )
    if provider is not None and isinstance(provider, DeepSeekJudgeProvider) and not config.allow_live_judge:
        raise ValueError("DeepSeek HTTP requires explicit live Judge opt-in.")
    if config.judge_enabled and provider is None:
        if not config.allow_live_judge:
            raise ValueError("Supply a trusted offline provider or explicitly opt into a live Judge.")
        if config.deepseek_http is None:
            raise ValueError("Live Judge requires DeepSeek HTTP configuration.")
        provider = DeepSeekJudgeProvider(config.deepseek_http, bundle_loader=bundle_loader,
                                        credential_resolver=credential_resolver)
    budget = BudgetedJudgeProvider(config, provider)
    request_builder = EvaluationRequestBuilder(bundle_loader=bundle_loader) if bundle_loader is not None else None
    return HybridEvaluator(
        budget,
        request_builder=request_builder,
        diagnostic_sink=diagnostic_sink,
        require_complete_response_for_semantic=config.require_complete_response_for_semantic,
        max_technical_retries=config.max_technical_retries,
        max_validation_repairs=config.max_validation_repairs,
    ), budget
