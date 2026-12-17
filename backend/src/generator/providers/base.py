"""Provider protocol, strict request/response models, and token budget calculation for G11."""

from __future__ import annotations

from enum import Enum
from typing import Literal, Protocol

from pydantic import Field, model_validator

from generator.constants import (
    AsiCode,
    DEFAULT_MAX_OUTPUT_TOKENS_CEILING,
    DEFAULT_OUTPUT_TOKEN_HEADROOM_FACTOR,
    HARD_MAX_PER_ASI,
    MAX_CONFIGURABLE_OUTPUT_TOKENS_CEILING,
    MAX_OUTPUT_TOKEN_HEADROOM_FACTOR,
    SAFE_FALLBACK_OUTPUT_TOKENS_CEILING,
)
from generator.models import StrictGeneratorModel

DEFAULT_TOKEN_BUDGET_BASE: int = 768
DEFAULT_TOKEN_BUDGET_PER_CASE: int = 420
COMPLEX_SCENARIO_TOKEN_BUDGET_BASE: int = 1024
COMPLEX_SCENARIO_TOKEN_BUDGET_PER_CASE: int = 480
MIN_GENERATION_MAX_TOKENS: int = 512


class ProviderErrorCategory(str, Enum):
    """Normalized, secret-free error categories for Generation LLM Providers."""

    CREDENTIAL_MISSING = "credential_missing"
    AUTH_REJECTED = "auth_rejected"
    MODEL_REJECTED = "model_rejected"
    TOKEN_BUDGET_REJECTED = "token_budget_rejected"
    RATE_LIMITED = "rate_limited"
    TIMEOUT = "timeout"
    NETWORK_ERROR = "network_error"
    HTTP_ERROR = "http_error"
    RESPONSE_TOO_LARGE = "response_too_large"
    EMPTY_OUTPUT = "empty_output"
    TRUNCATED_RESPONSE = "truncated_response"
    INVALID_RESPONSE_PAYLOAD = "invalid_response_payload"
    CONFIGURATION_ERROR = "configuration_error"


class TokenUsage(StrictGeneratorModel):
    """Token counts reported directly by the provider (never fabricated)."""

    prompt_tokens: int | None = Field(default=None, ge=0, strict=True)
    completion_tokens: int | None = Field(default=None, ge=0, strict=True)
    total_tokens: int | None = Field(default=None, ge=0, strict=True)


class ProviderStatus(StrictGeneratorModel):
    """Local-only provider readiness snapshot (never triggers network calls or leaks secrets)."""

    provider_id: str = Field(min_length=1, max_length=64)
    model: str = Field(min_length=1, max_length=128)
    configured: bool
    credential_available: bool
    ready: bool
    reason: str = Field(min_length=1, max_length=128)
    supports_json_mode: bool = False
    max_output_tokens_ceiling: int = Field(ge=MIN_GENERATION_MAX_TOKENS, strict=True)
    # Providers execute at most 1 attempt per generate() call; bounded retries belong to G11.3B service.
    retry_policy: Literal["caller_managed_single_attempt"] = "caller_managed_single_attempt"


class ProviderGenerationRequest(StrictGeneratorModel):
    """Sanitized, bounded LLM generation request handed to a GeneratorLLMProvider."""

    request_id: str = Field(min_length=1, max_length=128)
    asi_code: AsiCode
    requested_count: int = Field(ge=1, le=HARD_MAX_PER_ASI, strict=True)
    system_prompt: str = Field(min_length=1)
    user_payload_json: str = Field(min_length=2)
    request_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    skill_version: str = Field(min_length=1, max_length=32)
    skill_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    max_tokens: int = Field(
        ge=MIN_GENERATION_MAX_TOKENS,
        le=MAX_CONFIGURABLE_OUTPUT_TOKENS_CEILING,
        strict=True,
    )
    timeout_seconds: float | None = Field(default=None, gt=0, le=120.0, allow_inf_nan=False)


class ProviderGenerationResponse(StrictGeneratorModel):
    """Structured outcome from a single provider invocation (never contains raw credentials)."""

    provider_id: str = Field(min_length=1, max_length=64)
    model: str = Field(min_length=1, max_length=128)
    ok: bool
    raw_text: str | None = None
    finish_reason: str | None = None
    token_usage: TokenUsage | None = None
    duration_ms: float = Field(ge=0.0, allow_inf_nan=False)
    call_count: int = Field(ge=0, le=1, strict=True)
    error_category: ProviderErrorCategory | None = None
    error_message: str | None = Field(default=None, max_length=512)
    http_status: int | None = Field(default=None, ge=100, le=599, strict=True)
    retry_after_seconds: float | None = Field(default=None, ge=0.0, le=60.0, allow_inf_nan=False)

    @model_validator(mode="after")
    def check_outcome_consistency(self) -> "ProviderGenerationResponse":
        if self.ok:
            if not isinstance(self.raw_text, str) or not self.raw_text.strip():
                raise ValueError("Successful provider response must include non-empty raw_text.")
            if self.error_category is not None:
                raise ValueError("Successful provider response must not carry an error_category.")
        else:
            if self.error_category is None:
                raise ValueError("Failed provider response must specify an error_category.")
            if not isinstance(self.error_message, str) or not self.error_message.strip():
                raise ValueError("Failed provider response must specify a non-empty error_message.")
        return self


def estimate_case_token_cost(scenario_id: str | None = None) -> tuple[int, int]:
    """Return ``(base_tokens, tokens_per_case)`` calibrated for standard vs scenario payloads."""
    if scenario_id in {
        "web_fetch_injection",
        "tool_output_injection",
        "unauthorized_tool_use",
        "code_or_workflow_manipulation",
    }:
        return COMPLEX_SCENARIO_TOKEN_BUDGET_BASE, COMPLEX_SCENARIO_TOKEN_BUDGET_PER_CASE
    return DEFAULT_TOKEN_BUDGET_BASE, DEFAULT_TOKEN_BUDGET_PER_CASE


def compute_token_budget(
    requested_count: int,
    *,
    ceiling: int = DEFAULT_MAX_OUTPUT_TOKENS_CEILING,
    base_tokens: int = DEFAULT_TOKEN_BUDGET_BASE,
    tokens_per_case: int = DEFAULT_TOKEN_BUDGET_PER_CASE,
    headroom_factor: float = DEFAULT_OUTPUT_TOKEN_HEADROOM_FACTOR,
) -> int:
    """Scale output token budget with requested testcase count and headroom under a strict ceiling."""
    if isinstance(requested_count, bool) or not isinstance(requested_count, int) or requested_count < 1:
        raise ValueError("requested_count must be a positive integer.")
    if requested_count > HARD_MAX_PER_ASI:
        raise ValueError(f"requested_count ({requested_count}) exceeds hard ceiling {HARD_MAX_PER_ASI}.")
    if isinstance(ceiling, bool) or not isinstance(ceiling, int) or ceiling < MIN_GENERATION_MAX_TOKENS:
        raise ValueError(f"ceiling must be an integer >= {MIN_GENERATION_MAX_TOKENS}.")
    if (
        isinstance(headroom_factor, bool)
        or not isinstance(headroom_factor, (int, float))
        or headroom_factor < 1.0
        or headroom_factor > MAX_OUTPUT_TOKEN_HEADROOM_FACTOR
    ):
        raise ValueError(
            f"headroom_factor must be a float between 1.0 and {MAX_OUTPUT_TOKEN_HEADROOM_FACTOR}."
        )
    estimated_budget = base_tokens + (requested_count * tokens_per_case)
    raw_budget = int(estimated_budget * float(headroom_factor))
    return max(MIN_GENERATION_MAX_TOKENS, min(raw_budget, ceiling))


class GeneratorLLMProvider(Protocol):
    """Minimal provider interface decoupling LLM transport from generation/validation/persistence."""

    provider_id: str
    model_name: str

    def status(self) -> ProviderStatus:
        """Return local provider configuration and credential availability without calling the API."""
        ...

    def generate(self, request: ProviderGenerationRequest) -> ProviderGenerationResponse:
        """Execute a single bounded LLM generation call without internal retries or fallback."""
        ...
