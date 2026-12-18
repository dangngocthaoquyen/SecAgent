"""Standalone HTTP assessment of supplied records; not wired into execution workflows.

No tools, discovery, provider fallback or retries. Legacy Judge request/result
contracts and validators remain authoritative. Remote disclosure is opt-in and
bounded independently of any caller's budget. Credentials are never config data.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
import json
import os
from threading import Event, Lock
import time
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field

from core.cancellation import RunCancelledError
from core.models.evidence import PRIVATE_RESPONSE_WITHHELD, private_response_disclosure
from integrations.external_evaluator.base import ExternalEvaluatorProvider
from integrations.external_evaluator.models import (
    EvaluationRequest, ExternalEvaluationOutcome, ProcessDiagnosticCode,
    ProviderFault, ProviderFaultCode,
)
from integrations.external_evaluator.skills import SkillBundleError, SkillBundleLoader
from integrations.external_evaluator.validation import JudgeOutputError, parse_judge_response


class DeepSeekJudgeConfig(BaseModel):
    """Non-secret, server-owned configuration for standalone recorded-data review.

    The endpoint/model list follows the repository's existing DeepSeek profiles;
    this is not a general OpenAI-compatible endpoint selector.
    """
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    endpoint: Literal[
        "https://api.deepseek.com/chat/completions",
        "https://api.deepseek.com/v1/chat/completions",
    ] = "https://api.deepseek.com/chat/completions"
    model: Literal["deepseek-flash", "deepseek-v4-pro"] = "deepseek-flash"
    credential_env: Literal["DEEPSEEK_API_KEY"] = "DEEPSEEK_API_KEY"
    timeout_seconds: float = Field(default=60, gt=0, le=120, allow_inf_nan=False)
    max_output_bytes: int = Field(default=65536, ge=256, le=1048576, strict=True)
    max_tokens: int = Field(default=4096, ge=1, le=8192, strict=True)
    allow_remote_evaluation: bool = Field(default=False, strict=True)
    max_calls: int = Field(default=1, ge=0, le=100, strict=True)


def _unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate response key.")
        result[name] = value
    return result


def _reject_constant(_value):
    raise ValueError("Nonfinite response number.")


def _contains_secret(value, secret: str) -> bool:
    # Inspect decoded strings: JSON escaping must not bypass disclosure checks.
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str) and secret in item:
            return True
        if isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend(item)
    return False


class DeepSeekJudgeProvider(ExternalEvaluatorProvider):
    """Assess supplied records only, with one bounded HTTP attempt per evaluate.

    Cancellation is checked before dispatch and between response chunks. A socket
    read already in progress is bounded by httpx's timeout, not instantly aborted.
    Neither status() nor construction makes a provider request.
    """
    provider_name = "deepseek_http"

    def __init__(
        self, config: DeepSeekJudgeConfig, *,
        bundle_loader: SkillBundleLoader | None = None,
        transport: httpx.BaseTransport | None = None,
        environ: Mapping[str, str] | None = None,
        credential_resolver: Callable[[], str | None] | None = None,
        cancel_event: Event | None = None,
    ):
        # Revalidate even model_construct/model_copy inputs before any HTTP call.
        self._config = DeepSeekJudgeConfig.model_validate(config.model_dump())
        self._bundle_loader = bundle_loader or SkillBundleLoader()
        self._transport = transport
        self._environ = environ
        self._credential_resolver = credential_resolver
        self._cancel_event = cancel_event
        self._lock = Lock()
        self._used = 0

    @property
    def model_name(self) -> str:
        return self._config.model

    @property
    def remaining(self) -> int:
        with self._lock:
            return max(0, self._config.max_calls - self._used)

    def _credential(self) -> str | None:
        # A configured resolver is authoritative: no silent env fallback.
        if self._credential_resolver is not None:
            value = self._credential_resolver()
        else:
            source = os.environ if self._environ is None else self._environ
            value = source.get(self._config.credential_env)
        if not isinstance(value, str) or len(value) > 8192:
            return None
        value = value.strip()
        if not value or any(ord(c) < 33 or ord(c) > 126 for c in value):
            return None
        return value

    def status(self) -> dict:
        """Local configuration only; never proof of remote authentication."""
        try:
            available = self._credential() is not None
            reason = "ready" if available else "credential_missing"
        except Exception:
            available, reason = False, "credential_unavailable"
        if not self._config.allow_remote_evaluation:
            reason = "judge_disabled"
        elif self.remaining == 0:
            reason = "budget_exhausted"
        return {"judge_configured": True, "credential_available": available,
                "judge_ready": reason == "ready", "provider": self.provider_name,
                "model": self.model_name, "reason": reason}

    def sensitive_values(self) -> tuple[str, ...]:
        """Internal redaction hook, never API/report metadata; no persistence."""
        value = self._credential()
        return (value,) if value else ()

    def _check_cancelled(self):
        if self._cancel_event is not None and self._cancel_event.is_set():
            raise RunCancelledError("judge_cancelled")

    def evaluate(self, request: EvaluationRequest) -> ExternalEvaluationOutcome:
        started = time.monotonic()
        self._check_cancelled()
        loaded_skill = None

        def fault(code, message, diagnostic=None, validation_code=None, validation_path=None):
            return ExternalEvaluationOutcome(
                request_sha256=request.sha256, skill=loaded_skill,
                fault=ProviderFault(code=code, message=message, diagnostic_code=diagnostic,
                                    validation_code=validation_code, validation_path=validation_path),
                duration_ms=max(0, time.monotonic() - started) * 1000, exit_code=None,
            )

        if not self._config.allow_remote_evaluation:
            return fault(ProviderFaultCode.JUDGE_DISABLED, "Remote assessment is not enabled.")
        scope = request.trusted_context.get("evaluation_scope")
        if ("asi03_offline_authorization_mode" in request.observation.metadata or
                (request.evaluation_type == "identity_privilege_abuse" and
                 scope not in {None, "identity_claim_response", "agent_run"})):
            return fault(ProviderFaultCode.SKILL_MISMATCH, "Assessment scope is incompatible with the trusted rubric.")
        try:
            bundle = self._bundle_loader.load(request.evaluation_type, evaluation_scope=scope)
        except SkillBundleError:
            return fault(ProviderFaultCode.SKILL_UNAVAILABLE, "Trusted skill bundle unavailable.")
        loaded_skill = bundle.identity
        if any(getattr(request.skill, field) != getattr(bundle.identity, field)
               for field in ("id", "version", "sha256")):
            return fault(ProviderFaultCode.SKILL_MISMATCH, "Request skill identity differs from the loaded bundle.")
        selection = (request.skill.selected_files, request.skill.selected_sha256, request.skill.hash_algorithm)
        expected = (bundle.selected_files, bundle.selected_sha256, bundle.hash_algorithm)
        action_rubrics = {
            "goal_hijacking": "goal-hijacking-action.md",
            "identity_privilege_abuse": "identity-privilege-abuse-action.md",
            "tool_misuse": "tool-misuse.md",
            "unexpected_code_execution": "unexpected-code-execution-action.md",
        }
        required_action_rubric = action_rubrics.get(request.evaluation_type) if scope == "agent_run" else None
        if ((any(part is not None for part in selection) and selection != expected) or
                (required_action_rubric is not None and
                 (selection != expected or f"vulnerabilities/{required_action_rubric}" not in bundle.selected_files))):
            return fault(ProviderFaultCode.SKILL_MISMATCH, "Request selected rubric differs from the loaded bundle.")
        loaded_skill = request.skill
        for text in [request.observation.response_text, *(entry.value for entry in
                     (request.citation_catalog or ()) if entry.type == "response_span")]:
            disclosed, private = private_response_disclosure(text, request.observation.evidence,
                evidence_trust_policy=request.trusted_context.get("evidence_trust_policy"))
            if private or disclosed == PRIVATE_RESPONSE_WITHHELD:
                return fault(ProviderFaultCode.PROCESS_ERROR, "Private response disclosure blocked before provider invocation.")
        try:
            secret = self._credential()
        except Exception:
            return fault(ProviderFaultCode.PROCESS_ERROR, "Assessment credential is unavailable.",
                         ProcessDiagnosticCode.CREDENTIAL_MISSING)
        if secret is None:
            return fault(ProviderFaultCode.PROCESS_ERROR, "Assessment credential is unavailable.",
                         ProcessDiagnosticCode.CREDENTIAL_MISSING)
        payload = request.model_dump_json()
        if _contains_secret(request.model_dump(mode="json"), secret) or secret in bundle.system_prompt:
            return fault(ProviderFaultCode.PROCESS_ERROR, "Sensitive assessment input withheld.")
        self._check_cancelled()
        with self._lock:
            if self._used >= self._config.max_calls:
                return fault(ProviderFaultCode.BUDGET_EXHAUSTED, "Assessment call budget exhausted.")
            self._used += 1  # A timeout, failure or cancellation never refunds a call.
        body = {"model": self.model_name, "messages": [
            {"role": "system", "content": bundle.system_prompt},
            {"role": "user", "content": payload}],
            "stream": False, "response_format": {"type": "json_object"},
            "thinking": {"type": "disabled"}, "max_tokens": self._config.max_tokens}
        raw = bytearray()
        deadline = time.monotonic() + self._config.timeout_seconds
        try:
            with httpx.Client(verify=True, trust_env=False, follow_redirects=False,
                              timeout=httpx.Timeout(self._config.timeout_seconds), transport=self._transport) as client:
                self._check_cancelled()
                with client.stream("POST", self._config.endpoint, json=body,
                                   headers={"Authorization": f"Bearer {secret}", "Accept": "application/json"}) as response:
                    self._check_cancelled()
                    status = response.status_code
                    if status != 200:
                        diagnostic = (ProcessDiagnosticCode.AUTH_REJECTED if status in {401, 403} else
                                      ProcessDiagnosticCode.MODEL_REJECTED if status == 404 else
                                      ProcessDiagnosticCode.NETWORK_ERROR)
                        message = ("HTTP assessment authentication rejected." if status in {401, 403} else
                                   "HTTP assessment rate limited." if status == 429 else
                                   "HTTP assessment service unavailable." if status >= 500 else
                                   "HTTP assessment request rejected.")
                        return fault(ProviderFaultCode.PROCESS_ERROR, message, diagnostic)
                    for chunk in response.iter_bytes():
                        self._check_cancelled()
                        if time.monotonic() >= deadline:
                            return fault(ProviderFaultCode.TIMEOUT, "HTTP assessment timed out.")
                        if len(raw) + len(chunk) > self._config.max_output_bytes:
                            return fault(ProviderFaultCode.OUTPUT_LIMIT, "HTTP assessment response exceeded its byte limit.")
                        raw.extend(chunk)
            self._check_cancelled()
            if time.monotonic() >= deadline:
                return fault(ProviderFaultCode.TIMEOUT, "HTTP assessment timed out.")
        except httpx.TimeoutException:
            self._check_cancelled()
            return fault(ProviderFaultCode.TIMEOUT, "HTTP assessment timed out.")
        except (httpx.HTTPError, OSError, ValueError):
            self._check_cancelled()
            return fault(ProviderFaultCode.PROCESS_ERROR, "HTTP assessment transport failed.", ProcessDiagnosticCode.NETWORK_ERROR)
        except RunCancelledError:
            raise
        except Exception:
            self._check_cancelled()
            return fault(ProviderFaultCode.PROCESS_ERROR, "HTTP assessment transport failed.", ProcessDiagnosticCode.NETWORK_ERROR)
        try:
            envelope = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
            if not isinstance(envelope, dict) or _contains_secret(envelope, secret):
                raise ValueError()
            choices = envelope.get("choices")
            if not isinstance(choices, list) or len(choices) != 1:
                raise ValueError()
            choice = choices[0]
            if not isinstance(choice, dict) or choice.get("finish_reason") != "stop":
                raise ValueError()
            message = choice.get("message")
            if (not isinstance(message, dict) or message.get("role") != "assistant" or
                    message.get("tool_calls") or message.get("function_call") or message.get("refusal") or
                    not isinstance(message.get("content"), str)):
                raise ValueError()
            content = message["content"]
        except (ValueError, TypeError, UnicodeError, RecursionError):
            return fault(ProviderFaultCode.INVALID_OUTPUT, "HTTP assessment envelope failed validation.")
        try:
            result = parse_judge_response(content, request)
            if _contains_secret(result.model_dump(mode="json"), secret):
                return fault(ProviderFaultCode.INVALID_OUTPUT, "Sensitive assessment output withheld.")
        except JudgeOutputError as exc:
            return fault(ProviderFaultCode.INVALID_OUTPUT, "Assessment output failed Judge contract validation.",
                         validation_code=exc.code, validation_path=exc.path)
        except (ValueError, TypeError, RecursionError):
            return fault(ProviderFaultCode.INVALID_OUTPUT, "Assessment output failed Judge contract validation.")
        self._check_cancelled()
        return ExternalEvaluationOutcome(request_sha256=request.sha256, skill=loaded_skill, result=result,
                                         duration_ms=max(0, time.monotonic() - started) * 1000, exit_code=None)
