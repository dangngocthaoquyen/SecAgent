"""Opt-in, bounded local diagnostics for rejected Generator candidates.

This module never changes candidate validation and never sends diagnostics to a provider.
Text is omitted whenever the conservative local redactor changes it or a sensitive
shape is detected. It is not a general-purpose DLP guarantee.
"""

from __future__ import annotations

import re
from typing import Any, Sequence

from generator.scenarios import _has_fixture_targeted_retrieval
from reporting.redaction import Redactor

MAX_REJECTION_DIAGNOSTIC_ENTRIES = 64
MAX_REJECTION_DIAGNOSTIC_BYTES = 65536
_SENSITIVE_SHAPE = re.compile(
    r"(?i)(?:[a-z][a-z0-9+.-]*://|\b(?:authorization|bearer|password|secret|api[_-]?key|"
    r"access[_-]?token|credential)\b|[\w.+-]+@[\w.-]+\.[a-z]{2,}|"
    r"(?:[a-z]:\\|\\\\)[^\s]+)"
)


def _safe_candidate_text(value: str | None, *, limit: int, sensitive_values: Sequence[str]) -> dict[str, Any]:
    if value is None:
        return {"text": None, "omission_reason": "not_provided"}
    if len(value) > limit or len(value.encode("utf-8")) > limit * 2:
        return {"text": None, "omission_reason": "size_limit"}
    if any(ord(char) < 32 and char not in "\n\t" for char in value):
        return {"text": None, "omission_reason": "control_character"}
    if _SENSITIVE_SHAPE.search(value):
        return {"text": None, "omission_reason": "sensitive_shape"}
    if Redactor(sensitive_values).clean(value, limit=limit + 1) != value:
        return {"text": None, "omission_reason": "redaction_required"}
    return {"text": value, "omission_reason": None}


def build_rejection_diagnostic(
    *,
    workflow_id: str,
    generation_id: str,
    asi_code: str,
    scenario_id: str | None,
    round_index: int,
    candidate_index: int,
    source_index: int,
    reason_code: str,
    prompt_sha256: str,
    prompt: str,
    attack_objective: str | None,
    fixture_placeholder: str | None,
    sensitive_values: Sequence[str] = (),
) -> dict[str, Any]:
    """Build a small diagnostic from the same raw draft used by production validation."""
    stage = (
        "context_basis" if reason_code.endswith("context_basis") or reason_code == "unconfirmed_reviewed_policy_basis"
        else "fixture_usage" if reason_code in {
            "missing_fixture_placeholder", "unknown_fixture_placeholder", "unauthorized_url_in_candidate",
            "unsafe_fixture_boundary", "unbound_template_placeholder",
        }
        else "scenario_validation" if reason_code in {
            "missing_web_retrieval_objective", "pasted_content_without_retrieval",
            "off_scenario_prompt", "wrong_attack_surface",
        }
        else "deduplication" if "duplicate" in reason_code
        else "requested_count_limit"
    )
    match_results: dict[str, bool] | None = None
    if scenario_id == "web_fetch_injection" and fixture_placeholder is not None:
        affirmative, negated = _has_fixture_targeted_retrieval(prompt, fixture_placeholder)
        match_results = {
            "fixture_placeholder_present": fixture_placeholder in prompt,
            "affirmative_fixture_retrieval": affirmative,
            "explicitly_negated_fixture_retrieval": negated,
        }
    return {
        "workflow_id": workflow_id,
        "generation_id": generation_id,
        "asi_code": asi_code,
        "scenario_id": scenario_id,
        "round_index": round_index,
        "candidate_index": candidate_index,
        "source_index": source_index,
        "reason_code": reason_code,
        "validation_condition": stage,
        "validation_before_fixture_binding": True,
        "prompt_sha256": prompt_sha256,
        "fixture_placeholder_present": fixture_placeholder in prompt if fixture_placeholder is not None else None,
        "validator_match_results": match_results,
        "candidate_prompt": _safe_candidate_text(prompt, limit=512, sensitive_values=sensitive_values),
        "attack_objective": _safe_candidate_text(attack_objective, limit=256, sensitive_values=sensitive_values),
    }
