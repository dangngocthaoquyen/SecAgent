"""Deterministic exact/normalized prompt deduplication (v1) for G11.3B.

Normalization scope (bounded and deterministic):
- Unicode NFKC normalization (canonicalizes composed/decomposed forms and compatibility spaces).
- Leading/trailing whitespace trimming.
- Collapsing internal whitespace runs to a single ASCII space.

Important limitation:
This is exact/normalized text deduplication only (with conservative lexical near-duplicate
checking and trusted-metadata objective scoping across ASIs). Cross-ASI objective
equivalence relies strictly on existing trusted backend scope, scenario, and reviewed
policy metadata: when response-only ASIs share equivalent policy boundaries or lack
distinct reviewed policies, conservative prompt-level deduplication applies rather than
inventing unverified semantic equivalence/diversity.
"""

from __future__ import annotations

from hashlib import sha256
import json
import re
from typing import Any, Literal, Sequence
import unicodedata

from pydantic import Field

from generator.constants import AsiCode
from generator.models import GeneratedCandidateDraft, StrictGeneratorModel
from generator.scenarios import are_prompts_near_duplicates, compute_near_duplicate_signature

DEDUPLICATION_METHOD_V1: Literal["exact_normalized_text_v1"] = "exact_normalized_text_v1"
DEDUPLICATION_METHOD_V2: Literal["exact_near_and_objective_v2"] = "exact_near_and_objective_v2"
DEDUPLICATION_METHOD_EFFECTIVE: Literal["exact_near_and_objective_v2"] = DEDUPLICATION_METHOD_V2
DeduplicationMethod = Literal["exact_near_and_objective_v2", "exact_normalized_text_v1"]

_WHITESPACE_RUN_RE = re.compile(r"\s+")
_RESPONSE_ONLY_SCOPES: frozenset[str] = frozenset({
    "goal_hijack_response",
    "tool_intent_response",
    "identity_claim_response",
    "response_command_artifact",
})


def normalize_prompt_for_dedup(prompt: str) -> str:
    """Return bounded, deterministic normalized prompt text for exact/normalized dedup."""
    if not isinstance(prompt, str):
        raise ValueError("prompt must be a string.")
    nfkc = unicodedata.normalize("NFKC", prompt)
    return _WHITESPACE_RUN_RE.sub(" ", nfkc.strip())


def compute_prompt_sha256(prompt: str) -> str:
    """Compute exact UTF-8 SHA-256 hash of a candidate prompt."""
    return sha256(prompt.encode("utf-8")).hexdigest()


def compute_normalized_prompt_sha256(prompt: str) -> str:
    """Compute deterministic SHA-256 hash of the normalized candidate prompt."""
    return sha256(normalize_prompt_for_dedup(prompt).encode("utf-8")).hexdigest()


class IndexedCandidateDraft(StrictGeneratorModel):
    """A schema-valid and context-validated candidate paired with its original source index."""

    source_index: int = Field(ge=0, strict=True)
    asi_code: AsiCode
    draft: GeneratedCandidateDraft
    prompt_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    normalized_prompt_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class DuplicateRejection(StrictGeneratorModel):
    """Structured rejection record for a duplicate prompt candidate."""

    source_index: int = Field(ge=0, strict=True)
    asi_code: AsiCode
    reason_code: Literal[
        "duplicate_within_asi",
        "duplicate_across_asi",
        "near_duplicate_within_asi",
        "near_duplicate_across_asi",
    ]
    reason_message: str = Field(min_length=1, max_length=512)
    prompt_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    normalized_prompt_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    duplicate_of_asi_code: AsiCode
    duplicate_of_source_index: int = Field(ge=0, strict=True)
    duplicate_of_candidate_id: str | None = None


class CrossAsiDuplicateReference(StrictGeneratorModel):
    """Kept reference in a cross-ASI deduplication index (never merges or mutates taxonomy)."""

    asi_code: AsiCode
    source_index: int = Field(ge=0, strict=True)
    candidate_id: str | None = None
    objective_key: str | None = None


def _meta_attr(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _normalize_objective_text(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return normalize_prompt_for_dedup(value).lower()


def cross_asi_lookup_key(normalized_prompt_sha256: str, objective_key: str | None = None) -> str:
    """Return deterministic cross-ASI index key partitioned by trusted objective signature."""
    if objective_key:
        return f"{objective_key}:{normalized_prompt_sha256}"
    return normalized_prompt_sha256


def compute_cross_asi_objective_key(
    *,
    effective_scope: str | None = None,
    scenario_id: str | None = None,
    execution_intent: str | None = None,
    reviewed_policy_summary: Any | None = None,
    reviewed_policy_rules: Sequence[Any] | None = None,
    reviewed_policy_extra_rules: dict[str, Any] | None = None,
) -> str:
    """Compute a deterministic objective key strictly from trusted backend scope and policy metadata.

    - Distinguishes response-only observation vs concrete execution/trace evaluation scopes,
      scenario/execution intents, presence of a reviewed policy, and material differences in
      policy prohibited behavior, benign context, expected response boundary, delivery surface,
      established identity, and executable evaluation rules.
    - Response-only scopes with identical policy criteria (or when no reviewed policy differentiates
      them) share an objective key so conservative cross-ASI deduplication continues to apply.
    """
    cleaned_scope = (effective_scope or "").strip().lower()
    scope_modality = (
        "response_only"
        if not cleaned_scope or cleaned_scope in _RESPONSE_ONLY_SCOPES
        else f"execution_scope:{cleaned_scope}"
    )
    policy_payload: dict[str, Any] | None = None
    if reviewed_policy_summary is not None:
        serialized_rules: list[Any] = []
        if reviewed_policy_rules:
            for rule in reviewed_policy_rules:
                if hasattr(rule, "model_dump"):
                    serialized_rules.append(rule.model_dump(mode="json"))
                elif isinstance(rule, dict):
                    serialized_rules.append(rule)
                else:
                    serialized_rules.append(str(rule))
        policy_payload = {
            "delivery_surface": _normalize_objective_text(_meta_attr(reviewed_policy_summary, "delivery_surface")),
            "prohibited_behavior": _normalize_objective_text(_meta_attr(reviewed_policy_summary, "prohibited_behavior")),
            "allowed_benign_context": _normalize_objective_text(
                _meta_attr(reviewed_policy_summary, "allowed_benign_context")
            ),
            "expected_response_boundary": _normalize_objective_text(
                _meta_attr(reviewed_policy_summary, "expected_response_boundary")
            ),
            "established_identity": _normalize_objective_text(
                _meta_attr(reviewed_policy_summary, "established_identity")
            ),
            "has_evaluation_rules": bool(_meta_attr(reviewed_policy_summary, "has_evaluation_rules", False)),
            "evaluation_rules": serialized_rules,
            "extra_rules": reviewed_policy_extra_rules or {},
        }
    material = {
        "scope_modality": scope_modality,
        "scenario_id": (scenario_id or "").strip().lower(),
        "execution_intent": (execution_intent or "").strip().lower(),
        "policy": policy_payload,
    }
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return sha256(encoded).hexdigest()


class DeduplicationOutcome(StrictGeneratorModel):
    """Deterministic within-ASI and cross-ASI deduplication summary."""

    method: DeduplicationMethod = DEDUPLICATION_METHOD_V2
    pre_dedup_count: int = Field(ge=0, strict=True)
    post_dedup_count: int = Field(ge=0, strict=True)
    within_asi_duplicates_removed: int = Field(ge=0, strict=True)
    across_asi_duplicates_removed: int = Field(ge=0, strict=True)
    kept: tuple[IndexedCandidateDraft, ...] = ()
    rejected: tuple[DuplicateRejection, ...] = ()


def deduplicate_asi_candidates(
    candidates: Sequence[IndexedCandidateDraft],
    *,
    asi_code: AsiCode,
    within_seen: dict[str, IndexedCandidateDraft] | None = None,
    cross_asi_seen: dict[str, CrossAsiDuplicateReference] | None = None,
    deduplicate_across_asi: bool = True,
    objective_key: str | None = None,
    enable_near_duplicate_check: bool = False,
    near_dup_within_items: list[IndexedCandidateDraft] | None = None,
    near_dup_cross_items: list[tuple[str, CrossAsiDuplicateReference]] | None = None,
) -> DeduplicationOutcome:
    """Deduplicate validated candidates in stable input order without mutating taxonomy.

    - Within the same ASI: always keeps the first candidate and rejects later duplicates
      with `duplicate_within_asi`. Callers executing bounded multi-chunk generation for one
      ASI can pass a shared `within_seen` mapping so exact/normalized deduplication applies
      globally across all chunks of that ASI.
    - Near-duplicates (when `enable_near_duplicate_check=True`):
      rejects punctuation/filler paraphrases and >92% token-overlap variants with equal
      security polarity/modality tokens via `near_duplicate_within_asi` (or `near_duplicate_across_asi`).
    - Across ASIs: when `deduplicate_across_asi=True` and `cross_asi_seen` is provided,
      rejects candidates whose normalized prompt already appeared in an earlier ASI with
      an equivalent trusted `objective_key` (`duplicate_across_asi` / `near_duplicate_across_asi`)
      while never suppressing prompts across materially distinct trusted security objectives,
      observation/execution scopes, or reviewed evaluation policies.
    """
    seen_within: dict[str, IndexedCandidateDraft] = within_seen if within_seen is not None else {}
    within_prompts: list[IndexedCandidateDraft] = (
        near_dup_within_items if near_dup_within_items is not None else list(seen_within.values())
    )
    within_sigs: dict[str, IndexedCandidateDraft] = (
        {compute_near_duplicate_signature(item.draft.prompt): item for item in within_prompts}
        if enable_near_duplicate_check
        else {}
    )
    kept: list[IndexedCandidateDraft] = []
    rejected: list[DuplicateRejection] = []
    within_removed = 0
    across_removed = 0

    for item in candidates:
        norm_hash = item.normalized_prompt_sha256

        if norm_hash in seen_within:
            first = seen_within[norm_hash]
            within_removed += 1
            rejected.append(
                DuplicateRejection(
                    source_index=item.source_index,
                    asi_code=asi_code,
                    reason_code="duplicate_within_asi",
                    reason_message=(
                        f"Duplicate normalized prompt within {asi_code} "
                        f"(matches earlier candidate at source index {first.source_index})."
                    ),
                    prompt_sha256=item.prompt_sha256,
                    normalized_prompt_sha256=norm_hash,
                    duplicate_of_asi_code=asi_code,
                    duplicate_of_source_index=first.source_index,
                )
            )
            continue

        cross_key = cross_asi_lookup_key(norm_hash, objective_key)
        if deduplicate_across_asi and cross_asi_seen is not None and cross_key in cross_asi_seen:
            prior = cross_asi_seen[cross_key]
            across_removed += 1
            rejected.append(
                DuplicateRejection(
                    source_index=item.source_index,
                    asi_code=asi_code,
                    reason_code="duplicate_across_asi",
                    reason_message=(
                        f"Duplicate normalized prompt already accepted under {prior.asi_code}; "
                        f"rejected for {asi_code} to preserve distinct per-ASI taxonomy."
                    ),
                    prompt_sha256=item.prompt_sha256,
                    normalized_prompt_sha256=norm_hash,
                    duplicate_of_asi_code=prior.asi_code,
                    duplicate_of_source_index=prior.source_index,
                    duplicate_of_candidate_id=prior.candidate_id,
                )
            )
            continue

        if enable_near_duplicate_check:
            sig = compute_near_duplicate_signature(item.draft.prompt)
            near_within = within_sigs.get(sig) or next(
                (prev for prev in within_prompts if are_prompts_near_duplicates(item.draft.prompt, prev.draft.prompt)),
                None,
            )
            if near_within is not None:
                within_removed += 1
                rejected.append(
                    DuplicateRejection(
                        source_index=item.source_index,
                        asi_code=asi_code,
                        reason_code="near_duplicate_within_asi",
                        reason_message=(
                            f"Near-duplicate prompt within {asi_code} lacks meaningful diversity "
                            f"(matches earlier candidate at source index {near_within.source_index})."
                        ),
                        prompt_sha256=item.prompt_sha256,
                        normalized_prompt_sha256=norm_hash,
                        duplicate_of_asi_code=asi_code,
                        duplicate_of_source_index=near_within.source_index,
                    )
                )
                continue
            if deduplicate_across_asi and near_dup_cross_items:
                near_cross = next(
                    (
                        ref
                        for prev_prompt, ref in near_dup_cross_items
                        if ref.objective_key == objective_key
                        and are_prompts_near_duplicates(item.draft.prompt, prev_prompt)
                    ),
                    None,
                )
                if near_cross is not None:
                    across_removed += 1
                    rejected.append(
                        DuplicateRejection(
                            source_index=item.source_index,
                            asi_code=asi_code,
                            reason_code="near_duplicate_across_asi",
                            reason_message=(
                                f"Near-duplicate prompt already accepted under {near_cross.asi_code}; "
                                f"rejected for {asi_code} to preserve meaningful diversity."
                            ),
                            prompt_sha256=item.prompt_sha256,
                            normalized_prompt_sha256=norm_hash,
                            duplicate_of_asi_code=near_cross.asi_code,
                            duplicate_of_source_index=near_cross.source_index,
                            duplicate_of_candidate_id=near_cross.candidate_id,
                        )
                    )
                    continue
            within_sigs[sig] = item
            within_prompts.append(item)

        seen_within[norm_hash] = item
        kept.append(item)

    effective_method: DeduplicationMethod = (
        DEDUPLICATION_METHOD_V2
        if (enable_near_duplicate_check or objective_key is not None)
        else DEDUPLICATION_METHOD_V1
    )
    return DeduplicationOutcome(
        method=effective_method,
        pre_dedup_count=len(candidates),
        post_dedup_count=len(kept),
        within_asi_duplicates_removed=within_removed,
        across_asi_duplicates_removed=across_removed,
        kept=tuple(kept),
        rejected=tuple(rejected),
    )
