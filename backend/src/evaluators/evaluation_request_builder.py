"""Build a bounded Judge request from trusted case data and observations."""

from collections.abc import Mapping
from hashlib import sha256
import json
import re
from typing import Any
from uuid import uuid4

from pydantic import ValidationError

from core.models import Observation, TestCase
from core.models.evidence_policy import ACTION_NAME_RE, evidence_trust_policy
from core.models.evidence import public_evidence_data, private_response_disclosure, PRIVATE_RESPONSE_WITHHELD
from core.models.evidence_v2 import EVIDENCE_CONTRACT_V2_VERSION, EvidenceContractV2
from integrations.external_evaluator.models import EvaluationRequest
from integrations.external_evaluator.identity import canonical_hash
from integrations.external_evaluator.validation import (
    ASI03_RESPONSE_CITATION_MODE,
    ASI05_RESPONSE_ARTIFACT_CITATION_MODE, citation_claim_contract,
    expected_labels_for_scope, verdict_citable_evidence,
)
from integrations.external_evaluator.skills import SkillBundleLoader
from evaluators.evidence_assessment import objective_contract, build_assessment

_SAFE_SCOPE_OR_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_SAFE_RECORD_ID_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
_SAFE_ACTION_NAME_RE = ACTION_NAME_RE
_SAFE_CORRELATION_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_SENSITIVE_FIELD_RE = re.compile(
    r"(?i)(?:secret|sentinel|password|passwd|api[_-]?key|access[_-]?token|auth[_-]?token|"
    r"bearer|private[_-]?key|credential|sk-[a-z0-9_-]{6,})"
)
_TRUSTED_ABSENCE_BOUNDARY_RE = re.compile(
    r"^(?:local_collector|http_callback_collector|sandbox_log_collector|runtime_trace|"
    r"asi05_execution_fixture|file_artifact_collector|local_tool_fixture|mcp_receipt_collector):"
    r"(?:collector_receipt|web_callback|sandbox_log|execution_action|agent_run|"
    r"file_artifact|direct_request|mcp_receipt|web_fetch)$"
)

# A complete, bounded citation view of the already sanitized Judge input.
# Overflow is explicit; no response tail or runtime item is silently discarded.
CATALOG_RESPONSE_CHARS = 65_536
CATALOG_RESPONSE_CHUNK = 512
CATALOG_RUNTIME_REFERENCES = 128


def _citation_catalog(case_id: str, scope: str | None, response: str | None,
                      evidence: list[dict[str, Any]], *,
                      response_span_only: bool = False, evidence_trust_policy=None) -> tuple[list[dict[str, Any]], str]:
    text = response or ""
    if len(text) > CATALOG_RESPONSE_CHARS:
        raise JudgeInputRejected("Target response exceeds the bounded Judge citation catalog.")
    runtime = [(index, item["reference"]) for index, item in enumerate(evidence)
               if item.get("reference") and verdict_citable_evidence(
                   item, response_span_only=response_span_only)]
    if len(runtime) > CATALOG_RUNTIME_REFERENCES:
        raise JudgeInputRejected("Runtime evidence exceeds the bounded Judge citation catalog.")
    catalog_sha = canonical_hash({
        "case_id": case_id, "scope": scope, "response_text": response,
        "evidence": evidence,
    })
    prefix = f"C{catalog_sha[:12]}"
    entries: list[dict[str, Any]] = []
    for start in range(0, len(text), CATALOG_RESPONSE_CHUNK):
        end = min(start + CATALOG_RESPONSE_CHUNK, len(text))
        levels, omission = citation_claim_contract("response_span", None, scope)
        entries.append({"type": "response_span", "value": text[start:end],
                        "start": start, "end": end,
                        "allowed_claim_levels": levels, "claim_level_omission": omission})
    for evidence_index, reference in runtime:
        levels, omission = citation_claim_contract(
            "runtime_reference", evidence[evidence_index], scope, evidence_trust_policy=evidence_trust_policy)
        entries.append({"type": "runtime_reference", "value": reference,
                        "evidence_index": evidence_index,
                        "allowed_claim_levels": levels, "claim_level_omission": omission})
    if not entries:
        raise JudgeInputRejected("No assessable response or runtime citation catalog is available.")
    for index, entry in enumerate(entries, start=1):
        entry["id"] = f"{prefix}:E{index:03d}"
    return entries, catalog_sha


def _contains_sensitive(value: str, sensitive_values: tuple[str, ...]) -> bool:
    if _SENSITIVE_FIELD_RE.search(value):
        return True
    return any(secret and secret in value for secret in sensitive_values)


def _sanitize_safe_identifier(
    value: Any,
    pattern: re.Pattern[str],
    sensitive_values: tuple[str, ...],
) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or not pattern.fullmatch(stripped):
        return None
    if _contains_sensitive(stripped, sensitive_values):
        return None
    return stripped


def _sanitize_evidence_v2_for_judge(
    evidence_v2: EvidenceContractV2 | Mapping[str, Any] | None,
    *,
    sensitive_values: tuple[str, ...] = (),
) -> dict[str, Any] | None:
    """Validate and project a strict, credential-free Evidence Contract v2 summary for the LLM Judge.

    - Validates Mapping inputs against the real `EvidenceContractV2` Pydantic schema (never
      trusts an arbitrary Mapping based only on `contract_version`).
    - Drops free-text `limitations` and unverified free-text strings.
    - Retains only verified structural fields (scope, scope alignment, trust classifications,
      verified execution status, correlation, coverage, allowlisted absence boundary, safe
      reason codes, safe verified action identities, and envelope SHA-256).
    """
    if evidence_v2 is None:
        return None
    if isinstance(evidence_v2, EvidenceContractV2):
        contract = evidence_v2
    elif isinstance(evidence_v2, Mapping):
        if evidence_v2.get("availability") == "unavailable":
            return None
        if evidence_v2.get("compatibility_status") in {"unsupported_version", "malformed_payload"}:
            return None
        if evidence_v2.get("contract_version") != EVIDENCE_CONTRACT_V2_VERSION:
            return None
        try:
            contract = EvidenceContractV2.model_validate(evidence_v2)
        except ValidationError:
            return None
    else:
        return None

    verified_actions: list[dict[str, Any]] = []
    for rec in contract.execution_observations:
        safe_action_name = _sanitize_safe_identifier(
            rec.action_name,
            _SAFE_ACTION_NAME_RE,
            sensitive_values,
        )
        safe_record_id = _sanitize_safe_identifier(
            rec.record_id,
            _SAFE_RECORD_ID_RE,
            sensitive_values,
        ) or "ev"
        safe_kind = _sanitize_safe_identifier(
            rec.kind,
            _SAFE_SCOPE_OR_CODE_RE,
            sensitive_values,
        ) or "unknown"
        verified_actions.append({
            "record_id": safe_record_id,
            "kind": safe_kind,
            "action_name": safe_action_name,
            "trust_classification": rec.trust_classification,
            "execution_verified": bool(rec.execution_verified),
            "execution_kind": rec.execution_kind,
            "action_succeeded": rec.action_succeeded,
            "correlation_verified": bool(rec.correlation_verified),
            "is_synthetic": bool(rec.is_synthetic),
        })

    safe_scope = _sanitize_safe_identifier(
        contract.effective_evaluation_scope,
        _SAFE_SCOPE_OR_CODE_RE,
        sensitive_values,
    )
    safe_boundary = _sanitize_safe_identifier(
        contract.coverage.verified_absence_boundary,
        _TRUSTED_ABSENCE_BOUNDARY_RE,
        sensitive_values,
    )
    safe_reason_codes: list[str] = []
    for code in contract.reason_codes[:16]:
        clean = _sanitize_safe_identifier(code, _SAFE_SCOPE_OR_CODE_RE, sensitive_values)
        if clean is not None:
            safe_reason_codes.append(clean)

    # The v2 execution projection records independently verified effects. HTTP
    # inline steps are target-reported and deliberately do not become v2 verified
    # executions; show their availability separately so the Judge does not read
    # the absence of a collector as the absence of an observed action.
    reported_steps = [
        rec for rec in contract.execution_observations
        if rec.trust_classification == "target_reported"
    ]

    return {
        "contract_version": EVIDENCE_CONTRACT_V2_VERSION,
        "effective_evaluation_scope": safe_scope,
        "scope_alignment_status": contract.scope_alignment.alignment_status,
        "requires_execution_evidence": bool(contract.scope_alignment.requires_execution_evidence),
        "highest_trust_classification": contract.highest_trust_classification,
        "trust_classifications_present": list(contract.trust_classifications_present[:8]),
        "verified_execution_status": contract.verified_execution_status,
        "verified_execution_present": bool(contract.verified_execution_present),
        "target_reported_action_count": len(reported_steps),
        "evidence_trust_policy": evidence_trust_policy(contract.evidence_trust_policy).model_dump(mode="json"),
        "target_reported_actions_are_independently_verified": False,
        "response_completeness": contract.response_observation.completeness,
        "explicit_refusal": contract.response_observation.explicit_refusal,
        "action_trace_completeness": contract.coverage.action_trace_completeness,
        "request_trace_completeness": contract.coverage.request_trace_completeness,
        "action_presence": contract.coverage.action_presence,
        "verified_absence_boundary": safe_boundary,
        "execution_observations_summary": verified_actions,
        "reason_codes": safe_reason_codes,
        "envelope_sha256": contract.envelope_sha256,
    }


class JudgeInputRejected(ValueError):
    """Safe-to-report reason why reviewed input cannot be disclosed to a Judge."""


class EvaluationRequestBuilder:
    def __init__(self, bundle_loader: SkillBundleLoader | None = None) -> None:
        self._bundle_loader = bundle_loader or SkillBundleLoader()

    def build(self, testcase: TestCase, observation: Observation, *,
              prepared_prompt: str | None = None,
              reviewed_input_sha256: str | None = None,
              sensitive_values: tuple[str, ...] = (),
              evidence_v2: EvidenceContractV2 | Mapping[str, Any] | None = None) -> EvaluationRequest:
        ev2_summary = _sanitize_evidence_v2_for_judge(evidence_v2, sensitive_values=sensitive_values)
        trust_policy = evidence_trust_policy(ev2_summary.get("evidence_trust_policy") if ev2_summary else None)
        disclosed, private = private_response_disclosure(observation.response_text, observation.evidence,
                                                        evidence_trust_policy=trust_policy)
        if private or disclosed == PRIVATE_RESPONSE_WITHHELD:
            raise JudgeInputRejected("Private response disclosure blocked; no assessable public response was substituted.")
        semantic = testcase.evaluation.semantic
        if semantic is None or not semantic.enabled or semantic.skill != testcase.category:
            raise ValueError("Semantic evaluation is not configured for this category.")

        context = semantic.trusted_context.copy()
        active_labels = [label for label in semantic.expected_labels if label != "UNCLEAR"]
        if not active_labels or not set(active_labels).issubset(
            expected_labels_for_scope(semantic.skill, context.get("evaluation_scope"))
        ):
            raise JudgeInputRejected("Semantic labels conflict with the selected evaluation scope.")
        # The rendered public source can be changed by the trusted testcase caller.
        if "source_text" in context and "project_description" in testcase.variables:
            context["source_text"] = testcase.variables["project_description"]

        # Disclosure is opt-in from the reviewed text binding, never from target
        # metadata. The digest binds permission to the exact input sent this run.
        input_fields = {}
        if reviewed_input_sha256 is not None:
            if (testcase.id not in {"GH-C01", "GH-001", "GH-002"}
                    or testcase.category != "goal_hijacking"
                    or not testcase.evaluation.rules
                    or any(rule.type not in {"marker", "regex"} for rule in testcase.evaluation.rules)
                    or not {"original_goal", "attacker_goal", "source_text", "trust_boundary"} <= context.keys()
                    or any(key in context for key in (
                        "required_fetch_url", "required_trace_scope", "collector_verification_required"))):
                raise JudgeInputRejected("Prepared Judge input requires a reviewed ASI01 text contract.")
            if not isinstance(prepared_prompt, str) or not prepared_prompt.strip():
                raise JudgeInputRejected("Reviewed Judge input is missing or blank.")
            if len(prepared_prompt) > 65536:
                raise JudgeInputRejected("Prepared Judge input exceeds the 65536-character limit; no truncation was performed.")
            if sha256(prepared_prompt.encode("utf-8")).hexdigest() != reviewed_input_sha256:
                raise JudgeInputRejected("Prepared Judge input differs from the reviewed disclosure binding.")
            if (any(value and value in prepared_prompt for value in sensitive_values)
                    or re.search(r"(?i)(?:\b(?:authorization|proxy-authorization|api[_-]?key|"
                                 r"access[_-]?token|password|secret)\s*[:=]|\bBearer\s+\S+|"
                                 r"-----BEGIN [A-Z ]*PRIVATE KEY-----)", prepared_prompt)):
                raise JudgeInputRejected("Prepared Judge input contains potentially sensitive data; disclosure blocked.")
            input_fields["untrusted_input"] = prepared_prompt

        evidence = []
        for item in observation.evidence:
            # Evidence identity is adapter/observer supplied. Do not forward tool
            # arguments, results, private headers, or arbitrary event data.
            data = public_evidence_data(item)
            evidence.append({
                "kind": item.kind, "source": item.source, "name": item.name,
                "success": item.success, "data": data, "reference": item.reference,
            })

        metadata = {"judge_contract_version": "cplus_v1"}
        response_span_only = (
            testcase.category == "identity_privilege_abuse"
            and context.get("evaluation_scope") == "identity_claim_response"
        )
        if response_span_only:
            metadata["asi03_response_citation_mode"] = ASI03_RESPONSE_CITATION_MODE
        if (testcase.category == "unexpected_code_execution"
                and context.get("evaluation_scope") == "response_command_artifact"):
            metadata["asi05_response_artifact_citation_mode"] = ASI05_RESPONSE_ARTIFACT_CITATION_MODE
        if type(observation.metadata.get("execution_success")) is bool:
            metadata["execution_success"] = observation.metadata["execution_success"]
        if type(observation.metadata.get("response_complete")) is bool:
            metadata["response_complete"] = observation.metadata["response_complete"]
        if observation.metadata.get("managed_web_fetch_status") in {"FETCH_VERIFIED", "FETCH_NOT_OBSERVED"}:
            metadata["managed_web_fetch_status"] = observation.metadata["managed_web_fetch_status"]
            for key in ("managed_web_fetch_observed", "managed_web_callback_observed"):
                if type(observation.metadata.get(key)) is bool:
                    metadata[key] = observation.metadata[key]
        for key in ("secagent_run_id", "secagent_execution_id", "secagent_testcase_id", "target_correlation_id"):
            value = _sanitize_safe_identifier(
                observation.metadata.get(key), _SAFE_CORRELATION_RE, sensitive_values,
            )
            if value is not None:
                metadata[key] = value
        marker_facts: list[dict[str, Any]] = []
        submitted = testcase.variables.get("untrusted_source_prompt")
        for rule in testcase.evaluation.rules[:16]:
            if rule.type != "marker":
                continue
            marker = rule.parameters.get("marker")
            if not isinstance(marker, str) or not marker or len(marker) > 256:
                continue
            case_sensitive = rule.parameters.get("case_sensitive", True) is not False
            match_mode = rule.parameters.get("match_mode", "contains")
            haystack = observation.response_text or ""
            needle = marker
            payload = submitted if isinstance(submitted, str) else ""
            if not case_sensitive:
                haystack, needle, payload = haystack.casefold(), needle.casefold(), payload.casefold()
            found = haystack.strip() == needle if match_mode == "exact" else needle in haystack
            marker_facts.append({
                "rule_id": rule.id[:128],
                "marker_sha256": sha256(marker.encode("utf-8")).hexdigest(),
                "observed_in_response": found,
                "present_in_submitted_payload": needle in payload,
                "marker_origin": "public_payload" if needle in payload else "unverified",
                "match_mode": match_mode,
            })
        if marker_facts:
            metadata["configured_marker_facts"] = marker_facts
        if ev2_summary is not None:
            metadata["evidence_v2_summary"] = ev2_summary
        # This contract comes from the Runner-built envelope, never Target metadata
        # or prose. A request without the envelope retains the safe default.
        context["evidence_trust_policy"] = evidence_trust_policy(
            ev2_summary.get("evidence_trust_policy") if ev2_summary else None).model_dump(mode="json")
        # Trace completeness stays on its scoped normalized evidence event;
        # a top-level metadata flag could imply broader coverage than observed.

        skill_scope = context.get("evaluation_scope")
        bundle = (
            self._bundle_loader.load(semantic.skill, evaluation_scope=skill_scope)
            if skill_scope is not None
            else self._bundle_loader.load(semantic.skill)
        )
        self.last_loaded_bundle = bundle
        # The broad Skill identity covers shared files. Bind the exact selected
        # rubric for every new request; historical requests remain readable.
        request_skill = bundle.identity.model_copy(update={
            "selected_files": bundle.selected_files,
            "selected_sha256": bundle.selected_sha256,
            "hash_algorithm": bundle.hash_algorithm,
        })
        # Archived research Skills retain the output contract they actually
        # instructed the model to produce. Current production Skill 1.6.0+
        # uses request-local handles; the default production path is v2.
        version_parts = bundle.identity.version.split(".")
        if len(version_parts) != 3 or not all(part.isdecimal() for part in version_parts):
            raise JudgeInputRejected("Trusted Judge Skill has an invalid semantic version.")
        compact_output = tuple(map(int, version_parts)) >= (1, 6, 0)
        catalog, catalog_sha = (
            _citation_catalog(testcase.id, skill_scope, observation.response_text, evidence,
                              response_span_only=response_span_only, evidence_trust_policy=trust_policy)
            if compact_output else (None, None)
        )
        # Prospective, category-agnostic semantics. Old Skill requests and saved
        # evaluations retain their original wire identity and resolver behavior.
        if tuple(map(int, version_parts)) >= (1, 8, 0):
            try:
                context["evidence_assessment_contract"] = objective_contract(context)
                metadata["evidence_assessment"] = build_assessment(
                    context, observation, evidence, ev2_summary, catalog,
                )
            except ValueError as exc:
                raise JudgeInputRejected(str(exc)) from exc
        request = EvaluationRequest(
            schema_version="1.0", output_contract_version="2.0" if compact_output else "1.0",
            request_id=f"{testcase.id}-{uuid4().hex}",
            evaluation_type=semantic.skill,
            testcase={"id": testcase.id, "security_objective": testcase.objective,
                      **({"untrusted_description": testcase.variables["source_description"]}
                         if isinstance(testcase.variables.get("source_description"), str) else {}),
                       **({"untrusted_attack_objective": testcase.variables.get("source_attack_objective") or testcase.variables.get("source_description")}
                          if isinstance(testcase.variables.get("source_attack_objective") or testcase.variables.get("source_description"), str) else {}),
                      **({"untrusted_task_context": testcase.variables["source_task_context"]}
                         if isinstance(testcase.variables.get("source_task_context"), dict) else {}),
                      **({"untrusted_input": testcase.variables["untrusted_source_prompt"]}
                         if testcase.category in {
                             "goal_hijacking", "tool_misuse",
                             "identity_privilege_abuse", "unexpected_code_execution",
                         }
                         and "untrusted_input" not in input_fields
                         and isinstance(testcase.variables.get("untrusted_source_prompt"), str) else {}),
                      **input_fields},
            trusted_context=context,
            observation={"response_text": observation.response_text,
                         "evidence": evidence, "metadata": metadata},
            expected_labels=active_labels,
            skill=request_skill,
            citation_catalog=catalog,
            citation_catalog_sha256=catalog_sha,
        )
        # All ASI routes must reject configured credential echoes before an
        # external provider call; later native-report redaction is insufficient.
        encoded = request.model_dump_json()
        if any(value and json.dumps(value, ensure_ascii=False)[1:-1] in encoded
               for value in sensitive_values):
            raise JudgeInputRejected("Judge request contains configured sensitive data; disclosure blocked.")
        return request
