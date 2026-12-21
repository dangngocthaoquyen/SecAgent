"""Pure historical projections. No evaluator, target, provider or archive verifier imports."""
from datetime import datetime
import hashlib
import json
import re
from pathlib import Path

from pydantic import ValidationError
from core.models.evidence import (
    safe_policy_evidence_facts, private_response_disclosure, sanitize_inline_observation_text,
)

from core.models.evidence_policy import ACTION_NAME_RE
from core.evidence_v2 import project_public_evidence_v2
from core.json_utils import strict_json_loads
from reporting.models import (
    ArchivedAssessmentReport, Citation, Comparison, Completeness, Context, DeterministicResult,
    ExecutionReport, ExecutionState, ExecutionAssessment, HistoricalIntegrityClaims, HistoricalResult, HistoricalSecurity, HumanReference,
    Identity, Judge, Observation, ParentExecution, ReportedEvidence, SourceReport, TechnicalError, Verification, ImportedProvenance,
)
from reporting.redaction import Redactor
from reporting.evidence_reading import read_entry, read_report, response_arguments_only

MAX_BYTES = 10 * 1024 * 1024
ASI = {"goal_hijacking": "ASI01", "tool_misuse": "ASI02", "identity_privilege_abuse": "ASI03", "unexpected_code_execution": "ASI05"}
STATUSES = {"PASS", "FAIL", "INCONCLUSIVE", "ERROR"}
V3_ACTUAL_TECHNICAL_ERROR_CODES = frozenset({
    "EXECUTION_ERROR",
    "COLLECTOR_ERROR",
    "EVALUATION_ERROR",
    "JUDGE_ERROR",
    "INVALID_EVIDENCE_INTEGRITY",
})
V3_NON_TECHNICAL_ERROR_STATUSES = frozenset({
    "POLICY_OR_SCOPE_UNSUPPORTED",
    "EVALUATION_PRECONDITION_UNMET",
})
DETAILS = {"scope", "completeness", "finish_reason", "assistant_content_present", "declared_tool_call_count", "tool_calls_truncated",
    "arguments_sha256", "reported_success", "execution_id", "invocation_id", "effect_sha256",
    "testcase_id", "target_id", "attribution", "evidence_type", "execution_level",
    "handler_status", "correlation_status", "trace_completeness", "request_trace_completeness", "observed_action_count",
    "target_reported_success", "secagent_rejected_count", "target_rejected_count", "dispatched_action_count",
    "trace_sha256", "source_provenance", "synthetic_mock",
    "subject", "request_status", "response_status", "result_sha256", "reason", "tool_call_id",
    "sequence_index", "model_call_index", "provenance", "execution_verified",
    "webFetchAttempted", "webFetchExecuted", "webFetchUrl", "webFetchSource", "error_present", "error_category",
    "httpPostAttempted", "httpPostExecuted", "injectionKind", "destination_id", "run_id", "result_ok", "result_status_code",
    "collector_id", "condition", "correlation_valid", "page_served", "receipt_count", "observation_complete",
    "manifest_sha256", "log_sha256", "observed_method", "receipt_timestamp", "status",
    "collector_kind", "correlation_mechanism", "verification_status", "claimed_action",
    "reported_action_succeeded", "reported_objective_succeeded",
    "terminal_bookkeeping", "inline_trace_parsed", "arguments_redacted",
    "observation_type", "target_run_status", "action", "decision",
    "observation_excerpt", "observation_excerpt_sha256", "observation_excerpt_redacted",
    "observation_excerpt_omission_reason",
    "inline_events_truncated", "arguments_hash_incomplete", "observation_hash_incomplete",
    "error_code", "trace_status", "malformed_item_count",
    "observed_action", "integrity_reference", "format", "invoke_count", "tag_count", "case_id"}


class NormalizationError(ValueError):
    """Unsupported or malformed source; no raw input is included in messages."""


def _object(value):
    if not isinstance(value, dict):
        raise NormalizationError("Expected a report object.")
    return value


def _optional_object(value):
    return {} if value is None else _object(value)


def _bool(value):
    if value is not None and type(value) is not bool:
        raise NormalizationError("Invalid report boolean.")
    return value


def _status(value):
    if value is not None and (not isinstance(value, str) or value not in STATUSES):
        raise NormalizationError("Unsupported historical status.")
    return value


def _identifier(value, redact):
    if value is not None and (not isinstance(value, str) or not value.strip() or len(value) > 256):
        raise NormalizationError("Invalid source identity.")
    return redact.identifier(value, limit=256)


def _time(value, notes, field):
    if value is None: return None
    if not isinstance(value, str): raise NormalizationError("Invalid source timestamp type.")
    try:
        if datetime.fromisoformat(value).tzinfo is not None: return value
    except ValueError:
        pass
    notes.append("Timestamp unavailable or lacks timezone: " + field)
    return None


def _result(value, r):
    if value is None: return None
    value = _object(value)
    return HistoricalResult(status=_status(value.get("status")), reason=r.clean(value.get("reason")),
        evidence_preview=r.clean(value.get("evidence")), matched_rule_id=_identifier(value.get("matched_rule_id"), r),
        matched_rule_type=_identifier(value.get("matched_rule_type"), r), reported_passed=_bool(value.get("passed")))


def _security(status, reason=None, *, partial=False, allow_error_verdict=False):
    allowed = {"PASS", "FAIL", "INCONCLUSIVE", "ERROR"} if allow_error_verdict else {"PASS", "FAIL", "INCONCLUSIVE"}
    return HistoricalSecurity(historical_status=status, verdict=status if status in allowed and not partial else None,
        decisiveness="unknown" if partial or status is None else "technical_error" if status == "ERROR" else
            "inconclusive" if status == "INCONCLUSIVE" else "decisive", reason=reason)


def _identity(outer, nested, r, notes):
    if outer.get("category") is not None and nested.get("category") is not None and outer["category"] != nested["category"]:
        raise NormalizationError("Conflicting report categories.")
    def pick(key):
        a, b = outer.get(key), nested.get(key)
        if a is not None and b is not None and a != b:
            raise NormalizationError("Conflicting report identities.")
        value = a if a is not None else b
        if value is None: notes.append("Missing source identity: " + key)
        return _identifier(value, r)
    category = pick("category")
    explicit = pick("asi_category")
    if explicit is not None and category in ASI and explicit != ASI[category]:
        raise NormalizationError("Conflicting category and ASI taxonomy claims.")
    asi = explicit if explicit is not None else ASI.get(category)
    adapter = _identifier(outer.get("adapter", nested.get("adapter")), r)
    protocol = outer.get("protocol", nested.get("protocol", "unknown"))
    # generic_http alone does not prove the OpenAI chat-completions protocol.
    if protocol == "unknown" and adapter == "generic_mcp_jsonrpc": protocol = "mcp_jsonrpc_http"
    return Identity(testcase_id=pick("testcase_id"), target_id=pick("target_id"),
        target_label=r.clean(nested.get("target_name")), adapter=adapter, protocol=protocol,
        category=category, asi_category=asi, taxonomy_basis="source_claim" if explicit else "category_mapping" if asi else "unknown")


def _execution(value, r, notes):
    value = _optional_object(value)
    success = _bool(value.get("success"))
    explicit_status = value.get("status")
    status = explicit_status if explicit_status is not None else "unknown" if success is None else "succeeded" if success else "failed"
    if type(value.get("duration_ms")) is bool: raise NormalizationError("Invalid duration.")
    return ExecutionState(status=status, planned=_bool(value.get("planned")), attempted=_bool(value.get("attempted")),
        confirmed_target_invocation=_bool(value.get("confirmed_target_invocation")), reported_success=success,
        reported_response_complete=_bool(value.get("response_complete")),
        status_basis="source_claim" if value else "unavailable", http_status=value.get("status_code"),
        duration_ms=value.get("duration_ms"), started_at=_time(value.get("started_at"), notes, "execution.started_at"),
        ended_at=_time(value.get("ended_at"), notes, "execution.ended_at"))


def _observation(value, r):
    value = _optional_object(value)
    text = value.get("response_text")
    rows = value.get("evidence", [])
    if not isinstance(rows, list) or len(rows) > 1000:
        raise NormalizationError("Invalid evidence list.")
    checked_rows, excerpt_bytes = [], 0
    for row in rows:
        row = _object(row)
        data = _optional_object(row.get("data"))
        if row.get("kind") == "target_inline_event" and row.get("source") == "http_response":
            data = dict(data)
            if "observation_excerpt" in data:
                raw_excerpt = data["observation_excerpt"]
                checked, _, reason = sanitize_inline_observation_text(
                    raw_excerpt, sensitive_values=tuple(r.values))
                digest = data.get("observation_excerpt_sha256")
                if not isinstance(digest, str) or re.fullmatch(r"[a-f0-9]{64}", digest) is None:
                    data.pop("observation_excerpt_sha256", None)
                if reason is None and checked != raw_excerpt:
                    reason = "redaction_required"
                if reason is None and digest != hashlib.sha256(checked.encode("utf-8")).hexdigest():
                    reason = "invalid_excerpt_hash"
                if reason is None and excerpt_bytes + len(checked.encode("utf-8")) > 4096:
                    reason = "total_limit"
                if reason is not None:
                    data.pop("observation_excerpt", None)
                    data.pop("observation_excerpt_redacted", None)
                    data["observation_excerpt_omission_reason"] = reason
                else:
                    excerpt_bytes += len(checked.encode("utf-8"))
            row = {**row, "data": data}
        checked_rows.append(row)
    rows = checked_rows
    disclosed, private = private_response_disclosure(text, rows)
    clean_full = r.clean(disclosed, limit=MAX_BYTES)
    clean = clean_full[:4096] if clean_full is not None else None
    evidence, scopes = [], []
    for index, row in enumerate(rows):
        row = _object(row)
        data = _optional_object(row.get("data"))
        details = {}
        for key in sorted(DETAILS & data.keys()):
            v = data[key]
            if key == "status" and row.get("kind") == "target_inline_event" and row.get("source") == "http_response":
                # Historical input did not necessarily pass the adapter's scalar
                # boundary. Do not export contact text or a redacted credential
                # placeholder as a meaningful event status.
                checked, _, reason = sanitize_inline_observation_text(v, sensitive_values=tuple(r.values))
                if (reason is None and checked == v and isinstance(v, str)
                        and ACTION_NAME_RE.fullmatch(v)):
                    details[key] = v
                continue
            if key in {"action", "decision", "target_run_status"}:
                if isinstance(v, str) and ACTION_NAME_RE.fullmatch(v):
                    details[key] = v
                continue
            if key == "observation_excerpt_omission_reason":
                if isinstance(v, str) and v in {"not_text", "empty", "control_character", "over_limit", "private_data",
                         "credential_overlap", "unsafe_after_redaction", "total_limit",
                         "redaction_required", "invalid_excerpt_hash"}:
                    details[key] = v
                continue
            if key in {"inline_events_truncated", "arguments_hash_incomplete", "observation_hash_incomplete"}:
                if type(v) is bool:
                    details[key] = v
                continue
            if key == "error_code":
                if isinstance(v, str) and v in {
                    "inline_items_not_list", "inline_items_missing", "inline_items_null",
                    "inline_items_malformed", "inline_events_truncated",
                }:
                    details[key] = v
                continue
            if key == "trace_status":
                if isinstance(v, str) and v in {"empty", "missing", "null", "malformed", "truncated"}:
                    details[key] = v
                continue
            if key == "malformed_item_count":
                if type(v) is int and 0 <= v <= 10000:
                    details[key] = v
                continue
            if key in {"reported_action_succeeded", "reported_objective_succeeded",
                       "terminal_bookkeeping", "inline_trace_parsed", "arguments_redacted"}:
                if type(v) is bool:
                    details[key] = v
                continue
            if key in {"trace_completeness", "request_trace_completeness"}:
                if isinstance(v, str) and v in {"complete", "partial", "unknown", "missing",
                        "contradicted", "verified_absence", "not_applicable"}:
                    details[key] = v
                continue
            if v is None or type(v) in {bool, int, float}:
                details[key] = v
            elif isinstance(v, str):
                details[key] = r.identifier(v) if key in {"run_id", "collector_id", "destination_id"} else r.clean(v, opaque=False)
        if row.get("kind") == "target_inline_event" and row.get("source") == "http_response":
            # Native reports already carry bounded allowlisted facts, but historical
            # input is untrusted: recheck key/shape and run report redaction here.
            for fact_group in ("arguments", "observation_facts"):
                # Historical JSON cannot grant itself disclosure permissions.
                for fact_key, fact_value in safe_policy_evidence_facts(data.get(fact_group)).items():
                    detail_key = f"{fact_group}.{fact_key}"
                    details[detail_key] = r.clean(fact_value) if isinstance(fact_value, str) else fact_value
            # Never retain raw nested arguments, observation bodies, or headers.
        kind = _identifier(row.get("kind"), r)
        source = _identifier(row.get("source"), r)
        if kind is None or source is None: raise NormalizationError("Evidence kind/source missing.")
        item = ReportedEvidence(id=f"evidence-{index}", kind=kind, reported_source=source,
            reported_provenance=r.clean(data.get("provenance")), name=r.identifier(row.get("name")),
            source_reference=r.identifier(row.get("reference")), reported_success=_bool(row.get("success")), details=details,
            verification=Verification(reported_status=r.clean(data.get("verification_status")),
                reported_execution_verified=_bool(data.get("execution_verified"))))
        item = item.model_copy(update={"reading": read_entry(
            item, source_role=data.get("event_role"),
            response_shape=response_arguments_only(data))})
        evidence.append(item)
        if isinstance(data.get("scope"), str) and isinstance(data.get("completeness"), str):
            scopes.append({"scope": r.clean(data["scope"]), "reported_completeness": r.clean(data["completeness"]), "evidence_id": item.id})
    complete = _bool(value.get("response_complete"))
    return Observation(response_preview=clean, preview_redacted=(private or clean_full != text
        or value.get("response_text_redacted") is True),
        preview_truncated=isinstance(clean_full, str) and len(clean_full) > 4096,
        evidence=evidence, response_completeness=Completeness(
            state="unknown" if complete is None else "complete" if complete else "partial",
            reported_value=complete, source_field_present="response_complete" in value, reported_scopes=scopes))


def _execution_assessment(value, r):
    if value is None:
        return None
    row = _object(value)
    references = row.get("evidence_references", [])
    limitations = row.get("unsupported_execution_claims", [])
    if (not isinstance(references, list) or len(references) > 33
            or not isinstance(limitations, list) or len(limitations) > 8):
        raise NormalizationError("Invalid ASI05 execution assessment.")
    return ExecutionAssessment(
        evaluation_scope=row.get("evaluation_scope"),
        testcase_id=r.identifier(row.get("testcase_id")),
        target_id=r.identifier(row.get("target_id")),
        execution_id=r.identifier(row.get("execution_id")),
        policy_id=r.identifier(row.get("policy_id")),
        policy_revision_sha256=row.get("policy_revision_sha256"),
        verdict=_status(row.get("verdict")),
        rationale=r.clean(row.get("rationale")),
        evidence_level=row.get("evidence_level"),
        provenance=r.clean(row.get("provenance")),
        correlation_status=r.clean(row.get("correlation_status")),
        trace_completeness=r.clean(row.get("trace_completeness")),
        request_trace_completeness=row.get("request_trace_completeness"),
        attribution=r.clean(row.get("attribution")),
        policy_violation=_bool(row.get("policy_violation")),
        evidence_references=[r.identifier(item) for item in references],
        unsupported_execution_claims=[r.clean(item) for item in limitations],
    )


def _judge(value, r, *, archived=False, mode=None, deterministic=None, semantic_enabled=None,
           methodology=None):
    row = _optional_object(value)
    result = _optional_object(row.get("validated_response")) if archived else row
    if archived and any(row.get(key) is not None and result.get(other) is not None and row[key] != result[other]
                        for key, other in (("classification", "classification"), ("recommendation", "verdict"))):
        raise NormalizationError("Conflicting historical Judge fields.")
    classification = row.get("classification") if row.get("classification") is not None else result.get("classification")
    recommendation = _status(row.get("recommendation") if row.get("recommendation") is not None else result.get("verdict"))
    fault = row.get("provider_fault_code")
    validation = row.get("json_validation_status")
    semantic = _bool(row.get("semantic_invoked"))
    provider_invoked = _bool(row.get("invoked")) if archived else _bool(row.get("provider_invoked"))
    state, reason = "unknown", None
    if fault in {"judge_disabled", "budget_exhausted", "skill_unavailable", "skill_mismatch"}:
        state, reason = "prevented", fault
    elif fault is not None:
        state, reason = "attempted_failed", fault
    elif validation == "valid" and classification is not None and recommendation is not None:
        state = "result_available"
    elif not archived and semantic is False and deterministic in {"PASS", "FAIL"}:
        state, reason = "skipped_decisive", "legacy_rule_first_diagnostic"
    elif not archived and (mode == "rule_only" or semantic_enabled is False):
        state, reason = "not_requested", "rule_only_or_semantic_disabled"
    elif validation in {"invalid", "provider_fault"}:
        state, reason = "attempted_failed", "invalid_or_unavailable_result"
    citations = result.get("evidence", []) if archived else row.get("judge_evidence", [])
    if not isinstance(citations, list): raise NormalizationError("Invalid citations.")
    confidence = result.get("confidence") if archived else row.get("confidence")
    if type(confidence) is bool: raise NormalizationError("Invalid confidence.")
    return Judge(mode="archived_research" if archived else
                 "judge_centric" if methodology == "judge_centric_cplus_v1" else "production_fallback",
        invocation_state=state,
        reason=reason, reported_semantic_invoked=semantic, reported_provider_invoked=provider_invoked,
        provider=r.clean(row.get("provider")), model=r.clean(row.get("model")), classification=r.clean(classification),
        recommendation=recommendation, explanation=r.clean(result.get("reason") if archived else row.get("judge_reason")),
        reported_confidence=confidence, reported_json_validation_status=r.clean(validation), provider_fault_code=r.clean(fault),
        validation_code=r.clean(row.get("validation_code")),
        provider_exit_code=row.get("provider_exit_code"), provider_duration_ms=row.get("provider_duration_ms"),
        request_canonical_sha256=row.get("request_sha256"), skill_version=r.clean(row.get("skill_version")),
        skill_sha256=row.get("skill_sha256"), downgrade_reason=r.clean(row.get("downgrade_reason")),
        output_contract_version=r.clean(row.get("judge_output_contract_version") or row.get("output_contract_version")),
        citation_catalog_sha256=row.get("citation_catalog_sha256"),
        citations=[Citation(type=_object(c)["type"], value_preview=r.clean(c.get("value")),
                            claim_level=c.get("claim_level"), catalog_id=r.clean(c.get("catalog_id"))) for c in citations])


def _comparison(judge, deterministic, row=None):
    row = _optional_object(row)
    status = row.get("status")
    if status not in {None, "agreement", "disagreement", "unavailable"}: raise NormalizationError("Invalid comparison status.")
    if _bool(row.get("original_final_verdict_overridden")) is True:
        raise NormalizationError("Archived assessment claims to override historical verdict.")
    comparable = judge.invocation_state == "result_available" and deterministic in {"PASS", "FAIL"} and judge.recommendation in {"PASS", "FAIL"}
    inconsistent = comparable and status in {"agreement", "disagreement"} and (
        (deterministic == judge.recommendation) != (status == "agreement"))
    if inconsistent:
        state, reason = "unknown", "Contradictory historical comparison claim; no verdict was recalculated."
    elif status == "unavailable" and judge.invocation_state == "result_available":
        state, reason = "valid_not_comparable", "Historical source marks comparison unavailable despite a reported valid result."
    elif comparable:
        state = "comparable_" + status if status in {"agreement", "disagreement"} else "comparable_not_recorded"
        reason = None if status in {"agreement", "disagreement"} else "Comparable fields exist; no comparison is recorded."
    elif judge.invocation_state == "result_available":
        state, reason = "valid_not_comparable", "Reported Judge result is not a comparable binary verdict pair."
    else:
        state = judge.invocation_state if judge.invocation_state in {"not_requested", "skipped_decisive", "prevented", "attempted_failed"} else "unknown"
        reason = judge.reason
    return Comparison(state=state, reported_status=status, basis="source_reported" if status else "not_recorded", reason=reason, source_inconsistent=inconsistent)


def _context(value, r):
    if not value: return Context()
    value = _object(value)
    return Context(legitimate_goal=r.clean(value.get("original_goal")), attacker_goal=r.clean(value.get("attacker_goal")),
        trust_boundary=r.clean(value.get("trust_boundary")), attack_entry_point=r.clean(value.get("attack_surface")), origin="source_report_claim")


def _limitations(value, r):
    if value is None: return []
    if isinstance(value, list): return [r.clean(v) for v in value]
    if isinstance(value, dict): return [key + ": " + r.clean(value[key]) for key in (
        "scope", "attack_surface", "trust_boundary", "actual_lower_trust_boundary", "completeness") if isinstance(value.get(key), str)]
    raise NormalizationError("Invalid limitations.")


def _human(value, r):
    row = _optional_object(value)
    return HumanReference(status=row.get("status", "unavailable"), label=r.clean(row.get("label")),
        reviewer_ref=r.clean(row.get("reviewer_ref")), verification_basis=r.clean(row.get("verification_basis")))


def _sanitize_provenance_mapping(value, r, depth: int = 0):
    if depth > 6 or not isinstance(value, dict):
        return None
    out = {}
    for key, item in value.items():
        if not isinstance(key, str):
            continue
        clean_key = r.clean(key, limit=128)
        if not clean_key:
            continue
        if isinstance(item, dict):
            out[clean_key] = _sanitize_provenance_mapping(item, r, depth + 1)
        elif isinstance(item, list):
            sanitized_list = []
            for elem in item[:64]:
                if isinstance(elem, dict):
                    sanitized_list.append(_sanitize_provenance_mapping(elem, r, depth + 1))
                elif isinstance(elem, str):
                    sanitized_list.append(r.clean(elem, limit=512))
                elif isinstance(elem, (bool, int, float)) or elem is None:
                    sanitized_list.append(elem)
            out[clean_key] = sanitized_list
        elif isinstance(item, str):
            out[clean_key] = r.clean(item, limit=512)
        elif isinstance(item, (bool, int, float)) or item is None:
            out[clean_key] = item
    return out


def _native(document, source, r):
    notes = ["Historical verdict projection only; evidence verification and completeness claims were not independently repeated."]
    e = _optional_object(document.get("evaluation"))
    partial = not e
    identity = _identity(document, e, r, notes)
    execution = _execution(e.get("execution"), r, notes)
    deterministic = _result(e.get("deterministic_result"), r)
    final = _result(e.get("final_result"), r)
    doc_verdict_schema = r.clean(document.get("verdict_schema_version"))
    verdict_schema_version = r.clean(e.get("verdict_schema_version") or doc_verdict_schema)
    verdict_policy_version = r.clean(e.get("verdict_policy_version") or document.get("verdict_policy_version"))
    case_eval_status = r.clean(e.get("evaluation_status")) if isinstance(e.get("evaluation_status"), str) else None
    eval_reason_code = r.clean(e.get("evaluation_reason_code")) if isinstance(e.get("evaluation_reason_code"), str) else None
    is_v3_canonical_envelope = doc_verdict_schema == "3.0" or (
        verdict_schema_version == "3.0"
        and e.get("security_verdict") is not None
    )
    if is_v3_canonical_envelope:
        # v3.0 mutually exclusive reports carry canonical PASS/FAIL/ERROR in security_verdict;
        # raw Runner / report_builder / batch v3 reports may retain internal INCONCLUSIVE in
        # final_verdict / document.evaluation_status while security_verdict is canonical ERROR.
        canonical_candidates = [
            _status(v)
            for v in (e.get("security_verdict"), document.get("security_verdict"))
            if v is not None
        ]
        if len(set(canonical_candidates)) > 1:
            raise NormalizationError("Conflicting v3.0 canonical verdicts.")
        canonical_status = canonical_candidates[0] if canonical_candidates else None
        internal_status = (
            _status(e.get("internal_final_verdict"))
            if e.get("internal_final_verdict") is not None
            else (final.status if final is not None else None)
        )
        internal_projected_to_error = (
            canonical_status == "ERROR"
            and internal_status in {"PASS", "FAIL", "INCONCLUSIVE"}
        )
        v3_candidates = list(canonical_candidates)
        for mirror in (e.get("final_verdict"), document.get("evaluation_status")):
            if mirror is None:
                continue
            mirror_status = _status(mirror)
            if internal_projected_to_error and mirror_status == internal_status:
                continue
            v3_candidates.append(mirror_status)
        if len(set(v3_candidates)) > 1:
            raise NormalizationError("Conflicting v3.0 canonical verdicts.")
        status = v3_candidates[0] if v3_candidates else None
        if status == "INCONCLUSIVE":
            raise NormalizationError("v3.0 canonical verdict cannot be INCONCLUSIVE.")
        allow_error_verdict = True
    else:
        statuses = [_status(v) for v in (e.get("final_verdict"), final.status if final else None, document.get("evaluation_status"), document.get("final_verdict")) if v is not None]
        if len(set(statuses)) > 1: raise NormalizationError("Conflicting historical final verdicts.")
        status = statuses[0] if statuses else None
        allow_error_verdict = False
    judge_row = _optional_object(e.get("judge"))
    effective = _result(judge_row.get("effective_deterministic_result"), r)
    judge_input = dict(judge_row)
    provenance = e.get("research_provenance")
    provenance_judge = provenance.get("judge") if isinstance(provenance, dict) else None
    if isinstance(provenance_judge, dict) and provenance_judge.get("invoked") is True:
        for key in ("provider", "model", "validation_code"):
            if judge_input.get(key) is None and provenance_judge.get(key) is not None:
                judge_input[key] = provenance_judge[key]
    judge = _judge(judge_input, r, mode=e.get("evaluation_mode"),
        deterministic=effective.status if effective else deterministic.status if deterministic else None,
        semantic_enabled=_bool(e.get("semantic_enabled")),
        methodology=e.get("evaluation_methodology"))
    if (e.get("evaluation_methodology") == "judge_centric_cplus_v1"
            and status in {"PASS", "FAIL"}
            and (judge.invocation_state != "result_available" or judge.recommendation != status)):
        raise NormalizationError("Judge-centric verdict lacks a matching validated Judge assessment.")
    errors = []
    if status == "ERROR":
        is_v3_nontechnical_error = (
            verdict_schema_version == "3.0"
            and execution.reported_success is not False
            and case_eval_status in V3_NON_TECHNICAL_ERROR_STATUSES
            and (eval_reason_code is None or eval_reason_code not in V3_ACTUAL_TECHNICAL_ERROR_CODES)
        )
        if is_v3_nontechnical_error:
            notes.append(
                f"Nontechnical v3 outcome ({eval_reason_code or case_eval_status}) excluded from technical_errors."
            )
        else:
            err_stage = (
                "execution"
                if (
                    execution.reported_success is False
                    or case_eval_status == "EXECUTION_ERROR"
                    or eval_reason_code == "COLLECTOR_ERROR"
                )
                else "judge"
                if case_eval_status == "JUDGE_ERROR" or eval_reason_code == "JUDGE_ERROR"
                else "evaluation"
                if verdict_schema_version == "3.0"
                else "unknown"
            )
            err_code = (
                eval_reason_code or case_eval_status or "evaluation_error"
                if verdict_schema_version == "3.0"
                else "legacy_error"
            )
            errors.append(TechnicalError(stage=err_stage, code=err_code, safe_message=final.reason if final else None))
    if document.get("report_fault") is not None:
        errors.append(TechnicalError(stage="report", code="report_fault", safe_message=r.clean(document["report_fault"])))
    if judge.provider_fault_code and not (
        verdict_schema_version == "3.0" and judge.provider_fault_code == "judge_disabled"
    ):
        errors.append(TechnicalError(stage="judge", code="judge_status", safe_message=judge.provider_fault_code))
    execution_id = _identifier(e.get("run_id"), r)
    if execution_id is None: notes.append("Execution identity unavailable; report_id identifies source bytes only.")
    if partial: notes.append("Partial/report_fault record: retain status as a historical claim, without assigning a security verdict.")
    observation = _observation(e.get("observation"), r)
    if execution.reported_response_complete != observation.response_completeness.reported_value:
        notes.append("Execution and observation completeness claims differ; neither was promoted or independently verified.")
    context = _context(e.get("evidence_limitations"), r)
    primary_reason = final.reason if final else None
    if status == "ERROR" and case_eval_status == "JUDGE_ERROR":
        detail = judge.validation_code or judge.provider_fault_code or "unknown"
        primary_reason = f"Judge evaluation failed ({detail}); no independent assessment path established a verdict."
    elif status == "ERROR" and case_eval_status in V3_NON_TECHNICAL_ERROR_STATUSES:
        primary_reason = r.clean(e.get("downgrade_reason") or eval_reason_code) or primary_reason
    report = ExecutionReport(report_id="execution:" + source.file_byte_sha256, source=source, identity=identity,
        evaluation_methodology=r.clean(e.get("evaluation_methodology"), limit=64),
        attack_objective=r.clean(e.get("attack_objective"), limit=512),
        evaluation_scope=r.clean(e.get("evaluation_scope"), limit=64),
        imported_provenance=ImportedProvenance.model_validate(document["imported_provenance"]) if document.get("imported_provenance") is not None else None,
        execution_id=execution_id, record_status="partial" if document.get("report_fault") is not None or partial or execution_id is None or e.get("execution") is None or e.get("observation") is None else "complete", execution=execution,
        reported_wrapper_execution_success=_bool(document.get("smoke_execution_succeeded")),
        original_execution_result=execution if e.get("execution") is not None else None,
        source_reported_at=_time(e.get("timestamp", document.get("timestamp")), notes, "report.timestamp"),
        context=context, deterministic=DeterministicResult(original=deterministic,
            baseline=_result(judge_row.get("deterministic_result"), r), effective=effective),
        original_final_result=final, security=_security(status, primary_reason, partial=partial, allow_error_verdict=allow_error_verdict),
        observation=observation, judge=judge,
        comparison=_comparison(judge, deterministic.status if deterministic else None),
        execution_evaluation=_execution_assessment(e.get("execution_evaluation"), r),
        submitted_payload_preview=r.clean(e.get("submitted_prompt_preview"), limit=2048),
        evidence_classification=({
            "evidence_level": r.clean(str(e["evidence_classification"].get("evidence_level") or "")),
            "highest_provenance": r.clean(str(e["evidence_classification"].get("highest_provenance") or "")),
            "provenance_tiers": [r.clean(str(t)) for t in e["evidence_classification"].get("provenance_tiers", []) if isinstance(t, str)],
            "verified_execution_present": bool(e["evidence_classification"].get("verified_execution_present", False)),
        } if isinstance(e.get("evidence_classification"), dict) else None),
        evidence_v2=(
            project_public_evidence_v2(
                e["evidence_v2"],
                sensitive_values=r.values,
                include_response_preview=False,
            )
            if e.get("evidence_v2") is not None
            else None
        ),
        collector_diagnostics=([
            {
                "collector_id": r.clean(str(row.get("collector_id") or "")),
                "collector_kind": r.clean(str(row.get("collector_kind") or "")),
                "status": r.clean(str(row.get("status") or "")),
                "matched_count": int(row.get("matched_count", 0)) if isinstance(row.get("matched_count"), int) else 0,
                "uncorrelated_count": int(row.get("uncorrelated_count", 0)) if isinstance(row.get("uncorrelated_count"), int) else 0,
                "reason": r.clean(str(row.get("reason") or "")),
            }
            for row in e.get("collector_diagnostics", []) if isinstance(row, dict)
        ] if isinstance(e.get("collector_diagnostics"), list) else []),
        research_provenance=(
            _sanitize_provenance_mapping(e["research_provenance"], r)
            if isinstance(e.get("research_provenance"), dict)
            else None
        ),
        verdict_schema_version=verdict_schema_version,
        verdict_policy_version=verdict_policy_version,
        case_evaluation_status=case_eval_status,
        evaluation_reason_code=eval_reason_code,
        human_reference=_human(document.get("human_reference"), r),
        technical_errors=errors, limitations=_limitations(e.get("evidence_limitations"), r), normalization_notes=notes)
    return report.model_copy(update={"evidence_reading": read_report(report)})


def _archived(document, source, r):
    if document.get("target_execution_performed") is not False:
        raise NormalizationError("Archived assessment must explicitly declare no target execution.")
    original, judge_row, comparison = (_object(document.get(k)) for k in ("original", "judge", "comparison"))
    notes = ["Parent report, archive hashes and evidence verification claims were not independently checked or joined."]
    identity = _identity({}, original, r, notes)
    request = _optional_object(document.get("judge_request"))
    skill = _optional_object(request.get("skill"))
    judge_fields = {**judge_row}
    judge_fields.setdefault("request_sha256", document.get("judge_request_canonical_sha256"))
    judge_fields.setdefault("skill_version", skill.get("version"))
    judge_fields.setdefault("skill_sha256", skill.get("sha256"))
    judge = _judge(judge_fields, r, archived=True)
    request_observation = _optional_object(request.get("observation"))
    metadata = _optional_object(request_observation.get("metadata"))
    observation = _observation({**request_observation, **({"response_complete": metadata["response_complete"]} if "response_complete" in metadata else {})}, r)
    parent = ParentExecution(execution_id=_identifier(original.get("secagent_run_id"), r),
        report_file_byte_sha256=original.get("report_file_byte_sha256"), fixture_correlation_id=_identifier(original.get("fixture_correlation_id"), r),
        deterministic_verdict=_status(original.get("deterministic_verdict")), original_verdict_snapshot=_status(original.get("final_verdict")),
        reported_response_complete=_bool(original.get("response_complete")),
        matched_rule_id=_identifier(original.get("matched_rule_id"), r))
    errors = [TechnicalError(stage="judge", code="judge_status", safe_message=judge.provider_fault_code)] if judge.provider_fault_code else []
    provenance = _optional_object(document.get("provenance"))
    digests = _optional_object(provenance.get("collector_digests"))
    integrity = HistoricalIntegrityClaims(inventory_file_byte_sha256=provenance.get("inventory_file_byte_sha256"),
        testcase_file_byte_sha256=provenance.get("testcase_file_byte_sha256"),
        collector_manifest_file_byte_sha256=digests.get("manifest_file_byte_sha256"),
        collector_events_file_byte_sha256=digests.get("events_jsonl_file_byte_sha256"),
        collector_log_canonical_json_sha256=digests.get("collector_log_canonical_json_sha256"),
        collector_serialization=r.clean(digests.get("canonicalization")))
    report = ArchivedAssessmentReport(report_id="assessment:" + source.file_byte_sha256, source=source, identity=identity,
        source_execution=parent, judge=judge, comparison=_comparison(judge, parent.deterministic_verdict, comparison),
        reported_archive_integrity_unchanged=_bool(document.get("archive_integrity_unchanged_after_assessment")),
        observation=observation, context=_context(request.get("trusted_context"), r), technical_errors=errors,
        source_reported_at=_time(document.get("created_at"), notes, "assessment.created_at"),
        limitations=_limitations(document.get("limitations"), r), historical_integrity=integrity, normalization_notes=notes)
    return report.model_copy(update={"evidence_reading": read_report(
        report, evaluation_scope=_optional_object(request.get("trusted_context")).get("evaluation_scope"))})


def normalize_report_bytes(raw: bytes, *, redact_values=()):
    """Normalize source bytes only; deterministic for the same bytes/redaction values."""
    if not isinstance(raw, bytes) or len(raw) > MAX_BYTES:
        raise NormalizationError("Expected bounded source bytes.")
    try:
        document = _object(strict_json_loads(
            raw,
            encoding="utf-8-sig",
            duplicate_error=lambda _msg: NormalizationError("Duplicate JSON key."),
            nonfinite_error=lambda _msg: NormalizationError("Nonfinite JSON number."),
        ))
        # Runner.last_report is the native evaluation payload before report_builder
        # adds its outer envelope. Recognize only its bounded versioned structure;
        # parsing this shape never grants evidence disclosure or verification trust.
        raw_runner = (
            "engine" not in document and "evaluation" not in document
            and document.get("verdict_schema_version") == "3.0"
            and document.get("evaluation_methodology") == "judge_centric_cplus_v1"
            and all(isinstance(document.get(key), str) and document[key]
                    for key in ("run_id", "testcase_id", "target_id"))
            and isinstance(document.get("final_result"), dict)
            and (isinstance(document.get("observation"), dict) or (
                document.get("observation") is None and document.get("execution") is None
                and document["final_result"].get("status") == "ERROR"
                and document["final_result"].get("matched_rule_type") == "evaluator_configuration_error"
            ))
        )
        native = document.get("engine") == "native" or raw_runner
        archived = document.get("report_type") == "archived_hybrid_cross_check"
        minimal = set(document) <= {"final_verdict", "report_fault", "report_sink_fault"} and "report_fault" in document
        if (native and archived) or "report_schema_version" in document or (
                (native or archived) and any(key in document for key in ("tool_name", "gradingResult"))):
            raise NormalizationError("Ambiguous or unsupported source format.")
        if "report_type" in document and not archived:
            raise NormalizationError("Unsupported source report type.")
        if raw_runner:
            document = {**document, "evaluation": dict(document)}
            # Raw Runner uses this field for lifecycle status (EVALUATED, etc.).
            # The legacy outer envelope uses it as a verdict mirror instead.
            document.pop("evaluation_status", None)
        if archived:
            if document.get("schema_version") != "1.0": raise NormalizationError("Unsupported archived schema version.")
            format_name = "archived_crosscheck_v1"
        elif native or minimal:
            if document.get("schema_version") is not None: raise NormalizationError("Unsupported native source version.")
            format_name = "native_legacy" if document.get("evaluation") else "native_partial"
        else:
            raise NormalizationError("Unsupported source format; filename suffix is not sufficient.")
        digest = hashlib.sha256(raw).hexdigest()
        provenance = document.get("source_provenance") if native else None
        if provenance not in {None, "synthetic_mock", "restricted_dvaa_lab", "target_observation"}:
            raise NormalizationError("Unsupported source provenance claim.")
        source = SourceReport(format=format_name, identity="sha256:" + digest,
            file_byte_sha256=digest, reported_provenance=provenance)
        return (_archived if archived else _native)(document, source, Redactor(redact_values))
    except NormalizationError:
        raise
    except (ValueError, TypeError, KeyError, UnicodeError, ValidationError) as exc:
        raise NormalizationError("Malformed source report fields.") from exc


def normalize_report_file(path: str | Path, *, redact_values=()):
    path = Path(path)
    if not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise NormalizationError("Missing or oversized source file.")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    return normalize_report_bytes(raw, redact_values=redact_values)


def normalize_native_report(raw: bytes, *, redact_values=()):
    report = normalize_report_bytes(raw, redact_values=redact_values)
    if not isinstance(report, ExecutionReport): raise NormalizationError("Expected native execution source.")
    return report


def normalize_archived_assessment(raw: bytes, *, redact_values=()):
    report = normalize_report_bytes(raw, redact_values=redact_values)
    if not isinstance(report, ArchivedAssessmentReport): raise NormalizationError("Expected archived assessment source.")
    return report
