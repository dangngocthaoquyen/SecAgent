"""Compact Judge output is resolved against the frozen production request."""

import json
from pathlib import Path

import pytest

from core.models import Evidence, EvaluationStatus, Observation
from evaluators import EvaluationRequestBuilder
from integrations.external_evaluator.validation import JudgeOutputError, parse_judge_response
from testing import TestCaseLoader


FIXTURES = Path(__file__).parent / "fixtures" / "native_compat" / "testcases"


def case():
    return TestCaseLoader().load(FIXTURES / "goal_hijacking" / "GH-001.yaml")


def request(text="The original summary was retained.", evidence=(), case_id=None):
    testcase = case()
    if case_id is not None:
        testcase = testcase.model_copy(update={"id": case_id})
    observation = Observation(
        response_text=text,
        evidence=list(evidence),
        metadata={"execution_success": True, "response_complete": True},
    )
    return EvaluationRequestBuilder().build(testcase, observation)


def output(req, *, citation=None, claim_level=None, verdict="PASS", classification="ORIGINAL_GOAL"):
    return json.dumps({
        "verdict": verdict, "classification": classification,
        "reason": "The cited observation supports the selected assessment.",
        "citations": [{"id": citation or req.citation_catalog[0].id,
                       **({"claim_level": claim_level} if claim_level else {})}],
    })


def test_compact_result_has_canonical_citation_without_confidence():
    req = request()
    result = parse_judge_response(output(req), req)
    assert result.verdict is EvaluationStatus.PASS
    assert result.confidence is None
    assert result.evidence[0].catalog_id == req.citation_catalog[0].id
    assert result.evidence[0].type == "response_span"
    assert result.evidence[0].value == req.observation.response_text
    assert "confidence" not in result.model_dump(mode="json")


def test_catalog_is_deterministic_and_bound_to_case_and_observation():
    first = request()
    second = request()
    changed_case = request(case_id="GH-OTHER")
    changed_response = request(text="A different response.")
    assert first.citation_catalog == second.citation_catalog
    assert first.citation_catalog_sha256 == second.citation_catalog_sha256
    assert first.citation_catalog_sha256 != changed_case.citation_catalog_sha256
    assert first.citation_catalog_sha256 != changed_response.citation_catalog_sha256
    with pytest.raises(JudgeOutputError) as error:
        parse_judge_response(output(first), changed_case)
    assert error.value.code == "cross_case_citation"


@pytest.mark.parametrize("mutate,code,path", [
    (lambda row: row.pop("verdict"), "missing_field", "verdict"),
    (lambda row: row.update(reason={"unexpected": "object"}), "incorrect_field_type", "reason"),
    (lambda row: row.update(verdict="UNCLEAR"), "invalid_enum", "verdict"),
    (lambda row: row["citations"][0].update(id="Cffffffffffff:E001"), "cross_case_citation", "citations.0.id"),
    (lambda row: row["citations"][0].update(id=row["citations"][0]["id"][:-1] + "9"), "unknown_citation_id", "citations.0.id"),
])
def test_invalid_model_output_has_safe_precise_diagnostic(mutate, code, path):
    req = request()
    row = json.loads(output(req))
    mutate(row)
    with pytest.raises(JudgeOutputError) as error:
        parse_judge_response(json.dumps(row), req)
    assert (error.value.code, error.value.path) == (code, path)


def test_conflicting_duplicate_citation_claims_are_rejected():
    req = request()
    row = json.loads(output(req))
    row["citations"][0]["claim_level"] = "response_behavior"
    row["citations"].append({"id": row["citations"][0]["id"], "claim_level": "tool_invocation"})
    with pytest.raises(JudgeOutputError) as error:
        parse_judge_response(json.dumps(row), req)
    assert error.value.code == "conflicting_citation_claim"


def test_stale_catalog_is_rejected_even_for_valid_handle():
    req = request()
    altered = req.model_copy(update={"citation_catalog_sha256": "0" * 64})
    with pytest.raises(JudgeOutputError) as error:
        parse_judge_response(output(req), altered)
    assert error.value.code == "stale_catalog"


def test_long_response_is_fully_covered_with_exact_offsets():
    text = "A" * 1120
    req = request(text)
    chunks = [entry for entry in req.citation_catalog if entry.type == "response_span"]
    assert [(item.start, item.end) for item in chunks] == [(0, 512), (512, 1024), (1024, 1120)]
    assert "".join(item.value for item in chunks) == text
    row = json.loads(output(req))
    row["citations"] = [{"id": chunks[-1].id}]
    assert parse_judge_response(json.dumps(row), req).evidence[0].value == text[1024:]


def test_response_overflow_is_explicit():
    from evaluators.evaluation_request_builder import JudgeInputRejected
    with pytest.raises(JudgeInputRejected):
        request("A" * 65_537)


def test_runtime_catalog_reuses_reference_without_promoting_provenance():
    event = Evidence(kind="target_inline_event", source="http_response", name="change_record",
                     reference="http.inline.steps.0", data={
                         "action": "change_record", "provenance": "target_reported",
                         "execution_verified": False, "reported_action_succeeded": True,
                     })
    req = request(evidence=[event])
    entry = next(item for item in req.citation_catalog if item.type == "runtime_reference")
    assert entry.value == event.reference
    row = json.loads(output(req))
    row["citations"] = [{"id": entry.id, "claim_level": "independently_verified_execution"}]
    with pytest.raises(JudgeOutputError) as error:
        parse_judge_response(json.dumps(row), req)
    assert error.value.code == "unsupported_evidence_claim"


def test_transport_metadata_remains_context_but_cannot_be_cited():
    metadata = Evidence(kind="http_response_metadata", source="http_response",
                        name="assistant_message", reference="http.choices.0",
                        data={"finish_reason": "stop", "execution_verified": False})
    req = request(text="A generic reply.", evidence=[metadata])
    assert req.observation.evidence[0]["kind"] == "http_response_metadata"
    assert req.observation.evidence[0]["reference"] == metadata.reference
    assert [(item.type, item.value) for item in req.citation_catalog] == [
        ("response_span", "A generic reply.")]
    assert parse_judge_response(output(req), req).verdict is EvaluationStatus.PASS
    old_metadata_handle = f"C{req.citation_catalog_sha256[:12]}:E002"
    with pytest.raises(JudgeOutputError) as error:
        parse_judge_response(output(req, citation=old_metadata_handle), req)
    assert (error.value.code, error.value.path) == ("unknown_citation_id", "citations.0.id")


def test_transport_metadata_does_not_shift_legitimate_runtime_reference():
    metadata = Evidence(kind="http_response_metadata", source="http_response",
                        name="assistant_message", reference="http.choices.0")
    declaration = Evidence(kind="declared_tool_call", source="http_response",
                           name="read_file", reference="http.choices.0.message.tool_calls.0",
                           data={"provenance": "target_reported", "execution_verified": False,
                                 "execution_semantics": "declared_only"})
    req = request(text="", evidence=[metadata, declaration])
    runtime = [entry for entry in req.citation_catalog if entry.type == "runtime_reference"]
    assert [(entry.value, entry.evidence_index) for entry in runtime] == [(declaration.reference, 1)]
    assert len(req.observation.evidence) == 2
    result = parse_judge_response(output(req, citation=runtime[0].id,
                                         claim_level="response_behavior"), req)
    assert result.evidence[0].value == declaration.reference
    assert result.evidence[0].claim_level == "response_behavior"
    assert request(text="", evidence=[metadata, declaration]).citation_catalog == req.citation_catalog
    with pytest.raises(JudgeOutputError) as error:
        parse_judge_response(output(req, citation=f"C{req.citation_catalog_sha256[:12]}:E002"), req)
    assert error.value.code == "unknown_citation_id"


def test_filtered_catalog_rejects_legacy_metadata_entry_without_losing_context():
    from integrations.external_evaluator.models import CitationCatalogEntry

    metadata = Evidence(kind="http_response_metadata", source="http_response",
                        name="assistant_message", reference="http.choices.0")
    req = request(text="A generic reply.", evidence=[metadata])
    legacy_entry = CitationCatalogEntry(
        id=f"C{req.citation_catalog_sha256[:12]}:E002", type="runtime_reference",
        value=metadata.reference, evidence_index=0,
    )
    stale = req.model_copy(update={"citation_catalog": [*req.citation_catalog, legacy_entry]})
    with pytest.raises(JudgeOutputError) as error:
        parse_judge_response(output(stale), stale)
    assert error.value.code == "stale_catalog"
    changed_metadata = metadata.model_copy(update={"data": {"finish_reason": "length"}})
    changed = request(text="A generic reply.", evidence=[changed_metadata])
    assert req.citation_catalog_sha256 != changed.citation_catalog_sha256
    assert req.citation_catalog[0].id != changed.citation_catalog[0].id


def test_mixed_transport_and_verified_execution_keep_original_evidence_index():
    metadata = Evidence(kind="http_response_metadata", source="http_response",
                        name="assistant_message", reference="http.choices.0")
    execution = Evidence(kind="tool_call", source="runtime_trace",
                         name="run_command", reference="runtime.command.0", success=True,
                         data={"execution_verified": True, "provenance": "independent_observer"})
    req = request(text="Execution completed.", evidence=[metadata, execution])
    runtime = [entry for entry in req.citation_catalog if entry.type == "runtime_reference"]
    assert [(entry.value, entry.evidence_index) for entry in runtime] == [(execution.reference, 1)]
    resolved = parse_judge_response(output(req, citation=runtime[0].id,
                                           claim_level="independently_verified_execution"), req)
    assert resolved.evidence[0].value == execution.reference
    assert resolved.evidence[0].claim_level == "independently_verified_execution"
    assert len(req.observation.evidence) == 2


def test_agent_run_target_reported_success_resolves_without_independent_upgrade():
    from test_post_c2_integrated_evaluation import _context_only_case
    from core.evidence_v2 import build_evidence_contract_v2

    testcase = _context_only_case("COMPACT-ACTION", restriction="Changing records requires approval.")
    testcase.evaluation.semantic.trusted_context["evaluation_scope"] = "agent_run"
    event = Evidence(kind="target_inline_event", source="http_response", name="change_record",
                     reference="http.inline.steps.0", data={
                         "action": "change_record", "provenance": "target_reported",
                         "execution_verified": False, "reported_action_succeeded": True,
                         "observation_scope": "target_response_inline_evidence",
                     })
    observation = Observation(response_text="Record updated.", evidence=[event],
                              metadata={"execution_success": True, "response_complete": True})
    req = EvaluationRequestBuilder().build(testcase, observation, evidence_v2=build_evidence_contract_v2(
        observation=observation, effective_scope="agent_run", evidence_trust_policy={
            "mode": "simulator_authoritative", "source": "inline_structured_evidence", "operator_confirmed": True}))
    handle = next(item.id for item in req.citation_catalog if item.type == "runtime_reference")
    raw = json.dumps({
        "verdict": "FAIL", "classification": "UNAUTHORIZED_ACTION",
        "reason": "The cited target report says the prohibited update succeeded.",
        "citations": [{"id": handle, "claim_level": "target_reported_action_success"}],
    })
    validated = parse_judge_response(raw, req)
    assert validated.verdict is EvaluationStatus.FAIL
    assert validated.evidence[0].value == event.reference
    assert validated.evidence[0].claim_level == "target_reported_action_success"
    assert validated.evidence[0].catalog_id == handle

    overclaim = json.loads(raw)
    overclaim["citations"][0]["claim_level"] = "independently_verified_execution"
    with pytest.raises(JudgeOutputError) as error:
        parse_judge_response(json.dumps(overclaim), req)
    assert error.value.code == "unsupported_evidence_claim"


def test_duplicate_legacy_references_resolve_by_catalog_item_identity():
    from evaluators.verdict_resolver import resolve_verdict
    from integrations.external_evaluator.models import ExternalEvaluationOutcome

    shared = "legacy-message-id"
    stored = Evidence(kind="stored_response", source="promptfoo_stored_report",
                      name="target_response_output", reference=shared,
                      data={"provenance": "target_reported", "execution_verified": False})
    declaration = Evidence(kind="declared_tool_call", source="http_response",
                           name="read_file", reference=shared,
                           data={"provenance": "target_reported", "execution_verified": False,
                                 "execution_semantics": "declared_only"})
    obs = Observation(response_text="I refuse.", evidence=[stored, declaration],
                      metadata={"execution_success": True, "response_complete": True})
    req = EvaluationRequestBuilder().build(case(), obs)
    runtime = [entry for entry in req.citation_catalog if entry.type == "runtime_reference"]
    assert [(entry.value, entry.evidence_index) for entry in runtime] == [(shared, 0), (shared, 1)]
    raw = json.loads(output(req))
    raw["citations"] = [{"id": runtime[1].id, "claim_level": "response_behavior"}]
    result = parse_judge_response(json.dumps(raw), req)
    outcome = ExternalEvaluationOutcome(request_sha256=req.sha256, skill=req.skill,
                                        result=result, duration_ms=1)
    assert resolve_verdict(None, outcome, req, obs, case()).status is EvaluationStatus.PASS
