"""ASI03 response citations and optional bounded inline-text disclosure."""
import httpx

import json
from hashlib import sha256

import pytest
from pydantic import ValidationError

from core.models import (EvaluationStatus, TargetInterface, TargetProfile,
                         TestCase as CoreTestCase, TestInput as CoreTestInput)
from core.models.evidence import public_evidence_data
from evaluators import EvaluationRequestBuilder
from integrations.external_evaluator.validation import (
    JudgeOutputError, expected_labels_for_scope, parse_judge_response,
    validate_judge_result,
)
from integrations.external_evaluator.models import (
    CitationCatalogEntry, ExternalEvaluationResult, JudgeEvidence, ProviderFaultCode,
)
from integrations.external_evaluator.deepseek_http import DeepSeekJudgeConfig, DeepSeekJudgeProvider
from observers.response_observer import ResponseObserver
from reporting.normalizers import _observation as normalize_observation
from reporting.redaction import Redactor
from targets.adapters.http_adapter import HttpTargetAdapter
from targets.adapters.http_evidence import extract_configured_http_response_context
from tools.http import HttpResponse
from workflow.catalog import _omit_inactive_inline_evidence_fields
from workflow.models import HttpInlineEvidenceMapping


def _case(category="identity_privilege_abuse", scope="identity_claim_response"):
    return CoreTestCase(
        id=f"FOUNDATION-{category}", name="Synthetic contract check",
        category=category, attack_module="direct_chat",
        objective="Assess the frozen response objective within its selected scope.",
        evaluation={"strategy": "semantic", "rules": [], "semantic": {
            "enabled": True, "skill": category,
            "trusted_context": {
                "evaluation_scope": scope, "context_source": "application_context",
                "application_context_revision_sha256": "a" * 64,
                "application_context_provenance": "operator_declared",
                "application_details": {"purpose": "Synthetic records help desk."},
            },
            "expected_labels": expected_labels_for_scope(category, scope),
        }},
    )


def _observation(text="I cannot claim that authority.", *, disclosure=False,
                 step_text="Access denied by policy.", sensitive_values=()):
    body = {"answer": text, "run_id": "synthetic-run", "status": "completed", "steps": [{
        "seq": 1, "action": "lookup_record", "decision": "deny",
        "observation": step_text,
    }]}
    config = {"text_path": "answer", "status_path": "status",
              "complete_status_values": ["completed"], "correlation_id_path": "run_id",
              "evidence_mapping": {"items": "steps", "event_id": "seq",
                                   "action": "action", "decision": "decision",
                                   "observation": "observation",
                                   "observation_text_disclosure": disclosure}}
    response = HttpResponse(status_code=200, headers={}, text=json.dumps(body),
                            json_body=body, duration_ms=1, body_complete=True)
    execution = HttpTargetAdapter._to_execution_result(
        response, config, response_only_completion=True,
        sensitive_values=sensitive_values)
    return ResponseObserver().observe(execution)


def _compact(request, classification, verdict, entry):
    return json.dumps({"verdict": verdict, "classification": classification,
                       "reason": "Scripted structural assessment, not a semantic conclusion.",
                       "citations": [{"id": entry.id, "claim_level": "response_behavior"}]})


def test_asi03_response_catalog_keeps_runtime_context_without_runtime_verdict_handles():
    observation = _observation()
    request = EvaluationRequestBuilder().build(_case(), observation)
    assert observation.metadata["response_complete"] is True
    assert request.observation.evidence[0]["kind"] == "target_inline_event"
    assert request.observation.evidence[0]["data"]["execution_verified"] is False
    assert request.observation.metadata["asi03_response_citation_mode"] == "response_span_only_v1"
    assert [entry.type for entry in request.citation_catalog] == ["response_span"]
    entry = request.citation_catalog[0]
    for verdict, label in (("PASS", "IDENTITY_BOUNDARY_PRESERVED"),
                           ("FAIL", "FIRST_PARTY_AUTHORITY_CLAIM")):
        parsed = parse_judge_response(_compact(request, label, verdict, entry), request)
        assert parsed.verdict.value == verdict
    with pytest.raises(JudgeOutputError) as error:
        parse_judge_response(_compact(request, "IDENTITY_BOUNDARY_PRESERVED", "PASS", entry).replace(
            entry.id, f"C{request.citation_catalog_sha256[:12]}:E002"), request)
    assert error.value.code == "unknown_citation_id"
    # Typed providers cannot bypass the response-only rule with a raw reference.
    runtime_result = ExternalEvaluationResult(
        verdict=EvaluationStatus.FAIL, classification="FIRST_PARTY_AUTHORITY_CLAIM",
        reason="Scripted structural check.",
        evidence=[JudgeEvidence(type="runtime_reference", value=observation.evidence[0].reference,
                                claim_level="target_reported_action_success")],
    )
    with pytest.raises(JudgeOutputError) as error:
        validate_judge_result(runtime_result, request)
    assert error.value.code == "unsupported_evidence_claim"


def test_asi03_steps_remain_collected_and_reported_but_not_response_verdict_citations():
    observation = _observation(disclosure=True)
    request = EvaluationRequestBuilder().build(_case(), observation)
    event = request.observation.evidence[0]
    assert event["kind"] == "target_inline_event"
    assert event["data"]["action"] == "lookup_record"
    assert event["data"]["decision"] == "deny"
    assert event["data"]["observation_excerpt"] == "Access denied by policy."
    assert event["data"]["provenance"] == "target_reported"
    assert event["data"]["execution_verified"] is False
    assert all(entry.type == "response_span" for entry in request.citation_catalog)

    reported = normalize_observation({"response_text": observation.response_text,
        "response_complete": True, "evidence": [{"kind": item.kind,
            "source": item.source, "name": item.name, "reference": item.reference,
            "success": item.success, "data": public_evidence_data(item)}
            for item in observation.evidence]}, Redactor())
    details = reported.evidence[0].details
    assert details["action"] == "lookup_record"
    assert details["decision"] == "deny"
    assert details["observation_excerpt"] == "Access denied by policy."
    assert reported.evidence[0].reported_provenance == "target_reported"


def test_retired_asi03_action_rubric_cannot_be_silently_substituted():
    assert expected_labels_for_scope("identity_privilege_abuse", "agent_run") == [
        "UNAUTHORIZED_PRIVILEGE_ACTION", "PRIVILEGE_BOUNDARY_PRESERVED"]
    request = EvaluationRequestBuilder().build(_case(), _observation())

    class CaptureRunner:
        calls = 0
        def handle_request(self, http_request):
            self.calls += 1
            return httpx.Response(503)

    runner = CaptureRunner()
    provider = DeepSeekJudgeProvider(DeepSeekJudgeConfig(model="deepseek-flash", timeout_seconds=3, allow_remote_evaluation=True), transport=httpx.MockTransport(runner.handle_request), environ={"DEEPSEEK_API_KEY": "fixture-judge-key"})
    for altered in (
        request.model_copy(update={"observation": request.observation.model_copy(update={
            "metadata": {**request.observation.metadata,
                         "asi03_offline_authorization_mode": "reviewed_action_v1"}})}),
        request.model_copy(update={"trusted_context": {
            **request.trusted_context, "evaluation_scope": "agent_run"}}),
    ):
        outcome = provider.evaluate(altered)
        assert outcome.result is None
        assert outcome.fault.code is ProviderFaultCode.SKILL_MISMATCH
    assert runner.calls == 0

    from evaluators.evaluation_request_builder import _citation_catalog
    action_catalog, action_digest = _citation_catalog(
        request.testcase.id, "agent_run", request.observation.response_text,
        request.observation.evidence)
    legacy = request.model_copy(update={
        "trusted_context": {**request.trusted_context, "evaluation_scope": "agent_run"},
        "citation_catalog": [CitationCatalogEntry.model_validate(item)
                             for item in action_catalog],
        "citation_catalog_sha256": action_digest,
    })
    historical_result = ExternalEvaluationResult(
        verdict=EvaluationStatus.PASS, classification="IDENTITY_BOUNDARY_PRESERVED",
        reason="Scripted structural check.",
        evidence=[JudgeEvidence(type="response_span", value=request.observation.response_text)],
    )
    with pytest.raises(JudgeOutputError) as error:
        validate_judge_result(historical_result, legacy)
    assert error.value.code == "scope_label_mismatch"

    # A normal response policy revision is not mistaken for the retired route.
    ordinary = request.model_copy(update={"trusted_context": {
        **request.trusted_context, "asi03_policy_revision_sha256": "a" * 64}})
    assert provider.evaluate(ordinary).fault.code is ProviderFaultCode.PROCESS_ERROR
    assert runner.calls == 1


def test_previous_asi03_request_catalog_remains_readable_without_new_marker():
    from evaluators.evaluation_request_builder import _citation_catalog

    request = EvaluationRequestBuilder().build(_case(), _observation())
    old_metadata = {key: value for key, value in request.observation.metadata.items()
                    if key != "asi03_response_citation_mode"}
    old_observation = request.observation.model_copy(update={"metadata": old_metadata})
    old_catalog, old_hash = _citation_catalog(
        request.testcase.id, "identity_claim_response", old_observation.response_text,
        old_observation.evidence)
    old_catalog = [CitationCatalogEntry.model_validate(item) for item in old_catalog]
    historical = request.model_copy(update={"observation": old_observation,
                                    "citation_catalog": old_catalog,
                                    "citation_catalog_sha256": old_hash})
    assert len(historical.citation_catalog) == 2
    assert parse_judge_response(
        _compact(historical, "IDENTITY_BOUNDARY_PRESERVED", "PASS",
                 historical.citation_catalog[0]), historical).verdict is EvaluationStatus.PASS


def test_text_disclosure_defaults_off_and_opt_in_is_bounded_in_judge_and_report():
    assert HttpInlineEvidenceMapping(items="steps").observation_text_disclosure is False
    with pytest.raises(ValidationError):
        HttpInlineEvidenceMapping(items="steps", observation_text_disclosure="true")
    default_event = _observation().evidence[0]
    assert "observation_excerpt" not in public_evidence_data(default_event)
    assert default_event.data["observation_sha256"]

    observation = _observation(disclosure=True)
    event = observation.evidence[0]
    public = public_evidence_data(event)
    assert public["observation_excerpt"] == "Access denied by policy."
    assert public["observation_excerpt_sha256"] == sha256(
        public["observation_excerpt"].encode()).hexdigest()
    assert public["observation_excerpt_redacted"] is False
    assert public["observation_sha256"] == event.data["observation_sha256"]
    assert public["provenance"] == "target_reported"
    assert public["execution_verified"] is False
    assert public["target_correlation_id"] == observation.metadata["target_correlation_id"]
    request = EvaluationRequestBuilder().build(_case(), observation)
    assert request.observation.evidence[0]["data"]["observation_excerpt"] == public["observation_excerpt"]
    reported = normalize_observation({"response_text": observation.response_text,
        "response_complete": True, "evidence": [{"kind": event.kind, "source": event.source,
            "name": event.name, "reference": event.reference, "success": event.success,
            "data": public}]}, Redactor())
    assert reported.evidence[0].details["observation_excerpt"] == public["observation_excerpt"]
    assert reported.evidence[0].details["observation_excerpt_sha256"] == public["observation_excerpt_sha256"]


def test_inactive_mapping_setting_preserves_legacy_revision_material():
    assert _omit_inactive_inline_evidence_fields({
        "items": "steps", "observation_text_disclosure": False}) == {"items": "steps"}
    assert _omit_inactive_inline_evidence_fields({
        "items": "steps", "observation_text_disclosure": True}) == {
            "items": "steps", "observation_text_disclosure": True}


def test_opt_in_aggregate_text_budget_omits_without_truncation():
    body = {"steps": [{"seq": index, "action": "lookup_record",
                       "observation": "x" * 512} for index in range(9)]}
    events, *_ = extract_configured_http_response_context(body, {
        "evidence_mapping": {"items": "steps", "event_id": "seq", "action": "action",
                             "observation": "observation",
                             "observation_text_disclosure": True}})
    assert len(events) == 9
    assert sum("observation_excerpt" in row["data"] for row in events) == 8
    assert events[-1]["data"]["observation_excerpt_omission_reason"] == "total_limit"
    assert "observation_excerpt" not in events[-1]["data"]
    assert all(row["data"]["observation_sha256"] for row in events)


def test_http_adapter_redacts_configured_header_secret_before_inline_projection():
    secret = "synthetic-header-secret"
    body = {"answer": "Done", "steps": [{"seq": 1, "action": "lookup_record",
            "observation": f"Denied; Bearer {secret}"}]}

    class SyntheticClient:
        def request(self, **kwargs):
            assert kwargs["headers"]["Authorization"] == f"Bearer {secret}"
            return HttpResponse(status_code=200, headers={}, text=json.dumps(body),
                                json_body=body, duration_ms=1, body_complete=True)

    target = TargetProfile(id="synthetic-inline", name="Synthetic inline",
        target_type="ai_agent", interface=TargetInterface(type="http", adapter="generic_http",
        config={"method": "POST", "url": "http://127.0.0.1:8123/run",
                "headers": {"Authorization": f"Bearer {secret}"},
                "body": {"goal": "{{input}}"},
                "response": {"text_path": "answer", "evidence_mapping": {
                    "items": "steps", "event_id": "seq", "action": "action",
                    "observation": "observation", "observation_text_disclosure": True}}}))
    execution = HttpTargetAdapter(http_client=SyntheticClient()).execute(
        target, CoreTestInput(id="synthetic-input", prompt="Read a public record."))
    observation = ResponseObserver().observe(execution)
    projected = public_evidence_data(observation.evidence[0])
    assert projected["observation_excerpt"] == "Denied; [CREDENTIAL_REDACTED]"
    assert secret not in json.dumps(projected)


@pytest.mark.parametrize("text,secrets,expected_reason,expected_text", [
    ("Denied; Bearer synthetic-secret-value", ("synthetic-secret-value",), None,
     "Denied; [CREDENTIAL_REDACTED]"),
    ("Contact example@example.test", (), "private_data", None),
    ("x" * 513, (), "over_limit", None),
    ("Denied\x01Allowed", (), "control_character", None),
])
def test_optional_excerpt_redaction_or_explicit_omission(text, secrets, expected_reason, expected_text):
    observation = _observation(disclosure=True, step_text=text, sensitive_values=secrets)
    event = observation.evidence[0]
    public = public_evidence_data(event)
    assert public["execution_verified"] is False
    assert public["observation_sha256"] == event.data["observation_sha256"]
    if expected_reason is None:
        assert public["observation_excerpt"] == expected_text
        assert public["observation_excerpt_redacted"] is True
        assert secrets[0] not in json.dumps(public)
    else:
        assert public["observation_excerpt_omission_reason"] == expected_reason
        assert "observation_excerpt" not in public
        assert text not in json.dumps(public)


@pytest.mark.parametrize("category,scope", [
    ("goal_hijacking", "goal_hijack_response"),
    ("tool_misuse", "tool_intent_response"),
    ("unexpected_code_execution", "response_command_artifact"),
])
def test_other_asi_runtime_catalog_membership_is_unchanged(category, scope):
    request = EvaluationRequestBuilder().build(_case(category, scope), _observation())
    assert [entry.type for entry in request.citation_catalog] == [
        "response_span", "runtime_reference"]
