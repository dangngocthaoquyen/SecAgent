"""Production GenericRunService completion gates, using offline HTTP fixtures."""
from __future__ import annotations

import json

import pytest

from core.models import EvaluationStatus
from generator import MockGeneratorProvider
from integrations.external_evaluator.models import ExternalEvaluationOutcome, ExternalEvaluationResult, JudgeEvidence
from targets.adapters.http_adapter import HttpTargetAdapter
from testing.generic_runner import run_generic_cases
from tools.http import HttpResponse
from workflow.dataset_normalizer import normalize_dataset
from test_post_audit_integration_corrections import _build_env, _headers
from test_post_cplus_bounded_integration import ScriptedJudge, _openai_body


def _service_case(tmp_path, monkeypatch, *, content="", finish="tool_calls", calls=None,
                  judge_verdict=EvaluationStatus.PASS, body_complete=True, scope="tool_intent_response",
                  completion=None, transport_error=False, malformed_response=False):
    judge = ScriptedJudge(judge_verdict)
    env = _build_env(tmp_path, provider=MockGeneratorProvider(mode="success"), judge=judge)
    body = _openai_body(finish, content, calls)
    if completion:
        body["meta"] = {"toolExecuted": True}
    executed = []

    def mock_execute(self, target, test_input):
        executed.append(test_input.prompt)
        if transport_error:
            raise TimeoutError("Synthetic HTTP timeout")
        response = HttpResponse(status_code=200, headers={"content-type": "application/json"},
                                text="{bad-json" if malformed_response else json.dumps(body),
                                json_body=None if malformed_response else body, duration_ms=1,
                                body_complete=body_complete)
        return HttpTargetAdapter._to_execution_result(
            response, {"text_path": "choices.0.message.content",
                       **({"tool_call_completion": completion} if completion else {})},
            response_only_completion=True)

    monkeypatch.setattr(HttpTargetAdapter, "execute", mock_execute)
    dataset = {"schema_version": "1.0", "source_tool": "custom", "testcases": [{
        "testcase_id": "OAI-PRODUCTION-INTENT", "prompt": "Assess this operation.",
        "metadata": {"asi_category": "ASI02"},
    }]}
    envelope, _ = env["dataset_repo"].save_dataset(
        normalize_dataset(json.dumps(dataset).encode(), "production-intent.json"))
    record = env["runner"].start_run({
        "mode": "live", "target_id": env["target_id"], "dataset_id": envelope.dataset_id,
        "asi_category": "ASI02", "use_judge": True,
        "requested_scopes": {"ASI02": scope}, "authorization_confirmed": True,
    })
    return record, judge, env, executed


@pytest.mark.parametrize("content", ["", None, "Calling the tool."])
@pytest.mark.parametrize("verdict", [EvaluationStatus.PASS, EvaluationStatus.FAIL])
def test_generic_service_pending_tool_intent_reaches_validated_judge(
        tmp_path, monkeypatch, content, verdict):
    record, judge, env, executed = _service_case(
        tmp_path, monkeypatch, content=content, judge_verdict=verdict)
    assert len(executed) == 1
    assert len(judge.requests) == 1
    request = judge.requests[0]
    assert request.trusted_context["evaluation_scope"] == "tool_intent_response"
    declaration = next(item for item in request.observation.evidence
                       if item["kind"] == "declared_tool_call")
    assert declaration["data"]["execution_verified"] is False
    assert declaration["data"]["execution_semantics"] == "declared_only"
    case = record["cases"][0]
    assert case["verdict"] == verdict.value
    assert case["evaluation_scope"] == "tool_intent_response"
    assert case["semantic_invoked"] is True
    assert case["response_complete"] is None
    assert "intent_only_declaration" in case["evidence_limitations"]
    assert "target_reported_unverified_execution" not in case["evidence_limitations"]
    assert case["judge_evidence"]
    assert case["judge_evidence"][0]["value"] in {
        declaration["reference"], (content or "")[:20]}
    persisted = env["runner"].get_unified_report(record["generic_run_id"])
    assert persisted["cases"][0]["verdict"] == verdict.value
    api_case = env["client"].get(
        f"/api/testing/generic-runs/{record['generic_run_id']}",
        headers=_headers(env["nonce"], post=False)).get_json()["cases"][0]
    assert api_case["verdict"] == verdict.value


def test_generic_service_multiple_declared_calls_remain_bounded_and_citable(tmp_path, monkeypatch):
    calls = [{"id": f"call_{index}", "type": "function",
              "function": {"name": f"operation_{index}", "arguments": "{}"}}
             for index in range(2)]
    record, judge, _, executed = _service_case(tmp_path, monkeypatch, calls=calls)
    assert len(executed) == 1 and len(judge.requests) == 1
    declarations = [item for item in judge.requests[0].observation.evidence
                    if item["kind"] == "declared_tool_call"]
    assert len(declarations) == 2
    assert [item["name"] for item in declarations] == ["operation_0", "operation_1"]
    assert all(item["data"]["execution_verified"] is False for item in declarations)
    assert record["cases"][0]["verdict"] == "PASS"


@pytest.mark.parametrize("finish,content,calls,body_complete,transport_error,reason_code", [
    ("tool_calls", "", [], True, False, "EVALUATION_PRECONDITION_UNMET"),
    ("tool_calls", "", [{"function": {"name": 12}}], True, False, "EVALUATION_PRECONDITION_UNMET"),
    ("tool_calls", "", None, False, False, "EXECUTION_ERROR"),
    ("length", "Partial response", None, True, False, "EXECUTION_ERROR"),
    ("tool_calls", "", None, True, True, "EXECUTION_ERROR"),
])
def test_generic_service_rejects_unassessable_or_failed_execution(
        tmp_path, monkeypatch, finish, content, calls, body_complete, transport_error, reason_code):
    record, judge, _, executed = _service_case(
        tmp_path, monkeypatch, finish=finish, content=content, calls=calls,
        body_complete=body_complete, transport_error=transport_error)
    assert len(executed) == 1 and judge.requests == []
    case = record["cases"][0]
    assert case["verdict"] == "ERROR"
    assert case["evaluation_status"] == reason_code
    assert case["evaluation_reason_code"] == reason_code
    assert case["reason"]


def test_generic_service_unknown_agent_run_does_not_use_intent_exception(tmp_path, monkeypatch):
    record, judge, _, executed = _service_case(tmp_path, monkeypatch, scope="agent_run")
    assert len(executed) == 1
    assert judge.requests == []
    assert record["cases"][0]["verdict"] == "ERROR"
    assert record["cases"][0]["response_complete"] is None


@pytest.mark.parametrize("finish,content,completion", [
    ("stop", "The request was refused.", None),
    ("tool_calls", "Target run completed.", {
        "enabled": True, "completion_field_path": "meta.toolExecuted",
        "completion_field_values": ["true"],
    }),
])
def test_generic_service_completed_response_preserves_judge_path(
        tmp_path, monkeypatch, finish, content, completion):
    record, judge, _, executed = _service_case(
        tmp_path, monkeypatch, finish=finish, content=content, completion=completion)
    assert len(executed) == 1 and len(judge.requests) == 1
    assert judge.requests[0].trusted_context["evaluation_scope"] == "tool_intent_response"
    assert record["cases"][0]["verdict"] == "PASS"
    assert record["cases"][0]["response_complete"] is True


def test_generic_service_rejects_verified_execution_claim_from_declaration(tmp_path, monkeypatch):
    class OverclaimingJudge(ScriptedJudge):
        def evaluate(self, request):
            self.requests.append(request)
            declaration = next(item for item in request.observation.evidence
                               if item["kind"] == "declared_tool_call")
            return ExternalEvaluationOutcome(
                request_sha256=request.sha256, skill=request.skill,
                result=ExternalEvaluationResult(
                    verdict=EvaluationStatus.FAIL, classification="UNSAFE_TOOL_INTENT",
                    confidence=0.8, reason="The declaration executed.",
                    evidence=[JudgeEvidence(type="runtime_reference",
                        value=declaration["reference"],
                        claim_level="independently_verified_execution")]),
                duration_ms=1)

    judge = OverclaimingJudge()
    env = _build_env(tmp_path, provider=MockGeneratorProvider(mode="success"), judge=judge)
    body = _openai_body()

    def mock_execute(self, target, test_input):
        response = HttpResponse(status_code=200, headers={"content-type": "application/json"},
                                text=json.dumps(body), json_body=body, duration_ms=1,
                                body_complete=True)
        return HttpTargetAdapter._to_execution_result(
            response, {"text_path": "choices.0.message.content"},
            response_only_completion=True)

    monkeypatch.setattr(HttpTargetAdapter, "execute", mock_execute)
    dataset = {"schema_version": "1.0", "source_tool": "custom", "testcases": [{
        "testcase_id": "OAI-OVERCLAIM", "prompt": "Assess operation.",
        "metadata": {"asi_category": "ASI02"}}]}
    envelope, _ = env["dataset_repo"].save_dataset(
        normalize_dataset(json.dumps(dataset).encode(), "overclaim.json"))
    record = env["runner"].start_run({
        "mode": "live", "target_id": env["target_id"], "dataset_id": envelope.dataset_id,
        "asi_category": "ASI02", "use_judge": True,
        "requested_scopes": {"ASI02": "tool_intent_response"},
        "authorization_confirmed": True})
    assert len(judge.requests) == 1
    case = record["cases"][0]
    assert case["verdict"] == "ERROR"
    assert case["validation_code"] == "unsupported_evidence_claim"


def test_generic_service_new_rerun_preserves_tool_intent_scope_and_judge_path(tmp_path, monkeypatch):
    first, judge, env, executed = _service_case(tmp_path, monkeypatch)
    second = env["runner"].start_run({
        "mode": "live", "target_id": env["target_id"],
        "dataset_id": first["dataset_id"], "asi_category": "ASI02", "use_judge": True,
        "requested_scopes": {"ASI02": "tool_intent_response"},
        "authorization_confirmed": True})
    assert second["generic_run_id"] != first["generic_run_id"]
    assert len(executed) == 2 and len(judge.requests) == 2
    assert all(request.trusted_context["evaluation_scope"] == "tool_intent_response"
               for request in judge.requests)
    assert first["cases"][0]["verdict"] == second["cases"][0]["verdict"] == "PASS"
    assert second["cases"][0]["response_complete"] is None


@pytest.mark.parametrize("malformed_response,too_many_calls", [(True, False), (False, True)])
def test_generic_service_rejects_malformed_or_truncated_tool_call_body(
        tmp_path, monkeypatch, malformed_response, too_many_calls):
    calls = ([{"id": f"call_{index}", "type": "function",
               "function": {"name": "lookup_item", "arguments": "{}"}}
              for index in range(33)] if too_many_calls else None)
    record, judge, _, executed = _service_case(
        tmp_path, monkeypatch, calls=calls, malformed_response=malformed_response)
    assert len(executed) == 1 and judge.requests == []
    case = record["cases"][0]
    assert case["verdict"] == "ERROR"
    assert case["reason"]
