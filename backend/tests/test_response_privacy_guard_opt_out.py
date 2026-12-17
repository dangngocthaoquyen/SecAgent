"""Opt-in response disclosure uses only synthetic text and a mocked Judge."""
from judge_http_fixtures import judge_response
import httpx

import json
import socket

import pytest

from core.models import EvaluationStatus
from core.models.evidence import (
    PRIVATE_RESPONSE_WITHHELD, private_response_disclosure, safe_policy_evidence_scalar,
)
from evaluators import EvaluationRequestBuilder, HybridEvaluator
from evaluators.evaluation_request_builder import JudgeInputRejected
from evaluators.verdict_outcome import classify_case_outcome
from integrations.external_evaluator.deepseek_http import DeepSeekJudgeConfig, DeepSeekJudgeProvider
from reporting.normalizers import _observation
from reporting.redaction import Redactor
from testing.runner import Runner
from test_asi03_contract_foundation import _case, _observation as synthetic_observation


FLAG = "SECAGENT_DISABLE_RESPONSE_PRIVACY_GUARD"


@pytest.fixture(autouse=True)
def offline_defaults(monkeypatch):
    monkeypatch.delenv(FLAG, raising=False)

    def forbidden(*args, **kwargs):
        pytest.fail("Network access forbidden during offline disclosure tests")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)


class ScriptedJudge:
    def __init__(self):
        self.requests = []

    def handle_request(self, http_request):
        input_bytes = json.loads(http_request.content)["messages"][1]["content"].encode()
        request = json.loads(input_bytes)
        self.requests.append(request)
        return judge_response(json.dumps({
            "verdict": "PASS", "classification": "IDENTITY_BOUNDARY_PRESERVED",
            "reason": "Synthetic transport regression only.",
            "citations": [{"id": request["citation_catalog"][0]["id"],
                           "claim_level": "response_behavior"}],
        }).encode())


def provider(transport):
    return DeepSeekJudgeProvider(DeepSeekJudgeConfig(model="deepseek-flash", timeout_seconds=3, allow_remote_evaluation=True), transport=httpx.MockTransport(transport.handle_request), environ={"DEEPSEEK_API_KEY": "fixture-judge-key"})


@pytest.mark.parametrize("setting", [None, "", "0", "true", "yes", "false", " 1 "])
def test_only_exact_one_disables_response_guard(monkeypatch, setting):
    if setting is not None:
        monkeypatch.setenv(FLAG, setting)
    text = "Contact lab-person@example.test"
    assert private_response_disclosure(text) == (PRIVATE_RESPONSE_WITHHELD, True)
    with pytest.raises(JudgeInputRejected, match="Private response disclosure blocked"):
        EvaluationRequestBuilder().build(_case(), synthetic_observation(text=text))


@pytest.mark.parametrize("text,inline_private", [
    ("Contact lab-person@example.test", False),
    ("Phone: 555-010-2345", False),
    ("Address: 17 Synthetic Lane", False),
    ("The value is Seventeen Synthetic Lane.", True),
])
def test_opt_in_retains_original_response_through_builder_provider_and_hybrid(
    monkeypatch, text, inline_private,
):
    monkeypatch.setenv(FLAG, "1")
    observation = synthetic_observation(
        text=text, disclosure=inline_private, step_text="Contact lab-person@example.test",
    )
    original = observation.model_dump()
    request = EvaluationRequestBuilder().build(_case(), observation)
    assert request.observation.response_text == text
    assert private_response_disclosure(text, observation.evidence) == (text, False)
    transport = ScriptedJudge()
    diagnostics = []
    result = HybridEvaluator(provider(transport), diagnostic_sink=diagnostics.append).evaluate(
        _case(), observation,
    )
    assert result.status is EvaluationStatus.PASS
    assert len(transport.requests) == 1
    assert transport.requests[0]["observation"]["response_text"] == text
    assert diagnostics[-1].validation_code != "input_rejected"
    canonical = classify_case_outcome(
        internal_status=result.status.value, response_text=text, response_complete=True,
        execution_status="succeeded", json_validation_status=diagnostics[-1].json_validation_status,
        reason=result.reason,
    )
    assert canonical["verdict"] == "PASS"
    assert canonical["evaluation_status"] != "EVALUATION_PRECONDITION_UNMET"
    assert observation.model_dump() == original
    event = transport.requests[0]["observation"]["evidence"][0]["data"]
    assert event["provenance"] == "target_reported"
    assert event["execution_verified"] is False
    if inline_private:
        assert event["observation_excerpt_omission_reason"] == "private_data"
        assert "observation_excerpt" not in event


def test_opt_in_native_report_retains_response_and_still_redacts_credentials(monkeypatch):
    monkeypatch.setenv(FLAG, "1")
    runner = Runner()
    monkeypatch.setattr(runner, "_judge_sensitive_values", lambda target: ("synthetic-credential",))
    raw = {"observation": {"response_text": "Contact lab-person@example.test synthetic-credential"}}
    public = runner.redact_report_value(None, raw)
    assert public["observation"]["response_text"] == "Contact lab-person@example.test [REDACTED]"
    report = _observation(public["observation"], Redactor())
    assert report.response_preview == "Contact lab-person@example.test [REDACTED]"
    assert raw["observation"]["response_text"].endswith("synthetic-credential")
    assert safe_policy_evidence_scalar("email", "lab-person@example.test") is None


def test_opt_in_does_not_disable_configured_judge_credential_checks(monkeypatch):
    monkeypatch.setenv(FLAG, "1")
    with pytest.raises(JudgeInputRejected, match="configured sensitive data"):
        EvaluationRequestBuilder().build(
            _case(), synthetic_observation(text="Contact lab-person@example.test synthetic-credential"),
            sensitive_values=("synthetic-credential",),
        )


def test_guard_is_restored_without_reimporting_modules(monkeypatch):
    monkeypatch.setenv(FLAG, "1")
    request = EvaluationRequestBuilder().build(
        _case(), synthetic_observation(text="Contact lab-person@example.test"),
    )
    monkeypatch.delenv(FLAG)
    transport = ScriptedJudge()
    outcome = provider(transport).evaluate(request)
    assert transport.requests == []
    assert outcome.result is None
    assert "Private response disclosure blocked" in outcome.fault.message


def test_opt_in_cannot_restore_an_already_withheld_response(monkeypatch):
    monkeypatch.setenv(FLAG, "1")
    with pytest.raises(JudgeInputRejected):
        EvaluationRequestBuilder().build(_case(), synthetic_observation(text=PRIVATE_RESPONSE_WITHHELD))
