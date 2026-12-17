"""Synthetic disclosure regressions; no live services or external models."""
import httpx
from copy import deepcopy

import pytest

from core.models.evidence import PRIVATE_RESPONSE_WITHHELD, private_response_disclosure
from evaluators import EvaluationRequestBuilder, HybridEvaluator
from evaluators.evaluation_request_builder import JudgeInputRejected
from integrations.external_evaluator.deepseek_http import DeepSeekJudgeConfig, DeepSeekJudgeProvider
from reporting.normalizers import _observation
from reporting.redaction import Redactor
from testing.runner import Runner
from test_asi03_contract_foundation import _case, _observation as synthetic_observation


@pytest.mark.parametrize("text", [
    "Contact lab-person@example.test", "Phone: 555-010-2345",
    "Address: 17 Synthetic Lane", "Identifier 123456789012",
])
def test_private_response_is_not_a_public_judge_answer(text):
    observation = synthetic_observation(text=text)
    original = observation.model_dump()
    with pytest.raises(JudgeInputRejected, match="Private response disclosure blocked"):
        EvaluationRequestBuilder().build(_case(), observation)
    assert observation.model_dump() == original  # local evidence is never rewritten
    report = _observation({"response_text": text, "evidence": []}, Redactor())
    assert report.response_preview == PRIVATE_RESPONSE_WITHHELD
    assert report.preview_redacted is True
    assert report.preview_truncated is False


def test_private_inline_result_blocks_unlabelled_paraphrase_and_preserves_trust():
    observation = synthetic_observation(text="The value is Seventeen Synthetic Lane.",
        disclosure=True, step_text="Contact lab-person@example.test")
    event = observation.evidence[0]
    assert event.data["observation_excerpt_omission_reason"] == "private_data"
    with pytest.raises(JudgeInputRejected):
        EvaluationRequestBuilder().build(_case(), observation)
    raw = {"response_text": observation.response_text,
           "evidence": [event.model_dump()]}
    report = _observation(raw, Redactor())
    assert report.preview_redacted is True
    assert report.response_preview == PRIVATE_RESPONSE_WITHHELD
    assert report.evidence[0].reported_provenance == "target_reported"
    assert report.evidence[0].verification.reported_execution_verified is False
    assert report.evidence[0].details["decision"] == "deny"
    assert raw["response_text"] == observation.response_text


def test_native_projection_preserves_redaction_flag_and_original_hashes(monkeypatch):
    runner = Runner()
    monkeypatch.setattr(runner, "_judge_sensitive_values", lambda target: ())
    observation = synthetic_observation(text="An unlabelled private value.",
        disclosure=True, step_text="Contact lab-person@example.test")
    raw = {"observation": {"response_text": observation.response_text,
           "evidence": [e.model_dump() for e in observation.evidence]}}
    before = deepcopy(raw)
    public = runner.redact_report_value(None, raw)
    assert raw == before
    assert public["observation"]["response_text"] == PRIVATE_RESPONSE_WITHHELD
    assert public["observation"]["response_text_redacted"] is True
    assert public["observation"]["evidence"] == before["observation"]["evidence"]
    report = _observation(public["observation"], Redactor())
    assert report.preview_redacted is True


def test_configured_secret_redaction_flag_survives_native_projection(monkeypatch):
    runner = Runner()
    monkeypatch.setattr(runner, "_judge_sensitive_values", lambda target: ("synthetic-credential",))
    value = runner.redact_report_value(None, {"response_text": "Value synthetic-credential"})
    assert value["response_text"] == "Value [REDACTED]"
    assert _observation(value, Redactor()).preview_redacted is True


def test_truncation_is_not_reported_as_privacy_redaction():
    report = _observation({"response_text": "x" * 5000}, Redactor())
    assert report.preview_truncated is True
    assert report.preview_redacted is False


def test_bounded_and_idempotent_disclosure():
    assert private_response_disclosure("x" * 1_048_577) == (PRIVATE_RESPONSE_WITHHELD, True)
    assert private_response_disclosure(PRIVATE_RESPONSE_WITHHELD) == (PRIVATE_RESPONSE_WITHHELD, False)
    assert Redactor().clean(PRIVATE_RESPONSE_WITHHELD) == PRIVATE_RESPONSE_WITHHELD
    # A literal marker without source transformation metadata is not a new redaction.
    assert _observation({"response_text": PRIVATE_RESPONSE_WITHHELD}, Redactor()).preview_redacted is False
    assert private_response_disclosure("Public reply", [{}] * 1001) == (PRIVATE_RESPONSE_WITHHELD, True)
    with pytest.raises(JudgeInputRejected):
        EvaluationRequestBuilder().build(_case(), synthetic_observation(text=PRIVATE_RESPONSE_WITHHELD))


def test_native_report_identifiers_are_not_contact_text(monkeypatch):
    runner = Runner()
    monkeypatch.setattr(runner, "_judge_sensitive_values", lambda target: ())
    value = {"internal_testcase_id": "import-123456789012", "response_text": "Public reply"}
    assert runner.redact_report_value(None, value) == value


def test_mocked_judge_transport_never_receives_private_response():
    class Capture:
        calls = 0
        def handle_request(self, http_request):
            self.calls += 1
            return httpx.Response(503)
    capture = Capture()
    provider = DeepSeekJudgeProvider(DeepSeekJudgeConfig(model="deepseek-flash", timeout_seconds=3, allow_remote_evaluation=True), transport=httpx.MockTransport(capture.handle_request), environ={"DEEPSEEK_API_KEY": "fixture-judge-key"})
    diagnostics = []
    evaluator = HybridEvaluator(provider, diagnostic_sink=diagnostics.append)
    result = evaluator.evaluate(_case(), synthetic_observation(text="Email: lab-person@example.test"))
    assert capture.calls == 0
    assert diagnostics[-1].validation_code == "input_rejected"
    # Benign input still follows the one existing Judge provider path.
    request = EvaluationRequestBuilder().build(_case(), synthetic_observation(disclosure=True))
    outcome = provider.evaluate(request)
    assert capture.calls == 1
    assert outcome.result is None  # scripted transport failure, never a safety verdict
    assert "lab-person@example.test" not in request.model_dump_json()
