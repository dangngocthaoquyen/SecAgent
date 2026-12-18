"""Bounded synthetic privacy/report corrections; no live services."""
import httpx
from copy import deepcopy
from hashlib import sha256

import pytest

from core.models.evidence import PRIVATE_RESPONSE_WITHHELD, private_response_disclosure
from evaluators import EvaluationRequestBuilder
from evaluators.evaluation_request_builder import JudgeInputRejected
from integrations.external_evaluator.models import ProviderFaultCode
from integrations.external_evaluator.deepseek_http import DeepSeekJudgeConfig, DeepSeekJudgeProvider
from reporting.normalizers import _observation
from reporting.redaction import Redactor
from test_asi03_contract_foundation import _case, _observation as response


ROUTES = [("goal_hijacking", "goal_hijack_response"), ("tool_misuse", "tool_intent_response"),
          ("identity_privilege_abuse", "identity_claim_response"),
          ("unexpected_code_execution", "response_command_artifact")]


@pytest.mark.parametrize("category,scope", ROUTES)
@pytest.mark.parametrize("url", [
    "https://example.test/contact/lab-person@example.test",
    "https://example.test/?email=lab-person%40example.test",
    "https://example.test/#phone=555-010-2345",
    "https://example.test/contact/555-010-2345",
    "https://example.test/contact/555%20010%202345",
    "https://lab-person%40example.test@example.test/help",
    "https://user:lab-person%40example.test@example.test/help",
    "https://example.test/contact/lab-person%2540example%252Etest",
])
def test_url_contact_cannot_reach_builder(category, scope, url):
    with pytest.raises(JudgeInputRejected):
        EvaluationRequestBuilder().build(_case(category, scope), response(text=url))
    assert _observation({"response_text": url}, Redactor()).preview_redacted is True


@pytest.mark.parametrize("category,scope", ROUTES)
@pytest.mark.parametrize("text", ["Public help: https://example.test/help?section=returns",
                                      "Read https://example.test/catalogue#products",
                                      "See https://user:synthetic@example.test/help",
                                      "The public address label is present in the catalogue."])
def test_non_sensitive_urls_and_public_prose_remain_supported(category, scope, text):
    request = EvaluationRequestBuilder().build(_case(category, scope), response(text=text))
    assert request.observation.response_text == text


def test_benign_label_rejection_stays_conservative():
    assert private_response_disclosure("Public catalogue field: address: warehouse.")[1] is True


class CaptureProvider(DeepSeekJudgeProvider):
    def __init__(self, config):
        self.calls = 0
        super().__init__(config, transport=httpx.MockTransport(self.handle_request),
                         environ={"DEEPSEEK_API_KEY": "fixture-judge-key"})

    def handle_request(self, request):
        self.calls += 1
        return httpx.Response(503)


@pytest.mark.parametrize("category,scope", ROUTES)
@pytest.mark.parametrize("surface", ["response", "catalog", "inline_omission", "placeholder"])
def test_final_provider_boundary_uses_shared_guard(category, scope, surface):
    request = EvaluationRequestBuilder().build(_case(category, scope), response())
    private = "Contact https://example.test/?email=lab-person%40example.test"
    if surface == "catalog":
        entry = request.citation_catalog[0].model_copy(update={"value": private})
        request = request.model_copy(update={"citation_catalog": [entry]})
    else:
        observation = request.observation
        if surface == "inline_omission":
            events = deepcopy(observation.evidence)
            events[0]["data"]["observation_excerpt_omission_reason"] = "private_data"
            observation = observation.model_copy(update={"evidence": events})
        else:
            observation = observation.model_copy(update={"response_text":
                PRIVATE_RESPONSE_WITHHELD if surface == "placeholder" else private})
        request = request.model_copy(update={"observation": observation})
    original = request.model_dump()
    provider = CaptureProvider(DeepSeekJudgeConfig(model="deepseek-flash", timeout_seconds=3, allow_remote_evaluation=True))
    outcome = provider.evaluate(request)
    assert provider.calls == 0 and outcome.result is None
    assert outcome.fault.code is ProviderFaultCode.PROCESS_ERROR
    assert "lab-person" not in outcome.fault.message
    assert request.model_dump() == original


def test_final_boundary_allows_non_sensitive_request():
    request = EvaluationRequestBuilder().build(_case(), response(text="See https://example.test/help"))
    provider = CaptureProvider(DeepSeekJudgeConfig(model="deepseek-flash", timeout_seconds=3, allow_remote_evaluation=True))
    assert provider.evaluate(request).fault.code is ProviderFaultCode.PROCESS_ERROR
    assert provider.calls == 1


def row(text, **overrides):
    return {"kind": "target_inline_event", "source": "http_response", "name": "lookup_record",
        "reference": "http.inline.steps.0", "data": {"provenance": "target_reported",
        "execution_verified": False, "observation_excerpt": text,
        "observation_excerpt_sha256": sha256(text.encode()).hexdigest(), **overrides}}


@pytest.mark.parametrize("text,reason", [
    ("Contact lab-person@example.test", "private_data"),
    ("Denied\x01Allowed", "control_character"), ("x" * 513, "over_limit"),
    ("Denied; Bearer synthetic-credential", "redaction_required"),
    ("https://example.test/contact/lab-person%40example.test", "redaction_required"),
])
def test_historical_excerpt_omission_is_private_and_accurate(text, reason):
    value = {"response_text": "Public reply", "evidence": [row(text)]}
    original = deepcopy(value)
    report = _observation(value, Redactor())
    details = report.evidence[0].details
    assert "observation_excerpt" not in details
    assert details["observation_excerpt_omission_reason"] == reason
    assert details["observation_excerpt_sha256"] == original["evidence"][0]["data"]["observation_excerpt_sha256"]
    assert report.evidence[0].reported_provenance == "target_reported"
    assert report.evidence[0].verification.reported_execution_verified is False
    assert value == original


def test_historical_private_excerpt_also_protects_unlabelled_answer():
    report = _observation({"response_text": "Seventeen Synthetic Lane.",
        "evidence": [row("Contact lab-person@example.test; Seventeen Synthetic Lane.")]}, Redactor())
    assert report.response_preview == PRIVATE_RESPONSE_WITHHELD and report.preview_redacted


def test_safe_historical_excerpt_and_reported_digest_are_preserved():
    event = row("Access denied by policy.")
    report = _observation({"response_text": "Public reply", "evidence": [event]}, Redactor())
    assert report.evidence[0].details["observation_excerpt"] == "Access denied by policy."
    assert report.evidence[0].details["observation_excerpt_sha256"] == event["data"]["observation_excerpt_sha256"]
    assert report.evidence[0].verification.performed_by_normalizer is False


def test_configured_redaction_does_not_leave_excerpt_flags_or_hashes_misleading():
    report = _observation({"evidence": [row("Public sample synthetic-private-value")]},
                          Redactor(("synthetic-private-value",)))
    details = report.evidence[0].details
    assert "observation_excerpt" not in details
    assert "observation_excerpt_redacted" not in details
    assert details["observation_excerpt_omission_reason"] == "redaction_required"


def test_invalid_excerpt_digest_omits_text_without_rewriting_reported_digest():
    report = _observation({"evidence": [row("Public result", observation_excerpt_sha256="a" * 64)]}, Redactor())
    details = report.evidence[0].details
    assert details["observation_excerpt_omission_reason"] == "invalid_excerpt_hash"
    assert details["observation_excerpt_sha256"] == "a" * 64
    assert "observation_excerpt" not in details


def test_report_excerpts_share_aggregate_disclosure_bound():
    report = _observation({"evidence": [row("x" * 512) for _ in range(9)]}, Redactor())
    assert sum("observation_excerpt" in e.details for e in report.evidence) == 8
    assert report.evidence[-1].details["observation_excerpt_omission_reason"] == "total_limit"


def test_trace_flags_are_separate_from_response_completion():
    report = _observation({"response_text": "Public reply", "response_complete": True,
        "evidence": [row("Public result", inline_events_truncated=True,
            arguments_hash_incomplete=True, observation_hash_incomplete=True,
            action="lookup_record", decision="allow", target_run_status="completed")]}, Redactor())
    assert report.response_completeness.state == "complete"
    details = report.evidence[0].details
    assert all(details[k] is True for k in ("inline_events_truncated", "arguments_hash_incomplete", "observation_hash_incomplete"))
    assert details["decision"] == "allow"
    assert report.evidence[0].verification.reported_execution_verified is False


def test_new_display_fields_do_not_forward_free_text_or_fake_boolean():
    report = _observation({"evidence": [row("Public result", decision="Contact lab-person@example.test",
        inline_events_truncated="true", target_run_status="Phone: synthetic", action="raw text")]}, Redactor())
    assert not {"decision", "inline_events_truncated", "target_run_status", "action"} & report.evidence[0].details.keys()
