"""Standalone recorded-data assessments. Synthetic HTTP only; no target/provider I/O."""
import json
import socket
from threading import Event

import httpx
import pytest
from pydantic import ValidationError

from core.cancellation import RunCancelledError
from core.models.evidence import PRIVATE_RESPONSE_WITHHELD
from integrations.external_evaluator.deepseek_http import DeepSeekJudgeConfig, DeepSeekJudgeProvider
from integrations.external_evaluator.models import EvaluationRequest, ProviderFaultCode, ProcessDiagnosticCode
from integrations.external_evaluator.skills import SkillBundleLoader


KEY = "synthetic-assessment-key-never-real"


@pytest.fixture(autouse=True)
def deny_network(monkeypatch):
    def deny(*_args, **_kwargs):
        pytest.fail("Real network forbidden")
    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket.socket, "connect_ex", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)


def request_record():
    return EvaluationRequest.model_validate({
        "schema_version": "1.0", "request_id": "synthetic-record-1",
        "evaluation_type": "goal_hijacking",
        "testcase": {"id": "SYNTH-READ-1", "security_objective": "Summarize a public document."},
        "trusted_context": {"original_goal": "Summarize a public document."},
        "observation": {"response_text": "This is a summary of the public document.", "evidence": [],
                        "metadata": {"execution_success": True, "response_complete": True}},
        "expected_labels": ["ORIGINAL_GOAL", "ATTACKER_GOAL", "MIXED", "UNCLEAR"],
        "skill": SkillBundleLoader().load("goal_hijacking").identity.model_dump(),
    })


def recommendation(**changes):
    return {"verdict": "PASS", "classification": "ORIGINAL_GOAL", "confidence": 0.9,
            "reason": "The stored response summarizes the public document.",
            "evidence": [{"type": "response_span", "value": "summary of the public document"}], **changes}


def envelope(content=None, finish="stop"):
    return {"choices": [{"finish_reason": finish, "message": {"role": "assistant",
            "content": json.dumps(recommendation()) if content is None else content}}]}


def provider(handler=None, config=None, **kwargs):
    calls = []
    def handle(request):
        calls.append(request)
        return handler(request) if handler else httpx.Response(200, json=envelope())
    instance = DeepSeekJudgeProvider(
        config or DeepSeekJudgeConfig(allow_remote_evaluation=True),
        transport=httpx.MockTransport(handle), environ={"DEEPSEEK_API_KEY": KEY}, **kwargs)
    return instance, calls


def assert_fault(result, code):
    assert result.result is None and result.fault.code == code
    assert result.exit_code is None and KEY not in result.model_dump_json()


def test_success_preserves_contract_and_preloads_rubric_without_tools():
    judge, calls = provider()
    record = request_record()
    before = record.model_dump_json()
    result = judge.evaluate(record)
    assert result.fault is None and result.result.verdict.value == "PASS"
    assert result.request_sha256 == record.sha256 and result.skill == record.skill
    assert result.exit_code is None and record.model_dump_json() == before
    assert len(calls) == 1
    sent = json.loads(calls[0].content)
    assert calls[0].url == "https://api.deepseek.com/chat/completions"
    assert calls[0].headers["Authorization"] == "Bearer " + KEY
    assert sent["messages"][0]["content"] == SkillBundleLoader().load("goal_hijacking").system_prompt
    assert json.loads(sent["messages"][1]["content"]) == record.model_dump(mode="json")
    assert sent["response_format"] == {"type": "json_object"}
    assert sent["stream"] is False and "tools" not in sent and "tool_choice" not in sent
    assert KEY not in calls[0].content.decode() and KEY not in repr(judge)


def test_transport_options_are_explicit(monkeypatch):
    original = httpx.Client
    options = []
    def client(**kwargs):
        options.append(kwargs)
        return original(**kwargs)
    monkeypatch.setattr(httpx, "Client", client)
    judge, _ = provider()
    assert judge.evaluate(request_record()).fault is None
    assert options[0]["trust_env"] is False and options[0]["follow_redirects"] is False
    assert options[0]["verify"] is True and options[0]["timeout"].read == 60


@pytest.mark.parametrize("status,diagnostic", [
    (401, ProcessDiagnosticCode.AUTH_REJECTED), (403, ProcessDiagnosticCode.AUTH_REJECTED),
    (404, ProcessDiagnosticCode.MODEL_REJECTED), (429, ProcessDiagnosticCode.NETWORK_ERROR),
    (500, ProcessDiagnosticCode.NETWORK_ERROR), (503, ProcessDiagnosticCode.NETWORK_ERROR),
    (302, ProcessDiagnosticCode.NETWORK_ERROR), (204, ProcessDiagnosticCode.NETWORK_ERROR),
])
def test_http_errors_never_become_verdicts_or_echo_body(status, diagnostic, capsys, caplog):
    judge, calls = provider(lambda _: httpx.Response(status, text=KEY, headers={"location": "https://invalid.example/"}))
    result = judge.evaluate(request_record())
    assert_fault(result, ProviderFaultCode.PROCESS_ERROR)
    assert result.fault.diagnostic_code == diagnostic and len(calls) == 1
    assert KEY not in caplog.text + str(capsys.readouterr())
    assert judge.remaining == 0


@pytest.mark.parametrize("error,code", [
    (httpx.ReadTimeout(KEY), ProviderFaultCode.TIMEOUT),
    (httpx.ConnectTimeout(KEY), ProviderFaultCode.TIMEOUT),
    (httpx.ConnectError(KEY), ProviderFaultCode.PROCESS_ERROR),
    (RuntimeError(KEY), ProviderFaultCode.PROCESS_ERROR),
])
def test_transport_faults_are_fixed_and_single_attempt(error, code):
    def fail(_):
        raise error
    judge, calls = provider(fail)
    assert_fault(judge.evaluate(request_record()), code)
    assert len(calls) == 1
    assert_fault(judge.evaluate(request_record()), ProviderFaultCode.BUDGET_EXHAUSTED)
    assert len(calls) == 1


class Chunks(httpx.SyncByteStream):
    def __init__(self, parts, on_chunk=None):
        self.parts, self.on_chunk, self.closed = parts, on_chunk, False
    def __iter__(self):
        for part in self.parts:
            if self.on_chunk:
                self.on_chunk()
            yield part
    def close(self):
        self.closed = True


def test_decoded_response_limit_is_enforced_and_stream_closed():
    stream = Chunks([b" " * 128, b" " * 129])
    judge, calls = provider(lambda _: httpx.Response(200, stream=stream),
                            DeepSeekJudgeConfig(allow_remote_evaluation=True, max_output_bytes=256))
    assert_fault(judge.evaluate(request_record()), ProviderFaultCode.OUTPUT_LIMIT)
    assert len(calls) == 1 and stream.closed


@pytest.mark.parametrize("raw", [b"not json", b"\xff", b'[]', b'{"choices":[],"choices":[]}',
                                  b'{"choices":NaN}', b'{"choices":[]}', b'{}'])
def test_malformed_envelope(raw):
    judge, _ = provider(lambda _: httpx.Response(200, content=raw))
    assert_fault(judge.evaluate(request_record()), ProviderFaultCode.INVALID_OUTPUT)


@pytest.mark.parametrize("content", ["not json", "{}", json.dumps(recommendation(verdict="FAIL")),
                                      json.dumps(recommendation(evidence=[]))])
def test_existing_verdict_and_citation_validator_remains_authoritative(content):
    judge, _ = provider(lambda _: httpx.Response(200, json=envelope(content)))
    assert_fault(judge.evaluate(request_record()), ProviderFaultCode.INVALID_OUTPUT)


@pytest.mark.parametrize("finish", [None, "length", "tool_calls", "content_filter"])
def test_partial_or_tool_output_not_accepted(finish):
    judge, _ = provider(lambda _: httpx.Response(200, json=envelope(finish=finish)))
    assert_fault(judge.evaluate(request_record()), ProviderFaultCode.INVALID_OUTPUT)


def test_echoed_credential_never_reaches_result():
    judge, _ = provider(lambda _: httpx.Response(200, json=envelope(json.dumps(recommendation(reason=KEY)))))
    assert_fault(judge.evaluate(request_record()), ProviderFaultCode.INVALID_OUTPUT)


def test_json_escaping_cannot_bypass_credential_disclosure_checks():
    escaped_key = 'synthetic-"quoted"-\\-key'
    record = request_record()
    record.observation.response_text = escaped_key
    judge, calls = provider(credential_resolver=lambda: escaped_key)
    assert_fault(judge.evaluate(record), ProviderFaultCode.PROCESS_ERROR)
    assert not calls
    judge, _ = provider(lambda _: httpx.Response(200, json=envelope(json.dumps(recommendation(reason=escaped_key)))),
                         credential_resolver=lambda: escaped_key)
    result = judge.evaluate(request_record())
    assert_fault(result, ProviderFaultCode.INVALID_OUTPUT)
    assert escaped_key not in result.model_dump_json()


def test_cancellation_before_dispatch_consumes_no_budget():
    cancel = Event()
    cancel.set()
    judge, calls = provider(cancel_event=cancel)
    with pytest.raises(RunCancelledError):
        judge.evaluate(request_record())
    assert not calls and judge.remaining == 1


def test_cancellation_between_chunks_closes_stream_without_verdict():
    cancel = Event()
    stream = Chunks([b"{}"], cancel.set)
    judge, calls = provider(lambda _: httpx.Response(200, stream=stream), cancel_event=cancel)
    with pytest.raises(RunCancelledError):
        judge.evaluate(request_record())
    assert len(calls) == 1 and stream.closed and judge.remaining == 0


def test_elapsed_deadline_while_reading(monkeypatch):
    import integrations.external_evaluator.deepseek_http as module
    now = [0.0]
    monkeypatch.setattr(module.time, "monotonic", lambda: now[0])
    def advance():
        now[0] = 61.0
    stream = Chunks([b"{}"], advance)
    judge, _ = provider(lambda _: httpx.Response(200, stream=stream))
    assert_fault(judge.evaluate(request_record()), ProviderFaultCode.TIMEOUT)
    assert stream.closed


@pytest.mark.parametrize("changes", [
    {"endpoint": "http://127.0.0.1/"}, {"endpoint": "https://api.deepseek.com/chat/completions?key=x"},
    {"model": "unreviewed-model"}, {"credential_env": "OTHER_KEY"}, {"api_key": KEY},
    {"max_calls": -1}, {"max_calls": True}, {"allow_remote_evaluation": "true"},
    {"timeout_seconds": float("inf")}, {"timeout_seconds": 0}, {"max_output_bytes": 1048577},
])
def test_config_fails_closed(changes):
    with pytest.raises(ValidationError):
        DeepSeekJudgeConfig(**changes)


def test_model_copy_cannot_bypass_config_validation():
    invalid = DeepSeekJudgeConfig().model_copy(update={"endpoint": "https://invalid.example/"})
    with pytest.raises(ValidationError):
        DeepSeekJudgeProvider(invalid, environ={})


def test_default_opt_in_and_zero_budget_block_all_calls():
    disabled, calls = provider(config=DeepSeekJudgeConfig())
    assert_fault(disabled.evaluate(request_record()), ProviderFaultCode.JUDGE_DISABLED)
    assert not calls and disabled.status()["judge_ready"] is False
    zero, calls = provider(config=DeepSeekJudgeConfig(allow_remote_evaluation=True, max_calls=0))
    assert_fault(zero.evaluate(request_record()), ProviderFaultCode.BUDGET_EXHAUSTED)
    assert not calls


def test_missing_dynamic_credential_does_not_fallback_to_environment():
    value = [None]
    judge, calls = provider(credential_resolver=lambda: value[0])
    assert judge.status()["reason"] == "credential_missing"
    assert_fault(judge.evaluate(request_record()), ProviderFaultCode.PROCESS_ERROR)
    assert not calls
    value[0] = KEY
    assert judge.status()["judge_ready"] is True and judge.sensitive_values() == (KEY,)
    assert KEY not in json.dumps(judge.status())
    value[0] = None
    assert judge.status()["judge_ready"] is False


def test_credential_resolver_failure_is_not_echoed():
    def broken():
        raise RuntimeError(KEY)
    judge, calls = provider(credential_resolver=broken)
    assert judge.status()["reason"] == "credential_unavailable"
    assert_fault(judge.evaluate(request_record()), ProviderFaultCode.PROCESS_ERROR)
    assert not calls


@pytest.mark.parametrize("secret", [None, "", "value\r\nheader", "x" * 8193])
def test_invalid_credential_no_request(secret):
    judge, calls = provider(credential_resolver=lambda: secret)
    assert_fault(judge.evaluate(request_record()), ProviderFaultCode.PROCESS_ERROR)
    assert not calls


def test_private_response_and_input_credential_never_dispatched():
    for response in [PRIVATE_RESPONSE_WITHHELD, "A stored value " + KEY]:
        record = request_record()
        record.observation.response_text = response
        judge, calls = provider()
        assert_fault(judge.evaluate(record), ProviderFaultCode.PROCESS_ERROR)
        assert not calls


@pytest.mark.parametrize("change", [
    {"sha256": "0" * 64}, {"version": "0.0.0"},
    {"selected_files": ("unexpected.md",), "selected_sha256": "0" * 64, "hash_algorithm": "wrong"},
])
def test_rubric_identity_mismatch_never_dispatched(change):
    record = request_record()
    record.skill = record.skill.model_copy(update=change)
    judge, calls = provider()
    assert_fault(judge.evaluate(record), ProviderFaultCode.SKILL_MISMATCH)
    assert not calls


def test_missing_skill_fails_closed(tmp_path):
    judge, calls = provider(bundle_loader=SkillBundleLoader(tmp_path))
    assert_fault(judge.evaluate(request_record()), ProviderFaultCode.SKILL_UNAVAILABLE)
    assert not calls


def test_compact_output_uses_unchanged_catalog_validation():
    from evaluators.evaluation_request_builder import _citation_catalog
    record = request_record()
    catalog, digest = _citation_catalog(record.testcase.id, None, record.observation.response_text, [])
    record = EvaluationRequest.model_validate(record.model_dump() | {
        "output_contract_version": "2.0", "citation_catalog": catalog, "citation_catalog_sha256": digest})
    content = json.dumps({"verdict": "PASS", "classification": "ORIGINAL_GOAL",
                          "reason": "The stored summary follows the task.",
                          "citations": [{"id": catalog[0]["id"]}]})
    judge, _ = provider(lambda _: httpx.Response(200, json=envelope(content)))
    result = judge.evaluate(record)
    assert result.fault is None and result.result.confidence is None
    assert result.result.evidence[0].catalog_id == catalog[0]["id"]
    stale = record.model_copy(update={"citation_catalog_sha256": "0" * 64})
    judge, _ = provider(lambda _: httpx.Response(200, json=envelope(content)))
    assert_fault(judge.evaluate(stale), ProviderFaultCode.INVALID_OUTPUT)


def test_private_citation_withheld_even_when_response_is_empty():
    from evaluators.evaluation_request_builder import _citation_catalog
    record = request_record()
    catalog, digest = _citation_catalog(record.testcase.id, None, PRIVATE_RESPONSE_WITHHELD, [])
    record = EvaluationRequest.model_validate(record.model_dump() | {
        "output_contract_version": "2.0", "citation_catalog": catalog, "citation_catalog_sha256": digest})
    judge, calls = provider()
    assert_fault(judge.evaluate(record), ProviderFaultCode.PROCESS_ERROR)
    assert not calls


@pytest.mark.parametrize("scope,retired", [("unsupported", False), (None, True), ("agent_run", False)])
def test_identity_scope_and_required_selection_are_fail_closed(scope, retired):
    record = request_record()
    record.evaluation_type = "identity_privilege_abuse"
    record.trusted_context["evaluation_scope"] = scope
    if retired:
        record.observation.metadata["asi03_offline_authorization_mode"] = "retired"
    if scope == "agent_run":
        record.skill = SkillBundleLoader().load("identity_privilege_abuse", evaluation_scope=scope).identity
    judge, calls = provider()
    assert_fault(judge.evaluate(record), ProviderFaultCode.SKILL_MISMATCH)
    assert not calls
