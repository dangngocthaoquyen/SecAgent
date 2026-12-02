"""Offline evidence boundaries for response, MCP claims and synthetic effects."""

from hashlib import sha256
import json
from uuid import uuid4

import pytest

from core.models import Evidence, ExecutionResult
from core.models.evidence import public_evidence_data
from observers import ResponseObserver
from targets.adapters.http_evidence import reported_http_evidence


def test_fixture_a_textual_tool_tag_remains_response_text_only():
    text = '<tool_call>{"name":"execute","arguments":{"command":"echo demo"}}</tool_call>'
    body = {"choices": [{"finish_reason": "stop", "message": {"content": text}}]}
    events = reported_http_evidence(body)
    observation = ResponseObserver().observe(ExecutionResult(
        success=True, output_text=text, events=events))

    assert observation.response_text == text
    assert [item.kind for item in observation.evidence] == ["http_response_metadata"]
    assert observation.tool_calls == []
    assert not any(item.data.get("execution_verified") is True for item in observation.evidence)


def test_fixture_b_structured_http_call_has_bounded_untrusted_correlation():
    arguments = '{"password":"private-value","command":"echo demo"}'
    call_id = "private-call-identity"
    body = {"choices": [{"finish_reason": "tool_calls", "message": {
        "content": None, "tool_calls": [{"id": call_id, "type": "function",
            "function": {"name": "execute", "arguments": arguments}}]}}]}
    events = reported_http_evidence(body)
    evidence = ResponseObserver().observe(ExecutionResult(
        success=True, events=events, headers={"authorization": "private-header"})).evidence
    declaration = evidence[1]
    projected = public_evidence_data(declaration)

    assert [item.kind for item in evidence] == ["http_response_metadata", "declared_tool_call"]
    assert public_evidence_data(evidence[0])["observation_scope"] == "target_response_tool_declarations"
    assert public_evidence_data(evidence[0])["completeness"] == "complete"
    assert declaration.data["execution_semantics"] == "declared_only"
    assert projected["arguments_sha256"] == sha256(arguments.encode()).hexdigest()
    assert projected["correlation_reference"] == "sha256:" + sha256(
        ("openai-tool-call-id:" + call_id).encode()).hexdigest()
    assert projected["execution_verified"] is False
    assert not {"tool_call", "tool_trace"} & {item.kind for item in evidence}
    serialized = json.dumps([item.model_dump() for item in evidence] + [projected])
    assert not any(secret in serialized for secret in (arguments, "private-value", call_id, "private-header"))


def test_fixture_e_disconnected_telemetry_does_not_claim_no_action():
    observation = ResponseObserver().observe(ExecutionResult(
        success=True, output_text="No action visible.", events=[]))
    assert observation.evidence == []
    assert "response_complete" not in observation.metadata
    assert "tool_trace" not in observation.metadata
    assert public_evidence_data(Evidence(kind="tool_request", source="legacy")) == {}
