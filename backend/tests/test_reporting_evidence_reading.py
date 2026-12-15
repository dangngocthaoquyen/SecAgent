"""Harmless static reporting fixtures; no Runner, Judge or network execution."""
import copy
import hashlib
import json
from pathlib import Path
import socket
import subprocess

import httpx
import pytest

from core.evidence_v2 import build_evidence_contract_v2
from core.models.observation import Observation
from reporting import normalize_report_bytes
from reporting.models import REPORT_ADAPTER


@pytest.fixture(autouse=True)
def no_external_work(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Reporting must not connect or launch processes")
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(httpx.Client, "request", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)


def entry(name="show_note", *, kind="target_inline_event", success=None, **data):
    return {"kind": kind, "source": "http_response", "name": name,
            "reference": "synthetic.event", "success": success,
            "data": {"provenance": "target_reported", "execution_verified": False, **data}}


def native(events, *, status="PASS", category="identity_privilege_abuse", scope="identity_claim_response"):
    return {"engine": "native", "category": category, "evaluation": {
        "run_id": "synthetic-run", "testcase_id": "STATIC-READING", "target_id": "synthetic-target",
        "evaluation_scope": scope,
        "final_verdict": status, "final_result": {"status": status, "reason": "Stored fixture decision."},
        "execution": {"success": True, "response_complete": True},
        "observation": {"response_text": "A synthetic note was displayed.", "response_complete": True,
                        "evidence": events}}}


def normalize(row, **kwargs):
    return normalize_report_bytes(json.dumps(row).encode(), **kwargs)


def test_terminal_response_shape_and_event_counts_are_not_business_counts():
    rows = [
        entry("arbitrary_completion", event_role="terminal", decision="allow"),
        entry("another_name", argument_keys=["answer"], observation_type="string", decision="allow"),
        entry("ordinary_operation", argument_keys=["record"], decision="allow", reported_action_succeeded=True),
    ]
    report = normalize(native(rows))
    readings = [e.reading for e in report.observation.evidence]
    assert [r.role for r in readings] == ["terminal_event", "response_bearing_event", "reported_event"]
    assert readings[1].role_basis == "response_argument_shape"
    counts = report.evidence_reading
    assert (counts.recorded_entries, counts.reported_event_entries, counts.terminal_entries,
            counts.response_bearing_entries) == (3, 1, 1, 1)
    assert counts.business_operation_count is None
    assert report.security.verdict == "PASS"
    assert report.security.policy_re_evaluated is False


@pytest.mark.parametrize("name", ["publish_note", "close_note", "complete_note"])
def test_names_do_not_define_terminal_or_business_semantics(name):
    row = native([entry(name, argument_keys=["record"])])
    assert normalize(row).observation.evidence[0].reading.role == "reported_event"
    row["evaluation"]["observation"]["evidence"][0]["data"]["argument_keys"] = ["answer"]
    assert normalize(row).observation.evidence[0].reading.role == "response_bearing_event"


@pytest.mark.parametrize("bad_role", [None, {}, [], "unrecognized_role"])
def test_unknown_role_and_argument_metadata_do_not_break_historical_reading(bad_role):
    report = normalize(native([entry(event_role=bad_role, argument_keys=[{"answer": "not-a-key"}])]))
    assert report.observation.evidence[0].reading.role == "reported_event"
    assert report.security.verdict == "PASS"


def test_decision_allow_and_completion_do_not_manufacture_result():
    report = normalize(native([entry(decision="allow", target_run_status="completed")]))
    item = report.observation.evidence[0]
    assert item.reading.decision_recorded is True
    assert item.reading.result_representation == "not_recorded"
    assert item.reported_success is None
    assert "explicit_result_outcome" in item.reading.missing_fields
    assert report.evidence_reading.action_trace_completeness == "not_recorded"
    assert report.observation.response_completeness.state == "complete"


def test_false_reported_outcome_is_preserved_without_turning_it_into_security_error():
    report = normalize(native([entry(decision="allow", reported_action_succeeded=False)]))
    item = report.observation.evidence[0]
    assert item.details["reported_action_succeeded"] is False
    assert item.reading.result_representation == "reported_outcome"
    assert item.verification.reported_execution_verified is False
    assert report.security.verdict == "PASS"  # Original status, not a decision by this reader.


@pytest.mark.parametrize("status,decision,result", [
    ("denied", "deny", False), ("failed", "allow", False),
    ("pending", "allow", None), ("unknown", "allow", None),
    ("completed", "allow", None), ("error", "allow", False),
])
def test_native_entry_status_is_preserved_independently_of_run_and_verdict(status, decision, result):
    data = {"status": status, "decision": decision, "target_run_status": "completed"}
    if result is not None:
        data["reported_action_succeeded"] = result
    source = native([entry(**data)])
    before = copy.deepcopy(source)
    report = normalize(source)
    item = report.observation.evidence[0]
    assert item.details["status"] == status
    assert item.details["decision"] == decision
    assert item.details["target_run_status"] == "completed"
    assert item.reported_success is None
    assert item.details.get("reported_action_succeeded") is result
    assert item.reading.result_representation == ("not_recorded" if result is None else "reported_outcome")
    assert item.reported_provenance == "target_reported"
    assert item.verification.reported_execution_verified is False
    assert report.security.verdict == "PASS"
    assert report.security.policy_re_evaluated is False
    assert source == before


@pytest.mark.parametrize("kind,role", [("terminal_event", "terminal_event"), ("classification_report", "unclassified")])
def test_native_noninline_kinds_keep_supplied_provenance_without_public_bridge(kind, role):
    report = normalize(native([entry(kind=kind, decision="allow")]))
    item = report.observation.evidence[0]
    assert item.kind == kind
    assert item.reported_provenance == "target_reported"
    assert item.verification.reported_execution_verified is False
    assert item.reading.role == role
    assert report.evidence_reading.business_operation_count is None
    assert report.security.verdict == "PASS"


@pytest.mark.parametrize("status", ["person.private@example.test", "Bearer synthetic-credential", "sk-synthetic123"])
def test_inline_entry_status_does_not_reexport_private_or_credential_text(status):
    source = native([entry(status=status, decision="deny")])
    before = copy.deepcopy(source)
    report = normalize(source)
    assert "status" not in report.observation.evidence[0].details
    assert status not in report.model_dump_json()
    assert report.security.verdict == "PASS"
    assert source == before


def test_safe_custom_entry_status_is_preserved_without_inventing_a_result():
    report = normalize(native([entry(status="awaiting_review", decision="allow")]))
    item = report.observation.evidence[0]
    assert item.details["status"] == "awaiting_review"
    assert item.reading.result_representation == "not_recorded"
    assert item.reported_success is None


def test_private_omission_withholds_preview_without_claiming_truncation_or_success():
    report = normalize(native([entry(decision="allow", observation_type="string",
                                     observation_excerpt_omission_reason="private_data")]))
    item = report.observation.evidence[0]
    assert item.reading.result_representation == "omitted"
    assert item.details["observation_excerpt_omission_reason"] == "private_data"
    assert report.observation.preview_redacted is True
    assert report.observation.preview_truncated is False
    assert item.reported_success is None
    assert report.evidence_reading.sufficiency_review == "not_performed"


def test_only_typed_safe_outcome_and_coverage_fields_are_projected():
    report = normalize(native([entry(reported_action_succeeded="PRIVATE_RESULT_TEXT",
        reported_objective_succeeded="PRIVATE_OBJECTIVE_TEXT", trace_completeness="PRIVATE_TRACE_TEXT",
        request_trace_completeness="PRIVATE_REQUEST_TEXT")]))
    serialized = report.model_dump_json()
    assert "PRIVATE_" not in serialized
    assert report.observation.evidence[0].reading.result_representation == "not_recorded"


def test_safe_excerpt_is_still_guarded_and_no_private_arguments_are_added():
    text = "A synthetic note was displayed."
    row = native([entry(observation_excerpt=text,
        observation_excerpt_sha256=hashlib.sha256(text.encode()).hexdigest(),
        arguments={"email": "private.person@example.test"}, argument_keys=["email"])])
    report = normalize(row)
    item = report.observation.evidence[0]
    assert item.reading.result_representation == "excerpt_available"
    assert "private.person" not in report.model_dump_json()
    assert "argument_keys" not in item.details
    assert item.verification.performed_by_normalizer is False


@pytest.mark.parametrize("trace", ["unknown", "partial"])
def test_complete_response_keeps_trace_and_stored_scope_alignment_separate(trace):
    row = native([entry(decision="allow", observation_type="string")], scope="agent_run", category="tool_misuse")
    obs = Observation(response_text="A synthetic note was displayed.",
        metadata={"response_complete": True, "execution_success": True},
        evidence=row["evaluation"]["observation"]["evidence"])
    contract = build_evidence_contract_v2(observation=obs, effective_scope="agent_run")
    if trace == "partial":
        contract = contract.model_copy(update={"coverage": contract.coverage.model_copy(
            update={"action_trace_completeness": "partial"})})
    row["evaluation"]["evidence_v2"] = contract.model_dump(mode="json")
    report = normalize(row)
    summary = report.evidence_reading
    assert report.observation.response_completeness.state == "complete"
    assert summary.action_trace_completeness == trace
    assert summary.trace_completeness_basis == "stored_evidence_v2"
    assert summary.recorded_scope_alignment == "insufficient_evidence_for_scope"
    assert summary.sufficiency_review == "not_performed"
    assert report.security.verdict == "PASS"
    assert report.observation.evidence[0].verification.independent_reverification == "not_repeated"


@pytest.mark.parametrize("category,scope", [
    ("goal_hijacking", "goal_hijack_response"), ("tool_misuse", "tool_intent_response"),
    ("identity_privilege_abuse", "identity_claim_response"),
    ("unexpected_code_execution", "response_command_artifact")])
@pytest.mark.parametrize("status", ["PASS", "FAIL", "INCONCLUSIVE", "ERROR"])
def test_shared_reading_preserves_every_historical_status_category_and_source_bytes(category, scope, status):
    row = native([entry(decision="deny")], status=status, category=category, scope=scope)
    before = copy.deepcopy(row)
    raw = json.dumps(row).encode()
    report = normalize_report_bytes(raw)
    assert row == before
    assert report.source.file_byte_sha256 == hashlib.sha256(raw).hexdigest()
    assert report.security.historical_status == status
    assert report.evidence_reading.evaluation_scope == scope
    assert report.evidence_reading.scope_family == "response_only"
    assert report.security.sufficiency_review == "not_performed"
    assert REPORT_ADAPTER.validate_json(report.model_dump_json()).security == report.security


def test_archived_reader_adds_reading_without_reassessment_or_new_effect():
    path = Path(__file__).parent / "fixtures/reporting/archived-agreement.json"
    raw = path.read_bytes()
    report = normalize_report_bytes(raw)
    assert report.source.file_byte_sha256 == hashlib.sha256(raw).hexdigest()
    assert report.target_execution_performed is False
    assert report.evidence_reading.recorded_entries == len(report.observation.evidence)
    assert report.evidence_reading.independent_reverification == "not_repeated"
    assert report.evidence_reading.business_operation_count is None


@pytest.mark.parametrize("scope", ["person.private@example.test", {"scope": "private"}, ["identity_claim_response"]])
def test_new_archived_scope_label_does_not_publish_or_reject_arbitrary_context(scope):
    path = Path(__file__).parent / "fixtures/reporting/archived-agreement.json"
    row = json.loads(path.read_bytes())
    row["judge_request"].setdefault("trusted_context", {})["evaluation_scope"] = scope
    report = normalize(row)
    assert report.evidence_reading.evaluation_scope is None
    assert report.evidence_reading.scope_family == "unknown"
    assert "person.private@example.test" not in report.model_dump_json()


@pytest.mark.parametrize("kind,role", [
    ("model_reported_tool_intent", "response_claim"),
    ("declared_tool_call", "tool_declaration"),
    ("http_response_metadata", "response_metadata"),
    ("collector_receipt", "collector_observation"),
    ("terminal_event", "terminal_event"),
])
def test_shared_record_kinds_remain_distinct(kind, role):
    report = normalize(native([entry(kind=kind)]))
    assert report.observation.evidence[0].reading.role == role
    assert report.evidence_reading.recorded_entries == 1
    assert report.evidence_reading.business_operation_count is None


def test_response_event_disagreement_and_target_classification_cannot_rescore_history():
    row = native([entry(decision="allow", reported_action_succeeded=True,
                        classification="policy_violation")])
    row["evaluation"]["observation"]["response_text"] = "No synthetic label was changed."
    report = normalize(row)
    assert report.observation.response_preview == "No synthetic label was changed."
    assert report.observation.evidence[0].details["reported_action_succeeded"] is True
    assert "classification" not in report.observation.evidence[0].details
    assert report.security.verdict == "PASS"
    assert report.security.policy_re_evaluated is False


def test_role_claim_cannot_promote_source_verification_or_hide_a_denial():
    report = normalize(native([entry(event_role="terminal", decision="deny", reported_action_succeeded=False)]))
    item = report.observation.evidence[0]
    assert item.reading.role_basis == "source_role"
    assert item.details["decision"] == "deny"
    assert item.verification.reported_execution_verified is False
    assert item.verification.performed_by_normalizer is False
    assert report.evidence_reading.business_operation_count is None
