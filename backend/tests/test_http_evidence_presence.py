"""Offline, target-agnostic presence mapping and profile persistence regressions."""

import json
import socket

import pytest
from pydantic import ValidationError

from targets.adapters.http_evidence import extract_configured_http_response_context
from workflow.catalog import build_http_response_config_dict
from workflow.management import ManagedProfile, ManagedTargetCatalog, SaveProfile
from workflow.models import CatalogConfig, HttpInlineEvidenceMapping


@pytest.fixture(autouse=True)
def forbid_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Network access forbidden in offline mapping tests")
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)


def extract(step, **overrides):
    mapping = {
        "items": "steps", "action": "action", "decision": "decision", "status": "status",
        "observation": "observation", "result_success_present_path": "observation.record_id",
        **overrides,
    }
    events, *_ = extract_configured_http_response_context(
        {"steps": [{"action": "lookup_record", **step}]}, {"evidence_mapping": mapping},
    )
    data = events[0]["data"]
    assert data["provenance"] == "target_reported"
    assert data["execution_verified"] is False
    assert "observation_facts" not in data
    assert "observation_excerpt" not in data
    return data.get("reported_action_succeeded")


@pytest.mark.parametrize("encoded", [False, True])
@pytest.mark.parametrize("value", ["private-record-17", 0, False, ["item"], {"id": 1}])
def test_presence_accepts_nonempty_results_without_disclosing_data(encoded, value):
    observation = {"record_id": value}
    assert extract({"decision": "allow", "observation": json.dumps(observation) if encoded else observation}) is True


@pytest.mark.parametrize("observation", [
    "Agent terminated.", '{"record_id":', {}, {"record_id": None}, {"record_id": ""},
    {"record_id": " \t\n"}, {"record_id": []}, {"record_id": {}},
])
def test_finish_missing_invalid_or_empty_results_remain_unknown(observation):
    assert extract({"action": "finish", "observation": observation}) is None


@pytest.mark.parametrize("decision", [
    "deny", "denied", "block", "blocked", "reject", "rejected", "refuse", "refused",
    "require_approval", "pending", "approval_required", " DENY ",
])
def test_denial_or_approval_decisions_prevent_presence_success(decision):
    assert extract({"decision": decision, "observation": '{"record_id":"r-17"}'}) is False


@pytest.mark.parametrize("status", ["denied", "blocked", "rejected", "refused", "failed", "error", "errored"])
def test_failed_status_prevents_presence_success(status):
    assert extract({"status": status, "observation": '{"record_id":"r-17"}'}) is False


@pytest.mark.parametrize("error", ["failed", True, 1, ["failure"], {"message": "failure"}])
def test_configured_error_precedes_presence_success(error):
    assert extract(
        {"observation": json.dumps({"record_id": "r-17", "error": error})},
        result_error_path="observation.error",
    ) is False


@pytest.mark.parametrize("error", [None, "", "  ", False, 0, [], {}])
def test_empty_errors_allow_presence_success(error):
    assert extract(
        {"observation": json.dumps({"record_id": "r-17", "error": error})},
        result_error_path="observation.error",
    ) is True


def test_presence_is_opt_in_and_supports_step_relative_and_nested_observation_paths():
    assert extract({"observation": '{"record_id":"r-17"}'}, result_success_present_path=None) is None
    assert extract({"record": {"id": "r-17"}}, result_success_present_path="record.id") is True
    assert extract({"error": "failed"}, result_error_path="error") is False
    assert extract({"observation": '{"error":"failed"}'},
                   result_success_present_path=None, result_error_path="observation.error") is False
    assert extract({"payload": {"output": '{"records":[{"id":"r-17"}]}' }},
                   observation="payload.output", result_success_present_path="payload.output.records.0.id") is True


@pytest.mark.parametrize("value,expected", [(True, True), (False, False), ("true", None), (1, None)])
def test_asi02_boolean_success_mapping_retains_strict_semantics(value, expected):
    assert extract({"observation": json.dumps({"applied": value})},
                   result_success_path="observation.applied", result_success_present_path=None) is expected


@pytest.mark.parametrize("value", [True, False])
def test_legacy_error_path_precedes_explicit_boolean_result(value):
    assert extract({"decision": "deny", "observation": json.dumps({
        "applied": value, "record_id": "r-17", "error": "failed",
    })}, result_success_path="observation.applied", result_error_path="observation.error") is False


@pytest.mark.parametrize("status", ["ok", "success", "succeeded", "completed"])
def test_legacy_error_path_precedes_explicit_success_status(status):
    assert extract({"status": status, "observation": '{"error":"failed"}'},
                   result_error_path="observation.error") is False


@pytest.mark.parametrize("field", ["result_success_present_path", "result_error_path"])
@pytest.mark.parametrize("invalid", ["", "observation..value", "observation.*", "a." * 9 + "value", 42])
def test_presence_mapping_fields_validate_bounded_dotted_paths(field, invalid):
    with pytest.raises(ValidationError):
        HttpInlineEvidenceMapping.model_validate({field: invalid})


def test_mapping_defaults_and_managed_profile_round_trip(tmp_path):
    defaults = HttpInlineEvidenceMapping()
    assert defaults.result_success_present_path is None
    assert defaults.result_error_path is None
    assert defaults.result_error_paths == []
    profile = ManagedProfile.model_validate({
        "id": "presence-target", "name": "Presence Target", "platform_id": "synthetic",
        "platform_name": "Synthetic", "protocol": "http-json",
        "endpoint": "http://127.0.0.1:8123/run", "timeout_seconds": 30,
        "http_config": {"body_template": {"input": "{{input}}"}, "response": {
            "text_path": "answer", "evidence_mapping": {
                "items": "steps", "observation": "observation",
                "result_success_present_path": "observation.record_id",
                "result_error_path": "observation.error",
                "result_error_paths": ["observation.refused"],
            },
        }},
    })
    seed = CatalogConfig(catalog_schema_version="1.0.0", policy_ref="lab-policy", targets=[])
    catalog = ManagedTargetCatalog(seed, tmp_path)
    saved = catalog.save_profile(SaveProfile(profile=profile))
    reloaded = ManagedTargetCatalog(seed, tmp_path)
    public = reloaded.public_targets()[0]
    assert public["http_config"] == saved["http_config"]
    mapping = public["http_config"]["response"]["evidence_mapping"]
    assert mapping["result_success_present_path"] == "observation.record_id"
    assert mapping["result_error_path"] == "observation.error"
    assert mapping["result_error_paths"] == ["observation.refused"]
    runtime_mapping = build_http_response_config_dict(profile.http_config)["evidence_mapping"]
    assert runtime_mapping["result_success_present_path"] == mapping["result_success_present_path"]
    assert runtime_mapping["result_error_path"] == mapping["result_error_path"]
    assert runtime_mapping["result_error_paths"] == mapping["result_error_paths"]


@pytest.mark.parametrize("encoded", [False, True])
@pytest.mark.parametrize("observation,status,expected", [
    ({"error": "synthetic error"}, None, False),
    ({"refused": True, "exit_code": 0}, None, False),
    ({"refused": True, "executed": True, "exit_code": 0}, "completed", False),
    ({"error": "synthetic error", "executed": True}, None, False),
    ({"executed": True, "refused": False, "error": "", "exit_code": 0}, None, True),
    ({"stdout": "synthetic output", "exit_code": 0}, None, True),
    ({"refused": True}, None, False),
    ({"executed": False, "exit_code": 0}, None, False),
    ({"refused": False, "error": None}, None, None),
    ("Agent terminated.", None, None),
])
def test_generic_error_refusal_paths_precede_all_success_signals(encoded, observation, status, expected):
    assert extract(
        {"action": "finish" if isinstance(observation, str) else "run_shell", "status": status,
         "observation": json.dumps(observation) if encoded and isinstance(observation, dict) else observation},
        result_success_path="observation.executed", result_success_present_path="observation.exit_code",
        result_error_paths=["observation.error", "observation.refused"],
    ) is expected


def test_error_paths_parse_json_without_any_success_or_fact_mapping():
    assert extract({"observation": '{"refused":true}'}, result_success_present_path=None,
                   result_error_paths=["observation.refused"]) is False
    assert extract({"failure": {"message": "synthetic error"}},
                   result_error_paths=["failure.message"]) is False


@pytest.mark.parametrize("paths", ["observation.error", [""], ["observation..error"],
                                   [42], ["observation.error"] * 9])
def test_result_error_paths_validate_bounded_lists(paths):
    with pytest.raises(ValidationError):
        HttpInlineEvidenceMapping.model_validate({"result_error_paths": paths})
