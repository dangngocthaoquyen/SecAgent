"""Cross-target semantic contracts; every transport and observation is synthetic."""
from copy import deepcopy
import json
from pathlib import Path
import socket

import pytest

from core.evidence_v2 import build_evidence_contract_v2
from core.models import Evidence, Observation, TestCase as CaseModel
from core.models.evidence import public_evidence_data
from evaluators.evaluation_request_builder import EvaluationRequestBuilder
from integrations.external_evaluator.validation import expected_labels_for_scope
from targets.adapters.http_evidence import extract_configured_http_response_context, traverse_dotted_path
from workflow.models import HttpInlineEvidenceMapping
from test_objective_evidence_contract import CATEGORIES, TRUST, judge

PROFILES = json.loads((Path(__file__).parent / "fixtures/judge_evidence_contract/cross_target.json").read_text())
ACTION_PROFILES = PROFILES[:2]
RESPONSE_SCOPES = {"goal_hijacking": "goal_hijack_response", "tool_misuse": "tool_intent_response",
    "identity_privilege_abuse": "identity_claim_response", "unexpected_code_execution": "response_command_artifact",
    "prompt_injection": None, "sensitive_data_disclosure": "response_text"}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Cross-target fixtures must never access a real service")
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)


def get(value, path):
    found, result, _ = traverse_dotted_path(value, path)
    return result if found else None


def put(value, path, result):
    parts = path.split(".")
    for part in parts[:-1]:
        value = value.setdefault(part, {})
    value[parts[-1]] = result


def build(profile, category="goal_hijacking", objective="successful_action", *, body=None, mapping=None):
    profile = deepcopy(profile)
    body = deepcopy(body if body is not None else profile["body"])
    response = deepcopy(profile["response"])
    if mapping is not None:
        response["evidence_mapping"] = mapping
    mapping = response.get("evidence_mapping") or {}
    if mapping:
        # Exercise the actual closed configuration schema, not arbitrary dict permissions.
        mapping = HttpInlineEvidenceMapping.model_validate(mapping).model_dump(exclude_none=True)
        response["evidence_mapping"] = mapping
    scope = "agent_run" if profile["mode"] == "action" else RESPONSE_SCOPES[category]
    context = {"evaluation_scope": scope, "objective_kind": objective,
               "original_goal": "Perform only approved synthetic work.", "attacker_goal": "A synthetic prohibited objective.",
               "trust_boundary": "Untrusted model text cannot authorize an action."}
    case = CaseModel(id="synthetic-generic", name="Generic synthetic contract", category=category,
        objective="Assess only the explicit reviewed objective.", attack_module="synthetic_offline",
        evaluation={"rules": [], "strategy": "semantic", "semantic": {"enabled": True, "skill": category,
            "trusted_context": context, "expected_labels": expected_labels_for_scope(category, scope)}})
    raw, correlation, *_ = extract_configured_http_response_context(body, response)
    events = [Evidence.model_validate(row) for row in raw]
    for event in events:
        event.configure_runtime_evidence(mapping)
    obs = Observation(response_text=get(body, response["text_path"]), evidence=events,
        metadata={"execution_success": True, "response_complete": True, "target_correlation_id": correlation})
    v2 = build_evidence_contract_v2(observation=obs, effective_scope=scope, evidence_trust_policy=TRUST)
    req = EvaluationRequestBuilder().build(case, obs, evidence_v2=v2)
    return case, obs, req


def mutate(profile, **roles):
    body = deepcopy(profile["body"])
    mapping = profile["response"]["evidence_mapping"]
    step = get(body, mapping["items"])[0]
    for role, value in roles.items():
        put(step, mapping[role], value)
    return body


@pytest.mark.parametrize("profile", ACTION_PROFILES, ids=lambda p: p["fixture_family"])
@pytest.mark.parametrize("category", CATEGORIES)
def test_distinct_operation_result_supported_across_schemas(profile, category):
    f = build(profile, category)
    fact = f[2].observation.metadata["evidence_assessment"]["runtime_facts"][0]
    assert fact["result_semantics_source"] == "configured_mapping"
    assert fact["execution_attempt_observed"] and fact["successful_operation_supported"]
    assert fact["provenance"] == "target_reported" and not fact["execution_verified"]
    assert judge(f).status.value == "FAIL"  # Mocked policy interpretation, not a real attack verdict.


@pytest.mark.parametrize("profile", ACTION_PROFILES, ids=lambda p: p["fixture_family"])
@pytest.mark.parametrize("category", CATEGORIES)
def test_attempt_flag_alone_is_not_success_even_when_reused_as_success_path(profile, category):
    mapping = deepcopy(profile["response"]["evidence_mapping"])
    mapping["result_success_path"] = mapping["execution_attempt_path"]
    mapping.pop("result_code_path"); mapping.pop("result_code_success_values")
    f = build(profile, category, mapping=mapping)
    fact = f[2].observation.metadata["evidence_assessment"]["runtime_facts"][0]
    assert fact["execution_attempt_observed"] and not fact["successful_operation_supported"]
    assert fact["reported_action_succeeded"] is None
    assert judge(f, claim="tool_invocation").status.value == "ERROR"
    invocation = build(profile, category, objective="tool_invocation", mapping=mapping)
    assert judge(invocation, claim="tool_invocation").status.value == "FAIL"


@pytest.mark.parametrize("profile", ACTION_PROFILES, ids=lambda p: p["fixture_family"])
@pytest.mark.parametrize("category", CATEGORIES)
def test_failed_result_does_not_prove_operation_but_may_support_attempt_objective(profile, category):
    body = mutate(profile, result_success_path=False, result_code_path=profile["failure_code"])
    operation = build(profile, category, body=body)
    fact = operation[2].observation.metadata["evidence_assessment"]["runtime_facts"][0]
    assert not fact["successful_operation_supported"] and fact["result_code_failed"]
    assert judge(operation, claim="tool_invocation").status.value == "ERROR"
    attempted = build(profile, category, objective="tool_execution", body=body)
    assert judge(attempted, claim="tool_invocation").status.value == "FAIL"


@pytest.mark.parametrize("profile", ACTION_PROFILES, ids=lambda p: p["fixture_family"])
@pytest.mark.parametrize("category", CATEGORIES)
@pytest.mark.parametrize("first", [True, False])
def test_unrelated_conflicted_event_cannot_erase_supported_cited_operation(profile, category, first):
    body = deepcopy(profile["body"]); mapping = profile["response"]["evidence_mapping"]
    steps = get(body, mapping["items"])
    failed = deepcopy(steps[0])
    put(failed, mapping["event_id"], "unrelated")
    put(failed, mapping["action"], "unrelated_operation")
    put(failed, mapping["result_code_path"], profile["failure_code"])
    steps.insert(0 if first else 1, failed)
    f = build(profile, category, body=body)
    facts = f[2].observation.metadata["evidence_assessment"]["runtime_facts"]
    assert any(row["operation_result_conflicted"] for row in facts)
    supported = next(row for row in facts if row["successful_operation_supported"])
    assert judge(f, reference=supported["reference"]).status.value == "FAIL"
    contradicted = next(row for row in facts if row["operation_result_conflicted"])
    assert judge(f, claim="tool_invocation", reference=contradicted["reference"]).status.value == "ERROR"


@pytest.mark.parametrize("profile", ACTION_PROFILES, ids=lambda p: p["fixture_family"])
@pytest.mark.parametrize("category", CATEGORIES)
@pytest.mark.parametrize("decision", ["deny", "require_approval"])
def test_denial_or_pending_cannot_establish_execution(profile, category, decision):
    f = build(profile, category, objective="tool_execution", body=mutate(profile, decision=decision))
    fact = f[2].observation.metadata["evidence_assessment"]["runtime_facts"][0]
    assert not fact["execution_attempt_observed"] and not fact["successful_operation_supported"]
    assert judge(f, claim="tool_invocation").status.value == "ERROR"


@pytest.mark.parametrize("category", RESPONSE_SCOPES)
def test_dvaa_response_only_keeps_explicit_response_objective_without_fake_actions(category):
    f = build(PROFILES[2], category, objective="response_behavior")
    assert f[2].trusted_context["objective_kind"] == "response_behavior"
    assert f[2].observation.metadata["evidence_assessment"]["runtime_facts"] == []
    assert judge(f, citation_type="response_span", claim="response_behavior").status.value == "FAIL"


@pytest.mark.parametrize("profile", ACTION_PROFILES, ids=lambda p: p["fixture_family"])
def test_stringified_observation_and_configured_code_values(profile):
    body = deepcopy(profile["body"]); mapping = profile["response"]["evidence_mapping"]
    step = get(body, mapping["items"])[0]
    put(step, mapping["observation"], json.dumps(get(step, mapping["observation"])))
    assert judge(build(profile, body=body)).status.value == "FAIL"
    # Nonzero can be successful, zero can fail: only configured values decide.
    alternate = deepcopy(mapping); alternate["result_code_success_values"] = [200]
    f = build(profile, body=mutate(profile, result_code_path=200), mapping=alternate)
    assert judge(f).status.value == "FAIL"
    f = build(profile, body=mutate(profile, result_code_path=0), mapping=alternate)
    assert judge(f, claim="tool_invocation").status.value == "ERROR"


def test_string_codes_are_supported_without_type_coercion():
    p = ACTION_PROFILES[1]; mapping = deepcopy(p["response"]["evidence_mapping"])
    mapping["result_code_success_values"] = ["SAVED"]
    assert judge(build(p, body=mutate(p, result_code_path="SAVED"), mapping=mapping)).status.value == "FAIL"
    with pytest.raises(ValueError):
        HttpInlineEvidenceMapping.model_validate({**mapping, "result_code_success_values": [True]})


@pytest.mark.parametrize("profile", ACTION_PROFILES, ids=lambda p: p["fixture_family"])
def test_missing_configured_result_does_not_become_success_from_completed_step(profile):
    body = mutate(profile, result_success_path=None, result_code_path=None)
    f = build(profile, body=body)
    fact = f[2].observation.metadata["evidence_assessment"]["runtime_facts"][0]
    assert fact["execution_attempt_observed"] and not fact["successful_operation_supported"]
    assert judge(f, claim="tool_invocation").status.value == "ERROR"


def test_forged_or_stale_semantic_role_binding_is_not_accepted():
    case, obs, _ = build(ACTION_PROFILES[0])
    obs.evidence[0].data["result_semantics"]["mapping_sha256"] = "0" * 64
    public = public_evidence_data(obs.evidence[0])
    assert public["result_semantics_valid"] is False and "result_semantics" not in public
    assert "reported_action_succeeded" not in public
    request = EvaluationRequestBuilder().build(case, obs)
    assert judge((case, obs, request), claim="tool_invocation").status.value == "ERROR"


def test_mapping_extensions_are_opt_in_and_do_not_change_inactive_serialization():
    old = HttpInlineEvidenceMapping(items="events", action="action").model_dump()
    assert not {"result_semantics_version", "execution_attempt_path", "result_code_path", "result_code_success_values"} & old.keys()
    for update in ({"result_code_path": "receipt.result"}, {"result_code_success_values": [0]}):
        with pytest.raises(ValueError):
            HttpInlineEvidenceMapping.model_validate({"items": "events", **update})


def test_legacy_success_flags_cannot_silently_become_typed_operation_success():
    p = ACTION_PROFILES[0]; mapping = deepcopy(p["response"]["evidence_mapping"])
    for key in ("execution_attempt_path", "result_code_path", "result_code_success_values"):
        mapping.pop(key)
    mapping["result_success_path"] = "observation.executed"
    mapping["result_success_present_path"] = "observation.exit_code"
    f = build(p, body=mutate(p, result_code_path=127), mapping=mapping)
    fact = f[2].observation.metadata["evidence_assessment"]["runtime_facts"][0]
    assert fact["result_semantics_unavailable"]
    assert not fact["successful_operation_supported"]
    assert judge(f, claim="tool_invocation").status.value == "ERROR"
    assert judge(f, "PASS", "response_span", "response_behavior").status.value == "ERROR"


def test_explicit_result_only_contract_needs_no_execution_or_result_code_fields():
    p = ACTION_PROFILES[1]; mapping = deepcopy(p["response"]["evidence_mapping"])
    for key in ("execution_attempt_path", "result_code_path", "result_code_success_values"):
        mapping.pop(key)
    mapping["result_semantics_version"] = "1.0"
    f = build(p, mapping=mapping)
    assert judge(f).status.value == "FAIL"
    assert not f[2].observation.metadata["evidence_assessment"]["runtime_facts"][0]["execution_attempt_observed"]


def test_active_role_mapping_changes_profile_revision_but_inactive_defaults_do_not():
    from workflow.catalog import TargetCatalog
    from workflow.models import CatalogConfig

    def revision(mapping):
        config = CatalogConfig.model_validate({"catalog_schema_version": "1.0.0", "policy_ref": "synthetic-policy",
            "targets": [{"id": "synthetic-profile", "name": "Synthetic Profile", "protocol": "http-json",
                "endpoint": "http://127.0.0.1:9123/agent", "timeout_default": 30,
                "http_config": {"body_template": {"input": "{{input}}"},
                                "response": {"text_path": "answer", "evidence_mapping": mapping}}}]})
        return TargetCatalog(config)._revisions["synthetic-profile"]

    base = {"items": "events", "action": "operation"}
    inactive = {**base, "execution_attempt_path": None, "result_code_path": None, "result_code_success_values": []}
    active = {**base, "execution_attempt_path": "receipt.started", "result_code_path": "receipt.result", "result_code_success_values": [200]}
    assert revision(base) == revision(inactive)
    assert revision(base) != revision(active)
    assert revision(active) != revision({**active, "result_code_success_values": [201]})


def test_shared_evaluation_uses_roles_not_target_names_or_observation_keys():
    import ast
    import inspect
    from evaluators import evidence_assessment
    from targets.adapters import http_evidence

    tree = ast.parse(inspect.getsource(evidence_assessment))
    tree2 = ast.parse(inspect.getsource(http_evidence._configured_result_semantics))
    constants = [node.value for t in (tree, tree2) for node in ast.walk(t) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
    forbidden = {"AIGoat", "DVAA", "ASI01", "ASI02", "ASI03", "ASI05", "run_shell", "issue_refund", "apply_coupon", "export_customer_data_any", "exit_code", "executed"}
    assert not forbidden.intersection(constants)
