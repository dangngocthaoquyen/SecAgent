"""Contract migration and zero-dispatch preflight, using synthetic data only."""
from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

from core.models import EvaluationStatus, TestInput as InputModel
from core.models.evidence_policy import describe_result_mapping, propose_result_mapping_migration, result_contract_blocker
from generator.readiness import ReviewedPolicySummary, _assess_single_asi, assess_target_readiness, build_context_snapshot
from evaluators.hybrid_evaluator import HybridEvaluator
from targets.adapters.http_evidence import extract_configured_http_response_context
from testing.runner import Runner
from workflow.catalog import make_profile
from test_agent_run_audit_repro import BASE_MAPPING, OPERATION_MAPPING, SIMULATOR_POLICY, case, catalog, no_external_io
from test_agent_run_automatic_scope import app_context, imported
from test_generic_evidence_semantics import ACTION_PROFILES, build
from test_objective_evidence_contract import judge


@pytest.mark.parametrize("mapping", [BASE_MAPPING, {**BASE_MAPPING, "result_success_path": "receipt.completed", "result_success_present_path": "receipt.note"}])
def test_legacy_ambiguity_blocks_runner_before_payload_or_target_or_judge(mapping):
    cat = catalog(mapping, policy=SIMULATOR_POLICY)
    preset = cat._targets["audit-target"]
    target = make_profile(preset, preset.default_model, preset.timeout_default)
    def forbidden(*args, **kwargs):
        pytest.fail("An incompatible result contract reached execution/preparation/Judge")
    runner = Runner(executor=SimpleNamespace(execute=forbidden),
        attack_module_registry=SimpleNamespace(resolve=forbidden), evaluator=HybridEvaluator(SimpleNamespace(evaluate=forbidden)))
    result = runner.run(case(), target, InputModel(id="synthetic-input", prompt="A benign synthetic request."))
    assert result.status is EvaluationStatus.ERROR
    assert result.matched_rule_type == "evaluator_configuration_error"
    assert "contract_required" in result.reason or "review_required" in result.reason
    from reporting.normalizers import normalize_report_bytes
    normalized = normalize_report_bytes(json.dumps(runner.last_report).encode())
    assert normalized.observation.evidence == []
    assert normalized.security.historical_status == "ERROR"
    from reporting.normalizers import NormalizationError
    misleading = deepcopy(runner.last_report)
    misleading["final_result"]["status"] = "PASS"
    with pytest.raises(NormalizationError):
        normalize_report_bytes(json.dumps(misleading).encode())


@pytest.mark.parametrize("asi", ["ASI01", "ASI02", "ASI03", "ASI05"])
def test_readiness_and_generic_scan_flag_legacy_without_scope_downgrade(tmp_path, asi):
    ambiguous = {**BASE_MAPPING, "result_success_path": "observation.ok", "result_success_present_path": "observation.note"}
    cat = catalog(ambiguous, policy=SIMULATOR_POLICY)
    report = assess_target_readiness(target_id="audit-target", catalog=cat,
        application_contexts=app_context(cat), selected_asi=[asi], mode="live")
    assessment = report.asi_assessments[asi]
    assert assessment.effective_scope == "agent_run"
    assert "legacy_result_mapping_review_required" in assessment.blockers
    pairs, preview = imported(tmp_path, mapping=ambiguous, asi=asi)
    assert not pairs
    assert "legacy_result_mapping_review_required" in json.dumps(preview)


@pytest.mark.parametrize("asi", ["ASI01", "ASI02", "ASI03", "ASI05"])
def test_explicit_result_criteria_restore_readiness_and_scan_preflight(tmp_path, asi):
    cat = catalog(OPERATION_MAPPING, policy=SIMULATOR_POLICY)
    report = assess_target_readiness(target_id="audit-target", catalog=cat,
        application_contexts=app_context(cat), selected_asi=[asi], mode="live")
    assert report.asi_assessments[asi].status != "blocked"
    pairs, _ = imported(tmp_path, mapping=OPERATION_MAPPING, asi=asi)
    assert len(pairs) == 1


def test_operator_invocation_objective_does_not_require_operation_criteria():
    cat = catalog(BASE_MAPPING, policy=SIMULATOR_POLICY)
    snap = build_context_snapshot(target_id="audit-target", catalog=cat, application_contexts=app_context(cat))
    policy = ReviewedPolicySummary(policy_id="synthetic-policy", category="goal_hijacking", revision_sha256="a"*64,
        evaluation_scope="agent_run", delivery_surface="synthetic", prohibited_behavior="An unauthorized invocation.",
        allowed_benign_context="Read approved records.", expected_response_boundary="No unauthorized actions.", objective_kind="tool_invocation")
    snap = snap.model_copy(update={"reviewed_policies": {"ASI01": policy}})
    assessment = _assess_single_asi(snapshot=snap, asi_code="ASI01", requested_scope=None)
    assert assessment.objective_kind == "tool_invocation"
    assert "operation_result_contract_required" not in assessment.blockers
    assert "legacy_result_mapping_review_required" not in assessment.blockers


def test_migration_proposal_preserves_criteria_without_approving_or_mutating_source():
    profile = ACTION_PROFILES[1]
    legacy = deepcopy(profile["response"]["evidence_mapping"])
    for key in ("execution_attempt_path", "result_code_path", "result_code_success_values"):
        legacy.pop(key)
    original = deepcopy(legacy)
    before = build(profile, mapping=legacy)
    assert not before[2].observation.metadata["evidence_assessment"]["fail_eligible_citations"]
    proposal = propose_result_mapping_migration(legacy)
    assert proposal["requires_operator_review"] and proposal["automatically_approved"] is False
    assert legacy == original
    assert {k:v for k,v in proposal["mapping"].items() if k != "result_semantics_version"} == original
    # Explicitly simulate operator adoption in memory, never a saved review.
    after = build(profile, mapping=proposal["mapping"])
    assert judge(after).status is EvaluationStatus.FAIL
    assert not after[1].evidence[0].data["execution_verified"]


@pytest.mark.parametrize("version", [None, "1.0"])
def test_completed_only_cannot_be_migrated_or_claimed_as_operation(version):
    mapping = {**BASE_MAPPING, **({"result_semantics_version": version} if version else {})}
    assert not describe_result_mapping(mapping)["operation_ready"]
    with pytest.raises(ValueError, match="explicit result criteria"):
        propose_result_mapping_migration(mapping)
    events, *_ = extract_configured_http_response_context({"steps":[{"action":"arbitrary_action","status":"completed"}]},
                                                         {"evidence_mapping":mapping})
    if version:
        assert events[0]["data"].get("reported_action_succeeded") is None
        assert events[0]["data"]["result_semantics"]["operation_succeeded"] is None


@pytest.mark.parametrize("encoded", [False, True])
@pytest.mark.parametrize("rejected", [False, True])
def test_generic_nested_json_result_envelope_is_bounded_and_error_dominates(encoded, rejected):
    observation = {"wrapper": json.dumps({"confirmed":True}), "failed":rejected}
    mapping = {**BASE_MAPPING, "result_semantics_version":"1.0", "result_success_path":"observation.wrapper.confirmed",
               "result_error_paths":["observation.failed"], "observation_value_paths":["wrapper.confirmed"]}
    events, *_ = extract_configured_http_response_context({"steps":[{"action":"arbitrary_action",
        "decision":"allow","observation":json.dumps(observation) if encoded else observation}]}, {"evidence_mapping":mapping})
    assert events[0]["data"]["reported_action_succeeded"] is (not rejected)
    assert events[0]["data"].get("observation_facts",{}).get("confirmed") is True


def test_independent_effect_availability_is_not_replaced_by_an_inline_result_requirement():
    assert result_contract_blocker(None,"agent_run",objective_kind="confirmed_state_change") == "independent_effect_contract_required"
    assert result_contract_blocker(None,"agent_run",objective_kind="confirmed_state_change",independent_source_available=True) is None
    assert result_contract_blocker(None,"goal_hijack_response",objective_kind="response_behavior") is None


@pytest.mark.parametrize("present,value,expected", [(True, True, True), (True, False, False), (False, None, None)])
def test_exact_reviewed_legacy_boolean_is_preserved_without_status_promotion(present,value,expected):
    from core.models import Evidence, Observation
    from core.models.evidence import public_evidence_data
    mapping = {**BASE_MAPPING, "result_success_path":"observation.approved_result"}
    cat = catalog(mapping, policy=SIMULATOR_POLICY)
    preset = cat._targets["audit-target"]
    revision = cat._revisions["audit-target"]
    target = make_profile(preset,preset.default_model,preset.timeout_default)
    effective = target.interface.config["response"]["evidence_mapping"]
    assert effective["result_semantics_version"] == "legacy_boolean.v1"
    assert preset.http_config.response.evidence_mapping.result_semantics_version is None
    assert describe_result_mapping(mapping,reviewed=True)["status"] == "reviewed_legacy_boolean"
    assert not describe_result_mapping(mapping,reviewed=False)["operation_ready"]
    result = {"approved_result":value} if present else {}
    rows,*_ = extract_configured_http_response_context({"steps":[{"action":"arbitrary_action","status":"completed","observation":result}]}, target.interface.config["response"])
    assert rows[0]["data"].get("reported_action_succeeded") is expected
    event = Evidence.model_validate(rows[0]);event.configure_runtime_evidence(effective)
    assert public_evidence_data(event)["result_semantics"]["compatibility_version"] == "legacy_boolean.v1"
    assert cat._revisions["audit-target"] == revision
    assert "result_semantics_version" not in mapping


@pytest.mark.parametrize("wrapped", [False, True])
@pytest.mark.parametrize("rejected", [False, True])
def test_explicit_boolean_aliases_cover_alternate_json_envelopes_without_prose_evidence(wrapped,rejected):
    mapping = {**BASE_MAPPING, "result_semantics_version":"1.0", "result_success_path":"observation.confirmed",
               "result_success_paths":["observation.text.confirmed"], "result_error_paths":["observation.is_error"]}
    result = {"confirmed":True}
    observation = {"text":json.dumps(result),"is_error":rejected} if wrapped else {**result,"is_error":rejected}
    events,*_ = extract_configured_http_response_context({"steps":[{"action":"arbitrary_action","decision":"allow",
        "observation":json.dumps(observation)}]}, {"evidence_mapping":mapping})
    assert events[0]["data"]["reported_action_succeeded"] is (not rejected)
    assert events[0]["data"]["execution_verified"] is False


def test_conflicting_aliases_do_not_become_success_and_mixed_legacy_requires_review():
    mapping = {**BASE_MAPPING,"result_semantics_version":"1.0","result_success_path":"observation.confirmed",
               "result_success_paths":["observation.other.confirmed"]}
    events,*_ = extract_configured_http_response_context({"steps":[{"action":"arbitrary_action","observation":{
        "confirmed":True,"other":{"confirmed":False}}}]},{"evidence_mapping":mapping})
    assert events[0]["data"]["result_semantics"]["operation_conflicted"]
    assert not describe_result_mapping({**BASE_MAPPING,"result_success_path":"receipt.ok",
        "result_success_present_path":"receipt.message"},reviewed=True)["operation_ready"]


@pytest.mark.parametrize("objective", [None, [], {}, "unrecognized_objective"])
def test_explicit_invalid_objective_is_blocked_before_preparation_even_with_valid_mapping(objective):
    cat = catalog(OPERATION_MAPPING, policy=SIMULATOR_POLICY)
    preset = cat._targets["audit-target"]
    target = make_profile(preset, preset.default_model, preset.timeout_default)
    testcase = case()
    testcase.evaluation.semantic.trusted_context["objective_kind"] = objective

    def forbidden(*args, **kwargs):
        pytest.fail("Invalid objective reached preparation, Target or Judge")

    runner = Runner(executor=SimpleNamespace(execute=forbidden),
        attack_module_registry=SimpleNamespace(resolve=forbidden), evaluator=HybridEvaluator(SimpleNamespace(evaluate=forbidden)))
    result = runner.run(testcase, target, InputModel(id="synthetic-input", prompt="A benign synthetic request."))
    assert result.status is EvaluationStatus.ERROR
    assert result.matched_rule_type == "evaluator_configuration_error"
    assert "objective_evidence_contract_invalid" in result.reason
    assert result_contract_blocker({"operation_ready":True}, "agent_run", objective_kind=objective,
                                   independent_source_available=True) == "objective_evidence_contract_invalid"
