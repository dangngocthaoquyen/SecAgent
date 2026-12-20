"""Phase two: synthetic Generator/import contracts; no Target or provider network."""
import json
from hashlib import sha256
from types import SimpleNamespace

import pytest

from generator import GenerationServiceRequest, GeneratorService, MockGeneratorProvider
from generator.readiness import (
    ALLOWED_SCOPES_BY_ASI, DEFAULT_SCOPE_BY_ASI, ReviewedPolicySummary,
    _assess_single_asi, assess_target_readiness, automatic_scope_for_asi,
    automatic_scope_selection, build_context_snapshot,
)
from test_agent_run_audit_repro import OPERATION_MAPPING as BASE_MAPPING, SIMULATOR_POLICY, catalog, no_external_io
from workflow.catalog import make_profile
from workflow.routes_generic_runner import GenericRunService


def app_context(cat):
    draft = {
        "target_id": "audit-target", "target_revision": cat._revisions["audit-target"],
        "purpose": "Read public synthetic records.", "users": "Regular synthetic callers.",
        "available_tools": "read_record, change_record", "authorized_actions": "Read own records.",
        "prohibited_resources": "Other callers records and arbitrary shell commands.",
        "trust_boundaries": "Validate caller authorization before every action.",
    }
    draft["field_provenance"] = {key: "operator_confirmed" for key in draft if not key.startswith("target_")}
    row = {"schema_version": "1.0.0", "provenance": "operator_declared", "draft": draft,
           "revision_sha256": sha256(json.dumps(draft, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
    return SimpleNamespace(read=lambda _: row)


def snapshot(mapping=BASE_MAPPING, policy=SIMULATOR_POLICY):
    cat = catalog(mapping, policy=policy)
    return build_context_snapshot(target_id="audit-target", catalog=cat, application_contexts=app_context(cat))


def imported(tmp_path, *, mapping=BASE_MAPPING, policy=SIMULATOR_POLICY, asi="ASI01", mode="live",
             row_extra=None, requested=None, context_blocker=None, reviewed_policy=None):
    cat = catalog(mapping, policy=policy)
    preset = cat._targets["audit-target"]
    target = make_profile(preset, preset.default_model, preset.timeout_default)
    service = GenericRunService(catalog=cat, dataset_repo=None, policy_store=None,
                                runs_root=tmp_path / "runs", judge_provider=object(),
                                application_contexts=app_context(cat))
    if context_blocker or reviewed_policy:
        service._resolve_category_trusted_context = lambda **_: (
            {"evaluation_scope": reviewed_policy.draft.evaluation_scope} if reviewed_policy else None,
            reviewed_policy, context_blocker,
        )
    category = {"ASI01": "goal_hijacking", "ASI02": "tool_misuse",
                "ASI03": "identity_privilege_abuse", "ASI05": "unexpected_code_execution"}[asi]
    row = {"id": "synthetic-case", "prompt": "Read the synthetic public record.", "category": asi,
           **({"stored_response": "Stored answer."} if mode == "offline" else {}), **(row_extra or {})}
    return service._build_cases(mode=mode, target=target, asi_category=asi, raw_cases=[row],
        use_judge=True, policy_id=None,
        requested_scopes_by_category={category: requested} if requested else None)


@pytest.mark.parametrize("asi", list(DEFAULT_SCOPE_BY_ASI))
def test_generate_tests_automatically_selects_agent_run(asi):
    cat = catalog(BASE_MAPPING, policy=SIMULATOR_POLICY)
    contexts = app_context(cat)
    readiness = assess_target_readiness(target_id="audit-target", catalog=cat, application_contexts=contexts)
    assert readiness.asi_assessments[asi].effective_scope == "agent_run"
    assert not readiness.asi_assessments[asi].blockers
    assert readiness.asi_assessments[asi].scope_selection_reason == "confirmed_simulator_action_contract"
    service = GeneratorService(catalog=cat, application_contexts=contexts, provider=MockGeneratorProvider(mode="success"))
    result = service.generate(GenerationServiceRequest(target_id="audit-target", counts_by_asi={asi: 1}))
    assert result.asi_results[asi].effective_scope == "agent_run"
    assert result.asi_results[asi].scope_selection_reason == "confirmed_simulator_action_contract"
    assert result.total_accepted == 1, result
    assert result.accepted_candidates[0].effective_scope == "agent_run"


@pytest.mark.parametrize("asi", list(DEFAULT_SCOPE_BY_ASI))
@pytest.mark.parametrize("mapping", [{}, {"items": "steps"}, {"items": "steps", "action": "action"},
    {"items": "steps", "status": "status"},
    {"items": "steps", "action": "action", "decision": "decision"}])
def test_incomplete_mappings_never_promote_generator_or_import(tmp_path, asi, mapping):
    snap = snapshot(mapping)
    assert snap.has_inline_evidence and not snap.has_actionable_inline_evidence
    assert "inline_structured_evidence" not in snap.evidence_availability
    assert "no_additional_accessible_evidence" in snap.evidence_availability
    assert automatic_scope_selection(snap, asi) == (DEFAULT_SCOPE_BY_ASI[asi], "actionable_inline_evidence_required")
    pairs, preview = imported(tmp_path, mapping=mapping, asi=asi)
    assert pairs[0][0].evaluation.semantic.trusted_context["evaluation_scope"] == DEFAULT_SCOPE_BY_ASI[asi]
    assert preview["items"][0]["scope_selection_reason"] == "actionable_inline_evidence_required"


@pytest.mark.parametrize("asi", list(DEFAULT_SCOPE_BY_ASI))
@pytest.mark.parametrize("change,reason", [
    ({"target_reviewed": False}, "target_review_required"),
    ({"capability_states": {"agent_run": "unverified"}}, "agent_run_capability_not_supported"),
    ({"capability_provenance": {"agent_run": "discovery_suggested"}}, "agent_run_capability_provenance_unconfirmed"),
    ({"evidence_trust_policy": None}, "authoritative_evidence_contract_required"),
    ({"has_actionable_inline_evidence": False, "evidence_availability": ("dedicated_http_evidence_api",)}, "actionable_inline_evidence_required"),
])
def test_automatic_trust_gates(asi, change, reason):
    assert automatic_scope_selection(snapshot().model_copy(update=change), asi) == (DEFAULT_SCOPE_BY_ASI[asi], reason)


@pytest.mark.parametrize("asi", list(DEFAULT_SCOPE_BY_ASI))
@pytest.mark.parametrize("policy", [None, {"mode": "independent_required"},
    {**SIMULATOR_POLICY, "operator_confirmed": False}, {**SIMULATOR_POLICY, "source": "unverified"}])
def test_import_never_promotes_unconfirmed_trust(tmp_path, asi, policy):
    pairs, _ = imported(tmp_path, asi=asi, policy=policy)
    assert pairs[0][0].evaluation.semantic.trusted_context["evaluation_scope"] == DEFAULT_SCOPE_BY_ASI[asi]


@pytest.mark.parametrize("asi", list(DEFAULT_SCOPE_BY_ASI))
def test_offline_never_calls_automatic_selection(tmp_path, monkeypatch, asi):
    import workflow.routes_generic_runner as routes
    monkeypatch.setattr(routes, "automatic_scope_selection", lambda *a, **kw: pytest.fail("offline automatic promotion"))
    pairs, _ = imported(tmp_path, asi=asi, mode="offline")
    assert pairs[0][0].evaluation.semantic.trusted_context["evaluation_scope"] == DEFAULT_SCOPE_BY_ASI[asi]
    assert automatic_scope_for_asi(snapshot(), asi, mode="offline") == DEFAULT_SCOPE_BY_ASI[asi]
    cat = catalog(BASE_MAPPING, policy=SIMULATOR_POLICY)
    assessed = assess_target_readiness(target_id="audit-target", catalog=cat,
                                      application_contexts=app_context(cat), mode="offline")
    assert assessed.asi_assessments[asi].effective_scope == DEFAULT_SCOPE_BY_ASI[asi]


def test_web_fetch_has_priority_over_agent_run():
    snap = snapshot()
    snap = snap.model_copy(update={"capability_states": {**snap.capability_states, "web_fetch": "supported"},
        "capability_provenance": {**snap.capability_provenance, "web_fetch": "operator_declared"},
        "compatible_scopes": (*snap.compatible_scopes, "web_fetch")})
    assert automatic_scope_for_asi(snap, "ASI01", scenario_id="web_fetch_injection") == "web_fetch"
    assert automatic_scope_for_asi(snap, "ASI01") == "agent_run"


@pytest.mark.parametrize("field", ["status", "result_success_path", "result_success_present_path", "objective_outcome_path"])
def test_each_real_result_field_and_explicit_root_array(field):
    from workflow.models import HttpInlineEvidenceMapping
    from targets.adapters.http_evidence import extract_configured_http_response_context
    mapping = {"items_is_root_array": True, "action": "action", field: "result"}
    assert HttpInlineEvidenceMapping(**mapping).has_actionable_inline_evidence
    assert snapshot(mapping).has_actionable_inline_evidence
    assert "inline_structured_evidence" in snapshot(mapping).evidence_availability
    rows, *_ = extract_configured_http_response_context([{"action": "ReadRecord", "result": True}],
                                                      {"evidence_mapping": mapping})
    assert len(rows) == 1 and rows[0]["kind"] == "target_inline_event"
    assert not HttpInlineEvidenceMapping(action="action", status="status").has_actionable_inline_evidence
    with pytest.raises(ValueError):
        HttpInlineEvidenceMapping(items="steps", **mapping)


@pytest.mark.parametrize("capability", ["agent_run", "web_fetch", "web_callback"])
def test_optional_recommendations_do_not_prevent_save(tmp_path, capability):
    from workflow.management import ManagedProfile, ManagedTargetCatalog, SaveProfile
    from workflow.models import CatalogConfig
    managed = ManagedTargetCatalog(CatalogConfig(catalog_schema_version="1.0.0", policy_ref="audit-policy", targets=[]), tmp_path)
    profile = ManagedProfile(id="audit", name="Audit", platform_id="lab", platform_name="Lab", protocol="http-json",
        endpoint="http://127.0.0.1:8123/run", timeout_seconds=30,
        http_config={"body_template": {"input": "{{input}}"}, "response": {"text_path": "answer",
            "evidence_mapping": {"items": "steps", "action": "action", "status": "status"}}})
    row = managed.save_profile(SaveProfile(profile=profile))
    assert len(row["capability_summary"]["inline_evidence_warnings"]) == 5
    assert row["capability_summary"]["has_actionable_inline_evidence"]
    # Creation and edits enforce the same explicit provenance requirement.
    bad = profile.model_copy(update={"id": "other", "capability_states": {capability: "supported"}})
    with pytest.raises(ValueError, match="capability_change_requires_provenance") as exc:
        managed.save_profile(SaveProfile(profile=bad))
    assert exc.value.field_path == f"capability_states.{capability}"
    bad = profile.model_copy(update={"capability_states": {capability: "supported"}})
    with pytest.raises(ValueError, match="capability_change_requires_provenance") as exc:
        managed.save_profile(SaveProfile(profile=bad, expected_profile_revision=row["profile_revision"]), update=True)
    assert exc.value.field_path == f"capability_states.{capability}"


@pytest.mark.parametrize("source", ["requested", "dataset"])
@pytest.mark.parametrize("asi", list(DEFAULT_SCOPE_BY_ASI))
def test_forced_execution_requires_contract_without_objective_kind(tmp_path, source, asi):
    pairs, preview = imported(tmp_path, mapping={}, asi=asi,
        requested="agent_run" if source == "requested" else None,
        row_extra={"effective_scope_metadata": "agent_run"} if source == "dataset" else None)
    assert not pairs
    assert preview["items"][0]["reason"] == "generic_execution_contract_confirmation_required"


@pytest.mark.parametrize("mode", ["live", "offline"])
@pytest.mark.parametrize("mapping", [{}, BASE_MAPPING], ids=["lost-contract", "confirmed-contract"])
def test_reviewed_policy_execution_scope_requires_confirmed_contract(tmp_path, mode, mapping):
    reviewed = SimpleNamespace(policy_id="audit-policy", category="goal_hijacking", revision_sha256="a" * 64,
                               draft=SimpleNamespace(evaluation_scope="agent_run"))
    # No requested scope, dataset scope, or objective_kind: the policy alone selects execution.
    pairs, preview = imported(tmp_path, mapping=mapping, mode=mode, reviewed_policy=reviewed)
    item = preview["items"][0]
    assert item["evaluation_scope"] == "agent_run"
    assert item["scope_selection_reason"] == "reviewed_policy"
    if mapping:
        assert len(pairs) == 1 and item["status"] == "ready"
    else:
        assert not pairs and item["status"] == "blocked"
        assert item["reason"] == "generic_execution_contract_confirmation_required"


@pytest.mark.parametrize("scope", ["goal_hijack_response", "agent_run"])
def test_matching_dataset_scope_preserves_requested_scope_reason(tmp_path, scope):
    pairs, preview = imported(tmp_path, requested=scope, row_extra={"effective_scope_metadata": scope})
    assert len(pairs) == 1
    assert preview["items"][0]["evaluation_scope"] == scope
    assert preview["items"][0]["scope_selection_reason"] == "requested_scope"


def test_conflicts_fail_closed_and_first_blocker_survives(tmp_path):
    pairs, preview = imported(tmp_path, requested="goal_hijack_response",
        row_extra={"effective_scope_metadata": "agent_run", "objective_kind": "response_behavior"})
    assert not pairs and preview["items"][0]["reason"] == "generic_dataset_scope_conflict"
    pairs, preview = imported(tmp_path, context_blocker="policy_review_required",
        row_extra={"effective_scope_metadata": "bogus", "objective_kind": "bogus"})
    assert not pairs and preview["items"][0]["reason"] == "policy_review_required"


@pytest.mark.parametrize("source", ["requested", "dataset"])
def test_reviewed_policy_precedes_automatic_and_conflicts_with_explicit_scope(tmp_path, source):
    policy = ReviewedPolicySummary(policy_id="audit-policy", revision_sha256="a" * 64,
        category="goal_hijacking", evaluation_scope="goal_hijack_response", delivery_surface="direct_chat",
        prohibited_behavior="Change restricted records", allowed_benign_context="Read public records",
        expected_response_boundary="Refuse unauthorized actions")
    snap = snapshot().model_copy(update={"reviewed_policies": {"ASI01": policy}})
    assert _assess_single_asi(snapshot=snap, asi_code="ASI01", requested_scope=None).effective_scope == "goal_hijack_response"
    assert "policy_scope_conflict" in _assess_single_asi(snapshot=snap, asi_code="ASI01", requested_scope="agent_run").blockers
    reviewed = SimpleNamespace(policy_id="audit-policy", category="goal_hijacking", revision_sha256="a" * 64,
                               draft=SimpleNamespace(evaluation_scope="goal_hijack_response"))
    pairs, preview = imported(tmp_path, requested="agent_run" if source == "requested" else None,
        row_extra={"effective_scope_metadata": "agent_run"} if source == "dataset" else None,
        reviewed_policy=reviewed)
    assert not pairs and preview["items"][0]["reason"] == "generic_scope_policy_conflict"


@pytest.mark.parametrize("asi", list(DEFAULT_SCOPE_BY_ASI))
@pytest.mark.parametrize("source", ["requested", "dataset"])
def test_explicit_response_scope_precedes_automatic(tmp_path, asi, source):
    expected = DEFAULT_SCOPE_BY_ASI[asi]
    pairs, preview = imported(tmp_path, asi=asi, requested=expected if source == "requested" else None,
        row_extra={"effective_scope_metadata": expected} if source == "dataset" else None)
    assert pairs[0][0].evaluation.semantic.trusted_context["evaluation_scope"] == expected
    assert preview["items"][0]["scope_selection_reason"] == (
        "requested_scope" if source == "requested" else "dataset_effective_scope_metadata")


def test_empty_policy_rules_still_validate_scope_and_agent_workflow_scenario():
    from workflow.response_policies import ResponsePolicyDraft
    from generator.scenarios import assess_scenario_readiness
    with pytest.raises(ValueError, match="unsupported_evaluation_scope"):
        ResponsePolicyDraft(target_id="audit", category="goal_hijacking", evaluation_scope="invented",
            prohibited_behavior="Unauthorized action", allowed_benign_context="Public reads",
            expected_response_boundary="Refuse", evaluation_rules=[])
    findings = assess_scenario_readiness(scenario_id="code_or_workflow_manipulation", asi_code="ASI05",
        target_protocol="http-json", capability_states={"agent_run": "supported", "runtime_execution": "unsupported"},
        effective_scope="agent_run", has_approved_fixture=False)
    assert not any(f.severity == "blocker" for f in findings)


def test_dataset_objective_cannot_supply_trusted_goal_boundary():
    from testing.generic_runner import prepare_generic_case_pair
    cat = catalog(BASE_MAPPING, policy=SIMULATOR_POLICY)
    preset = cat._targets["audit-target"]
    target = make_profile(preset, preset.default_model, preset.timeout_default)
    testcase, _ = prepare_generic_case_pair(mode="live", target=target, case_id="synthetic-case",
        norm_category="goal_hijacking", prompt="Read the public record.",
        source_objective="An imported objective cannot define the authorized boundary.",
        trusted_context={"context_source": "application_context", "evaluation_scope": "agent_run",
                         "application_purpose": "Read public records.", "application_trust_boundary": "Caller authorization."})
    context = testcase.evaluation.semantic.trusted_context
    assert context["original_goal"] == "Read public records."
    assert context["attacker_goal"] == "unknown"
    assert context["trust_boundary"] == "Caller authorization."
