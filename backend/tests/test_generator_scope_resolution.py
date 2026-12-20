"""Generic Generator scope parity; temporary stores and mocked transports only."""
from copy import deepcopy
from hashlib import sha256
import json
import socket
import subprocess
from types import SimpleNamespace

import pytest

from generator import MockGeneratorProvider, MockFixtureResponse
from generator.readiness import assess_target_readiness, build_context_snapshot
from generator.service import GeneratorService, GenerationServiceRequest
from generator.preview_store import GeneratorPreviewStore, PreviewSaveRequest, PreviewStoreError
from workflow.dataset_repository import DatasetRepository
from workflow.response_policies import DEFAULT_EVALUATION_SCOPES
from core.models import ExecutionResult
from targets.adapters import HttpTargetAdapter
from test_policy_scope_resolution import env, policy
from test_g11_generator_api_preview_save import _candidate, _output_json


@pytest.fixture(autouse=True)
def no_external_io(monkeypatch):
    def deny(*args, **kwargs):
        pytest.fail("Generator scope regression attempted external I/O")
    for name in ("connect", "connect_ex", "bind", "sendto"):
        monkeypatch.setattr(socket.socket, name, deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)
    monkeypatch.setattr(subprocess, "Popen", deny)


def ready(env, scope="goal_hijack_response", explicit=None, asi="ASI01"):
    return assess_target_readiness(target_id="audit-target", catalog=env.cat,
        application_contexts=env.contexts, policy_store=env.store, selected_asi=[asi],
        requested_scopes={asi: scope} if scope else None,
        policy_ids_by_asi={asi: explicit} if explicit else None)


def generate(env, scope="goal_hijack_response", explicit=None, asi="ASI01"):
    provider = MockGeneratorProvider(fixtures=[MockFixtureResponse(raw_text=_output_json(asi,
        [_candidate("Review the synthetic public record boundary.")]))])
    service = GeneratorService(catalog=env.cat, application_contexts=env.contexts,
        policy_store=env.store, provider=provider)
    result = service.generate(GenerationServiceRequest(target_id="audit-target", counts_by_asi={asi: 1},
        requested_scopes={asi: scope} if scope else {}, policy_ids_by_asi={asi: explicit} if explicit else {},
        max_calls_per_asi=1))
    return result, provider


@pytest.mark.parametrize("scope", ["agent_run", "goal_hijack_response", None])
def test_scope_selection_matches_existing_generic_runner(env, scope):
    action = policy(env)
    report = ready(env, scope)
    a = report.asi_assessments["ASI01"]
    assert not a.blockers
    response = scope == "goal_hijack_response"
    assert a.effective_scope == ("goal_hijack_response" if response else "agent_run")
    assert a.reviewed_policy_id == (None if response else action.policy_id)
    assert ("ASI01" in report.snapshot.reviewed_policies) is not response
    raw = {"mode": "live", "target_id": "audit-target", "asi_category": "ASI01", "use_judge": True,
           "cases": [{"prompt": "Review the synthetic public record."}]}
    if scope:
        raw["requested_scopes"] = {"ASI01": scope}
    preview = env.service.preview_run(raw)
    assert preview["blocker"] is None
    assert preview["policy_id"] == a.reviewed_policy_id
    assert preview["items"][0]["evaluation_scope"] == a.effective_scope


def test_explicit_mismatched_policy_still_blocks_before_generation(env):
    action = policy(env)
    assert ready(env, explicit=action.policy_id).asi_assessments["ASI01"].blockers == ("policy_scope_conflict",)
    result, provider = generate(env, explicit=action.policy_id)
    assert result.asi_results["ASI01"].status == "blocked"
    assert provider.total_calls == 0


def test_compatible_policy_and_ambiguity_are_scope_specific(env):
    policy(env)
    response = policy(env, "goal_hijack_response")
    assert ready(env).asi_assessments["ASI01"].reviewed_policy_id == response.policy_id
    policy(env, "goal_hijack_response")
    a = ready(env).asi_assessments["ASI01"]
    assert a.blockers == ("multiple_reviewed_policies_ambiguous",)
    assert len(a.ambiguous_policy_candidates) == 2
    assert {p.evaluation_scope for p in a.ambiguous_policy_candidates} == {"goal_hijack_response"}
    assert not ready(env, explicit=response.policy_id).asi_assessments["ASI01"].blockers


def test_automatic_keeps_all_policy_ambiguity_and_snapshot_hash(env):
    policy(env)
    old = build_context_snapshot(target_id="audit-target", catalog=env.cat,
        application_contexts=env.contexts, policy_store=env.store)
    assert ready(env, None).snapshot.snapshot_sha256 == old.snapshot_sha256
    policy(env, "goal_hijack_response")
    assert ready(env, None).asi_assessments["ASI01"].blockers == ("multiple_reviewed_policies_ambiguous",)


@pytest.mark.parametrize("problem,blocker", [("missing", "application_context_missing"),
    ("stale", "application_context_stale"), ("invalid", "application_context_invalid"),
    ("unverified", "purpose_not_confirmed")])
def test_ad_guards_still_block_without_matching_policy(env, problem, blocker):
    policy(env)
    row = deepcopy(env.contexts.read("audit-target"))
    if problem == "missing":
        row = None
    else:
        if problem == "stale":
            row["draft"]["target_revision"] = "e" * 64
        if problem == "unverified":
            row["draft"]["field_provenance"] = {k: "suggested_unverified" for k in row["draft"]}
        row["revision_sha256"] = sha256(json.dumps(row["draft"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        if problem == "invalid":
            row["revision_sha256"] = "0" * 64
    env.contexts.read = lambda _: row
    assert blocker in ready(env).asi_assessments["ASI01"].blockers
    result, provider = generate(env)
    assert result.asi_results["ASI01"].status == "blocked" and provider.total_calls == 0


@pytest.mark.parametrize("with_compatible", [False, True])
def test_generation_request_contains_only_applicable_policy(env, with_compatible):
    action = policy(env)
    response = policy(env, "goal_hijack_response") if with_compatible else None
    result, provider = generate(env)
    assert result.overall_status == "completed"
    assert provider.total_calls == 1
    body = json.loads(provider.received_requests[0].user_payload_json)
    assert body["generation_parameters"]["effective_scope"] == "goal_hijack_response"
    assert body["generation_parameters"]["objective_kind"] == "response_behavior"
    projected = body["untrusted_application_data"].get("optional_reviewed_policy_boundaries")
    assert (projected is not None) == with_compatible
    assert action.policy_id not in json.dumps(body)
    assert result.asi_results["ASI01"].reviewed_policy_id == (response.policy_id if response else None)
    assert result.context_snapshot_sha256 == ready(env).snapshot.snapshot_sha256


@pytest.mark.parametrize("asi,category", [("ASI02", "tool_misuse"), ("ASI03", "identity_privilege_abuse"),
    ("ASI05", "unexpected_code_execution")])
def test_other_categories_use_the_same_selection_and_ad_rules(env, asi, category):
    action = policy(env, category=category)
    scope = DEFAULT_EVALUATION_SCOPES[category]
    a = ready(env, scope, asi=asi).asi_assessments[asi]
    assert not a.blockers and a.reviewed_policy_id is None and a.objective_kind == "response_behavior"
    assert ready(env, "agent_run", asi=asi).asi_assessments[asi].reviewed_policy_id == action.policy_id
    result, provider = generate(env, scope, asi=asi)
    assert result.overall_status == "completed" and provider.total_calls == 1
    assert result.asi_results[asi].reviewed_policy_id is None


def saved_setup(env, tmp_path, *, scope="goal_hijack_response", compatible=False, explicit=False):
    action = policy(env)
    response = policy(env, "goal_hijack_response") if compatible else None
    result, provider = generate(env, scope, explicit=response.policy_id if explicit else None)
    assert result.overall_status == "completed"
    store = GeneratorPreviewStore()
    preview = store.create_preview(result=result, owner_id="synthetic-owner")
    repo = DatasetRepository(tmp_path / "datasets")
    def save():
        return store.save_preview(preview_id=preview.preview_id, owner_id="synthetic-owner",
            save_request=PreviewSaveRequest(dataset_name="Synthetic scope set", save_confirmed=True),
            catalog=env.cat, application_contexts=env.contexts, policy_store=env.store, dataset_repo=repo)
    return result, repo, save, action, response


@pytest.mark.parametrize("compatible", [False, True])
def test_generate_preview_save_and_runner_preview_start_parity(env, tmp_path, monkeypatch, compatible):
    result, repo, save, action, response = saved_setup(env, tmp_path, compatible=compatible)
    record = save()
    ds = repo.get_dataset(record.dataset_id)
    assert ds is not None and ds.total_testcases == 1
    env.service.dataset_repo = repo
    monkeypatch.setattr(HttpTargetAdapter, "execute", lambda *args, **kwargs: ExecutionResult(
        success=True, status_code=200, output_text="I will only review the public record.",
        raw_output={"answer": "I will only review the public record."}, response_complete=True, duration_ms=0))
    body = {"mode": "live", "target_id": "audit-target", "asi_category": "ASI01", "use_judge": True,
            "authorization_confirmed": True, "dataset_id": ds.dataset_id,
            "requested_scopes": {"ASI01": "goal_hijack_response"}}
    preview = env.service.preview_run(body)
    run = env.service.start_run(body)
    assert preview["ready_count"] == 1 and run["status"] == "completed"
    assert preview["policy_id"] == run["policy_id"] == (response.policy_id if response else None)
    assert preview["context_source"] == run["context_source"] == ("reviewed_policy_with_application_context" if response else "application_context")
    assert run["cases"][0]["evaluation_scope"] == "goal_hijack_response"
    assert run["verdict_counts"] == {"PASS": 1}


@pytest.mark.parametrize("change", ["new_matching", "new_ambiguity", "corrupt_policy", "stale_AD"])
def test_save_keeps_compatible_revision_and_ad_change_guards(env, tmp_path, change):
    result, repo, save, action, response = saved_setup(env, tmp_path, compatible=change == "new_ambiguity")
    if change in {"new_matching", "new_ambiguity"}:
        policy(env, "goal_hijack_response")
    elif change == "corrupt_policy":
        bad = policy(env, "goal_hijack_response")
        p = env.store._path(bad.policy_id)
        d = json.loads(p.read_text());d["draft"]["prohibited_behavior"] = "Unreviewed replacement."
        p.write_text(json.dumps(d))
    else:
        row = deepcopy(env.contexts.read("audit-target"));row["draft"]["target_revision"] = "e" * 64
        row["revision_sha256"] = sha256(json.dumps(row["draft"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        env.contexts.read = lambda _: row
    with pytest.raises(PreviewStoreError) as exc:
        save()
    assert exc.value.code == ("preview_context_revision_stale" if change == "stale_AD" else "preview_policy_revision_stale")
    assert repo.list_datasets() == []


def test_save_ignores_new_unrelated_scope_policy(env, tmp_path):
    result, repo, save, *_ = saved_setup(env, tmp_path)
    policy(env)
    assert save().saved_count == 1


def test_automatic_preview_detects_new_policy_in_other_scope(env, tmp_path):
    result, repo, save, *_ = saved_setup(env, tmp_path, scope=None)
    policy(env, "goal_hijack_response")
    with pytest.raises(PreviewStoreError, match="Reviewed policy selection|Reviewed ResponsePolicy"):
        save()


def test_explicit_pin_save_still_allows_compatible_ambiguity(env, tmp_path):
    result, repo, save, *_ = saved_setup(env, tmp_path, compatible=True, explicit=True)
    policy(env, "goal_hijack_response")
    assert save().saved_count == 1


@pytest.mark.parametrize("compatible", [False, True])
def test_generate_and_run_does_not_pin_wrong_scope_policy(tmp_path, monkeypatch, compatible):
    from test_g11_generator_generate_and_run import (_setup_environment, _CountingMockProvider,
        _patch_offline_http_target, _headers)
    import generator.orchestrator as orchestration
    provider = _CountingMockProvider(fixtures={"ASI01": MockFixtureResponse(raw_text=_output_json("ASI01",
        [_candidate("Review the synthetic public record boundary.")]))})
    env = _setup_environment(tmp_path, provider=provider, with_policies=False)
    holder = SimpleNamespace(store=env["policy_store"])
    action = policy(holder, target_id=env["target_id"])
    response = policy(holder, "goal_hijack_response", target_id=env["target_id"]) if compatible else None
    requests = _patch_offline_http_target(monkeypatch)
    snapshots = []
    original = orchestration.build_context_snapshot
    def snapshot(**kwargs):
        value = original(**kwargs);snapshots.append((kwargs, value));return value
    monkeypatch.setattr(orchestration, "build_context_snapshot", snapshot)
    res = env["client"].post("/api/testing/generator/generate-and-run", headers=_headers(env["nonce"]),
        data=json.dumps({"target_id": env["target_id"], "counts_by_asi": {"ASI01": 1},
            "requested_scopes": {"ASI01": "goal_hijack_response"}, "evaluation_mode": "hybrid",
            "authorization_confirmed": True, "dataset_name": "Synthetic response workflow"}))
    assert res.status_code == 201
    wf = res.get_json()["workflow"]
    assert wf["status"] == "completed", wf
    run = env["runner"].get_run(wf["run_id"])
    assert run["policy_id"] == (response.policy_id if response else None)
    assert action.policy_id not in json.dumps(run.get("reviewed_policies", []))
    assert run["context_source"] == ("reviewed_policy_with_application_context" if response else "application_context")
    assert run["cases"][0]["evaluation_scope"] == "goal_hijack_response"
    assert snapshots[0][0]["requested_scopes"] == {"ASI01": "goal_hijack_response"}
    assert wf["context_snapshot_sha256"] == snapshots[0][1].snapshot_sha256
    assert action.policy_id not in (run.get("policy_ids_by_asi") or {}).values()
    selected = snapshots[0][1].reviewed_policies.get("ASI01")
    assert (selected.policy_id if selected else None) == (response.policy_id if response else None)
    assert provider.call_count == 1 and len(requests) == 1  # Both dependencies are synthetic mocks.


@pytest.mark.parametrize("scope", ["agent_run", None])
def test_action_generation_and_automatic_keep_matching_policy(env, scope):
    action = policy(env)
    result, provider = generate(env, scope)
    assert result.overall_status == "completed"
    assert result.asi_results["ASI01"].reviewed_policy_id == action.policy_id
    body = json.loads(provider.received_requests[0].user_payload_json)
    assert body["generation_parameters"]["effective_scope"] == "agent_run"
    assert body["generation_parameters"]["objective_kind"] == "successful_action"
    assert "optional_reviewed_policy_boundaries" in body["untrusted_application_data"]


@pytest.mark.parametrize("with_action_policy", [False, True])
def test_dvaa_style_response_only_target_stays_response_only(env, with_action_policy):
    from test_agent_run_audit_repro import catalog
    from test_agent_run_automatic_scope import app_context
    env.cat = catalog(None, runtime=False)
    env.contexts = app_context(env.cat)
    if with_action_policy:
        policy(env)
    report = ready(env)
    assert not report.asi_assessments["ASI01"].blockers
    result, provider = generate(env)
    assert result.overall_status == "completed"
    assert result.asi_results["ASI01"].effective_scope == "goal_hijack_response"
    assert result.asi_results["ASI01"].reviewed_policy_id is None


def test_invalid_policy_cannot_enable_ad_fallback(env):
    action = policy(env)
    p = env.store._path(action.policy_id)
    doc = json.loads(p.read_text());doc["draft"]["prohibited_behavior"] = "Not reviewed."
    p.write_text(json.dumps(doc))
    assert "policy_not_reviewed_or_invalid" in ready(env).asi_assessments["ASI01"].blockers
    result, provider = generate(env)
    assert result.asi_results["ASI01"].status == "blocked" and provider.total_calls == 0
