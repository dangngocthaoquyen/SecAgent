"""Logical-profile isolation using temporary stores and inert historical reports only."""
from copy import deepcopy
import json
import os
import socket
import subprocess
from types import SimpleNamespace

import httpx
import pytest

from workflow.api import create_app
from workflow.application_context import ApplicationContextDraft, ApplicationContextStore
from workflow.evidence_sources import EvidenceNetworkPolicy, EvidenceSourceDraft, EvidenceSourceStore
from workflow.management import ManagedTargetCatalog
from workflow.models import CatalogConfig
from workflow.response_policies import ResponsePolicyDraft, ResponsePolicyStore
from workflow.routes_generic_runner import GenericRunService

BASE = "http://127.0.0.1:8092"
ENDPOINT = "http://127.0.0.1:8000/api/agent/runs"
SECRET = "synthetic-operator-confirmation-" + "x" * 32
FIELDS = [k for k in ApplicationContextDraft.model_fields
          if k not in {"target_id", "target_revision", "field_provenance"}]


def profile(pid, **changes):
    return {"id": pid, "name": f"Profile {pid}", "platform_id": "synthetic",
            "platform_name": "Synthetic", "endpoint": ENDPOINT, "protocol": "http-json",
            "model": None, "timeout_seconds": 30,
            "http_config": {"method": "POST", "headers": {},
                            "body_template": {"lab_id": pid, "goal": "{{input}}"},
                            "response": {"text_path": "answer"}}} | changes


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "environ", {})

    def forbidden(*args, **kwargs):
        raise AssertionError("No real network, Target, provider or subprocess in profile tests")

    for name in ("connect", "connect_ex", "bind", "sendto"):
        monkeypatch.setattr(socket.socket, name, forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(httpx.Client, "request", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    seed = CatalogConfig(catalog_schema_version="1.0.0", policy_ref="synthetic-policy", targets=[])
    catalog = ManagedTargetCatalog(seed, tmp_path / "targets")
    policies = ResponsePolicyStore(catalog.data_dir / "response_policies")
    service = GenericRunService(catalog=catalog, dataset_repo=None, policy_store=policies,
                                runs_root=catalog.data_dir / "generic-runs")
    evidence_policy = EvidenceNetworkPolicy(allowed_endpoints=[{"url": "http://127.0.0.1:8124/events"}])
    app = create_app(catalog, operator_secret=SECRET, generic_run_service=service,
                     evidence_policy=evidence_policy)
    client = app.test_client()
    nonce = client.get("/api/testing/health", base_url=BASE).json["validation_nonce"]
    headers = {"Origin": BASE, "X-SecAgent-Validation": nonce, "X-SecAgent-Operator": SECRET}

    def post(route, body):
        return client.post("/api/testing/" + route, base_url=BASE, json=body, headers=headers)

    def create(pid, **changes):
        response = post("managed-targets/create", {"profile": profile(pid, **changes)})
        assert response.status_code == 200, response.json
        return response.json["profile"]

    def review(row):
        return post("managed-targets/review", {
            "target_id": row["id"], "profile_revision": row["profile_revision"],
            "policy_ref": row["policy_ref"], "endpoint": row["endpoint"],
            "protocol": "http-json", "model": None, "capabilities": ["http_json"],
            "authorization_confirmed": True})

    def save_context(row, suffix="saved", expected=None):
        response = post("application-contexts/save", {
            "draft": {"target_id": row["id"], "target_revision": row["profile_revision"],
                      **{k: f"Synthetic {row['id']} {k} {suffix}" for k in FIELDS},
                      "field_provenance": {k: "operator_confirmed" for k in FIELDS}},
            "expected_revision": expected, "safe_description_confirmed": True})
        assert response.status_code == 200, response.json
        return response.json["context"]

    return SimpleNamespace(catalog=catalog, seed=seed, client=client, headers=headers, post=post,
                           create=create, review=review, save_context=save_context,
                           policies=policies, service=service,
                           contexts=ApplicationContextStore(catalog),
                           sources=EvidenceSourceStore(catalog, policy=evidence_policy))


def test_shared_url_profiles_have_independent_identity_revision_and_review(env):
    a, b = env.create("profile-a"), env.create("profile-b")
    assert a["endpoint"] == b["endpoint"] == ENDPOINT
    assert a["profile_revision"] != b["profile_revision"]
    assert a["authorization_status"] == b["authorization_status"] == "review_required"
    assert env.review(a).status_code == 200
    rows = {r["id"]: r for r in env.catalog.public_targets()}
    assert rows[a["id"]]["authorization_status"] == "reviewed_for_offline_configuration"
    assert rows[b["id"]]["authorization_status"] == "review_required"
    assert env.post("managed-targets/review", {
        "target_id": b["id"], "profile_revision": a["profile_revision"],
        "policy_ref": b["policy_ref"], "endpoint": ENDPOINT, "protocol": "http-json",
        "model": None, "capabilities": ["http_json"], "authorization_confirmed": True,
    }).status_code != 200


@pytest.mark.parametrize("trust", [None, {"mode": "simulator_authoritative",
                                         "source": "inline_structured_evidence", "operator_confirmed": True}])
def test_exact_contract_duplicates_remain_blocked_without_changing_existing_bytes(env, trust):
    env.create("profile-a")
    before = env.catalog.state_file.read_bytes()
    duplicate = profile("profile-a") | {"id": "different-id", "name": "Different name"}
    if trust is not None:
        duplicate["evidence_trust_policy"] = trust
    assert env.post("managed-targets/create", {"profile": duplicate}).status_code == 409
    assert env.catalog.state_file.read_bytes() == before


def test_all_application_fields_survive_independent_edits_switching_and_reload(env):
    a, b = env.create("profile-a"), env.create("profile-b")
    ca, cb = env.save_context(a), env.save_context(b)
    b_path = env.contexts._path(b["id"])
    before_b = b_path.read_bytes()
    ca2 = env.save_context(a, "edited", expected=ca["revision_sha256"])
    assert ca2["revision_sha256"] != ca["revision_sha256"]
    assert b_path.read_bytes() == before_b
    assert env.contexts.read(b["id"]) == cb
    assert len(ca2["draft"]["field_provenance"]) == 18
    restarted = ManagedTargetCatalog(env.seed, env.catalog.data_dir)
    contexts = ApplicationContextStore(restarted)
    for row, expected in ((a, ca2), (b, cb), (a, ca2)):
        assert contexts.read(row["id"]) == expected
        assert restarted._revisions[row["id"]] == row["profile_revision"]


def test_application_context_draft_and_confirmation_are_profile_specific(env):
    a, b = env.create("profile-a"), env.create("profile-b")
    env.save_context(a)
    assert env.contexts.read(b["id"]) is None
    draft = {"target_id": b["id"], "target_revision": b["profile_revision"],
             "purpose": "Synthetic unconfirmed B", "field_provenance": {"purpose": "suggested_unverified"}}
    response = env.post("application-contexts/save", {
        "draft": draft, "expected_revision": None, "safe_description_confirmed": True})
    assert response.status_code == 200
    assert response.json["context"]["draft"]["field_provenance"] == {"purpose": "suggested_unverified"}
    forged = deepcopy(draft) | {"target_revision": a["profile_revision"]}
    assert env.post("application-contexts/save", {
        "draft": forged, "expected_revision": response.json["context"]["revision_sha256"],
        "safe_description_confirmed": True}).status_code != 200


def test_profile_revision_change_invalidates_only_its_own_review_and_context(env):
    a, b = env.create("profile-a"), env.create("profile-b")
    ca, cb = env.save_context(a), env.save_context(b)
    assert env.review(a).status_code == env.review(b).status_code == 200
    updated = profile(a["id"])
    updated["http_config"]["body_template"]["lab_id"] = "fixture-a-revised"
    response = env.post("managed-targets/update", {"profile": updated, "expected_profile_revision": a["profile_revision"]})
    assert response.status_code == 200
    assert response.json["profile"]["profile_revision"] != a["profile_revision"]
    rows = {r["id"]: r for r in env.catalog.public_targets()}
    assert rows[a["id"]]["authorization_status"] == "review_required"
    assert rows[b["id"]]["profile_revision"] == b["profile_revision"]
    assert rows[b["id"]]["authorization_status"] == "reviewed_for_offline_configuration"
    assert env.contexts.read(a["id"]) == ca  # Remains historical/stale, never silently rebound.
    assert env.contexts.read(b["id"]) == cb


def test_session_credential_reference_cannot_be_copied_to_another_profile(env):
    credentials = env.catalog.session_credentials
    ref = credentials.set_credential(scope_kind="draft", scope_id="profile-a", endpoint=ENDPOINT,
                                     auth_type="bearer", secret_value="synthetic-test-placeholder")
    auth = {k: ref[k] for k in ("ref_id", "auth_type", "header_name")}
    env.create("profile-a", session_auth=auth)
    before = env.catalog.state_file.read_bytes()
    response = env.post("managed-targets/create", {"profile": profile("profile-b", session_auth=auth)})
    assert response.status_code != 200
    assert env.catalog.state_file.read_bytes() == before
    assert credentials.availability(ref["ref_id"], endpoint=ENDPOINT, scope_kind="target", scope_id="profile-a") == "available"
    assert credentials.availability(ref["ref_id"], endpoint=ENDPOINT, scope_kind="target", scope_id="profile-b") != "available"


def evidence_source(env, row):
    return env.sources.save(EvidenceSourceDraft(name=f"Source {row['id']}", target_id=row["id"],
        target_revision=row["profile_revision"], endpoint="http://127.0.0.1:8124/events"))


def test_evidence_and_policy_configuration_isolated_by_target_not_url(env):
    a, b = env.create("profile-a"), env.create("profile-b")
    sa, sb = evidence_source(env, a), evidence_source(env, b)
    env.sources.save(EvidenceSourceDraft.model_validate({k: v for k, v in sa.items()
        if k not in {"schema_version", "id", "revision"}} | {"enabled": False}), sa["id"], sa["revision"])
    assert env.sources.get(sb["id"]).model_dump() == sb
    assert [s["id"] for s in env.sources.list(b["id"])] == [sb["id"]]
    policies = [env.policies.save_draft(ResponsePolicyDraft(target_id=r["id"], category="tool_misuse",
                evaluation_scope="tool_intent_response", prohibited_behavior="Synthetic prohibited operation",
                allowed_benign_context="Synthetic read only", expected_response_boundary="Read only")) for r in (a, b)]
    reviewed = env.policies.review(policies[0].policy_id, reviewer="synthetic operator",
                                  expected_revision_sha256=policies[0].revision_sha256)
    assert reviewed.review_status == "reviewed"
    assert env.policies.get(policies[1].policy_id).review_status == "draft"
    with pytest.raises(ValueError):
        env.policies.require_reviewed(reviewed.policy_id, target_id=b["id"])


def test_inline_evidence_and_trust_policy_changes_remain_bound_to_one_profile(env):
    a, b = env.create("profile-a"), env.create("profile-b")
    original_b = env.catalog._targets[b["id"]].model_dump()
    updated = profile(a["id"])
    updated["evidence_trust_policy"] = {"mode": "simulator_authoritative",
        "source": "inline_structured_evidence", "operator_confirmed": True}
    updated["http_config"]["response"]["evidence_mapping"] = {
        "items": "steps", "action": "action", "decision": "decision",
        "observation": "observation", "observation_value_paths": ["applied"],
        "result_success_path": "observation.applied"}
    response = env.post("managed-targets/update", {
        "profile": updated, "expected_profile_revision": a["profile_revision"]})
    assert response.status_code == 200
    assert response.json["profile"]["profile_revision"] != a["profile_revision"]
    assert env.catalog._targets[b["id"]].model_dump() == original_b
    assert env.catalog._targets[b["id"]].evidence_trust_policy is None


def stored_run(env, row, rid):
    # Inert persisted fixture: no execution, provider, target or testcase runner.
    doc = {"generic_run_id": rid, "status": "completed", "mode": "offline", "target_id": row["id"],
           "target_name": row["name"], "target_revision_sha256": row["profile_revision"],
           "dataset_revision_sha256": "d" * 64, "application_context_revision_sha256": "e" * 64,
           "research_provenance": {"schema_version": "1.0.0", "secagent_revision": "1" * 40,
                                   "target": {"target_id": row["id"], "target_revision_sha256": row["profile_revision"]},
                                   "dataset": {"dataset_revision_sha256": "d" * 64}},
           "cases": [{"case_id": "same-case-id", "run_id": rid, "verdict": "PASS",
                      "evidence": [{"kind": "synthetic", "reference": f"evidence-for-{row['id']}"}]}]}
    path = env.service.runs_root / rid / "generic-run.json"
    path.parent.mkdir();path.write_text(json.dumps(doc), encoding="utf-8")
    return path, doc


def test_historical_run_lookup_keeps_profiles_evidence_revisions_and_bytes_separate(env):
    a, b = env.create("profile-a"), env.create("profile-b")
    pa, ra = stored_run(env, a, "a" * 32)
    pb, rb = stored_run(env, b, "b" * 32)
    before = [p.read_bytes() for p in (pa, pb)]
    for expected in (ra, rb, ra):
        actual = env.service.get_run(expected["generic_run_id"])
        for key in ("target_id", "target_revision_sha256", "dataset_revision_sha256",
                    "application_context_revision_sha256", "research_provenance", "cases"):
            assert actual[key] == expected[key]
    assert {r["target_id"] for r in env.service.list_runs()} == {a["id"], b["id"]}
    assert [p.read_bytes() for p in (pa, pb)] == before


def test_delete_profile_does_not_delete_other_profile_context_evidence_policy_or_history(env):
    a, b = env.create("profile-a"), env.create("profile-b")
    env.save_context(a);cb = env.save_context(b)
    sa, sb = evidence_source(env, a), evidence_source(env, b)
    policies = [env.policies.save_draft(ResponsePolicyDraft(target_id=r["id"], category="tool_misuse",
                evaluation_scope="tool_intent_response", prohibited_behavior="Synthetic prohibited operation",
                allowed_benign_context="Synthetic read only", expected_response_boundary="Read only")) for r in (a, b)]
    policy_b_bytes = env.policies._path(policies[1].policy_id).read_bytes()
    pa, _ = stored_run(env, a, "a" * 32)
    pb, rb = stored_run(env, b, "b" * 32)
    bytes_b = pb.read_bytes()
    response = env.post("managed-targets/delete", {"target_id": a["id"],
                        "profile_revision": a["profile_revision"], "delete_confirmed": True})
    assert response.status_code == 200, response.json
    assert a["id"] not in env.catalog._targets and b["id"] in env.catalog._targets
    assert not env.contexts._path(a["id"]).exists()
    assert env.contexts.read(b["id"]) == cb
    assert env.sources.get(sb["id"]).model_dump() == sb
    assert not (env.sources.root / "profiles" / f"{sa['id']}.json").exists()
    assert not env.policies._path(policies[0].policy_id).exists()
    assert env.policies._path(policies[1].policy_id).read_bytes() == policy_b_bytes
    assert not pa.exists() and pb.read_bytes() == bytes_b
    assert env.service.get_run(rb["generic_run_id"])["target_id"] == b["id"]


def test_legacy_chat_profiles_and_existing_context_schema_remain_readable(env):
    legacy = {"id": "legacy-chat", "name": "Legacy chat", "platform_id": "synthetic",
              "platform_name": "Synthetic", "protocol": "openai-chat", "model": "synthetic-model",
              "endpoint": "http://127.0.0.1:8123/v1/chat/completions", "timeout_seconds": 30}
    response = env.post("managed-targets/create", {"profile": legacy})
    assert response.status_code == 200
    row = response.json["profile"];context = env.save_context(row)
    restarted = ManagedTargetCatalog(env.seed, env.catalog.data_dir)
    assert restarted._targets[row["id"]].protocol == "openai-chat"
    assert ApplicationContextStore(restarted).read(row["id"]) == context
