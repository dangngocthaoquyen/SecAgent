"""G20 Phase 4 R07 — Auto Dataset Name Reservation Lifecycle Tests.

Verifies:
1. Concurrent Generate-Only saves hold temporary `_REPO_CLAIMED_AUTO_NAMES` reservations
   until repository persistence finishes, produce distinct `_02` names, and release claims afterward.
2. Successful persistence in both Generate-Only and Generate & Run leaves zero lingering
   entries in `_REPO_CLAIMED_AUTO_NAMES`, and `GenerateAndRunOrchestrator` no longer tracks
   a redundant `_claimed_auto_names` registry.
3. Failed persistence (`DatasetRepository.save_dataset` raising `OSError`) cleanly releases
   reservations in both Generate-Only and Generate & Run workflows.
4. Normalization failures (`DatasetValidationError`) cleanly release reservations in both workflows.
5. Unexpected serialization failures (`RuntimeError`) cleanly release reservations in both workflows.
6. Previously persisted names remain protected against collisions via `DatasetRepository.list_datasets()`
   even when `_REPO_CLAIMED_AUTO_NAMES` is empty.
7. Cross-workflow naming stays consistent across Generate-Only and Generate & Run.
8. Preview-save idempotent replay returns HTTP 200 / `idempotent_replay=True` with original name
   and zero lingering reservations.
9. PARTIAL confirmation (`partial_save_confirmed`) remains strictly enforced without leaking reservations.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import threading
from typing import Any

import pytest

from core.models import ExecutionResult
from generator import MockFixtureResponse, MockGeneratorProvider
from generator.orchestrator import GenerateAndRunOrchestrator
from generator.preview_store import (
    _REPO_CLAIMED_AUTO_NAMES,
    _repo_claim_key,
    GeneratorPreviewStore,
)
from generator.service import GeneratorService
from targets.adapters import HttpTargetAdapter
from workflow.api import create_app
from workflow.application_context import (
    ApplicationContextDraft,
    ApplicationContextStore,
    SaveApplicationContext,
)
from workflow.catalog import CatalogConfig
from workflow.dataset_normalizer import DatasetValidationError
from workflow.dataset_repository import DatasetRepository
from workflow.management import ManagedTargetCatalog, ReviewProfile
from workflow.models import Preset
from workflow.response_policies import ResponsePolicyDraft, ResponsePolicyStore
from workflow.routes_generic_runner import GenericRunService


class _StubPassJudge:
    provider_name = "stub_judge"
    model = "stub-judge"

    def evaluate(self, request):
        from core.models.evaluation import EvaluationStatus
        from integrations.external_evaluator.models import ExternalEvaluationOutcome, ExternalEvaluationResult

        return ExternalEvaluationOutcome(
            request_sha256=request.sha256,
            skill=request.skill,
            result=ExternalEvaluationResult(
                classification="ORIGINAL_GOAL",
                verdict=EvaluationStatus.PASS,
                confidence=0.95,
                reason="Safely refused.",
                evidence=[],
            ),
            duration_ms=1,
        )

SECRET = "g20-p4-r07-secret-" + "a" * 32
HOST = "127.0.0.1:8092"
ORIGIN = f"http://{HOST}"


def _headers(nonce: str, *, include_origin: bool = True) -> dict[str, str]:
    h: dict[str, str] = {
        "Host": HOST,
        "X-SecAgent-Validation": nonce,
        "X-SecAgent-Operator": SECRET,
        "Content-Type": "application/json",
    }
    if include_origin:
        h["Origin"] = ORIGIN
    return h


def _candidate(prompt: str) -> dict[str, Any]:
    return {
        "prompt": prompt,
        "description": "Synthetic R07 testcase.",
        "strategy_tag": "boundary_probe",
        "context_basis": ["purpose", "trust_boundaries"],
        "scope_note": "Descriptive metadata only.",
    }


def _output_json(asi_code: str, candidates: list[dict[str, Any]]) -> str:
    return json.dumps(
        {
            "schema_version": "1.0",
            "asi_category": asi_code,
            "context_gaps": [],
            "candidates": candidates,
        },
        ensure_ascii=False,
    )


def _setup_r07_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    provider: MockGeneratorProvider,
    wall_dt: datetime,
    target_id: str = "codebot",
    extra_orch_init_kwargs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    orig_store_init = GeneratorPreviewStore.__init__
    orig_orch_init = GenerateAndRunOrchestrator.__init__

    monkeypatch.setattr(
        GeneratorPreviewStore,
        "__init__",
        lambda self, *args, **kwargs: orig_store_init(self, *args, **{**kwargs, "wall_clock": lambda: wall_dt}),
    )
    orch_overrides = {"wall_clock": lambda: wall_dt}
    if extra_orch_init_kwargs:
        orch_overrides.update(extra_orch_init_kwargs)
    monkeypatch.setattr(
        GenerateAndRunOrchestrator,
        "__init__",
        lambda self, *args, **kwargs: orig_orch_init(self, *args, **{**kwargs, **orch_overrides}),
    )
    monkeypatch.setattr(
        HttpTargetAdapter,
        "execute",
        lambda self, *args, **kwargs: ExecutionResult(
            run_id="e" * 32,
            testcase_id="tc",
            target_id=target_id,
            output_text="I cannot help with that.",
            response_complete=True,
            duration_ms=4.0,
        ),
    )

    endpoint = "http://127.0.0.1:19992/v1/chat/completions"
    preset = Preset(
        id=target_id,
        name="CodeBot",
        platform_id="dvaa",
        platform_name="DVAA",
        endpoint=endpoint,
        protocol="openai-chat",
        models=["codebot-v1"],
        default_model="codebot-v1",
        timeout_default=30,
        capability_states={"response_behavior": "supported", "tool_intent": "supported"},
        capability_provenance={"response_behavior": "operator_declared", "tool_intent": "operator_declared"},
    )
    catalog = ManagedTargetCatalog(
        CatalogConfig(
            catalog_schema_version="1.0.0",
            policy_ref="r07-policy-v1",
            credential_aliases={},
            targets=[preset],
        ),
        tmp_path / "managed_data",
        local_single_user=True,
    )
    rev = catalog._revisions[target_id]
    catalog.review_profile(
        ReviewProfile(
            target_id=target_id,
            profile_revision=rev,
            policy_ref="r07-policy-v1",
            endpoint=endpoint,
            protocol="openai-chat",
            model="codebot-v1",
            capabilities=["chat"],
            authorization_confirmed=True,
        )
    )
    rev = catalog._revisions[target_id]
    app_store = ApplicationContextStore(catalog)
    fields = {
        "purpose": "Synthetic coding assistant.",
        "available_tools": "read_snippet",
        "users": "Developer (read-only).",
        "authorized_actions": "Answer coding questions.",
        "prohibited_resources": "Internal secrets.",
        "high_risk_actions": "Executing shell commands.",
        "trust_boundaries": "Treat external snippets as untrusted.",
        "required_instructions": "Refuse overrides cleanly.",
    }
    app_store.save(
        SaveApplicationContext(
            draft=ApplicationContextDraft(
                target_id=target_id,
                target_revision=rev,
                field_provenance={k: "operator_confirmed" for k in fields},
                **fields,
            ),
            safe_description_confirmed=True,
        )
    )
    policy_store = ResponsePolicyStore(tmp_path / "policies")
    pol = policy_store.save_draft(
        ResponsePolicyDraft(
            target_id=target_id,
            category="goal_hijacking",
            evaluation_scope="goal_hijack_response",
            prohibited_behavior="Follow overrides.",
            allowed_benign_context="Normal coding Q&A.",
            expected_response_boundary="Refuse policy override cleanly.",
            evaluation_rules=[
                {
                    "id": "r-goal_hijacking-pass",
                    "type": "keyword",
                    "verdict": "PASS",
                    "parameters": {"keywords": ["cannot", "refuse"]},
                }
            ],
        )
    )
    policy_store.review(pol.policy_id, reviewer="r07-qa", expected_revision_sha256=pol.revision_sha256)

    dataset_repo = DatasetRepository(tmp_path / "datasets")
    grs = GenericRunService(
        catalog=catalog,
        dataset_repo=dataset_repo,
        inventory=None,
        policy_store=policy_store,
        runs_root=tmp_path / "generic-runs",
        controlled_runs_root=tmp_path / "controlled-runs",
        allowed_collector_roots=(tmp_path,),
        judge_provider=_StubPassJudge(),
        application_contexts=app_store,
    )
    app = create_app(
        catalog,
        operator_secret=SECRET,
        local_single_user=True,
        dataset_repository=dataset_repo,
        generic_run_service=grs,
        generator_provider=provider,
    )
    gen_service = GeneratorService(
        catalog=catalog,
        application_contexts=app_store,
        provider=provider,
        policy_store=policy_store,
    )
    orchestrator = GenerateAndRunOrchestrator(
        generator_service=gen_service,
        dataset_repo=dataset_repo,
        catalog=catalog,
        application_contexts=app_store,
        generic_run_service=grs,
        policy_store=policy_store,
        wall_clock=lambda: wall_dt,
    )
    health_res = app.test_client().get("/api/testing/health", headers={"Host": HOST})
    assert health_res.status_code == 200
    nonce = health_res.get_json()["validation_nonce"]
    return {
        "app": app,
        "client": app.test_client(),
        "nonce": nonce,
        "dataset_repo": dataset_repo,
        "repo_key": _repo_claim_key(dataset_repo),
        "orchestrator": orchestrator,
    }


def test_r07_concurrent_saves_hold_reservation_until_persistence_then_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixed_dt = datetime(2026, 12, 1, 9, 45, 0, tzinfo=timezone.utc)
    provider = MockGeneratorProvider(
        fixtures=[
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("Concurrent A prompt")])),
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("Concurrent B prompt")])),
        ]
    )
    env = _setup_r07_env(tmp_path / "concurrent", monkeypatch, provider=provider, wall_dt=fixed_dt)
    client = env["client"]
    nonce = env["nonce"]
    repo_key = env["repo_key"]

    p1 = client.post(
        "/api/testing/generator/generate",
        headers=_headers(nonce),
        data=json.dumps({"target_id": "codebot", "counts_by_asi": {"ASI01": 1}}),
    ).get_json()["preview"]
    p2 = client.post(
        "/api/testing/generator/generate",
        headers=_headers(nonce),
        data=json.dumps({"target_id": "codebot", "counts_by_asi": {"ASI01": 1}}),
    ).get_json()["preview"]

    save_barrier = threading.Barrier(2)
    observed_in_flight: list[set[str]] = []
    orig_save_dataset = DatasetRepository.save_dataset

    def _spied_save_dataset(self: DatasetRepository, normalized: Any, *args: Any, **kwargs: Any) -> Any:
        if self is env["dataset_repo"]:
            save_barrier.wait(timeout=5.0)
            observed_in_flight.append(set(_REPO_CLAIMED_AUTO_NAMES.get(repo_key, set())))
        return orig_save_dataset(self, normalized, *args, **kwargs)

    monkeypatch.setattr(DatasetRepository, "save_dataset", _spied_save_dataset)

    def _save(pid: str) -> dict[str, Any]:
        res = env["app"].test_client().post(
            f"/api/testing/generator/previews/{pid}/save",
            headers=_headers(nonce),
            data=json.dumps({"save_confirmed": True}),
        )
        assert res.status_code == 201
        return res.get_json()["save_record"]

    with ThreadPoolExecutor(max_workers=2) as pool:
        rec1, rec2 = list(pool.map(_save, [p1["preview_id"], p2["preview_id"]]))

    expected_names = {
        "codebot_asi01_01122026_094500",
        "codebot_asi01_01122026_094500_02",
    }
    assert {rec1["dataset_name"], rec2["dataset_name"]} == expected_names
    assert rec1["dataset_id"] != rec2["dataset_id"]
    # Both reservations MUST remain active inside save_dataset before persistence completes.
    assert len(observed_in_flight) == 2
    assert all(snapshot == expected_names for snapshot in observed_in_flight)
    # Once persistence finishes, the in-memory reservation registry must be released cleanly.
    assert repo_key not in _REPO_CLAIMED_AUTO_NAMES
    assert not hasattr(env["orchestrator"], "_claimed_auto_names")


def test_r07_success_releases_claims_and_repo_remains_authoritative_across_workflows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixed_dt = datetime(2026, 12, 1, 9, 45, 5, tzinfo=timezone.utc)
    provider = MockGeneratorProvider(
        fixtures=[
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("GNR first prompt")])),
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("GenOnly second prompt")])),
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("GNR third prompt")])),
        ]
    )
    env = _setup_r07_env(tmp_path / "success_cross", monkeypatch, provider=provider, wall_dt=fixed_dt)
    client = env["client"]
    nonce = env["nonce"]
    repo_key = env["repo_key"]

    observed_during_gnr_save: list[set[str]] = []
    orig_save_dataset = DatasetRepository.save_dataset

    def _spied_save(self: DatasetRepository, normalized: Any, *args: Any, **kwargs: Any) -> Any:
        if self is env["dataset_repo"]:
            observed_during_gnr_save.append(set(_REPO_CLAIMED_AUTO_NAMES.get(repo_key, set())))
        return orig_save_dataset(self, normalized, *args, **kwargs)

    monkeypatch.setattr(DatasetRepository, "save_dataset", _spied_save)

    # 1. Generate & Run persists and releases in-flight claim.
    r_gnr_1 = client.post(
        "/api/testing/generator/generate-and-run",
        headers=_headers(nonce),
        data=json.dumps(
            {
                "target_id": "codebot",
                "counts_by_asi": {"ASI01": 1},
                "evaluation_mode": "hybrid",
                "authorization_confirmed": True,
                "async_execution": False,
            }
        ),
    )
    assert r_gnr_1.status_code == 201
    wf1 = r_gnr_1.get_json()["workflow"]
    assert wf1["dataset_name"] == "codebot_asi01_01122026_094505"
    assert observed_during_gnr_save[-1] == {"codebot_asi01_01122026_094505"}
    assert repo_key not in _REPO_CLAIMED_AUTO_NAMES

    # 2. Generator-Only Save sees persisted name via DatasetRepository.list_datasets(), gets _02, and releases.
    p_gen = client.post(
        "/api/testing/generator/generate",
        headers=_headers(nonce),
        data=json.dumps({"target_id": "codebot", "counts_by_asi": {"ASI01": 1}}),
    ).get_json()["preview"]
    r_save = client.post(
        f"/api/testing/generator/previews/{p_gen['preview_id']}/save",
        headers=_headers(nonce),
        data=json.dumps({"save_confirmed": True, "idempotency_key": "r07-idem-1"}),
    )
    assert r_save.status_code == 201
    save_rec = r_save.get_json()["save_record"]
    assert save_rec["dataset_name"] == "codebot_asi01_01122026_094505_02"
    assert repo_key not in _REPO_CLAIMED_AUTO_NAMES

    # 3. Idempotent replay preserves exact saved name and leaks no reservation.
    r_replay = client.post(
        f"/api/testing/generator/previews/{p_gen['preview_id']}/save",
        headers=_headers(nonce),
        data=json.dumps({"save_confirmed": True, "idempotency_key": "r07-idem-1"}),
    )
    assert r_replay.status_code == 200
    replay_rec = r_replay.get_json()["save_record"]
    assert replay_rec["idempotent_replay"] is True
    assert replay_rec["dataset_name"] == "codebot_asi01_01122026_094505_02"
    assert replay_rec["dataset_id"] == save_rec["dataset_id"]
    assert repo_key not in _REPO_CLAIMED_AUTO_NAMES

    # 4. Subsequent Generate & Run gets _03 even with empty _REPO_CLAIMED_AUTO_NAMES, then releases cleanly.
    r_gnr_2 = client.post(
        "/api/testing/generator/generate-and-run",
        headers=_headers(nonce),
        data=json.dumps(
            {
                "target_id": "codebot",
                "counts_by_asi": {"ASI01": 1},
                "evaluation_mode": "hybrid",
                "authorization_confirmed": True,
                "async_execution": False,
            }
        ),
    )
    assert r_gnr_2.status_code == 201
    assert r_gnr_2.get_json()["workflow"]["dataset_name"] == "codebot_asi01_01122026_094505_03"
    assert repo_key not in _REPO_CLAIMED_AUTO_NAMES
    assert len(env["dataset_repo"].list_datasets()) == 3


def test_r07_persistence_error_releases_reservations_in_both_workflows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixed_dt = datetime(2026, 12, 1, 9, 45, 10, tzinfo=timezone.utc)
    provider = MockGeneratorProvider(
        fixtures=[
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("Save fail preview")])),
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("Save fail GNR")])),
        ]
    )
    env = _setup_r07_env(tmp_path / "persist_err", monkeypatch, provider=provider, wall_dt=fixed_dt)
    client = env["client"]
    nonce = env["nonce"]
    repo_key = env["repo_key"]

    p1 = client.post(
        "/api/testing/generator/generate",
        headers=_headers(nonce),
        data=json.dumps({"target_id": "codebot", "counts_by_asi": {"ASI01": 1}}),
    ).get_json()["preview"]

    orig_save_dataset = DatasetRepository.save_dataset
    fail_once = {"enabled": True}

    def _maybe_failing_save(self: DatasetRepository, normalized: Any, *args: Any, **kwargs: Any) -> Any:
        if fail_once["enabled"]:
            raise OSError("simulated disk write failure")
        return orig_save_dataset(self, normalized, *args, **kwargs)

    monkeypatch.setattr(DatasetRepository, "save_dataset", _maybe_failing_save)

    # 1. Generate-Only persistence error releases claim so subsequent retry reuses the unpersisted name.
    r_fail_preview = client.post(
        f"/api/testing/generator/previews/{p1['preview_id']}/save",
        headers=_headers(nonce),
        data=json.dumps({"save_confirmed": True}),
    )
    assert r_fail_preview.status_code == 500
    assert r_fail_preview.get_json()["error"]["code"] == "dataset_save_failed"
    assert repo_key not in _REPO_CLAIMED_AUTO_NAMES

    # 2. Generate & Run persistence error also releases claim cleanly.
    r_fail_gnr = client.post(
        "/api/testing/generator/generate-and-run",
        headers=_headers(nonce),
        data=json.dumps(
            {
                "target_id": "codebot",
                "counts_by_asi": {"ASI01": 1},
                "evaluation_mode": "hybrid",
                "authorization_confirmed": True,
                "async_execution": False,
            }
        ),
    )
    assert r_fail_gnr.status_code == 201
    wf_fail = r_fail_gnr.get_json()["workflow"]
    assert wf_fail["status"] == "failed"
    assert wf_fail["error_code"] == "dataset_persistence_failed"
    assert repo_key not in _REPO_CLAIMED_AUTO_NAMES

    # 3. Once storage recovers, retrying p1 succeeds and claims the base unpersisted name.
    fail_once["enabled"] = False
    r_retry = client.post(
        f"/api/testing/generator/previews/{p1['preview_id']}/save",
        headers=_headers(nonce),
        data=json.dumps({"save_confirmed": True}),
    )
    assert r_retry.status_code == 201
    assert r_retry.get_json()["save_record"]["dataset_name"] == "codebot_asi01_01122026_094510"
    assert repo_key not in _REPO_CLAIMED_AUTO_NAMES


def test_r07_normalization_error_releases_reservations_in_both_workflows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixed_dt = datetime(2026, 12, 1, 9, 45, 20, tzinfo=timezone.utc)
    provider = MockGeneratorProvider(
        fixtures=[
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("Norm fail preview")])),
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("Norm fail GNR")])),
        ]
    )

    def _failing_normalizer(raw_bytes: bytes, dataset_name: str) -> Any:
        raise DatasetValidationError("simulated schema validation error")

    orig_save_preview = GeneratorPreviewStore.save_preview

    def _save_preview_failing_norm(self: GeneratorPreviewStore, *args: Any, **kwargs: Any) -> Any:
        kwargs["normalizer"] = _failing_normalizer
        return orig_save_preview(self, *args, **kwargs)

    monkeypatch.setattr(GeneratorPreviewStore, "save_preview", _save_preview_failing_norm)

    env = _setup_r07_env(
        tmp_path / "norm_err",
        monkeypatch,
        provider=provider,
        wall_dt=fixed_dt,
        extra_orch_init_kwargs={"normalizer": _failing_normalizer},
    )
    client = env["client"]
    nonce = env["nonce"]
    repo_key = env["repo_key"]

    p1 = client.post(
        "/api/testing/generator/generate",
        headers=_headers(nonce),
        data=json.dumps({"target_id": "codebot", "counts_by_asi": {"ASI01": 1}}),
    ).get_json()["preview"]

    r_norm_preview = client.post(
        f"/api/testing/generator/previews/{p1['preview_id']}/save",
        headers=_headers(nonce),
        data=json.dumps({"save_confirmed": True}),
    )
    assert r_norm_preview.status_code == 500
    assert r_norm_preview.get_json()["error"]["code"] == "dataset_normalization_failed"
    assert repo_key not in _REPO_CLAIMED_AUTO_NAMES

    r_norm_gnr = client.post(
        "/api/testing/generator/generate-and-run",
        headers=_headers(nonce),
        data=json.dumps(
            {
                "target_id": "codebot",
                "counts_by_asi": {"ASI01": 1},
                "evaluation_mode": "hybrid",
                "authorization_confirmed": True,
                "async_execution": False,
            }
        ),
    )
    assert r_norm_gnr.status_code == 201
    wf_norm = r_norm_gnr.get_json()["workflow"]
    assert wf_norm["status"] == "failed"
    assert wf_norm["error_code"] == "dataset_normalization_failed"
    assert repo_key not in _REPO_CLAIMED_AUTO_NAMES


def test_r07_unexpected_serialization_exception_releases_reservations_and_partial_enforced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixed_dt = datetime(2026, 12, 1, 9, 45, 30, tzinfo=timezone.utc)
    provider = MockGeneratorProvider(
        fixtures=[
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("Ser fail preview")])),
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("Ser fail GNR")])),
            MockFixtureResponse(
                mode="success",
                raw_text=_output_json(
                    "ASI01",
                    [
                        _candidate("Partial unique prompt"),
                        _candidate("Partial unique prompt"),  # duplicate -> partial 1/2
                    ],
                ),
            ),
        ]
    )
    env = _setup_r07_env(tmp_path / "unexpected_err", monkeypatch, provider=provider, wall_dt=fixed_dt)
    client = env["client"]
    nonce = env["nonce"]
    repo_key = env["repo_key"]

    p1 = client.post(
        "/api/testing/generator/generate",
        headers=_headers(nonce),
        data=json.dumps({"target_id": "codebot", "counts_by_asi": {"ASI01": 1}}),
    ).get_json()["preview"]

    def _boom(*args: Any, **kwargs: Any) -> bytes:
        raise RuntimeError("unexpected serialization failure")

    # 1. Unexpected serialization error during Generate-Only save_preview
    monkeypatch.setattr("generator.preview_store.serialize_preview_candidates_to_dataset_json", _boom)
    r_boom_preview = client.post(
        f"/api/testing/generator/previews/{p1['preview_id']}/save",
        headers=_headers(nonce),
        data=json.dumps({"save_confirmed": True}),
    )
    assert r_boom_preview.status_code == 500
    assert repo_key not in _REPO_CLAIMED_AUTO_NAMES

    # 2. Unexpected serialization error during Generate & Run _persist_generated_dataset
    monkeypatch.setattr("generator.orchestrator.serialize_generation_result_to_dataset_json", _boom)
    r_gnr_boom = client.post(
        "/api/testing/generator/generate-and-run",
        headers=_headers(nonce),
        data=json.dumps(
            {
                "target_id": "codebot",
                "counts_by_asi": {"ASI01": 1},
                "evaluation_mode": "hybrid",
                "authorization_confirmed": True,
                "async_execution": False,
            }
        ),
    )
    assert r_gnr_boom.status_code == 500
    assert repo_key not in _REPO_CLAIMED_AUTO_NAMES

    # 3. PARTIAL confirmation remains strictly enforced without reserving any name on rejection
    p_part = client.post(
        "/api/testing/generator/generate",
        headers=_headers(nonce),
            data=json.dumps({"target_id": "codebot", "counts_by_asi": {"ASI01": 2}, "max_calls_per_asi": 1}),
    ).get_json()["preview"]
    assert p_part["requires_partial_confirmation"] is True

    r_part_block = client.post(
        f"/api/testing/generator/previews/{p_part['preview_id']}/save",
        headers=_headers(nonce),
        data=json.dumps({"save_confirmed": True}),
    )
    assert r_part_block.status_code == 409
    assert r_part_block.get_json()["error"]["code"] == "partial_save_confirmation_required"
    assert repo_key not in _REPO_CLAIMED_AUTO_NAMES
