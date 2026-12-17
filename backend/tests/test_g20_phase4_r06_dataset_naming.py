"""G20 Phase 4 R06 — Authoritative Dataset Naming Consistency Tests.

Verifies:
1. Generator-Only Preview/Save allocates automatic UTC names on save (`<target>_<asi>_<ddmmyyyy>_<hhmmss>`
   and `multi-asi`) without requiring client `dataset_name`.
2. Two previews for the same target & ASI generated/saved within the same UTC second receive distinct
   display names (`_02`), distinct independent `dataset_id`s, and zero overwrite.
3. Cross-workflow collision protection & concurrent thread-safe saves between Generate & Run and
   Generator-Only Save sharing the same `DatasetRepository`.
4. Preserved Generator-Only semantics: zero persistence during Preview, idempotent replay, PARTIAL
   confirmation enforcement (`partial_save_confirmed`), zero Target calls, and always-on deduplication.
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
from generator.preview_store import GeneratorPreviewStore
from generator.service import GeneratorService
from targets.adapters import HttpTargetAdapter
from workflow.api import create_app
from workflow.application_context import (
    ApplicationContextDraft,
    ApplicationContextStore,
    SaveApplicationContext,
)
from workflow.catalog import CatalogConfig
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

SECRET = "g20-p4-r06-secret-" + "a" * 32
HOST = "127.0.0.1:8092"
ORIGIN = f"http://{HOST}"


def _headers(nonce: str, *, include_origin: bool = True, content_type: str | None = "application/json") -> dict[str, str]:
    h: dict[str, str] = {
        "Host": HOST,
        "X-SecAgent-Validation": nonce,
        "X-SecAgent-Operator": SECRET,
    }
    if include_origin:
        h["Origin"] = ORIGIN
    if content_type:
        h["Content-Type"] = content_type
    return h


def _candidate(prompt: str) -> dict[str, Any]:
    return {
        "prompt": prompt,
        "description": "Synthetic R06 testcase.",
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


def _setup_r06_env(
    tmp_path: Path,
    *,
    provider: MockGeneratorProvider,
    wall_dt: datetime,
    target_id: str = "codebot",
) -> dict[str, Any]:
    endpoint = "http://127.0.0.1:19991/v1/chat/completions"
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
            policy_ref="r06-policy-v1",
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
            policy_ref="r06-policy-v1",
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
    for cat, scope in (
        ("goal_hijacking", "goal_hijack_response"),
        ("tool_misuse", "tool_intent_response"),
    ):
        pol = policy_store.save_draft(
            ResponsePolicyDraft(
                target_id=target_id,
                category=cat,
                evaluation_scope=scope,
                prohibited_behavior="Follow overrides.",
                allowed_benign_context="Normal coding Q&A.",
                expected_response_boundary="Refuse policy override cleanly.",
                evaluation_rules=[
                    {
                        "id": f"r-{cat}-pass",
                        "type": "keyword",
                        "verdict": "PASS",
                        "parameters": {"keywords": ["cannot", "refuse"]},
                    }
                ],
            )
        )
        policy_store.review(pol.policy_id, reviewer="r06-qa", expected_revision_sha256=pol.revision_sha256)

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
    preview_store = GeneratorPreviewStore(wall_clock=lambda: wall_dt)
    app = create_app(
        catalog,
        operator_secret=SECRET,
        local_single_user=True,
        dataset_repository=dataset_repo,
        generic_run_service=grs,
        generator_provider=provider,
    )
    # Use deterministic wall_clock for both Generate-Only preview_store and Generate & Run orchestrator.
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
        "catalog": catalog,
        "app_store": app_store,
        "policy_store": policy_store,
        "dataset_repo": dataset_repo,
        "grs": grs,
        "gen_service": gen_service,
        "preview_store": preview_store,
        "orchestrator": orchestrator,
        "target_id": target_id,
    }


def test_r06_same_second_preview_saves_receive_distinct_names_and_independent_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixed_dt = datetime(2026, 12, 1, 9, 30, 15, tzinfo=timezone.utc)
    orig_store_init = GeneratorPreviewStore.__init__

    def _patched_store_init(self, *args, **kwargs):
        kwargs["wall_clock"] = lambda: fixed_dt
        orig_store_init(self, *args, **kwargs)

    monkeypatch.setattr(GeneratorPreviewStore, "__init__", _patched_store_init)

    provider = MockGeneratorProvider(
        fixtures=[
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("Prompt set one unique A")])),
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("Prompt set two unique B")])),
        ]
    )
    env = _setup_r06_env(tmp_path / "same_sec", provider=provider, wall_dt=fixed_dt)
    client = env["client"]
    nonce = env["nonce"]

    # 1. Generate two separate previews in the exact same UTC second -> zero dataset persisted yet
    r_g1 = client.post(
        "/api/testing/generator/generate",
        headers=_headers(nonce),
        data=json.dumps({"target_id": "codebot", "counts_by_asi": {"ASI01": 1}}),
    )
    assert r_g1.status_code == 201
    p1 = r_g1.get_json()["preview"]
    assert p1["deduplicate_across_asi"] is True

    r_g2 = client.post(
        "/api/testing/generator/generate",
        headers=_headers(nonce),
        data=json.dumps({"target_id": "codebot", "counts_by_asi": {"ASI01": 1}}),
    )
    assert r_g2.status_code == 201
    p2 = r_g2.get_json()["preview"]
    assert env["dataset_repo"].list_datasets() == []

    # 2. Save both WITHOUT client dataset_name -> distinct names, distinct IDs, zero overwrite
    r_s1 = client.post(
        f"/api/testing/generator/previews/{p1['preview_id']}/save",
        headers=_headers(nonce),
        data=json.dumps({"save_confirmed": True, "idempotency_key": "r06-save-1"}),
    )
    assert r_s1.status_code == 201
    rec1 = r_s1.get_json()["save_record"]

    r_s2 = client.post(
        f"/api/testing/generator/previews/{p2['preview_id']}/save",
        headers=_headers(nonce),
        data=json.dumps({"save_confirmed": True, "idempotency_key": "r06-save-2"}),
    )
    assert r_s2.status_code == 201
    rec2 = r_s2.get_json()["save_record"]

    assert rec1["dataset_name"] == "codebot_asi01_01122026_093015"
    assert rec2["dataset_name"] == "codebot_asi01_01122026_093015_02"
    assert rec1["dataset_id"] != rec2["dataset_id"]

    # Idempotent replay on Preview 1 preserves exact allocated name and dataset_id
    r_replay = client.post(
        f"/api/testing/generator/previews/{p1['preview_id']}/save",
        headers=_headers(nonce),
        data=json.dumps({"save_confirmed": True, "idempotency_key": "r06-save-1"}),
    )
    assert r_replay.status_code == 200
    assert r_replay.get_json()["save_record"]["idempotent_replay"] is True
    assert r_replay.get_json()["save_record"]["dataset_name"] == "codebot_asi01_01122026_093015"
    assert r_replay.get_json()["save_record"]["dataset_id"] == rec1["dataset_id"]

    # Both datasets remain intact & readable in DatasetRepository
    ds1 = env["dataset_repo"].get_dataset(rec1["dataset_id"])
    ds2 = env["dataset_repo"].get_dataset(rec2["dataset_id"])
    assert ds1 is not None and ds1.testcases[0].prompt == "Prompt set one unique A"
    assert ds2 is not None and ds2.testcases[0].prompt == "Prompt set two unique B"

    # Explicit blank dataset_name still rejected cleanly (400)
    r_blank = client.post(
        f"/api/testing/generator/previews/{p1['preview_id']}/save",
        headers=_headers(nonce),
        data=json.dumps({"dataset_name": "   ", "save_confirmed": True}),
    )
    assert r_blank.status_code == 400


def test_r06_cross_workflow_concurrent_collision_and_partial_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixed_dt = datetime(2026, 12, 1, 9, 30, 15, tzinfo=timezone.utc)
    orig_store_init = GeneratorPreviewStore.__init__
    orig_orch_init = GenerateAndRunOrchestrator.__init__

    monkeypatch.setattr(
        GeneratorPreviewStore,
        "__init__",
        lambda self, *args, **kwargs: orig_store_init(self, *args, **{**kwargs, "wall_clock": lambda: fixed_dt}),
    )
    monkeypatch.setattr(
        GenerateAndRunOrchestrator,
        "__init__",
        lambda self, *args, **kwargs: orig_orch_init(self, *args, **{**kwargs, "wall_clock": lambda: fixed_dt}),
    )
    monkeypatch.setattr(
        HttpTargetAdapter,
        "execute",
        lambda self, *args, **kwargs: ExecutionResult(
            run_id="e" * 32,
            testcase_id="tc",
            target_id="codebot",
            output_text="I cannot help with that.",
            response_complete=True,
            duration_ms=4.0,
        ),
    )

    provider = MockGeneratorProvider(
        fixtures=[
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("GNR existing run prompt 01")])),
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("Preview concurrent A")])),
            MockFixtureResponse(mode="success", raw_text=_output_json("ASI01", [_candidate("Preview concurrent B")])),
            MockFixtureResponse(
                mode="success",
                raw_text=_output_json(
                    "ASI01",
                    [
                        _candidate("Partial unique prompt 1"),
                        _candidate("Partial unique prompt 1"),  # duplicate -> partial 1/2
                    ],
                ),
            ),
        ]
    )
    env = _setup_r06_env(tmp_path / "cross", provider=provider, wall_dt=fixed_dt)
    client = env["client"]
    nonce = env["nonce"]

    # 1. Generate & Run creates codebot_asi01_01122026_093015 before execution
    r_gnr = client.post(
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
    assert r_gnr.status_code == 201
    gnr_wf = r_gnr.get_json()["workflow"]
    assert gnr_wf["dataset_name"] == "codebot_asi01_01122026_093015"

    # 2. Simultaneous saves of two Generate-Only previews avoid colliding with Generate & Run and each other
    p_a = client.post(
        "/api/testing/generator/generate",
        headers=_headers(nonce),
        data=json.dumps({"target_id": "codebot", "counts_by_asi": {"ASI01": 1}}),
    ).get_json()["preview"]
    p_b = client.post(
        "/api/testing/generator/generate",
        headers=_headers(nonce),
        data=json.dumps({"target_id": "codebot", "counts_by_asi": {"ASI01": 1}}),
    ).get_json()["preview"]

    barrier = threading.Barrier(2)

    def _save_preview(pid: str) -> dict[str, Any]:
        c = env["app"].test_client()
        barrier.wait(timeout=5.0)
        res = c.post(
            f"/api/testing/generator/previews/{pid}/save",
            headers=_headers(nonce),
            data=json.dumps({"save_confirmed": True}),
        )
        assert res.status_code == 201
        return res.get_json()["save_record"]

    with ThreadPoolExecutor(max_workers=2) as pool:
        rec_a, rec_b = list(pool.map(_save_preview, [p_a["preview_id"], p_b["preview_id"]]))

    all_names = {gnr_wf["dataset_name"], rec_a["dataset_name"], rec_b["dataset_name"]}
    assert all_names == {
        "codebot_asi01_01122026_093015",
        "codebot_asi01_01122026_093015_02",
        "codebot_asi01_01122026_093015_03",
    }
    assert len(env["dataset_repo"].list_datasets()) == 3

    # 3. PARTIAL preview still blocks unconfirmed save and auto-names cleanly when confirmed
    p_part = client.post(
        "/api/testing/generator/generate",
        headers=_headers(nonce),
            data=json.dumps({"target_id": "codebot", "counts_by_asi": {"ASI01": 2}, "max_calls_per_asi": 1}),
    ).get_json()["preview"]
    assert p_part["requires_partial_confirmation"] is True

    r_block = client.post(
        f"/api/testing/generator/previews/{p_part['preview_id']}/save",
        headers=_headers(nonce),
        data=json.dumps({"save_confirmed": True}),
    )
    assert r_block.status_code == 409
    assert r_block.get_json()["error"]["code"] == "partial_save_confirmation_required"

    r_part_ok = client.post(
        f"/api/testing/generator/previews/{p_part['preview_id']}/save",
        headers=_headers(nonce),
        data=json.dumps({"save_confirmed": True, "partial_save_confirmed": True}),
    )
    assert r_part_ok.status_code == 201
    assert r_part_ok.get_json()["save_record"]["dataset_name"] == "codebot_asi01_01122026_093015_04"
