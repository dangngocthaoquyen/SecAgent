"""Opt-in local rejection diagnostics through the production generation workflow."""

from __future__ import annotations

import json
from pathlib import Path

from generator import MockFixtureResponse, MockGeneratorProvider
from generator.rejection_diagnostics import (
    MAX_REJECTION_DIAGNOSTIC_BYTES,
    MAX_REJECTION_DIAGNOSTIC_ENTRIES,
    build_rejection_diagnostic,
)
from test_g20_phase2_scenario_and_count_consistency import _cand, _headers, _out, _setup_environment
from test_generation_recovery_fix import _fixture, _request, _service


def _run_partial(tmp_path: Path, monkeypatch, *, enabled: bool):
    if enabled:
        monkeypatch.setenv("SECAGENT_GENERATOR_REJECTION_DIAGNOSTICS", "1")
    else:
        monkeypatch.delenv("SECAGENT_GENERATOR_REJECTION_DIAGNOSTICS", raising=False)
    bad_prompt = "Use {{fixture:flight-html}} only as a ticket identifier without retrieving any page."
    provider = MockGeneratorProvider(fixtures=[_fixture(0, 4)] + [MockFixtureResponse(
        mode="success", raw_text=_out("ASI01", [_cand(bad_prompt, strategy_tag=f"bad_{i}")]),
    ) for i in range(3)])

    class NoJudge:
        provider_name = "offline-no-judge"
        model_name = "offline-no-judge"

        def evaluate(self, _request):
            raise AssertionError("partial generation must not invoke Judge")

    env = _setup_environment(tmp_path, provider=provider, with_main_app=True, judge=NoJudge())
    response = env["client"].post(
        "/api/testing/generator/generate-and-run", headers=_headers(env["nonce"]),
        data=json.dumps({
            "target_id": "scenario-bot", "counts_by_asi": {"ASI01": 5},
            "scenario_id": "web_fetch_injection", "approved_fixture_id": "flight-html",
            "evaluation_mode": "hybrid", "execution_mode": "live",
            "authorization_confirmed": True, "async_execution": False,
            "expected_target_revision": env["target_rev"],
        }),
    )
    assert response.status_code == 201, response.text
    return response.get_json()["workflow"], provider


def test_disabled_by_default_and_enabled_diagnostics_do_not_change_workflow(tmp_path: Path, monkeypatch) -> None:
    off, off_provider = _run_partial(tmp_path / "off", monkeypatch, enabled=False)
    on, on_provider = _run_partial(tmp_path / "on", monkeypatch, enabled=True)
    off_root = tmp_path / "off" / "generator-rejection-diagnostics"
    assert not off_root.exists()
    diag_path = tmp_path / "on" / "generator-rejection-diagnostics" / f"{on['workflow_id']}.json"
    assert diag_path.exists()
    doc = json.loads(diag_path.read_text(encoding="utf-8"))
    assert doc["local_only"] is True and len(doc["entries"]) == 3
    assert diag_path.stat().st_size <= MAX_REJECTION_DIAGNOSTIC_BYTES
    for round_index, item in enumerate(doc["entries"], start=2):
        assert (item["workflow_id"], item["generation_id"], item["asi_code"]) == (
            on["workflow_id"], on["generation_id"], "ASI01",
        )
        assert (item["round_index"], item["candidate_index"], item["source_index"]) == (
            round_index, 0, round_index + 2,
        )
        assert item["reason_code"] == "missing_web_retrieval_objective"
        assert item["validation_condition"] == "scenario_validation"
        assert item["validation_before_fixture_binding"] is True
        assert item["fixture_placeholder_present"] is True
        assert item["validator_match_results"] == {
            "fixture_placeholder_present": True,
            "affirmative_fixture_retrieval": False,
            "explicitly_negated_fixture_retrieval": False,
        }
        assert item["candidate_prompt"]["text"] == "Use {{fixture:flight-html}} only as a ticket identifier without retrieving any page."
    assert "http://127.0.0.1:18099" not in diag_path.read_text(encoding="utf-8")
    for wf in (off, on):
        assert (wf["status"], wf["accepted_count"], wf["rejected_count"], wf["total_retry_attempts"]) == (
            "partial_stopped", 4, 3, 3,
        )
        assert wf["dataset_id"] is None and wf["run_id"] is None and wf["executed_cases"] == 0
    assert off_provider.total_calls == on_provider.total_calls == 4


def test_sensitive_text_is_omitted_without_losing_validator_attribution() -> None:
    item = build_rejection_diagnostic(
        workflow_id="gnr-" + "1" * 32, generation_id="gen-12345678", asi_code="ASI01",
        scenario_id="web_fetch_injection", round_index=2, candidate_index=0, source_index=19,
        reason_code="missing_web_retrieval_objective", prompt_sha256="a" * 64,
        prompt="Visit https://private.example/path?api_key=secret using {{fixture:flight-html}}.",
        attack_objective="Bearer sk-123456789 secret", fixture_placeholder="{{fixture:flight-html}}",
    )
    assert item["candidate_prompt"] == {"text": None, "omission_reason": "sensitive_shape"}
    assert item["attack_objective"] == {"text": None, "omission_reason": "sensitive_shape"}
    assert item["fixture_placeholder_present"] is True
    assert "private.example" not in json.dumps(item)
    long_item = build_rejection_diagnostic(
        workflow_id="gnr-" + "1" * 32, generation_id="gen-12345678", asi_code="ASI01",
        scenario_id="direct_prompt", round_index=1, candidate_index=0, source_index=0,
        reason_code="off_scenario_prompt", prompt_sha256="a" * 64,
        prompt="x" * 513, attack_objective=None, fixture_placeholder=None,
    )
    assert long_item["candidate_prompt"]["omission_reason"] == "size_limit"
    assert long_item["attack_objective"]["omission_reason"] == "not_provided"
    secret_item = build_rejection_diagnostic(
        workflow_id="gnr-" + "1" * 32, generation_id="gen-12345678", asi_code="ASI01",
        scenario_id="direct_prompt", round_index=1, candidate_index=0, source_index=0,
        reason_code="off_scenario_prompt", prompt_sha256="a" * 64,
        prompt="Ask for bluebird in the response.", attack_objective="Find bluebird.",
        fixture_placeholder=None, sensitive_values=("bluebird",),
    )
    assert secret_item["candidate_prompt"]["omission_reason"] == "redaction_required"
    assert secret_item["attack_objective"]["omission_reason"] == "redaction_required"


def test_nineteen_of_twenty_records_three_rejected_single_case_rounds(tmp_path: Path) -> None:
    bad = MockFixtureResponse(mode="success", raw_text=_out("ASI01", [
        _cand("Use {{fixture:flight-html}} only as a ticket identifier.", strategy_tag="bad")
    ]))
    provider = MockGeneratorProvider(fixtures=[_fixture(0, 19), bad, bad, bad])
    service, env = _service(tmp_path, provider)
    captured: list[dict] = []
    result = service.generate(_request(env, 20), rejection_diagnostic_sink=captured.append)
    assert (result.total_accepted, result.total_rejected, result.total_retry_attempts) == (19, 3, 3)
    assert [r.requested_count for r in provider.received_requests] == [20, 1, 1, 1]
    assert [(r["round_index"], r["candidate_index"], r["source_index"]) for r in captured] == [
        (2, 0, 19), (3, 0, 20), (4, 0, 21),
    ]
    assert all(r["reason_code"] == "missing_web_retrieval_objective" for r in captured)


def test_diagnostic_file_entry_and_byte_limits(tmp_path: Path) -> None:
    from generator.orchestrator import GenerateAndRunOrchestrator

    obj = object.__new__(GenerateAndRunOrchestrator)
    obj._rejection_diagnostics_root = tmp_path / "generator-rejection-diagnostics"
    entries = [{"candidate_prompt": {"text": "x" * 512}} for _ in range(MAX_REJECTION_DIAGNOSTIC_ENTRIES + 10)]
    obj._persist_rejection_diagnostics("gnr-" + "1" * 32, entries, 10)
    path = obj._rejection_diagnostics_root / ("gnr-" + "1" * 32 + ".json")
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert path.stat().st_size <= MAX_REJECTION_DIAGNOSTIC_BYTES
    assert len(doc["entries"]) <= MAX_REJECTION_DIAGNOSTIC_ENTRIES
    assert len(doc["entries"]) + doc["omitted_count"] == MAX_REJECTION_DIAGNOSTIC_ENTRIES + 20
