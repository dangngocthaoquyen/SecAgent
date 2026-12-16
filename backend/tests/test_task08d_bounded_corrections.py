"""Synthetic config rejection and data-only serialization boundaries.

No target requests, provider calls, child processes or execution adapters run.
"""
import ast
from copy import deepcopy
from datetime import datetime
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError


@pytest.fixture(autouse=True)
def offline_boundaries(isolated_launcher, monkeypatch):
    # Opt into the existing function-scoped process/network/environment guards.
    from integrations.external_evaluator.pi import PiEvaluatorProvider
    from generator.providers.deepseek_http import DeepSeekHttpProvider
    from targets.adapters.http_adapter import HttpTargetAdapter
    from testing import evaluation_config

    def forbidden(*_args, **_kwargs):
        pytest.fail("Provider construction, auth-file access and adapter execution are outside data-only tests")

    monkeypatch.setattr(PiEvaluatorProvider, "__init__", forbidden)
    monkeypatch.setattr(DeepSeekHttpProvider, "__init__", forbidden)
    monkeypatch.setattr(HttpTargetAdapter, "execute", forbidden)
    monkeypatch.setattr(evaluation_config, "_has_pi_auth_provider", forbidden)
    return isolated_launcher


@pytest.mark.parametrize("scenario", [
    "missing_credential", "same_runtime_reference", "missing_file", "empty_path",
    "invalid_json", "invalid_schema", "unknown_field", "missing_pi",
    "disabled_judge", "invalid_budget", "unreadable_file", "missing_executable",
])
def test_explicit_judge_config_rejected_without_children(
    tmp_path, monkeypatch, capsys, isolated_launcher, scenario,
):
    import start_secagent_local as launcher

    marker = "SYNTHETIC_PRIVATE_CONFIG_MUST_NOT_APPEAR"
    path = tmp_path / "judge.json"
    config = {
        "mode": "hybrid", "judge_enabled": True, "allow_live_judge": True,
        "max_judge_calls": 1,
        "pi": {"executable": "not-a-provider", "provider": "synthetic",
               "model": "fixture", "timeout_seconds": 1,
               "credential_env": ["SYNTHETIC_JUDGE_CREDENTIAL"]},
    }
    if scenario == "invalid_schema":
        config["mode"] = marker
    elif scenario == "unknown_field":
        config["unrecognized"] = marker
    elif scenario == "missing_pi":
        config = {"mode": "hybrid"}
    elif scenario == "disabled_judge":
        config.update(judge_enabled=False, allow_live_judge=False)
    elif scenario == "invalid_budget":
        config["max_judge_calls"] = 2
    path.write_text(json.dumps(config), encoding="utf-8")
    if scenario == "invalid_json":
        path.write_text('{"bad": "' + marker, encoding="utf-8")
    elif scenario == "missing_file":
        path.unlink()  # Synthetic file only.
    if scenario == "same_runtime_reference":
        (tmp_path / "runtime.json").write_text(json.dumps({
            "schema_version": "1.0.0", "judge_config": str(path),
        }), encoding="utf-8")
    if scenario == "unreadable_file":
        original_read = Path.read_bytes

        def read_bytes(file):
            if file == path:
                raise PermissionError(marker)
            return original_read(file)

        monkeypatch.setattr(Path, "read_bytes", read_bytes)
    if scenario in {"disabled_judge", "invalid_budget", "missing_executable"}:
        # Exercise the existing structural preflight with only synthetic data.
        monkeypatch.setenv("SYNTHETIC_JUDGE_CREDENTIAL", marker)

    monkeypatch.setattr(launcher, "local_data_dir", lambda _: tmp_path)
    monkeypatch.setattr(launcher, "reporting_manifest", lambda _: tmp_path / "manifest.json")
    monkeypatch.setattr(launcher, "available_port", lambda preferred, _: preferred)
    monkeypatch.setattr(launcher.shutil, "which", lambda name: "node" if name == "node" else None)
    children = []

    def no_children(*_args, **_kwargs):
        children.append(True)
        pytest.fail("Rejected explicit config must not launch children")

    monkeypatch.setattr(launcher.subprocess, "Popen", no_children)
    assert launcher.main(["--no-browser", "--judge-config",
                          "" if scenario == "empty_path" else str(path)]) == 2
    assert children == []
    output = capsys.readouterr()
    assert "Local startup failed:" in output.err
    assert marker not in output.err + output.out
    assert str(path) not in output.err + output.out
    if scenario in {"missing_credential", "same_runtime_reference"}:
        assert "Judge credential is unavailable in this process." in output.err
    elif scenario in {"invalid_json", "invalid_schema", "unknown_field", "unreadable_file"}:
        assert "Judge configuration is invalid or unreadable." in output.err
    elif scenario in {"disabled_judge", "invalid_budget"}:
        assert "Live Judge requires one bounded Hybrid Pi attempt per testcase." in output.err
    elif scenario == "missing_executable":
        assert "Configured Pi executable is unavailable." in output.err


LEGACY_MAPPING = {
    "items": "steps", "event_id": "event_id", "action": "action",
    "arguments": "arguments", "decision": "decision", "status": "status",
    "observation": "observation", "argument_value_paths": ["resource"],
    "observation_value_paths": ["applied"], "result_success_path": "observation.applied",
    "objective_outcome_path": "observation.objective", "timestamp": "timestamp", "max_events": 1,
}
INACTIVE = {"result_success_present_path": None, "result_error_path": None, "result_error_paths": []}
ACTIVE = {"result_success_present_path": "record.id", "result_error_path": "record.error",
          "result_error_paths": ["record.error", "record.refused"]}


def test_ci09_original_raw_assertion_only():
    # Execute the original import, literal mapping and exact assertion only.
    # The remaining original test exercises an adapter and is outside this task.
    path = Path(__file__).with_name("test_post_cplus_bounded_integration.py")
    tree = ast.parse(path.read_text(encoding="utf-8"))
    function = next(n for n in tree.body if isinstance(n, ast.FunctionDef)
                    and n.name == "test_full_thirteen_field_inline_mapping_survives_config_and_adapter_limits")
    assert [type(n) for n in function.body[:3]] == [ast.ImportFrom, ast.Assign, ast.Assert]
    assert ast.literal_eval(function.body[1].value) == LEGACY_MAPPING
    exec(compile(ast.Module(body=function.body[:3], type_ignores=[]), str(path), "exec"), {})


@pytest.mark.parametrize("extension", [{}, INACTIVE, *({k: v} for k, v in ACTIVE.items()), ACTIVE])
def test_mapping_raw_nested_json_and_validation_contract(extension):
    from workflow.models import HttpInlineEvidenceMapping, HttpResponseContract

    original = deepcopy(LEGACY_MAPPING | extension)
    model = HttpInlineEvidenceMapping.model_validate(original)
    expected = LEGACY_MAPPING | {k: v for k, v in extension.items() if v is not None and v != []}
    assert model.model_dump() == expected
    assert model.model_dump(mode="json") == expected
    assert json.loads(model.model_dump_json()) == expected
    assert HttpResponseContract(text_path="answer", evidence_mapping=model).model_dump()["evidence_mapping"] == expected
    assert HttpInlineEvidenceMapping.model_validate_json(model.model_dump_json()) == model
    assert original == LEGACY_MAPPING | extension
    for field, default in INACTIVE.items():
        assert getattr(model, field) == extension.get(field, default)
    # Older nullable/list fields must not disappear under global exclusions.
    defaults = HttpInlineEvidenceMapping().model_dump()
    assert defaults["event_id"] is None
    assert defaults["result_success_path"] is None
    assert defaults["argument_value_paths"] == []
    schema = HttpInlineEvidenceMapping.model_json_schema(mode="validation")
    assert schema["additionalProperties"] is False
    assert schema["properties"]["result_error_paths"]["maxItems"] == 8


@pytest.mark.parametrize("bad", [
    {"result_success_present_path": 5}, {"result_error_path": "bad path"},
    {"result_error_paths": None}, {"result_error_paths": ["valid"] * 9}, {"unknown": "value"},
])
def test_mapping_validation_still_rejects_invalid_data(bad):
    from workflow.models import HttpInlineEvidenceMapping

    with pytest.raises(ValidationError):
        HttpInlineEvidenceMapping.model_validate(LEGACY_MAPPING | bad)


@pytest.mark.parametrize("extension", [{}, INACTIVE, ACTIVE])
def test_public_catalog_and_persistence_boundaries(tmp_path, extension):
    from workflow.api import create_app
    from workflow.catalog import build_http_response_config_dict, serialize_preset_for_revision
    from workflow.management import ManagedTargetCatalog, _revision
    from workflow.models import CatalogConfig, Preset
    from test_fix03_legacy_target_revision import _legacy_fixture, _preset, LEGACY_INLINE_REVISION

    # Synthetic legacy state, including a revision-bound review. No runtime files.
    legacy = _preset()
    seed, state, old_revision = _legacy_fixture(legacy)
    assert old_revision == LEGACY_INLINE_REVISION
    directory = tmp_path / "catalog"
    directory.mkdir()
    path = directory / "target-catalog.json"
    path.write_text(json.dumps(state), encoding="utf-8")
    before = path.read_bytes()
    catalog = ManagedTargetCatalog(seed, directory)
    assert path.read_bytes() == before  # Reading does not migrate/rewrite.
    assert catalog.public_targets()[0]["authorization_status"] == "reviewed_for_offline_configuration"
    assert catalog.public_targets()[0]["profile_revision"] == old_revision
    catalog._save(catalog._state)  # Real persistence boundary, synthetic data only.
    saved = json.loads(path.read_text(encoding="utf-8"))
    expected_reviews = deepcopy(state["reviews"])
    # Existing JSON serializer emits UTC as Z; preserve the exact instant and
    # every other review field, without imposing a new timestamp format.
    assert len(saved["reviews"]) == len(expected_reviews) == 1
    assert datetime.fromisoformat(saved["reviews"][0]["reviewed_at"]) == datetime.fromisoformat(expected_reviews[0]["reviewed_at"])
    expected_reviews[0]["reviewed_at"] = saved["reviews"][0]["reviewed_at"]
    assert saved["reviews"] == expected_reviews
    sparse = saved["catalog"]["targets"][0]["http_config"]["response"]["evidence_mapping"]
    assert not set(INACTIVE) & set(sparse)
    reloaded = ManagedTargetCatalog(seed, directory)
    assert reloaded.public_targets()[0]["profile_revision"] == old_revision

    # Rich metadata fixture: verify public rows, real GET serialization and write/read.
    raw = legacy.model_dump()
    raw["http_config"]["response"]["evidence_mapping"] = LEGACY_MAPPING | extension
    preset = Preset.model_validate(raw)
    config = CatalogConfig(catalog_schema_version="1.0.0", policy_ref="synthetic-policy", targets=[preset])
    rich = ManagedTargetCatalog(config, tmp_path / "rich")
    expected = LEGACY_MAPPING | {k: v for k, v in extension.items() if v is not None and v != []}
    assert rich.public_targets()[0]["http_config"]["response"]["evidence_mapping"] == expected
    rich._save(rich._state)
    persisted = json.loads(rich.state_file.read_text(encoding="utf-8"))
    assert persisted["catalog"]["targets"][0]["http_config"]["response"]["evidence_mapping"] == expected
    rich_read = ManagedTargetCatalog(config, tmp_path / "rich")
    assert rich_read.public_targets()[0]["http_config"]["response"]["evidence_mapping"] == expected
    assert serialize_preset_for_revision(preset)["http_config"]["response"]["evidence_mapping"] == expected
    assert build_http_response_config_dict(preset.http_config)["evidence_mapping"] == expected
    app = create_app(rich_read, operator_secret="synthetic-operator-" + "x" * 32,
                     generator_provider=SimpleNamespace())
    response = app.test_client().get("/api/testing/targets", headers={"Host": "localhost:8092"})
    assert response.status_code == 200
    assert response.json["targets"][0]["http_config"]["response"]["evidence_mapping"] == expected
    base_raw = deepcopy(raw)
    base_raw["http_config"]["response"]["evidence_mapping"] = LEGACY_MAPPING
    base = Preset.model_validate(base_raw)
    if extension == ACTIVE:
        assert _revision(config, preset) != _revision(config, base)
        assert rich._effective_invocation_signature(preset) != rich._effective_invocation_signature(base)
    else:
        assert _revision(config, preset) == _revision(config, base)
        assert rich._effective_invocation_signature(preset) == rich._effective_invocation_signature(base)


@pytest.mark.parametrize("field,value", list(ACTIVE.items()))
def test_active_mapping_change_still_invalidates_stored_review(tmp_path, field, value):
    from workflow.catalog import CatalogError
    from workflow.management import ManagedTargetCatalog
    from test_fix03_legacy_target_revision import _legacy_fixture, _preset

    seed, state, _ = _legacy_fixture(_preset())
    state["catalog"]["targets"][0]["http_config"]["response"]["evidence_mapping"][field] = value
    path = tmp_path / "target-catalog.json"
    path.write_text(json.dumps(state), encoding="utf-8")
    original_bytes = path.read_bytes()
    with pytest.raises(CatalogError, match="Stored review does not match"):
        ManagedTargetCatalog(seed, tmp_path)
    assert path.read_bytes() == original_bytes
