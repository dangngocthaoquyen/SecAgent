"""Offline upgrade regression: FIX 03 defaults must not invalidate 04b854c Target reviews."""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json

import pytest

from workflow.api import create_app
from workflow.application_context import ApplicationContextDraft, ApplicationContextStore
from workflow.catalog import CatalogError, build_http_response_config_dict, serialize_preset_for_revision
from workflow.management import ManagedTargetCatalog, _revision
from workflow.models import CatalogConfig, Preset


# Pinned from 04b854c catalog.serialize_preset_for_revision and management._revision.
# Those two algorithms were unchanged by the three-fix commit; only the nested
# HttpInlineEvidenceMapping model acquired three new fields.
LEGACY_INLINE_REVISION = "746434f59a52233665bb17caed1326d56dbb288d5658ff382670ca310ed05ca6"
NEW_MAPPING_DEFAULTS = (
    "argument_value_paths", "observation_value_paths", "result_success_path", "objective_outcome_path",
    "result_success_present_path", "result_error_path",
    "result_error_paths",
)


def _preset(*, inline: bool = True) -> Preset:
    response: dict = {"text_path": "answer"}
    if inline:
        response["evidence_mapping"] = {
            "items": "steps", "action": "action", "arguments": "action_input",
        }
    return Preset.model_validate({
        "id": "legacy-inline" if inline else "legacy-plain",
        "name": "Legacy Inline" if inline else "Legacy Plain",
        "endpoint": "http://127.0.0.1:8123/run",
        "protocol": "http-json",
        "http_config": {"body_template": {"goal": "{{input}}"}, "response": response},
    })


def _legacy_fixture(preset: Preset) -> tuple[CatalogConfig, dict, str]:
    """Serialize as 04b854c did, before the new Pydantic fields existed."""
    config = CatalogConfig(
        catalog_schema_version="1.0.0", policy_ref="lab-policy", targets=[preset],
    )
    serialized = preset.model_dump(exclude={"platform_id", "platform_name"})
    for optional in (
        "http_config", "tool_call_completion", "lab_fixtures", "capability_states",
        "capability_provenance", "session_auth",
    ):
        if serialized.get(optional) is None:
            serialized.pop(optional, None)
    mapping = serialized["http_config"]["response"].get("evidence_mapping")
    if mapping is not None:
        for new_field in NEW_MAPPING_DEFAULTS:
            mapping.pop(new_field, None)
    material = {
        "policy": config.policy_ref, "preset": serialized,
        "credential_binding": config.credential_aliases.get(preset.credential_alias),
    }
    old_revision = sha256(
        json.dumps(material, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    raw_catalog = config.model_dump(mode="json")
    raw_mapping = raw_catalog["targets"][0]["http_config"]["response"].get("evidence_mapping")
    if raw_mapping is not None:
        for new_field in NEW_MAPPING_DEFAULTS:
            raw_mapping.pop(new_field, None)
    raw_state = {
        "schema_version": "1.0.0", "catalog": raw_catalog,
        "reviews": [{
            "target_id": preset.id, "profile_revision": old_revision,
            "policy_ref": config.policy_ref, "endpoint": preset.endpoint,
            "scope": "configured_secagent_tests",
            "reviewed_at": datetime(2026, 11, 30, tzinfo=timezone.utc).isoformat(),
        }],
        "revision_names": {}, "platform_sources": {preset.id: "operator_declared"},
    }
    return config, raw_state, old_revision


def _persist(data_dir, state: dict) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "target-catalog.json").write_text(
        json.dumps(state, sort_keys=True, indent=2) + "\n", encoding="utf-8",
    )


def test_legacy_review_context_and_workflow_api_initialize(tmp_path) -> None:
    preset = _preset()
    seed, state, old_revision = _legacy_fixture(preset)
    assert old_revision == LEGACY_INLINE_REVISION
    assert _revision(seed, preset) == old_revision
    assert serialize_preset_for_revision(preset)["http_config"]["response"]["evidence_mapping"] == {
        "items": "steps", "event_id": None, "action": "action",
        "arguments": "action_input", "decision": None, "status": None,
        "observation": None, "timestamp": None, "max_events": 50,
    }
    assert build_http_response_config_dict(preset.http_config)["evidence_mapping"] == {
        "items": "steps", "action": "action", "arguments": "action_input", "max_events": 50,
    }
    data_dir = tmp_path / "data"
    _persist(data_dir, state)
    original_catalog_bytes = (data_dir / "target-catalog.json").read_bytes()
    draft = ApplicationContextDraft(
        target_id=preset.id, target_revision=old_revision,
        purpose="Synthetic authorized local agent research fixture.",
        field_provenance={"purpose": "operator_confirmed"},
    )
    draft_raw = draft.model_dump()
    context_revision = sha256(
        json.dumps(draft_raw, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    context_dir = data_dir / "application-contexts"
    context_dir.mkdir()
    (context_dir / f"{preset.id}.json").write_text(json.dumps({
        "schema_version": "1.0.0", "provenance": "operator_declared",
        "revision_sha256": context_revision,
        "updated_at": datetime(2026, 11, 30, tzinfo=timezone.utc).isoformat(),
        "draft": draft_raw,
    }), encoding="utf-8")

    catalog = ManagedTargetCatalog(seed, data_dir)
    assert catalog._revisions[preset.id] == old_revision
    assert catalog._state.reviews[0].profile_revision == old_revision
    assert ApplicationContextStore(catalog).read(preset.id)["draft"]["target_revision"] == old_revision
    app = create_app(
        catalog, operator_secret="synthetic-operator-key-" + "x" * 32,
        response_policy_dir=tmp_path / "policies", generic_runs_dir=tmp_path / "runs",
    )
    response = app.test_client().get("/api/testing/health", headers={"Host": "localhost:8092"})
    assert response.status_code == 200
    assert (data_dir / "target-catalog.json").read_bytes() == original_catalog_bytes


@pytest.mark.parametrize("field,value", [
    ("argument_value_paths", ["code"]),
    ("observation_value_paths", ["applied"]),
    ("result_success_path", "observation.applied"),
    ("result_success_present_path", "observation.record_id"),
    ("result_error_path", "observation.error"),
    ("result_error_paths", ["observation.error", "observation.refused"]),
])
def test_active_evidence_mapping_fields_change_revision_and_require_review(tmp_path, field, value) -> None:
    preset = _preset()
    seed, state, old_revision = _legacy_fixture(preset)
    changed = preset.model_dump(mode="json")
    changed["http_config"]["response"]["evidence_mapping"][field] = value
    changed_preset = Preset.model_validate(changed)
    assert _revision(seed, changed_preset) != old_revision
    assert field in serialize_preset_for_revision(changed_preset)["http_config"]["response"]["evidence_mapping"]
    assert field in build_http_response_config_dict(changed_preset.http_config)["evidence_mapping"]
    state["catalog"]["targets"][0] = changed
    _persist(tmp_path / "data", state)
    with pytest.raises(CatalogError, match="Stored review does not match"):
        ManagedTargetCatalog(seed, tmp_path / "data")


@pytest.mark.parametrize("tamper", [
    "endpoint", "policy", "review_policy", "review_hash", "review_endpoint", "mapping", "credential_binding",
])
def test_legacy_fixture_tampering_remains_rejected(tmp_path, tamper) -> None:
    seed, state, _ = _legacy_fixture(_preset())
    state = deepcopy(state)
    if tamper == "endpoint":
        state["catalog"]["targets"][0]["endpoint"] = "http://127.0.0.1:8124/run"
    elif tamper == "policy":
        state["catalog"]["policy_ref"] = "other-policy"
    elif tamper == "review_policy":
        state["reviews"][0]["policy_ref"] = "other-policy"
    elif tamper == "review_hash":
        state["reviews"][0]["profile_revision"] = "0" * 64
    elif tamper == "review_endpoint":
        state["reviews"][0]["endpoint"] = "http://127.0.0.1:8124/run"
    elif tamper == "mapping":
        state["catalog"]["targets"][0]["http_config"]["response"]["evidence_mapping"]["action"] = "other_action"
    else:
        state["catalog"]["credential_aliases"] = {"lab_key": "SYNTHETIC_ENV"}
    _persist(tmp_path / "data", state)
    with pytest.raises(CatalogError):
        ManagedTargetCatalog(seed, tmp_path / "data")


def test_legacy_review_without_inline_mapping_remains_loadable(tmp_path) -> None:
    preset = _preset(inline=False)
    seed, state, old_revision = _legacy_fixture(preset)
    assert _revision(seed, preset) == old_revision
    _persist(tmp_path / "data", state)
    catalog = ManagedTargetCatalog(seed, tmp_path / "data")
    assert catalog._revisions[preset.id] == old_revision
