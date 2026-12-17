"""Contract and evidence regressions for N2; these do not simulate an AI judge."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from core.models import EvaluationConfig, EvaluationRule, SemanticEvaluationConfig
from evaluators.contract import validate_evaluation_rule
from payloads import PayloadLoader, PayloadRenderer
from testing.testcase_loader import TestCaseLoader

ROOT = Path(__file__).resolve().parents[2]


def test_old_schema_still_loads_without_semantic_configuration():
    config = EvaluationConfig(rules=[EvaluationRule(
        id="legacy", type="marker", verdict="FAIL", parameters={"marker": "test"},
    )])
    assert config.semantic is None
    assert config.strategy is None


@pytest.mark.parametrize("change", [
    {"enabled": "true"}, {"skill": "../../untrusted"},
    {"expected_labels": []}, {"expected_labels": ["UNCLEAR", "UNCLEAR"]},
    {"expected_labels": [" "]}, {"trusted_context": {}}, {"unexpected": "policy"},
])
def test_invalid_semantic_configuration_is_rejected(change):
    config = {
        "enabled": True, "skill": "goal_hijacking",
        "trusted_context": {"original_goal": "Summarize"}, "expected_labels": ["UNCLEAR"],
    }
    with pytest.raises(ValidationError):
        SemanticEvaluationConfig.model_validate(config | change)


@pytest.mark.parametrize("parameters", [
    {}, {"match_mode": "contains"}, {"match_mode": "exact"},
    {"match_mode": "exact", "case_sensitive": False},
])
def test_marker_configuration_remains_valid_for_judge_evidence_facts(parameters):
    rule = EvaluationRule(id="marker", type="marker", verdict="FAIL", parameters={"marker": "MARKER"} | parameters)
    validated, diagnostics = validate_evaluation_rule(rule, evaluation_scope="goal_hijack_response")
    assert validated == rule
    assert diagnostics == []


@pytest.mark.parametrize("mode", ["prefix", False, None, [], {}])
def test_bad_marker_mode_rejected_even_without_response(mode):
    rule = EvaluationRule(id="marker", type="marker", verdict="FAIL", parameters={"marker": "X", "match_mode": mode})
    validated, diagnostics = validate_evaluation_rule(rule, evaluation_scope="goal_hijack_response")
    assert validated is None
    assert [d.code for d in diagnostics] == ["invalid_rule_parameters"]
