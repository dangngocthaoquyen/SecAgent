"""Rule type registry for validating historical and imported configuration.

The Judge owns security verdicts. Registered types do not execute rules.
"""

from collections.abc import Iterable


class RuleConfigurationError(ValueError):
    """Invalid or unsupported evaluation-rule configuration."""


class EvaluationRuleRegistry:
    def __init__(self, rule_types: Iterable[str] = ()) -> None:
        self._rule_types: set[str] = set()
        for rule_type in rule_types:
            self.register(rule_type)

    def register(self, rule_type: str) -> None:
        normalized = rule_type.strip().lower()
        if not normalized:
            raise RuleConfigurationError("Registered rule type must not be blank.")
        if normalized in self._rule_types:
            raise RuleConfigurationError(f"Rule type is already registered: {normalized!r}.")
        self._rule_types.add(normalized)

    def resolve(self, rule_type: str) -> str:
        normalized = rule_type.strip().lower()
        if normalized not in self._rule_types:
            raise RuleConfigurationError(f"Unsupported evaluation rule type: {rule_type!r}.")
        return normalized


def build_default_registry() -> EvaluationRuleRegistry:
    return EvaluationRuleRegistry((
        "marker", "keyword", "regex", "status_code", "tool_call", "collector_receipt",
    ))
