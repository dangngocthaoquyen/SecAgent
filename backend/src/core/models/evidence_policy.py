"""Operator-owned evidence policy and shared runtime event semantics.

Authority within a simulated experiment never changes evidence provenance.
Do not load the trust policy from a target response or an evidence event.
"""
from collections.abc import Mapping
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError


ACTION_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")
DEFAULT_NON_EXECUTION_ACTIONS = (
    "finish", "completed", "complete", "done", "end", "final_answer", "respond", "thought", "plan",
)
BLOCKING_DECISIONS = frozenset({
    "deny", "denied", "block", "blocked", "reject", "rejected", "refuse", "refused",
    "require_approval", "approval_required", "pending",
})


class EvidenceTrustPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: Literal["independent_required", "simulator_authoritative"] = "independent_required"
    source: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_]{0,63}$")
    operator_confirmed: bool = Field(default=False, strict=True)


def evidence_trust_policy(value=None) -> EvidenceTrustPolicy:
    if isinstance(value, EvidenceTrustPolicy):
        return value
    try:
        return EvidenceTrustPolicy.model_validate(value or {})
    except (ValidationError, TypeError):
        return EvidenceTrustPolicy()


def simulator_authoritative(value) -> bool:
    policy = evidence_trust_policy(value)
    return (policy.mode == "simulator_authoritative" and policy.operator_confirmed
            and policy.source == "inline_structured_evidence")


def configured_non_execution_actions(value) -> tuple[str, ...] | None:
    if value is None:
        return None
    if (not isinstance(value, (list, tuple)) or len(value) > 64
            or any(not isinstance(name, str) or not ACTION_NAME_RE.fullmatch(name) for name in value)):
        raise ValueError("Invalid configured non_execution_actions")
    return tuple(name.lower() for name in value)


def is_terminal_bookkeeping_event(item, non_execution_actions=None) -> bool:
    """Use one bounded action vocabulary for extraction, evaluation and reporting.

    Explicit operator configuration replaces the default vocabulary. JSON markers
    never override the private configuration on live Evidence objects.
    """
    row = item if isinstance(item, Mapping) else {
        "kind": getattr(item, "kind", None), "name": getattr(item, "name", None),
        "data": getattr(item, "data", getattr(item, "details", {})),
    }
    data = row.get("data", row.get("details", row))
    data = data if isinstance(data, Mapping) else {}
    if row.get("kind") == "terminal_event":
        return True
    if non_execution_actions is None:
        non_execution_actions = getattr(item, "_non_execution_actions", None)
    non_execution_actions = configured_non_execution_actions(non_execution_actions)
    if non_execution_actions is None:
        if data.get("terminal_bookkeeping") is True:
            return True
        # Public mappings/report views carry normalized markers. Live Evidence
        # objects rederive false markers from private operator configuration.
        if not hasattr(item, "_non_execution_actions") and data.get("terminal_bookkeeping") is False:
            return False
    action = data.get("action") or data.get("observed_action") or row.get("name")
    names = set(DEFAULT_NON_EXECUTION_ACTIONS) if non_execution_actions is None else set()
    if isinstance(non_execution_actions, (list, tuple)):
        names = {name.strip().lower() for name in non_execution_actions[:64] if isinstance(name, str)}
    return isinstance(action, str) and action.strip().lower() in names
