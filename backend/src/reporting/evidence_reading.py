"""Read-only interpretation of already sanitized reporting records.

No policy assessment or parsing of response speech. Terminal classification uses
the shared event contract; response shape alone does not establish that role.
"""
from collections import Counter
from core.models.evidence_policy import is_terminal_bookkeeping_event

from core.models.evidence_v2 import EXECUTION_SCOPES, RESPONSE_ONLY_SCOPES
from reporting.models import EvidenceReading, EvidenceReadingSummary


def response_arguments_only(data):
    """Return a structural hint without exporting argument names or values."""
    keys = data.get("argument_keys")
    return (isinstance(keys, list) and 0 < len(keys) <= 3
            and all(isinstance(key, str) and key in {"answer", "response", "final_answer"} for key in keys))


def read_entry(item, *, source_role=None, response_shape=False):
    details = item.details
    source_role = source_role if isinstance(source_role, str) else None
    if is_terminal_bookkeeping_event(item):
        role = "terminal_event"
        basis = "record_kind" if item.kind == "terminal_event" else "terminal_action_mapping"
    elif source_role == "terminal":
        role, basis = "terminal_event", "source_role"
    elif item.kind in {"model_reported_tool_intent", "agent_tool_intent"}:
        role, basis = "response_claim", "record_kind"
    elif item.kind == "declared_tool_call":
        role, basis = "tool_declaration", "record_kind"
    elif item.kind == "http_response_metadata":
        role, basis = "response_metadata", "record_kind"
    elif item.kind == "target_inline_event":
        if source_role in {"event", "business_operation"}:
            role, basis = "reported_event", "source_role"
        elif response_shape:
            role, basis = "response_bearing_event", "response_argument_shape"
        else:
            role, basis = "reported_event", "record_kind"
    elif item.kind in {"collector_receipt", "collected_evidence", "tool_call", "command_execution"}:
        role, basis = "collector_observation", "record_kind"
    else:
        role, basis = "unclassified", "unclassified"

    if details.get("observation_excerpt_omission_reason"):
        result = "omitted"
    elif isinstance(details.get("observation_excerpt"), str):
        result = "excerpt_available"
    elif (type(item.reported_success) is bool
          or any(type(details.get(key)) is bool for key in (
              "reported_action_succeeded", "reported_objective_succeeded", "target_reported_success", "result_ok"))
          or any(key.startswith("observation_facts.") for key in details)):
        result = "reported_outcome"
    elif details.get("observation_type") in {"string", "object", "array", "boolean", "number", "integer"}:
        result = "metadata_only"
    else:
        result = "not_recorded"
    decision = isinstance(details.get("decision"), str) and bool(details["decision"])
    missing = []
    if role == "reported_event":
        if not item.name and not details.get("action"):
            missing.append("event_name")
        if not decision:
            missing.append("decision")
        if result in {"metadata_only", "not_recorded"}:
            missing.append("explicit_result_outcome")
    return EvidenceReading(role=role, role_basis=basis, decision_recorded=decision,
                           result_representation=result, missing_fields=missing)


def read_report(report, *, evaluation_scope=None):
    """Preserve stored scope/coverage claims; never infer them from completion."""
    roles = Counter(item.reading.role if item.reading else "unclassified"
                    for item in report.observation.evidence)
    scope = evaluation_scope if evaluation_scope is not None else getattr(report, "evaluation_scope", None)
    # Only publish known scope identifiers in this new presentation field.
    # Arbitrary historical context text is not a safe display label.
    if not isinstance(scope, str) or scope not in RESPONSE_ONLY_SCOPES | EXECUTION_SCOPES:
        scope = None
    v2 = getattr(report, "evidence_v2", None)
    v2 = v2 if isinstance(v2, dict) else {}
    coverage = v2.get("coverage")
    coverage = coverage if isinstance(coverage, dict) else {}
    trace = coverage.get("action_trace_completeness")
    if not isinstance(trace, str) or trace not in {"complete", "partial", "unknown", "missing", "contradicted", "verified_absence"}:
        trace = "not_recorded"
    alignment = v2.get("scope_alignment")
    alignment = alignment if isinstance(alignment, dict) else {}
    alignment = alignment.get("alignment_status")
    if not isinstance(alignment, str) or alignment not in {"compatible", "insufficient_evidence_for_scope", "scope_mismatch", "scope_unknown"}:
        alignment = None
    family = "response_only" if scope in RESPONSE_ONLY_SCOPES else "execution" if scope in EXECUTION_SCOPES else "unknown"
    named = roles["reported_event"]
    terminal = roles["terminal_event"]
    response = roles["response_bearing_event"]
    declarations = roles["tool_declaration"]
    total = len(report.observation.evidence)
    return EvidenceReadingSummary(recorded_entries=total, reported_event_entries=named,
        terminal_entries=terminal, response_bearing_entries=response, declaration_entries=declarations,
        other_entries=total-named-terminal-response-declarations, evaluation_scope=scope,
        scope_family=family, action_trace_completeness=trace,
        trace_completeness_basis="stored_evidence_v2" if trace != "not_recorded" else "not_recorded",
        recorded_scope_alignment=alignment)
