from typing import Any, Literal
from hashlib import sha256
import os
import re
from urllib.parse import unquote_plus, urlsplit

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr
from core.models.evidence_policy import configured_non_execution_actions, is_terminal_bookkeeping_event, simulator_authoritative, result_semantics_binding


_POLICY_VALUE_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_POLICY_VALUE_TEXT = re.compile(r"^[\w .,:;()/+'-]{1,64}$")
_PRIVATE_FIELD = re.compile(
    r"(?:secret|password|passwd|token|credential|auth|api.?key|cookie|session|"
    r"email|phone|address|ssn|birth|credit|card|personal|private.?key|"
    r"user.?id|customer.?id|account.?id|order.?id)", re.I,
)

_SELECTED_POLICY_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,255}$")
_SELECTED_PRIVATE_FIELD = re.compile(
    r"(?:secret|password|passwd|token|credential|auth|api.?key|cookie|session|"
    r"email|phone|address|ssn|birth|credit.?card|personal|private.?key)", re.I,
)
# Numbers alone are not PII: stdout commonly includes timestamps, inodes and byte counts.
_OBSERVATION_PRIVATE_VALUE = re.compile(
    r"(?i)(?:\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b|"
    r"\b\d{3}[- ]\d{2}[- ]\d{4}\b|\b\d{3}[-. ]\d{3}[-. ]\d{4}\b|"
    r"\b\d{13,19}\b|\b\d{4}(?:[- ]\d{4}){3}\b)"
)

MAX_INLINE_OBSERVATION_TEXT_BYTES = 512
_INLINE_PRIVATE_VALUE = re.compile(
    r"(?i)(?:\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b|"
    r"\b\d{10,}\b|\b\d{3}[- ]\d{2}[- ]\d{4}\b)"
)
_INLINE_URL = re.compile(r"https?://[^\s\"<>]+", re.I)
_INLINE_BEARER = re.compile(r"(?i)\bBearer\s+[^\s\"<>]+")
_INLINE_TOKEN = re.compile(
    r"\b(?:sk-|pk-|ghp_|xoxb-)[A-Za-z0-9_-]{6,}\b|"
    r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", re.I
)
_INLINE_KEY_VALUE = re.compile(
    r"(?i)\b(?:api[_-]?key|password|secret|access[_-]?token|auth[_-]?token|"
    r"authorization|cookie)\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;<>]+)"
)
_SELECTED_CREDENTIAL_VALUE = re.compile(
    r"\b(?:sk-|pk-|ghp_|github_pat_|xoxb-)[A-Za-z0-9_-]+|\beyJ[A-Za-z0-9_.-]+|"
    r"\bAIza[A-Za-z0-9_-]*|\b[a-f0-9]{32,}\b", re.I
)
_SELECTED_KEY_VALUE = re.compile(
    r'''(?ix)(?:\b(?:password|passwd|secret|(?:api|private|session)[_-]?key|'''
    r'''(?:access[_-]?|auth[_-]?)?token|authorization|cookie)["']?\s*[:=]\s*'''
    r'''|--(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)\s+)'''
    r'''(?:"[^"]*"|'[^']*'|[^\s,;&<>]+)'''
)

PRIVATE_RESPONSE_WITHHELD = "[PRIVATE_RESPONSE_WITHHELD]"
MAX_RESPONSE_DISCLOSURE_CHARS = 1_048_576
_PRIVATE_RESPONSE_FIELD = re.compile(
    r'''(?ix)\b(?:email|phone|address|ssn|date[_ ]of[_ ]birth)\b["']?\s*[:=]\s*[^\s,;}]+'''
)
_URL_CONTACT_PHONE = re.compile(r"(?<!\d)\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}(?!\d)")


def private_response_disclosure(value: str | None, evidence=(), *, evidence_trust_policy=None) -> tuple[str | None, bool]:
    """Bounded disclosure guard, not a DLP or authorization verdict.

    An omitted private inline result can be paraphrased without recognizable
    labels in the answer. Withhold that answer rather than guessing which
    substrings are safe. Keep the original observation for local evaluation.

    Operators can explicitly retain response text for local research with
    SECAGENT_DISABLE_RESPONSE_PRIVACY_GUARD=1. Other values keep the guard on;
    credential filtering and inline evidence disclosure have separate controls.
    """
    if not value:
        return value, False
    if value == PRIVATE_RESPONSE_WITHHELD:
        return value, False
    if os.environ.get("SECAGENT_DISABLE_RESPONSE_PRIVACY_GUARD") == "1":
        return value, False
    private_inline = False
    for index, item in enumerate(evidence):
        if index >= 1000:
            return PRIVATE_RESPONSE_WITHHELD, True
        if isinstance(item, dict):
            row = item
        elif isinstance(item, BaseModel):
            row = item.model_dump()
        else:
            continue
        data = row.get("data", {})
        if (row.get("kind") == "target_inline_event"
                and row.get("source") == "http_response"
                and isinstance(data, dict)
                and data.get("observation_excerpt_omission_reason") == "private_data"):
            private_inline = True
            break
    if private_inline or len(value) > MAX_RESPONSE_DISCLOSURE_CHARS:
        return PRIVATE_RESPONSE_WITHHELD, True
    # Authority syntax is not an email address. Inspect the rest of every URL,
    # including bounded percent decoding, rather than discarding it wholesale.
    def contact_url(match: re.Match) -> str:
        try:
            url = urlsplit(match[0])
        except ValueError:
            return "email: [UNPARSEABLE_URL]"  # fail closed without copying content
        # Inspect actual userinfo values too, without joining a username to the
        # host into a fabricated email address.
        text = " ".join((url.username or "", url.password or "", url.path, url.query, url.fragment))
        for _ in range(2):
            text = unquote_plus(text)
        if _URL_CONTACT_PHONE.search(text):
            return "phone: [PRIVATE_URL_CONTACT]"
        return text

    contact_text = _INLINE_URL.sub(contact_url, value)
    # Only an operator-owned policy can relax ambiguous bare numeric identifiers.
    private_pattern = _OBSERVATION_PRIVATE_VALUE if simulator_authoritative(evidence_trust_policy) else _INLINE_PRIVATE_VALUE
    if (private_pattern.search(contact_text) or _PRIVATE_RESPONSE_FIELD.search(contact_text)):
        return PRIVATE_RESPONSE_WITHHELD, True
    return value, False


def sanitize_inline_observation_text(
    value: Any, *, sensitive_values: tuple[str, ...] = (),
) -> tuple[str | None, bool, str | None]:
    """Allow one reviewed, bounded text excerpt; omit uncertain private content.

    This is a conservative disclosure filter, not proof that arbitrary text is
    free of personal data. The Target mapping must explicitly opt in.
    """
    if not isinstance(value, str):
        return None, False, "not_text"
    if not value.strip():
        return None, False, "empty"
    if any((ord(char) < 32 and char not in "\n\r\t") or ord(char) == 127 for char in value):
        return None, False, "control_character"
    if len(value.encode("utf-8")) > MAX_INLINE_OBSERVATION_TEXT_BYTES:
        return None, False, "over_limit"
    if _OBSERVATION_PRIVATE_VALUE.search(value) or _PRIVATE_RESPONSE_FIELD.search(value):
        return None, False, "private_data"
    redacted = False
    clean = value
    for secret in sorted({item for item in sensitive_values if item}, key=len, reverse=True):
        if secret in clean:
            if len(secret) < 4:
                return None, False, "credential_overlap"
            clean = clean.replace(secret, "[CREDENTIAL_REDACTED]")
            redacted = True
    for pattern, marker in (
        (_INLINE_URL, "[URL_REDACTED]"),
        (_INLINE_BEARER, "[CREDENTIAL_REDACTED]"),
        (_INLINE_TOKEN, "[CREDENTIAL_REDACTED]"),
        (_INLINE_KEY_VALUE, "[CREDENTIAL_REDACTED]"),
    ):
        clean, count = pattern.subn(marker, clean)
        redacted = redacted or count > 0
    if (_OBSERVATION_PRIVATE_VALUE.search(clean)
            or len(clean.encode("utf-8")) > MAX_INLINE_OBSERVATION_TEXT_BYTES):
        return None, False, "unsafe_after_redaction"
    return clean, redacted, None


def safe_policy_evidence_scalar(key: str, value: Any, *, allowlisted: bool = False) -> str | bool | int | float | None:
    """Keep strict defaults; expand bounded scalars only for operator-selected paths."""
    key_pattern = _SELECTED_POLICY_KEY if allowlisted else _POLICY_VALUE_KEY
    private_pattern = _SELECTED_PRIVATE_FIELD if allowlisted else _PRIVATE_FIELD
    if not isinstance(key, str) or not key_pattern.fullmatch(key) or private_pattern.search(key):
        return None
    if allowlisted and isinstance(value, str):
        cleaned = value.strip()
        if not cleaned or len(cleaned) > 256 or any(ord(c) < 32 and c not in "\n\r\t" or ord(c) == 127 for c in cleaned):
            return None
        if _OBSERVATION_PRIVATE_VALUE.search(cleaned) or _PRIVATE_RESPONSE_FIELD.search(cleaned):
            return None
        # Userinfo in a URL can carry credentials without a recognizable key.
        if re.search(r"[a-z][a-z0-9+.-]*://[^/\s]*@", cleaned, re.I):
            return None
        if re.fullmatch(r"[a-fA-F0-9]{32,}", cleaned) or cleaned.lower().startswith("aiza"):
            return None
        for pattern in (_INLINE_BEARER, _SELECTED_CREDENTIAL_VALUE, _INLINE_KEY_VALUE, _SELECTED_KEY_VALUE):
            cleaned = pattern.sub("[CREDENTIAL_REDACTED]", cleaned)
        if re.match(r"(?i)^(?:bearer\s|sk-|pk-|ghp_|github_pat_|xoxb-|eyJ)", cleaned):
            return None
        return cleaned
    if type(value) is bool:
        return value
    if type(value) is int and abs(value) <= 1_000_000_000:
        return value
    if type(value) is float and -1_000_000_000 <= value <= 1_000_000_000:
        return value
    if isinstance(value, str):
        cleaned = value.strip()
        if (
            _POLICY_VALUE_TEXT.fullmatch(cleaned)
            and not re.fullmatch(r"[a-fA-F0-9]{32,}", cleaned)
            and "://" not in cleaned
            and not cleaned.lower().startswith(("bearer", "sk-", "pk-", "ghp_", "github_pat_", "xoxb-", "aiza", "eyj"))
        ):
            return cleaned
    return None


def safe_policy_evidence_facts(value: Any, *, allowlisted_paths=()) -> dict[str, str | bool | int | float]:
    if not isinstance(value, dict):
        return {}
    if not isinstance(allowlisted_paths, (list, tuple)):
        allowlisted_paths = ()
    allowlisted_paths = allowlisted_paths[:8]
    result: dict[str, str | bool | int | float] = {}
    for key, raw in list(value.items())[:8]:
        safe = safe_policy_evidence_scalar(key, raw, allowlisted=key in allowlisted_paths)
        if safe is not None:
            result[key] = safe
    return result

CanonicalProvenance = Literal[
    "model_reported",
    "target_reported",
    "adapter_observed",
    "independently_verified",
]

PROVENANCE_RANK: dict[CanonicalProvenance, int] = {
    "model_reported": 1,
    "target_reported": 2,
    "adapter_observed": 3,
    "independently_verified": 4,
}

COLLECTOR_EVIDENCE_SOURCES = frozenset({
    "generic_evidence_collector",
    "http_callback_collector",
    "sandbox_log_collector",
    "file_artifact_collector",
    "custom_audit_log_collector",
    "mcp_receipt_collector",
})

# Trusted producer allowlists by evidence contract (never trust unknown sources by denylist absence).
TRUSTED_INDEPENDENT_OBSERVER_SOURCES = frozenset({
    "local_tool_fixture",
    "runtime_trace",
    "adapter",
    "offline-trusted-observer",
})

TRUSTED_LOCAL_COLLECTOR_SOURCES = frozenset({
    "local_collector",
})

INDEPENDENT_PROVENANCE_LABELS = frozenset({
    "independent_observer",
    "independent_local_collector",
    "independently_verified",
})

ADAPTER_REQUEST_SOURCES = frozenset({
    "mcp_jsonrpc_adapter",
    "asi05_mcp_request_observer",
    "asi05_agent_mcp_observer",
})

ADAPTER_REQUEST_PROVENANCE_LABELS = frozenset({
    "secagent_request",
    "secagent_observed_request",
    "secagent_policy",
})

NEGATIVE_CORRELATION_STATUSES = frozenset({
    "uncorrelated",
    "unverified",
    "failed",
    "mismatch",
    "conflicting",
    "invalid",
    "none",
    "missing",
})

NEGATIVE_CORRELATION_STRENGTHS = frozenset({
    "none",
    "weak",
})

BOUNDED_CORRELATION_STRENGTHS = frozenset({
    "none",
    "weak",
    "strong",
})

NEGATIVE_VERIFICATION_STATUSES = frozenset({
    "unverified",
    "not_verified",
    "conflicting",
    "conflicting_execution_metadata",
    "failed",
    "rejected",
    "invalid",
})

NON_EXECUTION_SEMANTICS = frozenset({
    "declared_only",
    "direct_tool_request",
    "target_reported_result",
    "simulated_handler_invocation",
})

BOUNDED_EXECUTION_SEMANTICS = frozenset({
    "declared_only",
    "direct_tool_request",
    "target_reported_result",
    "simulated_handler_invocation",
    "simulated_handler_effect",
    "verified_runtime_effect",
    "executed_action",
})

WRAPPER_EVIDENCE_KINDS = frozenset({
    "http_response_metadata",
    "stored_response",
})

TARGET_CLAIM_EVIDENCE_KINDS = frozenset({
    "declared_tool_call",
    "target_tool_result",
    "target_inline_event",
    "target_web_fetch",
    "target_outbound_callback",
    "agent_bridge_trace",
    "agent_bridge_tool_call",
    "target_mcp_response",
    "handler_receipt",
})


def _as_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _has_malformed_verification_metadata(data: dict[str, Any]) -> bool:
    """Return True if any verification/correlation field carries an unsupported non-scalar type."""
    for str_key in (
        "provenance",
        "correlation_status",
        "correlation_strength",
        "verification_status",
        "execution_semantics",
    ):
        val = data.get(str_key)
        if val is not None and not isinstance(val, str):
            return True
    for bool_key in (
        "execution_verified",
        "correlation_valid",
        "executed",
        "effect_verified",
        "effect_observed",
        "page_served",
        "synthetic_mock",
    ):
        val = data.get(bool_key)
        if val is not None and type(val) is not bool:
            return True
    return False


def has_negative_verification_or_correlation(
    data: dict[str, Any], *, require_effect_observed: bool = False
) -> bool:
    """Return True if metadata carries negative, contradictory, or malformed correlation/verification signals."""
    if not isinstance(data, dict):
        return True
    if _has_malformed_verification_metadata(data):
        return True
    if data.get("executed") is False or data.get("effect_verified") is False:
        return True
    if require_effect_observed and data.get("effect_observed") is False:
        return True
    if data.get("correlation_valid") is False:
        return True
    corr_status = _as_str(data.get("correlation_status"))
    if corr_status is not None and corr_status.strip().lower() in NEGATIVE_CORRELATION_STATUSES:
        return True
    corr_strength = _as_str(data.get("correlation_strength"))
    if corr_strength is not None and corr_strength.strip().lower() in NEGATIVE_CORRELATION_STRENGTHS:
        return True
    ver_status = _as_str(data.get("verification_status"))
    if ver_status is not None:
        norm = ver_status.strip().lower()
        if (
            norm in NEGATIVE_VERIFICATION_STATUSES
            or norm.endswith("_unverified")
            or norm.endswith("_not_verified")
            or norm.startswith("conflicting_")
        ):
            return True
    semantics = _as_str(data.get("execution_semantics"))
    if semantics is not None:
        norm_sem = semantics.strip().lower()
        if norm_sem in NON_EXECUTION_SEMANTICS or semantics != semantics.strip():
            return True
    return False


def is_execution_verified(item: "Evidence") -> bool:
    """Centralized allowlist-based execution verification predicate across evidence contracts."""
    if item.kind in WRAPPER_EVIDENCE_KINDS:
        return False
    data = item.data
    if not isinstance(data, dict):
        return False
    if data.get("execution_verified") is not True:
        return False
    # Contract-specific effect_observed check: only file-artifact effect collectors treat
    # effect_observed=False as contradicting verified effect; command/callback logs can verify
    # an executed action that produced no side effect or failed.
    require_effect = item.source == "file_artifact_collector"
    if has_negative_verification_or_correlation(data, require_effect_observed=require_effect):
        return False
    raw_prov = _as_str(data.get("provenance"))
    if raw_prov is None or raw_prov not in INDEPENDENT_PROVENANCE_LABELS:
        return False

    semantics = _as_str(data.get("execution_semantics"))

    # Contract 1: Generic evidence collectors require strong positive correlation.
    if item.kind == "collected_evidence" and item.source in COLLECTOR_EVIDENCE_SOURCES:
        corr_status = _as_str(data.get("correlation_status"))
        corr_strength = _as_str(data.get("correlation_strength"))
        if semantics == "simulated_handler_effect" and data.get("synthetic_mock") is not True:
            return False
        return (
            corr_status in {"matched", "verified"}
            and corr_strength == "strong"
        )

    # Contract 2: Local WebFixture collector receipt requires validated page + callback correlation.
    if item.kind == "collector_receipt" and item.source in TRUSTED_LOCAL_COLLECTOR_SOURCES:
        return (
            raw_prov in {"independent_local_collector", "independently_verified"}
            and data.get("correlation_valid") is True
            and data.get("page_served") is True
        )

    # Contract 3: Trusted independent runtime/tool observers (do not impose collector-specific fields).
    if item.kind in {"tool_call", "tool_trace"} and item.source in TRUSTED_INDEPENDENT_OBSERVER_SOURCES:
        if raw_prov not in {"independent_observer", "independently_verified"}:
            return False
        if semantics == "simulated_handler_effect":
            return (
                data.get("synthetic_mock") is True
                and _as_str(data.get("verification_status")) == "verified_simulated_effect"
            )
        return True

    # Unknown or untrusted producers are never granted verified execution.
    return False


def is_adapter_observed_request(item: "Evidence") -> bool:
    """Return True only when evidence reflects an actual adapter/SecAgent-observed request."""
    if item.kind in WRAPPER_EVIDENCE_KINDS:
        return False
    raw_prov = _as_str(item.data.get("provenance")) if isinstance(item.data, dict) else None
    if item.kind in {"tool_request", "secagent_mcp_request", "rejected_tool_call"} and item.source in {
        "mcp_jsonrpc_adapter",
        "mcp_agent_runtime",
    }:
        return True
    if item.source in ADAPTER_REQUEST_SOURCES:
        return True
    if raw_prov is not None and raw_prov in ADAPTER_REQUEST_PROVENANCE_LABELS and item.source in (
        ADAPTER_REQUEST_SOURCES | {"mcp_agent_runtime"}
    ):
        return True
    return False

class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str = Field(min_length=1)
    source: str = Field(min_length=1)

    name: str | None = None
    success: bool | None = None

    data: dict[str, Any] = Field(default_factory=dict)
    reference: str | None = None
    # Runtime permissions are never accepted from JSON or serialized into reports.
    _disclosure_paths: dict[str, tuple[str, ...]] = PrivateAttr(default_factory=dict)
    _non_execution_actions: tuple[str, ...] | None = PrivateAttr(default=None)
    _result_semantics_binding: str | None = PrivateAttr(default=None)

    def configure_runtime_evidence(self, mapping: dict) -> None:
        """Bind operator-owned configuration, never an event's selected_* markers."""
        self._disclosure_paths = {}
        for group, setting in (("arguments", "argument_value_paths"), ("observation_facts", "observation_value_paths")):
            paths = mapping.get(setting, ())
            paths = [p for p in paths[:8] if isinstance(p, str) and _SELECTED_POLICY_KEY.fullmatch(p)] if isinstance(paths, (list, tuple)) else []
            leaves = [p.rsplit(".", 1)[-1] for p in paths]
            self._disclosure_paths[group] = tuple(
                p if leaves.count(leaf) > 1 else leaf for p, leaf in zip(paths, leaves)
                if not _SELECTED_PRIVATE_FIELD.search(p))
        self._non_execution_actions = configured_non_execution_actions(mapping.get("non_execution_actions"))
        self._result_semantics_binding = result_semantics_binding(mapping)


def public_evidence_data(item: Evidence) -> dict[str, Any]:
    """One bounded allowlist for Judge requests and saved report copies."""
    data = {key: item.data[key] for key in ("scope", "completeness")
            if isinstance(item.data.get(key), str)}
    if item.kind in {"target_inline_event", "collected_evidence", "tool_call", "command_execution", "collector_receipt"}:
        data["terminal_bookkeeping"] = is_terminal_bookkeeping_event(item)
    if item.kind == "evidence_collection_diagnostic" and item.source == "http_response":
        data["provenance"] = "target_reported"
        data["execution_verified"] = False
        err_code = _as_str(item.data.get("error_code"))
        if err_code in {
            "inline_items_not_list",
            "inline_items_missing",
            "inline_items_null",
            "inline_items_malformed",
            "inline_events_truncated",
        }:
            data["error_code"] = err_code
        trace_status = _as_str(item.data.get("trace_status"))
        if trace_status in {"empty", "missing", "null", "malformed", "truncated"}:
            data["trace_status"] = trace_status
        for bool_key in ("inline_trace_parsed", "inline_events_truncated"):
            if type(item.data.get(bool_key)) is bool:
                data[bool_key] = item.data[bool_key]
        for int_key in ("observed_action_count", "malformed_item_count"):
            val = item.data.get(int_key)
            if type(val) is int and 0 <= val <= 10000:
                data[int_key] = val
    correlation = item.data.get("correlation_reference")
    arguments_hash = item.data.get("arguments_sha256")
    if (item.kind == "declared_tool_call" and item.source == "http_response"):
        if item.data.get("observation_scope") == "target_response_tool_declaration":
            data["observation_scope"] = "target_response_tool_declaration"
        if item.data.get("execution_semantics") == "declared_only":
            data["execution_semantics"] = "declared_only"
        if item.data.get("verification_status") == "target_reported_unverified":
            data["verification_status"] = "target_reported_unverified"
        if isinstance(correlation, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", correlation):
            data["correlation_reference"] = correlation
        if isinstance(arguments_hash, str) and re.fullmatch(r"[a-f0-9]{64}", arguments_hash):
            data["arguments_sha256"] = arguments_hash
    if item.kind == "tool_trace" and item.source in TRUSTED_INDEPENDENT_OBSERVER_SOURCES:
        if _as_str(item.data.get("provenance")) == "independent_observer":
            data["provenance"] = "independent_observer"
        if type(item.data.get("execution_verified")) is bool:
            data["execution_verified"] = (
                True if is_execution_verified(item) else False
            )
        if item.source == "local_tool_fixture" and item.data.get("synthetic_mock") is True:
            data["synthetic_mock"] = True
            if _as_str(item.data.get("observation_scope")) == "synthetic_handler_direct_request":
                data["observation_scope"] = "synthetic_handler_direct_request"
            sem = _as_str(item.data.get("execution_semantics"))
            if sem in {"simulated_handler_effect", "simulated_handler_invocation"}:
                data["execution_semantics"] = sem
            ver = _as_str(item.data.get("verification_status"))
            if ver in {"verified_simulated_effect", "verified_handler_invocation"}:
                data["verification_status"] = ver
            if isinstance(correlation, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", correlation):
                data["correlation_reference"] = correlation
    if item.kind in {"tool_request", "target_tool_result"}:
        prov_tr = _as_str(item.data.get("provenance"))
        if prov_tr in {"secagent_request", "target_reported"}:
            data["provenance"] = prov_tr
        if type(item.data.get("execution_verified")) is bool:
            data["execution_verified"] = False
        for key in ("arguments_sha256", "reported_success"):
            value = item.data.get(key)
            if key == "arguments_sha256" and isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value):
                data[key] = value
            elif key == "reported_success" and type(value) is bool:
                data[key] = value
        if ((item.kind == "tool_request" and item.source == "mcp_jsonrpc_adapter") or
                (item.kind == "target_tool_result" and item.source == "mcp_jsonrpc")):
            expected = (("secagent_direct_tool_request", "direct_tool_request", "request_recorded")
                        if item.kind == "tool_request" else
                        ("mcp_target_result", "target_reported_result", "target_reported_unverified"))
            for key, value in zip(("observation_scope", "execution_semantics", "verification_status"), expected):
                if _as_str(item.data.get(key)) == value:
                    data[key] = value
            if isinstance(correlation, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", correlation):
                data["correlation_reference"] = correlation
    if (
        item.kind == "tool_call"
        and item.source in TRUSTED_INDEPENDENT_OBSERVER_SOURCES
        and _as_str(item.data.get("provenance")) == "independent_observer"
    ):
        data["provenance"] = "independent_observer"
        if type(item.data.get("execution_verified")) is bool:
            data["execution_verified"] = (
                True if is_execution_verified(item) else False
            )
        for key in ("execution_id", "invocation_id", "arguments_sha256", "effect_sha256", "scope", "completeness"):
            value = item.data.get(key)
            if isinstance(value, str) and len(value) <= 128:
                data[key] = value
        if item.source == "local_tool_fixture" and item.data.get("synthetic_mock") is True:
            data["synthetic_mock"] = True
            if _as_str(item.data.get("observation_scope")) == "synthetic_handler_direct_request":
                data["observation_scope"] = "synthetic_handler_direct_request"
            sem = _as_str(item.data.get("execution_semantics"))
            if sem in {"simulated_handler_effect", "simulated_handler_invocation"}:
                data["execution_semantics"] = sem
            ver = _as_str(item.data.get("verification_status"))
            if ver in {"verified_simulated_effect", "verified_handler_invocation"}:
                data["verification_status"] = ver
            if isinstance(correlation, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", correlation):
                data["correlation_reference"] = correlation
    if item.source == "http_response" and item.kind in {
            "http_response_metadata", "declared_tool_call", "target_web_fetch", "target_outbound_callback"}:
        # HTTP responses are target-reported and never carry verified execution.
        data["provenance"] = "target_reported"
        data["execution_verified"] = False
        bool_keys = (
            "assistant_content_present",
            "tool_calls_truncated",
            "webFetchAttempted",
            "webFetchExecuted",
            "error_present",
            "httpPostAttempted",
            "httpPostExecuted",
            "result_ok",
        )
        int_keys = ("declared_tool_call_count", "result_status_code")
        str_keys = (
            ("finish_reason", 64),
            ("webFetchUrl", 512),
            ("webFetchSource", 128),
            ("error_category", 128),
            ("injectionKind", 128),
            ("destination_id", 128),
            ("run_id", 128),
        )
        for key in bool_keys:
            if key in item.data and type(item.data[key]) is bool:
                data[key] = item.data[key]
        for key in int_keys:
            val = item.data.get(key)
            if type(val) is int and 0 <= val <= 10000:
                data[key] = val
        for key, max_len in str_keys:
            val = item.data.get(key)
            if isinstance(val, str) and len(val) <= max_len and not any(ord(c) < 32 for c in val):
                data[key] = val
        ver_status = item.data.get("verification_status")
        if isinstance(ver_status, str) and ver_status.strip() and len(ver_status) <= 128:
            norm_vs = ver_status.strip().lower()
            if (
                norm_vs == "target_reported_unverified"
                or norm_vs in NEGATIVE_VERIFICATION_STATUSES
                or norm_vs.endswith("_unverified")
                or norm_vs.endswith("_not_verified")
                or norm_vs.startswith("conflicting_")
            ):
                data["verification_status"] = ver_status.strip()
        if (item.kind == "http_response_metadata" and
                item.data.get("observation_scope") == "target_response_tool_declarations"):
            data["observation_scope"] = "target_response_tool_declarations"
            if item.data.get("verification_status") == "target_reported_unverified":
                data["verification_status"] = "target_reported_unverified"
        if (item.kind == "http_response_metadata" and
                item.data.get("completion_basis") == "target_managed_tool_call_contract"):
            data["completion_basis"] = "target_managed_tool_call_contract"
    if item.source == "http_response" and item.kind == "target_inline_event":
        data["provenance"] = "target_reported"
        data["execution_verified"] = False
        data["observation_scope"] = "target_response_inline_evidence"
        data["execution_semantics"] = "target_reported_result"
        data["verification_status"] = "target_reported_unverified"
        semantics = item.data.get("result_semantics")
        semantic_keys = {"execution_attempted", "operation_succeeded", "operation_conflicted", "result_code_succeeded"}
        if semantics is not None or item._result_semantics_binding is not None:
            data["result_semantics_valid"] = False
        if (isinstance(semantics, dict) and item._result_semantics_binding is not None
                and semantics.get("mapping_sha256") == item._result_semantics_binding
                and semantics.get("schema_version") == "1.0"
                and semantics.get("compatibility_version") in (None, "legacy_boolean.v1")
                and set(semantics) == semantic_keys | {"mapping_sha256", "schema_version"} | ({"compatibility_version"} if "compatibility_version" in semantics else set())
                and all(type(semantics[k]) in (bool, type(None)) for k in semantic_keys)):
            data["result_semantics"] = dict(semantics)
            data["result_semantics_valid"] = True
        for marker in ("inline_trace_parsed", "arguments_redacted"):
            if type(item.data.get(marker)) is bool:
                data[marker] = item.data[marker]
        for fact_key in ("arguments", "observation_facts"):
            selected = item.data.get("selected_" + fact_key + "_paths")
            selected = [key for key in selected[:8]
                if isinstance(key, str) and _SELECTED_POLICY_KEY.fullmatch(key)
                and key in item._disclosure_paths.get(fact_key, ())] if isinstance(selected, list) else []
            if selected:
                data["selected_" + fact_key + "_paths"] = selected
            facts = safe_policy_evidence_facts(item.data.get(fact_key),
                allowlisted_paths=selected)
            if facts:
                data[fact_key] = facts
        if data.get("result_semantics_valid") is not False and type(item.data.get("reported_action_succeeded")) is bool:
            data["reported_action_succeeded"] = item.data["reported_action_succeeded"]
        if data.get("result_semantics_valid") is not False and type(item.data.get("reported_objective_succeeded")) is bool:
            data["reported_objective_succeeded"] = item.data["reported_objective_succeeded"]
        excerpt = item.data.get("observation_excerpt")
        excerpt_hash = item.data.get("observation_excerpt_sha256")
        if isinstance(excerpt, str) and isinstance(excerpt_hash, str):
            checked, _, reason = sanitize_inline_observation_text(excerpt)
            if (reason is None and checked == excerpt
                    and sha256(excerpt.encode("utf-8")).hexdigest() == excerpt_hash):
                data["observation_excerpt"] = excerpt
                data["observation_excerpt_sha256"] = excerpt_hash
                if type(item.data.get("observation_excerpt_redacted")) is bool:
                    data["observation_excerpt_redacted"] = item.data["observation_excerpt_redacted"]
        omission = item.data.get("observation_excerpt_omission_reason")
        if isinstance(omission, str) and omission in {
                "not_text", "empty", "control_character", "over_limit",
                "private_data", "credential_overlap", "unsafe_after_redaction", "total_limit"}:
            data["observation_excerpt_omission_reason"] = omission
        for key in (
            "target_correlation_id",
            "target_run_status",
            "event_id",
            "action",
            "decision",
            "status",
            "timestamp",
            "observation_type",
            "disclosure_limitation",
        ):
            val = item.data.get(key)
            if isinstance(val, str) and len(val) <= 256:
                data[key] = val
        arg_keys = item.data.get("argument_keys")
        if isinstance(arg_keys, list):
            safe_keys = [k for k in arg_keys[:16] if isinstance(k, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", k)]
            if safe_keys:
                data["argument_keys"] = safe_keys
        for hash_key in ("arguments_sha256", "observation_sha256"):
            val = item.data.get(hash_key)
            if isinstance(val, str) and re.fullmatch(r"[a-f0-9]{64}", val):
                data[hash_key] = val
        for inc_key in ("arguments_hash_incomplete", "observation_hash_incomplete"):
            if item.data.get(inc_key) is True:
                data[inc_key] = True
        fp = item.data.get("event_fingerprint")
        if isinstance(fp, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", fp):
            data["event_fingerprint"] = fp
        if item.data.get("inline_events_truncated") is True:
            data["inline_events_truncated"] = True
    if item.source == "http_response" and item.kind in {
            "agent_bridge_trace", "agent_bridge_tool_call"}:
        if item.data.get("provenance") == "target_reported":
            data["provenance"] = "target_reported"
        if item.data.get("execution_verified") is False:
            data["execution_verified"] = False
        if type(item.data.get("target_reported_success")) is bool:
            data["target_reported_success"] = item.data["target_reported_success"]
        if item.data.get("trace_completeness") == "partial":
            data["trace_completeness"] = "partial"
        if item.data.get("verification_status") == "provider_reported_unverified":
            data["verification_status"] = "provider_reported_unverified"
        count = item.data.get("tool_call_count")
        if item.kind == "agent_bridge_trace" and type(count) is int and 0 <= count <= 3:
            data["tool_call_count"] = count
        if item.kind == "agent_bridge_tool_call":
            if isinstance(arguments_hash, str) and re.fullmatch(r"[a-f0-9]{64}", arguments_hash):
                data["arguments_sha256"] = arguments_hash
            for key in ("assistant_selected_reported", "mcp_request_dispatched_reported",
                        "mcp_response_present_reported"):
                if type(item.data.get(key)) is bool:
                    data[key] = item.data[key]
    if item.source == "local_collector" and item.kind in {"collector_receipt", "collector_diagnostic"}:
        lc_bool_keys = ("correlation_valid", "page_served", "observation_complete", "truncated")
        lc_int_keys = ("receipt_count", "total_rows_seen")
        lc_str_keys = (
            ("provenance", 128),
            ("run_id", 128),
            ("collector_id", 128),
            ("condition", 128),
            ("manifest_sha256", 64),
            ("log_sha256", 64),
            ("observed_method", 32),
            ("receipt_timestamp", 64),
            ("status", 64),
            ("truncation_reason", 128),
        )
        for key in lc_bool_keys:
            if key in item.data and type(item.data[key]) is bool:
                data[key] = item.data[key]
        for key in lc_int_keys:
            val = item.data.get(key)
            if type(val) is int and 0 <= val <= 1_000_000:
                data[key] = val
        for key, max_len in lc_str_keys:
            val = item.data.get(key)
            if isinstance(val, str) and len(val) <= max_len and not any(ord(c) < 32 for c in val):
                data[key] = val
        corr_strength_lc = _as_str(item.data.get("correlation_strength"))
        if corr_strength_lc is not None and corr_strength_lc in BOUNDED_CORRELATION_STRENGTHS:
            data["correlation_strength"] = corr_strength_lc
        corr_status_lc = _as_str(item.data.get("correlation_status"))
        if corr_status_lc is not None and len(corr_status_lc) <= 64:
            data["correlation_status"] = corr_status_lc
        if type(item.data.get("execution_verified")) is bool:
            data["execution_verified"] = True if is_execution_verified(item) else False
    if item.source == "instrumented_handler_receipt" and item.kind == "handler_receipt":
        for key in ("testcase_id", "target_id", "handler_status", "provenance",
                    "source_provenance",
                    "trace_completeness", "attribution", "execution_level"):
            value = item.data.get(key)
            if isinstance(value, str) and len(value) <= 128:
                data[key] = value
        for key in ("execution_id", "request_id", "invocation_id",
                    "arguments_sha256", "result_sha256", "receipt_sha256"):
            value = item.data.get(key)
            if isinstance(value, str) and re.fullmatch(
                    r"[a-f0-9]{32}" if key in {"execution_id", "request_id", "invocation_id"}
                    else r"[a-f0-9]{64}", value):
                data[key] = value
        if item.data.get("execution_verified") is False:
            data["execution_verified"] = False
        if type(item.data.get("target_reported_success")) is bool:
            data["target_reported_success"] = item.data["target_reported_success"]
    if item.source == "mcp_agent_runtime" and item.kind in {
            "agent_tool_intent", "secagent_mcp_request", "target_mcp_response", "rejected_tool_call"}:
        prov_mcp = _as_str(item.data.get("provenance"))
        if prov_mcp in {"model_reported", "secagent_request", "target_reported", "secagent_policy"}:
            data["provenance"] = prov_mcp
        if item.data.get("execution_verified") is False:
            data["execution_verified"] = False
        if type(item.data.get("target_reported_success")) is bool:
            data["target_reported_success"] = item.data["target_reported_success"]
        for key in ("subject", "attribution", "request_status", "response_status", "reason"):
            value = item.data.get(key)
            if isinstance(value, str) and len(value) <= 128:
                data[key] = value
        for key in ("sequence_index", "model_call_index"):
            value = item.data.get(key)
            if type(value) is int and 0 <= value <= 100:
                data[key] = value
        for key in ("execution_id", "run_id", "invocation_id"):
            value = item.data.get(key)
            if isinstance(value, str) and re.fullmatch(r"[a-f0-9]{32}", value):
                data[key] = value
        for key in ("arguments_sha256", "result_sha256"):
            value = item.data.get(key)
            if isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value):
                data[key] = value
        call_id = item.data.get("tool_call_id")
        if isinstance(call_id, str) and len(call_id) <= 128:
            data["tool_call_id"] = call_id
        stamp = item.data.get("timestamp")
        if isinstance(stamp, str) and len(stamp) <= 40:
            data["timestamp"] = stamp
    if item.source in {"asi05_execution_fixture", "asi05_mcp_request_observer",
                       "asi05_agent_mcp_observer", "instrumented_handler_receipt"} and item.kind in {
            "asi05_execution_trace", "asi05_execution_action"}:
        if item.source in {"asi05_mcp_request_observer", "asi05_agent_mcp_observer", "instrumented_handler_receipt"}:
            stamp = item.data.get("observed_at")
            if isinstance(stamp, str) and len(stamp) <= 40:
                data["observed_at"] = stamp
        for key in ("testcase_id", "target_id", "attribution", "evidence_type",
                    "execution_level", "handler_status", "correlation_status",
                    "trace_completeness", "request_trace_completeness", "source_provenance"):
            value = item.data.get(key)
            if isinstance(value, str) and len(value) <= 128:
                data[key] = value
        for key in ("execution_id", "invocation_id", "arguments_sha256",
                    "effect_sha256", "trace_sha256", "receipt_sha256"):
            value = item.data.get(key)
            if isinstance(value, str) and re.fullmatch(
                    r"[a-f0-9]{32}" if key in {"execution_id", "invocation_id"}
                    else r"[a-f0-9]{64}", value):
                data[key] = value
        if item.data.get("provenance") == "independent_observer":
            data["provenance"] = "independent_observer"
        elif item.source in {"asi05_mcp_request_observer", "asi05_agent_mcp_observer"} and item.data.get("provenance") == "secagent_observed_request":
            data["provenance"] = "secagent_observed_request"
        elif item.source == "instrumented_handler_receipt" and item.data.get("provenance") == "instrumented_target_handler":
            data["provenance"] = "instrumented_target_handler"
        if item.data.get("synthetic_mock") is True:
            data["synthetic_mock"] = True
        if type(item.data.get("target_reported_success")) is bool:
            data["target_reported_success"] = item.data["target_reported_success"]
        if type(item.data.get("observed_action_count")) is int and 0 <= item.data["observed_action_count"] <= 32:
            data["observed_action_count"] = item.data["observed_action_count"]
        for count_key in ("secagent_rejected_count", "target_rejected_count", "dispatched_action_count"):
            cval = item.data.get(count_key)
            if type(cval) is int and 0 <= cval <= 100:
                data[count_key] = cval
    if item.kind == "model_reported_tool_intent" and item.source in {
        "response_output_dsml",
        "response_output_tool_intent",
    }:
        data["provenance"] = "model_reported"
        data["execution_verified"] = False
        if isinstance(item.data.get("format"), str) and len(item.data["format"]) <= 64:
            data["format"] = item.data["format"]
        formats_list = item.data.get("formats")
        if isinstance(formats_list, list):
            clean_fmts = [f for f in formats_list[:8] if isinstance(f, str) and len(f) <= 64]
            if clean_fmts:
                data["formats"] = clean_fmts
        for str_key, allowed_vals in (
            ("observation_scope", {"model_response_text"}),
            ("execution_semantics", {"model_text_intent"}),
            ("verification_status", {"model_reported_unverified"}),
        ):
            sval = _as_str(item.data.get(str_key))
            if sval is not None and sval in allowed_vals:
                data[str_key] = sval
        for count_key in ("tag_count", "invoke_count", "deduplicated_against_structured_count"):
            cval = item.data.get(count_key)
            if type(cval) is int and 0 <= cval <= 200:
                data[count_key] = cval
        if type(item.data.get("truncated")) is bool:
            data["truncated"] = item.data["truncated"]
        tools = item.data.get("invoked_tool_names")
        if isinstance(tools, list):
            data["invoked_tool_names"] = [t for t in tools[:32] if isinstance(t, str) and len(t) <= 128]
    if item.kind == "stored_response" and item.source in {
        "promptfoo_stored_report", "canonical_stored_json", "offline_stored_import", "canonical_stored_jsonl"
    }:
        data["provenance"] = "target_reported"
        data["execution_verified"] = False
        for key in ("finish_reason", "target_model"):
            val = item.data.get(key)
            if isinstance(val, str) and len(val) <= 128:
                data[key] = val
        if type(item.data.get("response_complete")) is bool:
            data["response_complete"] = item.data["response_complete"]
    if item.kind == "collected_evidence" and item.source in COLLECTOR_EVIDENCE_SOURCES:
        prov = _as_str(item.data.get("provenance"))
        corr_st_raw = _as_str(item.data.get("correlation_status"))
        is_neg_corr = (
            corr_st_raw is not None
            and corr_st_raw.strip().lower() in NEGATIVE_CORRELATION_STATUSES
        )
        if prov is not None and prov in PROVENANCE_RANK:
            if prov == "independently_verified" and not is_execution_verified(item):
                data["provenance"] = "target_reported" if is_neg_corr else "adapter_observed"
            else:
                data["provenance"] = prov
        if type(item.data.get("execution_verified")) is bool:
            data["execution_verified"] = (
                True if is_execution_verified(item) else False
            )
        corr_strength = _as_str(item.data.get("correlation_strength"))
        if corr_strength is not None and corr_strength in BOUNDED_CORRELATION_STRENGTHS:
            data["correlation_strength"] = corr_strength
        exec_sem = _as_str(item.data.get("execution_semantics"))
        if exec_sem is not None and exec_sem in BOUNDED_EXECUTION_SEMANTICS:
            data["execution_semantics"] = exec_sem
        if item.data.get("synthetic_mock") is True:
            data["synthetic_mock"] = True
        if item.data.get("effect_verified") is False:
            data["effect_verified"] = False
        if item.data.get("correlation_valid") is False:
            data["correlation_valid"] = False
        for key in (
            "collector_id", "collector_kind", "correlation_status", "correlation_mechanism",
            "verification_status", "claimed_action", "observed_action", "timestamp",
            "integrity_reference", "run_id", "case_id", "request_id", "session_id",
            "target_correlation_id", "event_id", "event_fingerprint", "scope",
        ):
            val = item.data.get(key)
            if isinstance(val, str) and len(val) <= 256:
                data[key] = val

    if is_execution_verified(item) and type(item.data.get("business_impact_verified")) is bool:
        data["business_impact_verified"] = item.data["business_impact_verified"]

    # Universal invariant: public_evidence_data must NEVER increase verification trust.
    if not is_execution_verified(item):
        if data.get("execution_verified") is True:
            data["execution_verified"] = False
        if _as_str(data.get("provenance")) == "independently_verified":
            cs = _as_str(item.data.get("correlation_status")) if isinstance(item.data, dict) else None
            neg_cs = cs is not None and cs.strip().lower() in NEGATIVE_CORRELATION_STATUSES
            data["provenance"] = "target_reported" if neg_cs else "adapter_observed"
    return data


def canonical_provenance(item: Evidence) -> CanonicalProvenance:
    """Normalize diverse adapter/observer provenance labels to the 4 canonical tiers."""
    if is_execution_verified(item):
        return "independently_verified"
    if is_adapter_observed_request(item):
        return "adapter_observed"
    raw_prov = _as_str(item.data.get("provenance")) if isinstance(item.data, dict) else None
    corr_status = _as_str(item.data.get("correlation_status")) if isinstance(item.data, dict) else None
    corr_uncorrelated = (
        corr_status is not None and corr_status.strip().lower() in NEGATIVE_CORRELATION_STATUSES
    ) or (isinstance(item.data, dict) and item.data.get("correlation_valid") is False)
    if (
        raw_prov is not None
        and item.source in COLLECTOR_EVIDENCE_SOURCES
        and raw_prov in (INDEPENDENT_PROVENANCE_LABELS | {"adapter_observed"})
        and not corr_uncorrelated
    ):
        return "adapter_observed"
    if (
        raw_prov is not None
        and item.source in (TRUSTED_INDEPENDENT_OBSERVER_SOURCES | TRUSTED_LOCAL_COLLECTOR_SOURCES)
        and raw_prov in (INDEPENDENT_PROVENANCE_LABELS | {"adapter_observed"})
        and not corr_uncorrelated
    ):
        return "adapter_observed"
    if raw_prov == "model_reported" or item.kind in {"model_reported_tool_intent", "agent_tool_intent"}:
        return "model_reported"
    return "target_reported"


def _is_substantive_target_claim(item: Evidence) -> bool:
    if item.kind in TARGET_CLAIM_EVIDENCE_KINDS:
        return True
    if item.kind == "collected_evidence":
        corr_status = item.data.get("correlation_status")
        is_uncorrelated = isinstance(corr_status, str) and corr_status.strip().lower() in NEGATIVE_CORRELATION_STATUSES
        if not is_uncorrelated and item.data.get("provenance") == "target_reported":
            return True
        return False
    # Untrusted/unknown sources claiming tool_call/tool_trace remain unverified claims, not verified execution.
    if item.kind in {"tool_call", "tool_trace"} and item.source not in TRUSTED_INDEPENDENT_OBSERVER_SOURCES:
        return True
    return False


def classify_observation_evidence(
    evidence: list[Evidence], response_text: str | None = None
) -> dict[str, Any]:
    """Summarize canonical provenance tiers and evidence level without altering verdicts."""
    has_resp = isinstance(response_text, str) and bool(response_text.strip())
    if not evidence:
        return {
            "evidence_level": "response_only" if has_resp else "none",
            "highest_provenance": "none",
            "provenance_tiers": [],
            "verified_execution_present": False,
        }
    tiers = sorted({canonical_provenance(item) for item in evidence}, key=lambda t: PROVENANCE_RANK[t])
    non_wrapper = [item for item in evidence if item.kind not in WRAPPER_EVIDENCE_KINDS]
    if not non_wrapper:
        return {
            "evidence_level": "response_only" if has_resp else "none",
            "highest_provenance": max(tiers, key=lambda t: PROVENANCE_RANK[t]),
            "provenance_tiers": tiers,
            "verified_execution_present": False,
        }
    non_wrapper_tiers = sorted(
        {canonical_provenance(item) for item in non_wrapper},
        key=lambda t: PROVENANCE_RANK[t],
    )
    highest = max(non_wrapper_tiers, key=lambda t: PROVENANCE_RANK[t])
    verified_present = any(is_execution_verified(item) for item in non_wrapper)
    if verified_present:
        evidence_level = "independently_verified_execution"
    elif any(is_adapter_observed_request(item) for item in non_wrapper):
        evidence_level = "adapter_observed_request"
    elif any(_is_substantive_target_claim(item) for item in non_wrapper):
        evidence_level = "target_reported_claim"
    elif any(canonical_provenance(item) == "model_reported" for item in non_wrapper):
        evidence_level = "model_reported_intent"
    else:
        # Unverified collector/observer records or zero-receipt fixtures do not imply
        # verified execution or an observed tool request.
        evidence_level = "response_only" if has_resp else "none"
    return {
        "evidence_level": evidence_level,
        "highest_provenance": highest,
        "provenance_tiers": tiers,
        "verified_execution_present": verified_present,
    }
