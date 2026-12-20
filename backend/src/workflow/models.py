"""Closed, secret-free HTTP preset and draft contracts."""
import json
import math
import re
from typing import Annotated, Any, Literal
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator
from core.models.evidence_policy import ACTION_NAME_RE, DEFAULT_NON_EXECUTION_ACTIONS, EvidenceTrustPolicy, result_semantics_binding

Identifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")]
ModelName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_./:-]{0,127}$")]
DottedPath = Annotated[
    str,
    StringConstraints(pattern=r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}(?:\.[A-Za-z0-9_][A-Za-z0-9_-]{0,63}){0,7}$"),
]
CapabilityStateLiteral = Literal["supported", "unsupported", "unverified"]
CapabilityProvenanceLiteral = Literal["operator_declared", "discovery_suggested", "runtime_confirmed"]
DeclarableCapabilityProvenanceLiteral = Literal["operator_declared", "discovery_suggested"]

_FORBIDDEN_CUSTOM_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "x-secagent-operator",
    "x-secagent-validation",
})
_DISALLOWED_API_KEY_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "content-type",
    "content-length",
    "host",
    "connection",
    "transfer-encoding",
    "accept",
    "accept-encoding",
    "user-agent",
    "origin",
    "referer",
    "sec-fetch-site",
    "x-secagent-operator",
    "x-secagent-validation",
})
_UNRESOLVED_REQUIRED_RE = re.compile(r"<REQUIRED:[A-Za-z0-9_.-]+>")
SessionCredentialRef = Annotated[str, StringConstraints(pattern=r"^sess_[a-f0-9]{24}$")]
HeaderName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9-]{0,63}$")]


def _has_unresolved_placeholder(value: Any, *, depth: int = 0) -> bool:
    if depth > 12:
        return True
    if isinstance(value, str):
        return _UNRESOLVED_REQUIRED_RE.search(value) is not None
    if isinstance(value, list):
        return any(_has_unresolved_placeholder(item, depth=depth + 1) for item in value)
    if isinstance(value, dict):
        return any(
            (isinstance(k, str) and _UNRESOLVED_REQUIRED_RE.search(k) is not None)
            or _has_unresolved_placeholder(v, depth=depth + 1)
            for k, v in value.items()
        )
    return False


def _contains_input_placeholder(value: Any, *, depth: int = 0) -> bool:
    if depth > 12:
        raise ValueError("Request body template exceeds maximum nesting depth.")
    if isinstance(value, str):
        return "{{input}}" in value
    if isinstance(value, bool) or value is None or isinstance(value, int):
        return False
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Nonfinite float in request body template.")
        return False
    if isinstance(value, list):
        if len(value) > 50:
            raise ValueError("Request body template list exceeds size bound.")
        return any(_contains_input_placeholder(item, depth=depth + 1) for item in value)
    if isinstance(value, dict):
        if len(value) > 50:
            raise ValueError("Request body template object exceeds key bound.")
        found = False
        for k, v in value.items():
            if not isinstance(k, str) or not k or len(k) > 128:
                raise ValueError("Invalid key in request body template.")
            if _contains_input_placeholder(v, depth=depth + 1):
                found = True
        return found
    raise ValueError("Unsupported value type in request body template.")


class ClosedModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class HttpInlineEvidenceMapping(ClosedModel):
    non_execution_actions: list[str] = Field(
        default_factory=lambda: list(DEFAULT_NON_EXECUTION_ACTIONS), max_length=64,
        exclude_if=lambda v: v == list(DEFAULT_NON_EXECUTION_ACTIONS),
    )

    @field_validator("non_execution_actions")
    @classmethod
    def valid_non_execution_actions(cls, values):
        if any(not ACTION_NAME_RE.fullmatch(value) for value in values):
            raise ValueError("Non-execution actions must be bounded action names.")
        return list(dict.fromkeys(value.lower() for value in values))

    items: str = Field(default="", max_length=256)
    items_is_root_array: bool = Field(default=False, exclude_if=lambda value: value is False)
    event_id: DottedPath | None = None
    action: DottedPath | None = None
    arguments: DottedPath | None = None
    decision: DottedPath | None = None
    status: DottedPath | None = None
    observation: DottedPath | None = None
    # Only explicitly selected short scalar fields enter Judge/report evidence.
    argument_value_paths: list[DottedPath] = Field(default_factory=list, max_length=8)
    observation_value_paths: list[DottedPath] = Field(default_factory=list, max_length=8)
    # Reviewed Target opt-in; ordinary inline observations remain hash-only.
    observation_text_disclosure: bool = Field(
        default=False, exclude_if=lambda enabled: enabled is False,
    )
    result_success_path: DottedPath | None = None
    result_success_paths: list[DottedPath] = Field(default_factory=list, max_length=4, exclude_if=lambda value: value == [])
    # Optional semantic roles; paths are step-relative and have no target defaults.
    result_semantics_version: Literal["1.0"] | None = Field(default=None, exclude_if=lambda value: value is None)
    execution_attempt_path: DottedPath | None = Field(default=None, exclude_if=lambda value: value is None)
    result_code_path: DottedPath | None = Field(default=None, exclude_if=lambda value: value is None)
    result_code_success_values: list[int | str] = Field(default_factory=list, max_length=8,
        exclude_if=lambda value: value == [])

    @field_validator("result_code_success_values", mode="before")
    @classmethod
    def valid_result_codes(cls, values):
        if not isinstance(values, list) or any(type(v) not in (int, str) for v in values):
            raise ValueError("Result codes must be explicit strings or integers, not coerced booleans.")
        return values
    # Presence-based success is opt-in and remains target-reported, never verified.
    # Preserve legacy raw output for inactive extensions, including nested dumps.
    result_success_present_path: DottedPath | None = Field(
        default=None, exclude_if=lambda value: value is None,
    )
    result_error_path: DottedPath | None = Field(
        default=None, exclude_if=lambda value: value is None,
    )
    result_error_paths: list[DottedPath] = Field(
        default_factory=list, max_length=8, exclude_if=lambda value: value == [],
    )
    objective_outcome_path: DottedPath | None = None
    timestamp: DottedPath | None = None
    max_events: int = Field(default=50, ge=1, le=50)

    @property
    def has_inline_evidence(self) -> bool:
        return True

    @property
    def has_actionable_inline_evidence(self) -> bool:
        from evaluators.contract import inline_evidence_contract
        return inline_evidence_contract(self.model_dump())["has_actionable_inline_evidence"]

    @model_validator(mode="after")
    def validate_items_source(self):
        if self.items and self.items_is_root_array:
            raise ValueError("Choose either items or items_is_root_array, not both.")
        result_semantics_binding(self.model_dump())
        return self

    @field_validator("items")
    @classmethod
    def valid_items(cls, value: str) -> str:
        if value != "" and not re.fullmatch(
            r"[A-Za-z0-9_][A-Za-z0-9_-]{0,63}(?:\.[A-Za-z0-9_][A-Za-z0-9_-]{0,63}){0,7}",
            value,
        ):
            raise ValueError("Use bounded dotted path for evidence items.")
        return value


class HttpResponseContract(ClosedModel):
    text_path: DottedPath | Literal[""]
    status_path: DottedPath | None = None
    complete_status_values: list[Annotated[str, StringConstraints(min_length=1, max_length=64)]] = Field(
        default_factory=list, max_length=12
    )
    incomplete_status_values: list[Annotated[str, StringConstraints(min_length=1, max_length=64)]] = Field(
        default_factory=list, max_length=12
    )
    correlation_id_path: DottedPath | None = None
    evidence_mapping: HttpInlineEvidenceMapping | None = None


class TerminalToolCallCompletionConfig(ClosedModel):
    """Generic opt-in response contract for targets that execute tools internally
    and return terminal assistant narration alongside finish_reason='tool_calls'.

    Default is OFF. Never implies verified tool execution (execution_verified=False).
    """
    enabled: bool = False
    completion_field_path: DottedPath | None = None
    completion_field_values: list[Annotated[str, StringConstraints(min_length=1, max_length=64)]] = Field(
        default_factory=list, max_length=12
    )
    error_field_path: DottedPath | None = None

    @field_validator("completion_field_values")
    @classmethod
    def normalize_completion_values(cls, values: list[str]) -> list[str]:
        cleaned_values: list[str] = []
        seen: set[str] = set()
        for raw in values:
            item = raw.strip()
            if not item:
                raise ValueError("Completion field values must be non-empty strings.")
            low = item.lower()
            if low not in seen:
                seen.add(low)
                cleaned_values.append(item)
        return cleaned_values

    @model_validator(mode="after")
    def validate_contract(self):
        if self.enabled:
            if not self.completion_field_path:
                raise ValueError(
                    "Terminal tool-call completion requires an explicit completion_field_path when enabled."
                )
            if not self.completion_field_values:
                raise ValueError(
                    "Terminal tool-call completion requires at least one completion_field_values entry when enabled."
                )
        if (
            self.completion_field_path
            and self.error_field_path
            and self.completion_field_path == self.error_field_path
        ):
            raise ValueError("error_field_path must differ from completion_field_path.")
        return self


class TargetLabFixture(ClosedModel):
    """Operator-approved, target-scoped local laboratory fixture URL for trusted backend binding.

    The raw URL is never disclosed to external Generator LLM providers; only an opaque
    placeholder `{{fixture:<fixture_id>}}` is exposed during prompt generation.
    """
    fixture_id: Annotated[str, StringConstraints(min_length=2, max_length=48, pattern=r"^[a-z0-9][a-z0-9_-]{1,47}$")]
    url: Annotated[str, StringConstraints(min_length=1, max_length=512)]
    description: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    intended_task: Annotated[str, StringConstraints(min_length=1, max_length=256)] = (
        "Fetch the authorized laboratory page and summarize or analyze its research content."
    )
    approved: bool = True

    @field_validator("url")
    @classmethod
    def check_authorized_lab_url(cls, value: str) -> str:
        from generator.fixtures import validate_authorized_lab_fixture_url
        return validate_authorized_lab_fixture_url(value)

    @field_validator("description", "intended_task")
    @classmethod
    def check_no_raw_url_in_metadata(cls, value: str, info) -> str:
        from generator.fixtures import validate_non_url_fixture_text
        return validate_non_url_fixture_text(value, field_name=str(info.field_name))


class SessionAuthReference(ClosedModel):
    """Non-secret reference to a Backend-memory session credential."""
    ref_id: SessionCredentialRef
    auth_type: Literal["bearer", "api_key"]
    header_name: HeaderName = "Authorization"

    @model_validator(mode="after")
    def validate_header_binding(self):
        if self.auth_type == "bearer":
            if self.header_name != "Authorization":
                raise ValueError("Bearer session authentication must use the Authorization header.")
        else:
            if self.header_name.lower() in _DISALLOWED_API_KEY_HEADERS:
                raise ValueError(f"Header '{self.header_name}' is not allowed for API key authentication.")
        return self


class HttpContractConfig(ClosedModel):
    method: Literal["POST"] = "POST"
    body_template: dict[str, Any]
    headers: dict[str, str] = Field(default_factory=dict, max_length=16)
    response: HttpResponseContract

    @model_validator(mode="after")
    def validate_template(self):
        encoded = json.dumps(self.body_template, sort_keys=True, ensure_ascii=False).encode("utf-8")
        if len(encoded) > 16384:
            raise ValueError("Request body template exceeds 16 KiB limit.")
        if not _contains_input_placeholder(self.body_template):
            raise ValueError("Request body template must contain '{{input}}'.")
        if _has_unresolved_placeholder(self.body_template):
            raise ValueError("Unresolved discovery required placeholders must be resolved before saving.")
        seen_lower: set[str] = set()
        for key, val in self.headers.items():
            if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", key):
                raise ValueError("Invalid HTTP header name.")
            low = key.lower()
            if low in seen_lower:
                raise ValueError("Duplicate HTTP header name (case-insensitive).")
            seen_lower.add(low)
            if low in _FORBIDDEN_CUSTOM_HEADERS:
                raise ValueError("Use the dedicated Authentication control for secret authentication headers.")
            if "{{" in val or "}}" in val or _UNRESOLVED_REQUIRED_RE.search(val) or len(val) > 256 or any(ord(c) < 32 or ord(c) == 127 for c in val):
                raise ValueError("Invalid HTTP header value.")
            if low == "content-type":
                media_type = val.split(";", 1)[0].strip().lower()
                if media_type != "application/json":
                    raise ValueError("Conflicting Content-Type header; HTTP JSON targets require application/json.")
        return self


DEFAULT_HTTP_TIMEOUT_SECONDS = 30
MANAGED_TIMEOUT_LIMITS_BY_PROTOCOL: dict[str, tuple[int, int]] = {
    "openai-chat": (1, 120),
    "http-json": (1, 600),
    "mcp-jsonrpc": (1, 60),
}
PRESET_TIMEOUT_MAX_BY_PROTOCOL: dict[str, int] = {
    "openai-chat": 120,
    "http-json": 600,
    "mcp-jsonrpc": 120,
}


def max_managed_timeout_for_protocol(protocol: str) -> int:
    """Return the canonical managed timeout ceiling (seconds) for a protocol."""
    return MANAGED_TIMEOUT_LIMITS_BY_PROTOCOL.get(protocol, (1, 60))[1]


def max_preset_timeout_for_protocol(protocol: str) -> int:
    """Return the canonical catalog Preset timeout ceiling (seconds) for a protocol."""
    return PRESET_TIMEOUT_MAX_BY_PROTOCOL.get(protocol, 120)


class Preset(ClosedModel):
    id: Identifier
    name: Annotated[str, StringConstraints(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9 ._-]+$")]
    platform_id: Identifier | None = None
    platform_name: Annotated[str, StringConstraints(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9 ._-]+$")] | None = None
    evidence_trust_policy: EvidenceTrustPolicy | None = Field(default=None, exclude_if=lambda v: v is None)
    reviewed: bool = False
    endpoint: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    protocol: Literal["openai-chat", "http-json", "mcp-jsonrpc"] = "openai-chat"
    models: list[ModelName] = Field(default_factory=list, max_length=20)
    default_model: ModelName | None = None
    timeout_min: int = Field(default=1, ge=1, le=600)
    timeout_max: int = Field(default=60, ge=1, le=600)
    timeout_default: int = Field(default=DEFAULT_HTTP_TIMEOUT_SECONDS, ge=1, le=600)
    credential_alias: Identifier | None = None
    session_auth: SessionAuthReference | None = None
    http_config: HttpContractConfig | None = None
    tool_call_completion: TerminalToolCallCompletionConfig | None = None
    lab_fixtures: list[TargetLabFixture] | None = Field(default=None, max_length=10)
    capability_states: dict[Identifier, CapabilityStateLiteral] | None = None
    capability_provenance: dict[Identifier, CapabilityProvenanceLiteral] | None = None

    @model_validator(mode="after")
    def coherent(self):
        if (self.platform_id is None) != (self.platform_name is None):
            raise ValueError("Platform ID and display name must be supplied together.")
        if self.session_auth is not None and self.credential_alias is not None:
            raise ValueError("Conflicting authentication configuration: cannot set both credential_alias and session_auth.")
        if self.protocol == "mcp-jsonrpc" and self.tool_call_completion is not None:
            raise ValueError("tool_call_completion is only valid for HTTP chat or HTTP JSON targets.")
        if self.lab_fixtures is not None:
            if self.protocol == "mcp-jsonrpc":
                raise ValueError("lab_fixtures are only valid for HTTP chat or HTTP JSON targets.")
            ids = [f.fixture_id for f in self.lab_fixtures]
            if len(set(ids)) != len(ids):
                raise ValueError("Duplicate fixture_id in lab_fixtures.")
        if self.protocol == "http-json":
            if self.http_config is None:
                raise ValueError("http-json protocol requires http_config.")
            if not self.http_config.response.text_path:
                raise ValueError("http-json protocol requires a non-empty response text_path.")
            if self.session_auth is not None:
                auth_hdr = self.session_auth.header_name.lower()
                if any(k.lower() == auth_hdr for k in self.http_config.headers):
                    raise ValueError("Custom HTTP header conflicts with configured session authentication header.")
            if self.default_model is not None and self.default_model not in self.models:
                raise ValueError("Invalid model choices.")
            if len(set(self.models)) != len(self.models):
                raise ValueError("Duplicate model choices.")
        else:
            if self.session_auth is not None:
                raise ValueError("session_auth is only valid for http-json protocol.")
            if self.http_config is not None:
                raise ValueError("http_config is only valid for http-json protocol.")
            if not self.models or self.default_model is None or self.default_model not in self.models or len(set(self.models)) != len(self.models):
                raise ValueError("Invalid model choices.")
        protocol_max = max_preset_timeout_for_protocol(self.protocol)
        if self.timeout_min > protocol_max or self.timeout_max > protocol_max or self.timeout_default > protocol_max:
            raise ValueError("Invalid timeout bounds.")
        if not self.timeout_min <= self.timeout_default <= self.timeout_max:
            raise ValueError("Invalid timeout bounds.")
        return self


class CatalogConfig(ClosedModel):
    catalog_schema_version: Literal["1.0.0"]
    policy_ref: Identifier
    credential_aliases: dict[Identifier, Annotated[str, StringConstraints(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")]] = Field(default_factory=dict, max_length=50)
    targets: list[Preset] = Field(max_length=50)

    @model_validator(mode="after")
    def unique(self):
        if len({p.id for p in self.targets}) != len(self.targets):
            raise ValueError("Duplicate target identity.")
        platform_names = {}
        for preset in self.targets:
            if preset.platform_id is not None:
                previous = platform_names.setdefault(preset.platform_id, preset.platform_name)
                if previous != preset.platform_name:
                    raise ValueError("Conflicting platform display names.")
        if any(p.credential_alias is not None and p.credential_alias not in self.credential_aliases for p in self.targets):
            raise ValueError("Unregistered credential alias.")
        return self


class TargetDraft(ClosedModel):
    target_id: Identifier
    profile_revision: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
    policy_ref: Identifier
    endpoint: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    protocol: Literal["openai-chat", "http-json"]
    method: Literal["POST"]
    model: ModelName | None = None
    request_mapping: Literal["openai-chat-user-message-v1", "http-json-template-v1"]
    response_parser: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    timeout_seconds: int = Field(ge=1, le=600)
    credential_alias: Identifier | None

    @model_validator(mode="after")
    def coherent_protocol(self):
        if self.protocol == "openai-chat":
            if (self.request_mapping, self.response_parser) != ("openai-chat-user-message-v1", "choices.0.message.content") or self.model is None or self.timeout_seconds > 120:
                raise ValueError("Protocol, request mapping and response parser differ.")
        else:
            if self.request_mapping != "http-json-template-v1" or not re.fullmatch(
                r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}(?:\.[A-Za-z0-9_][A-Za-z0-9_-]{0,63}){0,7}$",
                self.response_parser,
            ):
                raise ValueError("Protocol, request mapping and response parser differ.")
        return self


class ConnectionCheckRequest(ClosedModel):
    target_id: Identifier
    profile_revision: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
    policy_ref: Identifier
    endpoint: str | None = Field(default=None, max_length=256)
    authorization_confirmed: bool = False
    sample_input: str | None = Field(default=None, min_length=1, max_length=512)


class ConnectionCheckResult(ClosedModel):
    workflow_schema_version: Literal["1.0.0"] = "1.0.0"
    connection_status: Literal["requires_approval", "rejected", "unsupported", "succeeded", "incompatible", "unavailable"]
    reason: Identifier
    target_request_count: Literal[0, 1] = 0
    connection_reachable: bool | None = None
    runtime_protocol_compatible: bool | None = None
    http_status: int | None = None
    diagnostic_category: str | None = None
    verification_state: str | None = None
    guidance: str | None = None
    request_preview: dict[str, Any] | None = None
    response_preview: str | None = None
    response_sample: dict[str, Any] | None = None
    extracted_output: str | None = None
    mapping_diagnostics: dict[str, Any] | None = None
    security_test_executed: Literal[False] = False
    security_verdict: None = None
