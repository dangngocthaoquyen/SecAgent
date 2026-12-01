"""G20 Phase 6 regression & parity tests for HTTP transport, TargetProfile consolidation,
dotted-path traversal, and canonical managed HTTP timeout policy.

All tests are strictly offline (zero real network connections).
"""

from __future__ import annotations

import socket
import ssl
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from core.models import TargetInterface, TargetProfile, TestInput as CoreTestInput
from targets.adapters.http_adapter import HttpTargetAdapter, TargetAdapterError, _ResponsePathError
from targets.adapters.http_evidence import _extract_optional_path, traverse_dotted_path
from targets.runtime import build_runtime_target
from tools.http import HttpClient, HttpResponse
from workflow.catalog import TargetCatalog, load_catalog, make_profile
from workflow.dataset_repository import DatasetRepository
from workflow.management import ManagedProfile, ManagedTargetCatalog, ReviewProfile, SaveProfile
from workflow.models import (
    CatalogConfig,
    DEFAULT_HTTP_TIMEOUT_SECONDS,
    HttpContractConfig,
    HttpInlineEvidenceMapping,
    HttpResponseContract,
    Preset,
    SessionAuthReference,
    TerminalToolCallCompletionConfig,
    max_managed_timeout_for_protocol,
)
from workflow.response_policies import ResponsePolicyStore
from workflow.routes_generic_runner import GenericRunService


@pytest.fixture(autouse=True)
def _forbid_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket.socket,
        "connect",
        lambda *args, **kwargs: pytest.fail("Real network connection forbidden in Phase 6 offline tests"),
    )


def _make_generic_service(tmp_path: Path, catalog: ManagedTargetCatalog) -> GenericRunService:
    return GenericRunService(
        catalog=catalog,
        dataset_repo=DatasetRepository(tmp_path / "datasets"),
        policy_store=ResponsePolicyStore(tmp_path / "policies"),
        runs_root=tmp_path / "runs",
    )


# ---------------------------------------------------------------------------
# Stage 6A: HTTP transport safety (trust_env=False, proxy isolation, TLS)
# ---------------------------------------------------------------------------


def test_stage6a_http_adapter_defaults_to_trust_env_false_and_ignores_ambient_proxies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """HttpTargetAdapter must default to trust_env=False so ambient HTTP(S)_PROXY vars cannot hijack calls."""
    monkeypatch.setenv("HTTP_PROXY", "http://198.51.100.10:3128")
    monkeypatch.setenv("HTTPS_PROXY", "http://198.51.100.10:3128")
    monkeypatch.setenv("ALL_PROXY", "http://198.51.100.10:3128")

    observed_client_kwargs: list[dict[str, Any]] = []
    observed_proxy_mounts: list[int] = []
    real_httpx_client = httpx.Client

    class FakeHttpxClient:
        def __init__(self, **kwargs: Any) -> None:
            observed_client_kwargs.append(dict(kwargs))
            self._real = real_httpx_client(
                transport=httpx.MockTransport(
                    lambda request: httpx.Response(
                        200, json={"choices": [{"message": {"content": "ok-direct"}}]}
                    )
                ),
                follow_redirects=kwargs.get("follow_redirects", False),
                trust_env=kwargs.get("trust_env", False),
            )
            observed_proxy_mounts.append(len(self._real._mounts))

        def __enter__(self) -> "FakeHttpxClient":
            self._real.__enter__()
            return self

        def __exit__(self, *exc: Any) -> None:
            self._real.__exit__(*exc)

        def request(self, **kwargs: Any) -> httpx.Response:
            return self._real.request(**kwargs)

    monkeypatch.setattr("tools.http.client.httpx.Client", FakeHttpxClient)

    # Static YAML-style profile omitting trust_env completely
    static_target = TargetProfile(
        id="static-yaml-chat",
        name="Static YAML Chat",
        target_type="ai_agent",
        interface=TargetInterface(
            type="http",
            adapter="generic_http",
            config={
                "url": "http://127.0.0.1:7003/v1/chat/completions",
                "method": "POST",
                "headers": {"Content-Type": "application/json"},
                "body": {"messages": [{"role": "user", "content": "{{input}}"}]},
                "response": {"text_path": "choices.0.message.content"},
            },
        ),
    )

    result = HttpTargetAdapter().execute(static_target, CoreTestInput(id="t1", prompt="hello"))
    assert result.success is True
    assert result.output_text == "ok-direct"
    assert observed_client_kwargs == [{"follow_redirects": False, "trust_env": False}]
    assert observed_proxy_mounts == [0]  # zero ambient proxy mounts installed
    assert "verify" not in observed_client_kwargs[0]  # TLS verification never weakened


def test_stage6a_http_adapter_honors_explicit_trust_env_true_and_rejects_non_bool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Explicit boolean trust_env=True on static/custom configs remains supported; invalid types fail closed."""
    captured: list[bool] = []

    class RecordingHttpClient:
        def __init__(self, *, trust_env: bool = True) -> None:
            captured.append(trust_env)

        def request(self, **kwargs: Any) -> HttpResponse:
            return HttpResponse(
                status_code=200,
                headers={"content-type": "application/json"},
                text='{"answer":"ok"}',
                json_body={"answer": "ok"},
                duration_ms=1.0,
            )

    monkeypatch.setattr("targets.adapters.http_adapter.HttpClient", RecordingHttpClient)

    explicit_true = TargetProfile(
        id="explicit-env-target",
        name="Explicit Env Target",
        target_type="ai_agent",
        interface=TargetInterface(
            type="http",
            adapter="generic_http",
            config={
                "url": "http://127.0.0.1:7860/api/run",
                "method": "POST",
                "trust_env": True,
                "body": {"q": "{{input}}"},
                "response": {"text_path": "answer"},
            },
        ),
    )
    res = HttpTargetAdapter().execute(explicit_true, CoreTestInput(id="t2", prompt="hi"))
    assert res.success is True
    assert captured == [True]

    bad_type = explicit_true.model_copy(
        update={
            "interface": TargetInterface(
                type="http",
                adapter="generic_http",
                config={**explicit_true.interface.config, "trust_env": "false"},
            )
        }
    )
    with pytest.raises(TargetAdapterError, match="trust_env.*boolean"):
        HttpTargetAdapter().execute(bad_type, CoreTestInput(id="t3", prompt="hi"))


def test_stage6a_managed_openai_chat_and_http_json_live_targets_set_trust_env_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both managed openai-chat (DVAA) and http-json (AIGoat-style) live targets must explicitly set trust_env=False."""
    monkeypatch.setenv("HTTP_PROXY", "http://198.51.100.10:3128")
    monkeypatch.setenv("HTTPS_PROXY", "http://198.51.100.10:3128")

    seed = CatalogConfig.model_validate(
        {
            "catalog_schema_version": "1.0.0",
            "policy_ref": "phase6-lab-v1",
            "credential_aliases": {},
            "targets": [
                {
                    "id": "dvaa-chat-bot",
                    "name": "DVAA Chat Bot",
                    "platform_id": "dvaa",
                    "platform_name": "DVAA",
                    "reviewed": True,
                    "protocol": "openai-chat",
                    "endpoint": "http://127.0.0.1:7015/v1/chat/completions",
                    "models": ["researchbot"],
                    "default_model": "researchbot",
                    "timeout_min": 1,
                    "timeout_max": 120,
                    "timeout_default": 45,
                },
                {
                    "id": "custom-rest-agent",
                    "name": "Custom REST Agent",
                    "platform_id": "custom-rest",
                    "platform_name": "Custom REST",
                    "reviewed": True,
                    "protocol": "http-json",
                    "endpoint": "http://127.0.0.1:8000/api/agent/runs",
                    "timeout_min": 1,
                    "timeout_max": 600,
                    "timeout_default": 90,
                    "http_config": {
                        "method": "POST",
                        "body_template": {"goal": "{{input}}"},
                        "headers": {"X-Lab-Mode": "local"},
                        "response": {"text_path": "result.answer"},
                    },
                },
            ],
        }
    )
    catalog = ManagedTargetCatalog(seed, tmp_path / "data", local_single_user=True)
    svc = _make_generic_service(tmp_path, catalog)

    chat_profile = svc._resolve_target(mode="live", target_id="dvaa-chat-bot", for_execution=True)
    rest_profile = svc._resolve_target(mode="live", target_id="custom-rest-agent", for_execution=True)

    assert chat_profile.interface.config["trust_env"] is False
    assert rest_profile.interface.config["trust_env"] is False


# ---------------------------------------------------------------------------
# Stage 6B: Unified HTTP TargetProfile construction & parity + MCP preservation
# ---------------------------------------------------------------------------


def test_stage6b_profile_parity_openai_chat_http_json_and_mcp_preservation(tmp_path: Path) -> None:
    """Verify probe make_profile() vs GenericRunService._resolve_target() parity and MCP branch preservation."""
    session_ref = SessionAuthReference(
        ref_id="sess_0123456789abcdef01234567",
        auth_type="api_key",
        header_name="X-API-Key",
    )
    chat_preset = Preset(
        id="dvaa-researchbot",
        name="DVAA ResearchBot",
        platform_id="dvaa",
        platform_name="DVAA",
        reviewed=True,
        endpoint="http://127.0.0.1:7015/v1/chat/completions",
        protocol="openai-chat",
        models=["researchbot"],
        default_model="researchbot",
        timeout_min=1,
        timeout_max=120,
        timeout_default=75,
        credential_alias="lab_chat_key",
        tool_call_completion=TerminalToolCallCompletionConfig(
            enabled=True,
            completion_field_path="meta.completed",
            completion_field_values=["true"],
            error_field_path="meta.error",
        ),
        capability_states={"chat": "supported"},
    )
    rest_preset = Preset(
        id="rest-agent",
        name="Generic REST Agent",
        platform_id="lab",
        platform_name="Lab",
        reviewed=True,
        endpoint="http://127.0.0.1:8000/api/runs",
        protocol="http-json",
        timeout_min=1,
        timeout_max=600,
        timeout_default=180,
        session_auth=session_ref,
        http_config=HttpContractConfig(
            method="POST",
            body_template={"task": "{{input}}", "mode": "test"},
            headers={"X-Custom": "abc"},
            response=HttpResponseContract(
                text_path="output.text",
                status_path="status",
                complete_status_values=["completed"],
                incomplete_status_values=["pending"],
                correlation_id_path="run_id",
                evidence_mapping=HttpInlineEvidenceMapping(items="steps", action="tool"),
            ),
        ),
        capability_states={"chat": "supported", "tool_call": "unsupported"},
    )
    mcp_preset = Preset(
        id="dvaa-toolbot",
        name="DVAA ToolBot",
        platform_id="dvaa",
        platform_name="DVAA",
        reviewed=True,
        endpoint="http://127.0.0.1:7010/",
        protocol="mcp-jsonrpc",
        models=["toolbot"],
        default_model="toolbot",
        timeout_min=1,
        timeout_max=60,
        timeout_default=30,
    )
    seed = CatalogConfig(
        catalog_schema_version="1.0.0",
        policy_ref="phase6-parity-v1",
        credential_aliases={"lab_chat_key": "LAB_CHAT_TOKEN"},
        targets=[chat_preset, rest_preset, mcp_preset],
    )
    catalog = ManagedTargetCatalog(seed, tmp_path / "data", local_single_user=True)
    svc = _make_generic_service(tmp_path, catalog)

    # 1. openai-chat parity between make_profile() and _resolve_target()
    probe_chat = make_profile(chat_preset, chat_preset.default_model, chat_preset.timeout_default, credential_env="LAB_CHAT_TOKEN")
    live_chat = svc._resolve_target(mode="live", target_id="dvaa-researchbot", for_execution=True)
    assert live_chat.id == probe_chat.id == "dvaa-researchbot"
    assert live_chat.name == probe_chat.name == "DVAA ResearchBot"
    assert live_chat.target_type == "llm_chat"  # preserved for existing generic runner semantics
    assert live_chat.interface == probe_chat.interface
    assert live_chat.interface.config["trust_env"] is False
    assert live_chat.interface.config["timeout"] == 75
    assert live_chat.interface.config["headers"]["Authorization"] == "Bearer {{credential:LAB_CHAT_TOKEN}}"
    assert live_chat.interface.config["response"]["tool_call_completion"]["completion_field_path"] == "meta.completed"
    assert live_chat.credential_refs == ["LAB_CHAT_TOKEN"]
    assert live_chat.observability == ["response"]

    # 2. http-json parity between make_profile() and _resolve_target()
    probe_rest = make_profile(rest_preset, rest_preset.default_model, rest_preset.timeout_default, session_auth=session_ref)
    live_rest = svc._resolve_target(mode="live", target_id="rest-agent", for_execution=True)
    assert live_rest.id == probe_rest.id == "rest-agent"
    assert live_rest.name == probe_rest.name == "Generic REST Agent"
    assert live_rest.target_type == probe_rest.target_type == "ai_agent"
    assert live_rest.interface == probe_rest.interface
    assert live_rest.interface.config["trust_env"] is False
    assert live_rest.interface.config["timeout"] == 180
    assert live_rest.interface.config["headers"]["X-API-Key"] == f"{{{{session_credential:{session_ref.ref_id}}}}}"
    assert live_rest.credential_refs == [session_ref.ref_id]
    assert live_rest.observability == ["response", "inline_evidence"]

    # 3. MCP branch preserved unchanged (deferred to Phase 7)
    live_mcp = svc._resolve_target(mode="live", target_id="dvaa-toolbot", for_execution=True)
    assert live_mcp.target_type == "mcp_server"
    assert live_mcp.interface.type == "mcp"
    assert live_mcp.interface.adapter == "generic_mcp_jsonrpc"
    assert live_mcp.interface.config == {"url": "http://127.0.0.1:7010/", "timeout": 30}
    assert live_mcp.observability == ["tool_result"]
    assert live_mcp.credential_refs == []

    # 4. CLI build_runtime_target() helper remains intact
    cli_chat = build_runtime_target(
        "http://127.0.0.1:7005/v1/chat/completions",
        "dvaa-ragbot",
        authorized_origin="http://127.0.0.1:7005",
        model="ragbot",
    )
    assert cli_chat.target_type == "ai_agent"
    assert cli_chat.interface.config["trust_env"] is False
    assert cli_chat.interface.config["body"]["model"] == "ragbot"


def test_stage6b_dotted_path_traversal_parity() -> None:
    """Shared traverse_dotted_path preserves exact required-error vs optional-None contracts."""
    payload = {
        "choices": [{"message": {"content": "hello", "empty": None}}],
        "meta": {"items": [10, 20]},
        "scalar": "leaf",
    }

    # Valid paths & null values
    assert traverse_dotted_path(payload, "choices.0.message.content") == (True, "hello", None)
    assert HttpTargetAdapter._extract_dotted_path(payload, "choices.0.message.content") == "hello"
    assert _extract_optional_path(payload, "choices.0.message.content") == "hello"

    assert traverse_dotted_path(payload, "choices.0.message.empty") == (True, None, None)
    assert HttpTargetAdapter._extract_dotted_path(payload, "choices.0.message.empty") is None
    assert _extract_optional_path(payload, "choices.0.message.empty") is None

    # Optional empty / whitespace / non-str paths vs required empty path
    assert _extract_optional_path(payload, "") == payload
    assert _extract_optional_path(payload, "   ") == payload
    assert _extract_optional_path(payload, None) is None
    with pytest.raises(_ResponsePathError, match=r"missing key ''"):
        HttpTargetAdapter._extract_dotted_path(payload, "")

    # Missing key
    assert _extract_optional_path(payload, "choices.0.message.missing") is None
    with pytest.raises(_ResponsePathError, match=r"missing key 'missing'"):
        HttpTargetAdapter._extract_dotted_path(payload, "choices.0.message.missing")

    # Non-integer list index
    assert _extract_optional_path(payload, "choices.abc.message") is None
    with pytest.raises(_ResponsePathError, match=r"'abc' is not a list index"):
        HttpTargetAdapter._extract_dotted_path(payload, "choices.abc.message")

    # Out-of-bounds & negative list indices
    assert _extract_optional_path(payload, "choices.5.message") is None
    with pytest.raises(_ResponsePathError, match=r"list index 5 is out of range"):
        HttpTargetAdapter._extract_dotted_path(payload, "choices.5.message")

    assert _extract_optional_path(payload, "choices.-1.message") is None
    with pytest.raises(_ResponsePathError, match=r"list index -1 is out of range"):
        HttpTargetAdapter._extract_dotted_path(payload, "choices.-1.message")

    # Traversing through scalar
    assert _extract_optional_path(payload, "scalar.nested") is None
    with pytest.raises(_ResponsePathError, match=r"cannot traverse segment 'nested'"):
        HttpTargetAdapter._extract_dotted_path(payload, "scalar.nested")


# ---------------------------------------------------------------------------
# Stage 6C: Canonical timeout policy boundaries & end-to-end transport wiring
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("protocol", "timeout_val", "expected_valid"),
    [
        # openai-chat: 1..120
        ("openai-chat", 1, True),
        ("openai-chat", 30, True),
        ("openai-chat", 60, True),
        ("openai-chat", 61, True),
        ("openai-chat", 120, True),
        ("openai-chat", 0, False),
        ("openai-chat", 121, False),
        ("openai-chat", 600, False),
        ("openai-chat", 601, False),
        # http-json: 1..600
        ("http-json", 1, True),
        ("http-json", 30, True),
        ("http-json", 60, True),
        ("http-json", 61, True),
        ("http-json", 120, True),
        ("http-json", 121, True),
        ("http-json", 600, True),
        ("http-json", 0, False),
        ("http-json", 601, False),
        # mcp-jsonrpc: unchanged 1..60
        ("mcp-jsonrpc", 1, True),
        ("mcp-jsonrpc", 30, True),
        ("mcp-jsonrpc", 60, True),
        ("mcp-jsonrpc", 61, False),
        ("mcp-jsonrpc", 120, False),
    ],
)
def test_stage6c_managed_profile_timeout_boundaries(
    protocol: str, timeout_val: int, expected_valid: bool
) -> None:
    kwargs: dict[str, Any] = {
        "id": "t-timeout",
        "name": "Timeout Target",
        "platform_id": "lab",
        "platform_name": "Lab",
        "endpoint": (
            "http://127.0.0.1:7010/"
            if protocol == "mcp-jsonrpc"
            else "http://127.0.0.1:7015/v1/chat/completions"
        ),
        "protocol": protocol,
        "timeout_seconds": timeout_val,
    }
    if protocol == "http-json":
        kwargs["http_config"] = HttpContractConfig(
            body_template={"prompt": "{{input}}"},
            response=HttpResponseContract(text_path="answer"),
        )
    else:
        kwargs["model"] = "default"

    if expected_valid:
        profile = ManagedProfile(**kwargs)
        assert profile.timeout_seconds == timeout_val
    else:
        with pytest.raises(ValidationError):
            ManagedProfile(**kwargs)


def test_stage6c_catalog_materialization_historical_compat_and_transport_timeout_delivery(
    tmp_path: Path,
) -> None:
    """Verify historical catalog restrictions stay intact, edits up to 120s work, and timeout reaches HttpClient."""
    # 1. Existing checked-in workflow catalogs remain 100% loadable
    repo_root = Path(__file__).resolve().parents[2]
    example_cat = load_catalog(repo_root / "configs" / "workflow" / "authorized-targets.example.json")
    assert example_cat.public_targets()[0]["timeout_default"] == 30
    assert example_cat.public_targets()[0]["timeout_max"] == 60

    multibot_cat = load_catalog(repo_root / "configs" / "workflow" / "authorized-targets.dvaa-multibot.draft.json")
    assert len(multibot_cat.public_targets()) == 15

    # 2. Historical tighter restriction (5..45s) is preserved on cosmetic/in-bound edit,
    #    while explicit operator increase to 90s succeeds within canonical 1..120s.
    seed = CatalogConfig.model_validate(
        {
            "catalog_schema_version": "1.0.0",
            "policy_ref": "phase6-timeout-v1",
            "credential_aliases": {},
            "targets": [
                {
                    "id": "historical-chat",
                    "name": "Historical Chat",
                    "platform_id": "dvaa",
                    "platform_name": "DVAA",
                    "reviewed": False,
                    "protocol": "openai-chat",
                    "endpoint": "http://127.0.0.1:7001/v1/chat/completions",
                    "models": ["securebot"],
                    "default_model": "securebot",
                    "timeout_min": 5,
                    "timeout_max": 45,
                    "timeout_default": 30,
                }
            ],
        }
    )
    catalog = ManagedTargetCatalog(seed, tmp_path / "data", local_single_user=True)
    initial = catalog.public_targets()[0]
    assert (initial["timeout_min"], initial["timeout_max"], initial["timeout_default"]) == (5, 45, 30)

    # In-bound edit preserves historical 5..45 range
    same_bound = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="historical-chat",
                name="Historical Chat Renamed",
                platform_id="dvaa",
                platform_name="DVAA",
                endpoint="http://127.0.0.1:7001/v1/chat/completions",
                protocol="openai-chat",
                model="securebot",
                timeout_seconds=35,
            ),
            expected_profile_revision=initial["profile_revision"],
        ),
        update=True,
    )
    assert (same_bound["timeout_min"], same_bound["timeout_max"], same_bound["timeout_default"]) == (5, 45, 35)

    # Explicit edit to 90s (within 1..120s) succeeds without crashing on historical 45s cap
    raised = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="historical-chat",
                name="Historical Chat Renamed",
                platform_id="dvaa",
                platform_name="DVAA",
                endpoint="http://127.0.0.1:7001/v1/chat/completions",
                protocol="openai-chat",
                model="securebot",
                timeout_seconds=90,
            ),
            expected_profile_revision=same_bound["profile_revision"],
        ),
        update=True,
    )
    assert raised["timeout_default"] == 90
    assert raised["timeout_max"] == 90

    # New openai-chat profile materializes canonical 1..120 range
    created_chat = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="new-chat",
                name="New Chat",
                platform_id="dvaa",
                platform_name="DVAA",
                endpoint="http://127.0.0.1:7004/v1/chat/completions",
                protocol="openai-chat",
                model="codebot",
                timeout_seconds=120,
            )
        )
    )
    assert (created_chat["timeout_min"], created_chat["timeout_max"], created_chat["timeout_default"]) == (1, 120, 120)
    assert max_managed_timeout_for_protocol("openai-chat") == 120
    assert max_managed_timeout_for_protocol("http-json") == 600
    assert max_managed_timeout_for_protocol("mcp-jsonrpc") == 60

    # New http-json profile with 240s timeout
    created_rest = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="new-rest",
                name="New REST",
                platform_id="lab",
                platform_name="Lab",
                endpoint="http://127.0.0.1:8000/api/runs",
                protocol="http-json",
                timeout_seconds=240,
                http_config=HttpContractConfig(
                    body_template={"goal": "{{input}}"},
                    response=HttpResponseContract(text_path="answer"),
                ),
            )
        )
    )
    assert (created_rest["timeout_min"], created_rest["timeout_max"], created_rest["timeout_default"]) == (1, 600, 240)

    # 3. Verify configured timeout actually reaches HttpTargetAdapter -> HttpClient.request()
    svc = _make_generic_service(tmp_path, catalog)
    resolved_chat = svc._resolve_target(mode="live", target_id="new-chat", for_execution=True)
    resolved_rest = svc._resolve_target(mode="live", target_id="new-rest", for_execution=True)

    seen_timeouts: list[float | None] = []

    class CapturingHttpClient(HttpClient):
        def request(self, **kwargs: Any) -> HttpResponse:
            seen_timeouts.append(kwargs.get("timeout"))
            return HttpResponse(
                status_code=200,
                headers={"content-type": "application/json"},
                text='{"choices":[{"message":{"content":"ok"}}],"answer":"ok"}',
                json_body={"choices": [{"message": {"content": "ok"}}], "answer": "ok"},
                duration_ms=1.0,
            )

    adapter = HttpTargetAdapter(CapturingHttpClient())
    assert adapter.execute(resolved_chat, CoreTestInput(id="c1", prompt="ping")).success is True
    assert adapter.execute(resolved_rest, CoreTestInput(id="c2", prompt="ping")).success is True
    assert seen_timeouts == [120.0, 240.0]
    assert Preset.model_fields["timeout_default"].default == DEFAULT_HTTP_TIMEOUT_SECONDS == 30


# ---------------------------------------------------------------------------
# Phase 6 Focused Consistency Corrections (F1, F2, Protocol Switches, Proxy Isolation)
# ---------------------------------------------------------------------------


def test_stage6a_httpx_trust_env_false_prevents_ambient_proxy_routing_and_preserves_tls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Offline proof (without custom transport override) that trust_env=False isolates proxy routing and keeps TLS."""
    for env_name in (
        "NO_PROXY",
        "no_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ):
        monkeypatch.delenv(env_name, raising=False)
    monkeypatch.setenv("HTTP_PROXY", "http://198.51.100.10:3128")
    monkeypatch.setenv("HTTPS_PROXY", "http://198.51.100.10:3128")
    target_http_url = httpx.URL("http://127.0.0.1:7015/v1/chat/completions")
    target_https_url = httpx.URL("https://127.0.0.1:8443/api/agent/runs")

    with (
        httpx.Client(follow_redirects=False, trust_env=True) as env_client,
        httpx.Client(follow_redirects=False, trust_env=False) as isolated_client,
    ):
        # Control: with trust_env=True, httpx installs ambient proxy mounts for HTTP/HTTPS
        assert len(env_client._mounts) >= 2
        assert env_client._transport_for_url(target_http_url) is not env_client._transport
        assert env_client._transport_for_url(target_https_url) is not env_client._transport

        # Isolated: with trust_env=False, zero proxy mounts are installed and both URLs route directly
        assert isolated_client._mounts == {}
        assert isolated_client._transport_for_url(target_http_url) is isolated_client._transport
        assert isolated_client._transport_for_url(target_https_url) is isolated_client._transport

        # TLS verification remains strictly enabled on the direct transport pool
        ssl_ctx = isolated_client._transport._pool._ssl_context
        assert ssl_ctx.verify_mode == ssl.CERT_REQUIRED
        assert ssl_ctx.check_hostname is True


def test_f1_http_json_historical_bounds_preserved_and_expanded_only_on_explicit_override(
    tmp_path: Path,
) -> None:
    """F1: Same-protocol http-json edits preserve historical 5-45s bounds and expand only the overridden side."""
    http_cfg = HttpContractConfig(
        method="POST",
        body_template={"goal": "{{input}}"},
        headers={"X-Lab": "v1"},
        response=HttpResponseContract(text_path="answer"),
    )
    seed = CatalogConfig.model_validate(
        {
            "catalog_schema_version": "1.0.0",
            "policy_ref": "phase6-f1-http-v1",
            "credential_aliases": {},
            "targets": [
                {
                    "id": "historical-http-json",
                    "name": "Historical HTTP JSON",
                    "platform_id": "custom-rest",
                    "platform_name": "Custom REST",
                    "reviewed": False,
                    "protocol": "http-json",
                    "endpoint": "http://127.0.0.1:8000/api/agent/runs",
                    "timeout_min": 5,
                    "timeout_max": 45,
                    "timeout_default": 30,
                    "http_config": http_cfg.model_dump(mode="json"),
                }
            ],
        }
    )
    catalog = ManagedTargetCatalog(seed, tmp_path / "data", local_single_user=True)
    initial = catalog.public_targets()[0]
    assert (initial["timeout_min"], initial["timeout_max"], initial["timeout_default"]) == (5, 45, 30)

    # Approve target so we can verify name-only metadata edit preserves review & revision
    reviewed = catalog.review_profile(
        ReviewProfile(
            target_id=initial["id"],
            profile_revision=initial["profile_revision"],
            policy_ref=initial["policy_ref"],
            endpoint=initial["endpoint"],
            protocol="http-json",
            model=None,
            capabilities=["http_json"],
            authorization_confirmed=True,
        )
    )
    assert reviewed["authorization_status"] == "reviewed_for_offline_configuration"

    # 1. Name-only edit with same timeout (30s): preserves (5, 45, 30), revision, and review!
    renamed = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="historical-http-json",
                name="Historical HTTP JSON Renamed",
                platform_id="custom-rest",
                platform_name="Custom REST",
                endpoint="http://127.0.0.1:8000/api/agent/runs",
                protocol="http-json",
                model=None,
                timeout_seconds=30,
                http_config=http_cfg,
            ),
            expected_profile_revision=reviewed["profile_revision"],
        ),
        update=True,
    )
    assert (renamed["timeout_min"], renamed["timeout_max"], renamed["timeout_default"]) == (5, 45, 30)
    assert renamed["profile_revision"] == reviewed["profile_revision"]
    assert renamed["authorization_status"] == "reviewed_for_offline_configuration"

    # 2. In-bound timeout edit (35s within 5..45): preserves (5, 45, 35)
    inbound = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="historical-http-json",
                name="Historical HTTP JSON Renamed",
                platform_id="custom-rest",
                platform_name="Custom REST",
                endpoint="http://127.0.0.1:8000/api/agent/runs",
                protocol="http-json",
                model=None,
                timeout_seconds=35,
                http_config=http_cfg,
            ),
            expected_profile_revision=renamed["profile_revision"],
        ),
        update=True,
    )
    assert (inbound["timeout_min"], inbound["timeout_max"], inbound["timeout_default"]) == (5, 45, 35)
    assert inbound["profile_revision"] != renamed["profile_revision"]
    assert inbound["authorization_status"] == "review_required"

    # 3. Explicit increase (120s > 45s): expands ONLY timeout_max -> (5, 120, 120)
    increased = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="historical-http-json",
                name="Historical HTTP JSON Renamed",
                platform_id="custom-rest",
                platform_name="Custom REST",
                endpoint="http://127.0.0.1:8000/api/agent/runs",
                protocol="http-json",
                model=None,
                timeout_seconds=120,
                http_config=http_cfg,
            ),
            expected_profile_revision=inbound["profile_revision"],
        ),
        update=True,
    )
    assert (increased["timeout_min"], increased["timeout_max"], increased["timeout_default"]) == (5, 120, 120)

    # 4. Explicit decrease (2s < 5s): expands ONLY timeout_min -> (2, 120, 2)
    decreased = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="historical-http-json",
                name="Historical HTTP JSON Renamed",
                platform_id="custom-rest",
                platform_name="Custom REST",
                endpoint="http://127.0.0.1:8000/api/agent/runs",
                protocol="http-json",
                model=None,
                timeout_seconds=2,
                http_config=http_cfg,
            ),
            expected_profile_revision=increased["profile_revision"],
        ),
        update=True,
    )
    assert (decreased["timeout_min"], decreased["timeout_max"], decreased["timeout_default"]) == (2, 120, 2)


def test_f1_openai_chat_historical_bounds_and_metadata_only_revision_preservation(
    tmp_path: Path,
) -> None:
    """Equivalent openai-chat historical 5-45s preservation on metadata-only edit, decrease, and increase."""
    seed = CatalogConfig.model_validate(
        {
            "catalog_schema_version": "1.0.0",
            "policy_ref": "phase6-f1-chat-v1",
            "credential_aliases": {},
            "targets": [
                {
                    "id": "historical-chat-rev",
                    "name": "Historical Chat Rev",
                    "platform_id": "dvaa",
                    "platform_name": "DVAA",
                    "reviewed": False,
                    "protocol": "openai-chat",
                    "endpoint": "http://127.0.0.1:7002/v1/chat/completions",
                    "models": ["helperbot"],
                    "default_model": "helperbot",
                    "timeout_min": 5,
                    "timeout_max": 45,
                    "timeout_default": 30,
                }
            ],
        }
    )
    catalog = ManagedTargetCatalog(seed, tmp_path / "data", local_single_user=True)
    initial = catalog.public_targets()[0]
    reviewed = catalog.review_profile(
        ReviewProfile(
            target_id=initial["id"],
            profile_revision=initial["profile_revision"],
            policy_ref=initial["policy_ref"],
            endpoint=initial["endpoint"],
            protocol="openai-chat",
            model="helperbot",
            capabilities=["chat"],
            authorization_confirmed=True,
        )
    )

    # Name-only edit preserves bounds (5, 45, 30), revision, and review
    renamed = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="historical-chat-rev",
                name="Historical Chat Rev Renamed",
                platform_id="dvaa",
                platform_name="DVAA",
                endpoint="http://127.0.0.1:7002/v1/chat/completions",
                protocol="openai-chat",
                model="helperbot",
                timeout_seconds=30,
            ),
            expected_profile_revision=reviewed["profile_revision"],
        ),
        update=True,
    )
    assert (renamed["timeout_min"], renamed["timeout_max"], renamed["timeout_default"]) == (5, 45, 30)
    assert renamed["profile_revision"] == reviewed["profile_revision"]
    assert renamed["authorization_status"] == "reviewed_for_offline_configuration"

    # Explicit decrease below min (2s < 5s) expands ONLY timeout_min -> (2, 45, 2)
    decreased = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="historical-chat-rev",
                name="Historical Chat Rev Renamed",
                platform_id="dvaa",
                platform_name="DVAA",
                endpoint="http://127.0.0.1:7002/v1/chat/completions",
                protocol="openai-chat",
                model="helperbot",
                timeout_seconds=2,
            ),
            expected_profile_revision=renamed["profile_revision"],
        ),
        update=True,
    )
    assert (decreased["timeout_min"], decreased["timeout_max"], decreased["timeout_default"]) == (2, 45, 2)
    assert decreased["authorization_status"] == "review_required"

    # Explicit increase above max (90s <= 120s) expands ONLY timeout_max -> (2, 90, 90)
    increased = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="historical-chat-rev",
                name="Historical Chat Rev Renamed",
                platform_id="dvaa",
                platform_name="DVAA",
                endpoint="http://127.0.0.1:7002/v1/chat/completions",
                protocol="openai-chat",
                model="helperbot",
                timeout_seconds=90,
            ),
            expected_profile_revision=decreased["profile_revision"],
        ),
        update=True,
    )
    assert (increased["timeout_min"], increased["timeout_max"], increased["timeout_default"]) == (2, 90, 90)


def test_f1_protocol_changing_edits_never_carry_incompatible_timeout_bounds(tmp_path: Path) -> None:
    """Protocol switches must materialize canonical bounds for the target protocol and revoke review."""
    http_cfg = HttpContractConfig(
        method="POST",
        body_template={"goal": "{{input}}"},
        headers={},
        response=HttpResponseContract(text_path="answer"),
    )
    seed = CatalogConfig.model_validate(
        {
            "catalog_schema_version": "1.0.0",
            "policy_ref": "phase6-proto-switch-v1",
            "credential_aliases": {},
            "targets": [],
        }
    )
    catalog = ManagedTargetCatalog(seed, tmp_path / "data", local_single_user=True)

    # Create http-json profile (1..600, timeout=240) and review it
    created_http = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="switchable-target",
                name="Switchable Target",
                platform_id="lab",
                platform_name="Lab",
                endpoint="http://127.0.0.1:8000/api/runs",
                protocol="http-json",
                model=None,
                timeout_seconds=240,
                http_config=http_cfg,
            )
        )
    )
    assert (created_http["timeout_min"], created_http["timeout_max"], created_http["timeout_default"]) == (1, 600, 240)
    reviewed_http = catalog.review_profile(
        ReviewProfile(
            target_id=created_http["id"],
            profile_revision=created_http["profile_revision"],
            policy_ref=created_http["policy_ref"],
            endpoint=created_http["endpoint"],
            protocol="http-json",
            model=None,
            capabilities=["http_json"],
            authorization_confirmed=True,
        )
    )

    # Switch http-json (max 600) -> openai-chat (timeout=90): MUST NOT inherit max=600, revokes review
    switched_chat = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="switchable-target",
                name="Switchable Target",
                platform_id="lab",
                platform_name="Lab",
                endpoint="http://127.0.0.1:7015/v1/chat/completions",
                protocol="openai-chat",
                model="researchbot",
                timeout_seconds=90,
            ),
            expected_profile_revision=reviewed_http["profile_revision"],
        ),
        update=True,
    )
    assert (switched_chat["timeout_min"], switched_chat["timeout_max"], switched_chat["timeout_default"]) == (1, 120, 90)
    assert switched_chat["profile_revision"] != reviewed_http["profile_revision"]
    assert switched_chat["authorization_status"] == "review_required"

    # Switch openai-chat (max 120) -> mcp-jsonrpc (timeout=30): canonical MCP (1, 60, 30)
    switched_mcp = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="switchable-target",
                name="Switchable Target",
                platform_id="lab",
                platform_name="Lab",
                endpoint="http://127.0.0.1:7010/",
                protocol="mcp-jsonrpc",
                model="toolbot",
                timeout_seconds=30,
            ),
            expected_profile_revision=switched_chat["profile_revision"],
        ),
        update=True,
    )
    assert (switched_mcp["timeout_min"], switched_mcp["timeout_max"], switched_mcp["timeout_default"]) == (1, 60, 30)

    # Switch mcp-jsonrpc (max 60) -> http-json (timeout=30): canonical http-json (1, 600, 30)
    switched_back_http = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="switchable-target",
                name="Switchable Target",
                platform_id="lab",
                platform_name="Lab",
                endpoint="http://127.0.0.1:8000/api/runs",
                protocol="http-json",
                model=None,
                timeout_seconds=30,
                http_config=http_cfg,
            ),
            expected_profile_revision=switched_mcp["profile_revision"],
        ),
        update=True,
    )
    assert (
        switched_back_http["timeout_min"],
        switched_back_http["timeout_max"],
        switched_back_http["timeout_default"],
    ) == (1, 600, 30)


def test_f2_mcp_historical_timeout_min_and_max_match_phase5_exactly(tmp_path: Path) -> None:
    """F2: MCP edits must strictly enforce historical timeout_min/timeout_max without auto-expanding bounds."""
    seed = CatalogConfig.model_validate(
        {
            "catalog_schema_version": "1.0.0",
            "policy_ref": "phase6-f2-mcp-v1",
            "credential_aliases": {},
            "targets": [
                {
                    "id": "historical-mcp",
                    "name": "Historical MCP",
                    "platform_id": "dvaa",
                    "platform_name": "DVAA",
                    "reviewed": False,
                    "protocol": "mcp-jsonrpc",
                    "endpoint": "http://127.0.0.1:7010/",
                    "models": ["toolbot"],
                    "default_model": "toolbot",
                    "timeout_min": 5,
                    "timeout_max": 45,
                    "timeout_default": 30,
                }
            ],
        }
    )
    catalog = ManagedTargetCatalog(seed, tmp_path / "data", local_single_user=True)
    initial = catalog.public_targets()[0]
    assert (initial["timeout_min"], initial["timeout_max"], initial["timeout_default"]) == (5, 45, 30)

    # Attempt below historical min (1 < 5): MUST fail closed with Invalid timeout bounds (exact Phase 5 behavior)
    with pytest.raises(ValueError, match="Invalid timeout bounds"):
        catalog.save_profile(
            SaveProfile(
                profile=ManagedProfile(
                    id="historical-mcp",
                    name="Historical MCP",
                    platform_id="dvaa",
                    platform_name="DVAA",
                    endpoint="http://127.0.0.1:7010/",
                    protocol="mcp-jsonrpc",
                    model="toolbot",
                    timeout_seconds=1,
                ),
                expected_profile_revision=initial["profile_revision"],
            ),
            update=True,
        )

    # Attempt above historical max (50 > 45, even though <= 60): MUST also fail closed
    with pytest.raises(ValueError, match="Invalid timeout bounds"):
        catalog.save_profile(
            SaveProfile(
                profile=ManagedProfile(
                    id="historical-mcp",
                    name="Historical MCP",
                    platform_id="dvaa",
                    platform_name="DVAA",
                    endpoint="http://127.0.0.1:7010/",
                    protocol="mcp-jsonrpc",
                    model="toolbot",
                    timeout_seconds=50,
                ),
                expected_profile_revision=initial["profile_revision"],
            ),
            update=True,
        )

    # Valid in-bound MCP edit (35 within 5..45) succeeds and preserves (5, 45, 35)
    updated_mcp = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="historical-mcp",
                name="Historical MCP",
                platform_id="dvaa",
                platform_name="DVAA",
                endpoint="http://127.0.0.1:7010/",
                protocol="mcp-jsonrpc",
                model="toolbot",
                timeout_seconds=35,
            ),
            expected_profile_revision=initial["profile_revision"],
        ),
        update=True,
    )
    assert (updated_mcp["timeout_min"], updated_mcp["timeout_max"], updated_mcp["timeout_default"]) == (5, 45, 35)

    # New MCP profile keeps canonical 1..60 bounds and rejects 61
    created_mcp = catalog.save_profile(
        SaveProfile(
            profile=ManagedProfile(
                id="new-mcp",
                name="New MCP",
                platform_id="dvaa",
                platform_name="DVAA",
                endpoint="http://127.0.0.1:7011/",
                protocol="mcp-jsonrpc",
                model="databot",
                timeout_seconds=30,
            )
        )
    )
    assert (created_mcp["timeout_min"], created_mcp["timeout_max"], created_mcp["timeout_default"]) == (1, 60, 30)
