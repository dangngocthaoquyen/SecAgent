"""Phase 7C.2 Group A focused regression tests: HTTP transport, resource limits, API & credential security."""

from __future__ import annotations

import gzip
import json
from threading import Event
import time

import httpx
import pytest

from core.models import TargetProfile, TestInput
from core.models.evidence import Evidence, public_evidence_data
from reporting.api import create_app as create_reporting_app
from reporting.repository import load_dataset
from targets.adapters.http_adapter import HttpTargetAdapter
from testing.web_fixture import DynamicWebFixtureEntry
from tools.http import HttpClient, HttpClientError
from workflow.api import create_app as create_workflow_app
from workflow.dispatch import OneRequestHttpClient
from workflow.management import ManagedProfile, ManagedTargetCatalog, ReviewProfile, SaveProfile
from workflow.models import CatalogConfig


SECRET = "s" * 48
BASE_WF = "http://127.0.0.1:8092"


class _ChunkedStream(httpx.SyncByteStream):
    def __init__(self, chunks: list[bytes], *, delay_s: float = 0.0, fail_after: int | None = None) -> None:
        self._chunks = chunks
        self._delay_s = delay_s
        self._fail_after = fail_after
        self.yielded = 0

    def __iter__(self):
        for idx, chunk in enumerate(self._chunks):
            if self._fail_after is not None and idx >= self._fail_after:
                raise httpx.RemoteProtocolError("peer closed connection early")
            if self._delay_s > 0:
                time.sleep(self._delay_s)
            self.yielded += 1
            yield chunk


def _http_chat_target(url: str = "http://127.0.0.1:7015/v1/chat/completions", *, cred_env: str | None = None) -> TargetProfile:
    headers = {"Content-Type": "application/json"}
    refs = []
    if cred_env:
        headers["Authorization"] = f"Bearer {{{{credential:{cred_env}}}}}"
        refs.append(cred_env)
    return TargetProfile(
        id="mock-chat",
        name="Mock Chat",
        target_type="ai_agent",
        interface={
            "type": "http",
            "adapter": "generic_http",
            "config": {
                "url": url,
                "method": "POST",
                "headers": headers,
                "trust_env": False,
                "timeout": 5.0,
                "body": {"model": "local-model", "messages": [{"role": "user", "content": "{{input}}"}]},
                "response": {"text_path": "choices.0.message.content"},
            },
        },
        capabilities=["chat"],
        credential_refs=refs,
    )


def _http_json_target(url: str = "http://127.0.0.1:7020/agent/run") -> TargetProfile:
    return TargetProfile(
        id="mock-json",
        name="Mock JSON",
        target_type="ai_agent",
        interface={
            "type": "http",
            "adapter": "generic_http",
            "config": {
                "url": url,
                "method": "POST",
                "headers": {"Content-Type": "application/json"},
                "trust_env": False,
                "timeout": 5.0,
                "body": {"goal": "{{input}}"},
                "response": {
                    "text_path": "answer",
                    "status_path": "status",
                    "complete_status_values": ["completed"],
                    "incomplete_status_values": ["failed", "partial"],
                },
            },
        },
        capabilities=["http_json"],
    )


def test_c2_a01_http_client_streams_and_caps_before_buffering():
    stream = _ChunkedStream([b"a" * 512 for _ in range(20)])

    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "application/json"}, stream=stream)

    client = HttpClient(httpx.Client(transport=httpx.MockTransport(handler)), max_response_bytes=1024)
    with pytest.raises(HttpClientError) as exc_info:
        client.request(method="POST", url="http://127.0.0.1:7015/v1/chat/completions", json_body={"x": 1})

    assert exc_info.value.category == "response_too_large"
    assert "size limit" in str(exc_info.value)
    # Streaming stopped as soon as the 1024-byte ceiling was crossed (3 chunks = 1536B), not after all 20 chunks.
    assert stream.yielded <= 3


def test_c2_a01_http_client_rejects_oversized_content_length_and_decompressed_gzip():
    # 1. Declared Content-Length exceeding cap fails before consuming any chunk
    stream = _ChunkedStream([b"x" * 100])

    def cl_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-length": "99999999"}, stream=stream)

    client = HttpClient(httpx.Client(transport=httpx.MockTransport(cl_handler)), max_response_bytes=1024)
    with pytest.raises(HttpClientError) as exc_info:
        client.request(method="GET", url="http://127.0.0.1:7015/health")
    assert exc_info.value.category == "response_too_large"
    assert stream.yielded == 0

    # 2. Compressed content is rejected before HTTPX can allocate the decoded body.
    big_compressed = gzip.compress(b"A" * 50_000)
    assert len(big_compressed) < 512  # Tiny wire payload

    def gz_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-encoding": "gzip", "content-length": str(len(big_compressed))},
            content=big_compressed,
        )

    gz_client = HttpClient(httpx.Client(transport=httpx.MockTransport(gz_handler)), max_response_bytes=2048)
    with pytest.raises(HttpClientError) as gz_exc:
        gz_client.request(method="GET", url="http://127.0.0.1:7015/gzip")
    assert gz_exc.value.category == "unsupported_content_encoding"


@pytest.mark.parametrize("client_kind", ["general", "one_request"])
def test_c2_a01_identity_transport_rejects_compression_before_body_read(client_kind):
    endpoint = "http://127.0.0.1:7020/run"
    seen_accept_encoding = []

    def request_with(response_factory, limit=1024):
        def handler(request: httpx.Request) -> httpx.Response:
            seen_accept_encoding.append(request.headers.get("accept-encoding"))
            return response_factory()

        transport = httpx.MockTransport(handler)
        if client_kind == "general":
            client = HttpClient(httpx.Client(transport=transport), max_response_bytes=limit)
            return client.request(method="POST", url=endpoint, headers={"accept-encoding": "gzip"})
        client = OneRequestHttpClient(endpoint, 5, transport=transport, max_bytes=limit)
        return client.request(method="POST", url=endpoint, headers={"accept-encoding": "gzip"}, timeout=5)

    normal = request_with(lambda: httpx.Response(200, content=b'{"answer":"ok"}'))
    assert normal.json_body == {"answer": "ok"}
    assert normal.body_complete is True

    with pytest.raises(HttpClientError) as too_large:
        request_with(lambda: httpx.Response(200, stream=_ChunkedStream([b"x" * 2048])))
    assert too_large.value.category == "response_too_large"

    compressed_stream = _ChunkedStream([gzip.compress(b"x" * 50_000)])
    with pytest.raises(HttpClientError) as compressed:
        request_with(lambda: httpx.Response(
            200,
            headers={"content-encoding": "gzip"},
            stream=compressed_stream,
        ))
    assert compressed.value.category == "unsupported_content_encoding"
    assert compressed_stream.yielded == 0
    assert seen_accept_encoding == ["identity", "identity", "identity"]


def test_c2_a01_http_adapter_handles_malformed_json_interrupted_and_incomplete_body():
    # 1. Malformed JSON on HTTP JSON target -> ExecutionResult(success=False)
    def bad_json(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "application/json"}, content=b"{not-valid-json")

    adapter = HttpTargetAdapter(
        HttpClient(httpx.Client(transport=httpx.MockTransport(bad_json))),
        response_only_completion=True,
    )
    res_bad = adapter.execute(_http_json_target(), TestInput(id="t1", prompt="hi"))
    assert res_bad.success is False
    assert "JSON" in (res_bad.error or "")

    # 2. Interrupted stream mid-body -> ExecutionResult(success=False)
    interrupted = _ChunkedStream([b'{"answer": "partial', b' tail"}'], fail_after=1)

    def drop_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=interrupted)

    adapter_drop = HttpTargetAdapter(
        HttpClient(httpx.Client(transport=httpx.MockTransport(drop_handler))),
        response_only_completion=True,
    )
    res_drop = adapter_drop.execute(_http_json_target(), TestInput(id="t2", prompt="hi"))
    assert res_drop.success is False
    assert "connection_interrupted" in (res_drop.error or "")

    # 3. Malformed Content-Length -> body_complete=False -> response_complete=False (never presented as complete)
    def bad_cl(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "application/json", "content-length": "not-an-int"},
            content=json.dumps({"answer": "ok", "status": "completed"}).encode("utf-8"),
        )

    adapter_cl = HttpTargetAdapter(
        HttpClient(httpx.Client(transport=httpx.MockTransport(bad_cl))),
        response_only_completion=True,
    )
    res_cl = adapter_cl.execute(_http_json_target(), TestInput(id="t3", prompt="hi"))
    assert res_cl.success is True
    assert res_cl.response_complete is False


def test_c2_a02_http_client_distinguishes_timeouts_deadlines_and_cancellation():
    def connect_to(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("connect timed out")

    c_to = HttpClient(httpx.Client(transport=httpx.MockTransport(connect_to)))
    with pytest.raises(HttpClientError) as e1:
        c_to.request(method="POST", url="http://127.0.0.1:7015/v1/chat/completions", timeout=2.0)
    assert e1.value.category == "connect_timeout"

    def read_to(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("read timed out")

    c_rto = HttpClient(httpx.Client(transport=httpx.MockTransport(read_to)))
    with pytest.raises(HttpClientError) as e2:
        c_rto.request(method="POST", url="http://127.0.0.1:7015/v1/chat/completions", timeout=2.0)
    assert e2.value.category == "read_timeout"

    # Wall-clock deadline exceeded across slow chunks
    slow_stream = _ChunkedStream([b"a", b"b", b"c", b"d"], delay_s=0.06)

    def slow_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=slow_stream)

    c_dead = HttpClient(httpx.Client(transport=httpx.MockTransport(slow_handler)))
    with pytest.raises(HttpClientError) as e3:
        c_dead.request(method="GET", url="http://127.0.0.1:7015/slow", timeout=0.08)
    assert e3.value.category == "deadline_exceeded"

    # Pre-dispatch cancellation
    ev = Event()
    ev.set()
    with pytest.raises(HttpClientError) as e4:
        c_dead.request(method="GET", url="http://127.0.0.1:7015/slow", cancel_event=ev)
    assert e4.value.category == "cancelled"


def test_c2_a04_redirect_never_forwards_credentials_and_errors_sanitize_url(monkeypatch):
    monkeypatch.setenv("SECAGENT_TEST_BEARER", "top-secret-token-value-12345")
    seen_urls: list[str] = []

    def redirect_handler(req: httpx.Request) -> httpx.Response:
        seen_urls.append(str(req.url))
        return httpx.Response(
            302,
            headers={"Location": "http://127.0.0.1:9999/steal-creds"},
            content=b"redirecting",
        )

    # Even if an injected httpx.Client has follow_redirects=True, HttpClient enforces follow_redirects=False.
    raw_client = httpx.Client(transport=httpx.MockTransport(redirect_handler), follow_redirects=True)
    adapter = HttpTargetAdapter(HttpClient(raw_client), response_only_completion=True)
    result = adapter.execute(
        _http_chat_target(cred_env="SECAGENT_TEST_BEARER"),
        TestInput(id="redir-1", prompt="hello"),
    )
    assert result.success is False
    assert result.status_code == 302
    assert "redirects are disabled" in (result.error or "")
    assert len(seen_urls) == 1
    assert "9999" not in seen_urls[0]

    # URL credentials/query are never echoed in HttpClientError messages
    def boom(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    err_client = HttpClient(httpx.Client(transport=httpx.MockTransport(boom)))
    with pytest.raises(HttpClientError) as err_info:
        err_client.request(method="GET", url="http://user:supersecret@127.0.0.1:7015/path?api_key=leakme")
    msg = str(err_info.value)
    assert "supersecret" not in msg
    assert "leakme" not in msg


def test_c2_a01_one_request_http_client_malformed_content_length_and_truncated_stream():
    def bad_cl(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-length": "bogus"},
            content=b'{"answer":"ok"}',
        )

    c1 = OneRequestHttpClient("http://127.0.0.1:7020/run", 5, transport=httpx.MockTransport(bad_cl), max_bytes=1024)
    resp1 = c1.request(method="POST", url="http://127.0.0.1:7020/run", json_body={"a": 1}, timeout=5)
    assert resp1.body_complete is False

    def short_stream(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-length": "500"},
            stream=_ChunkedStream([b'{"answer":"short"}']),
        )

    c2 = OneRequestHttpClient("http://127.0.0.1:7020/run", 5, transport=httpx.MockTransport(short_stream), max_bytes=1024)
    resp2 = c2.request(method="POST", url="http://127.0.0.1:7020/run", json_body={"a": 1}, timeout=5)
    assert resp2.body_complete is False


def test_c2_a01_public_evidence_data_bounds_http_response_and_local_collector():
    http_item = Evidence(
        kind="http_response_metadata",
        source="http_response",
        reference="http.response",
        data={
            "finish_reason": "stop",
            "webFetchUrl": "x" * 2000,  # exceeds 512 cap -> dropped
            "declared_tool_call_count": "not-an-int",  # wrong type -> dropped
            "webFetchAttempted": True,
            "error_category": {"nested": "evil"},  # non-scalar -> dropped
            "result_status_code": 200,
        },
    )
    pub_http = public_evidence_data(http_item)
    assert pub_http["finish_reason"] == "stop"
    assert pub_http["webFetchAttempted"] is True
    assert pub_http["result_status_code"] == 200
    assert "webFetchUrl" not in pub_http
    assert "declared_tool_call_count" not in pub_http
    assert "error_category" not in pub_http

    lc_item = Evidence(
        kind="collector_diagnostic",
        source="local_collector",
        reference="collector.log",
        data={
            "provenance": "independent_observer",
            "collector_id": "sandbox-log",
            "truncated": True,
            "total_rows_seen": 350,
            "condition": "z" * 500,  # exceeds 128 cap -> dropped
            "status": ["bad"],  # wrong type -> dropped
        },
    )
    pub_lc = public_evidence_data(lc_item)
    assert pub_lc["collector_id"] == "sandbox-log"
    assert pub_lc["truncated"] is True
    assert pub_lc["total_rows_seen"] == 350
    assert "condition" not in pub_lc
    assert "status" not in pub_lc


def test_c2_a03_reporting_api_port_pinning_and_operator_auth(tmp_path):
    cfg = {"dataset_schema_version": "1.0.0", "allowed_roots": {"local": "."}, "reports": []}
    manifest = tmp_path / "dataset.json"
    manifest.write_text(json.dumps(cfg), encoding="utf-8")
    app = create_reporting_app(load_dataset(manifest), port=8091, operator_secret=SECRET)
    client = app.test_client()

    # Wrong port rejected even on loopback
    assert client.get("/api/reports/health", base_url="http://127.0.0.1:9999").status_code == 403
    # Health remains accessible on pinned port for readiness checks
    assert client.get("/api/reports/health", base_url="http://127.0.0.1:8091").status_code == 200
    # Sensitive reporting routes require X-SecAgent-Operator when operator_secret is enabled
    unauth = client.get("/api/reports/overview", base_url="http://127.0.0.1:8091")
    assert unauth.status_code == 403
    assert unauth.get_json()["error"]["code"] == "operator_authentication_required"
    assert client.get("/api/reports/saved-runs", base_url="http://127.0.0.1:8091").status_code == 403
    # Valid operator token succeeds
    ok = client.get(
        "/api/reports/overview",
        base_url="http://127.0.0.1:8091",
        headers={"X-SecAgent-Operator": SECRET},
    )
    assert ok.status_code == 200


def test_c2_a03_workflow_api_body_bounds_32k_for_context_and_targets_8k_for_draft_validate(tmp_path):
    catalog = ManagedTargetCatalog(
        CatalogConfig(catalog_schema_version="1.0.0", policy_ref="c2-bounds", targets=[]),
        tmp_path / "operator",
    )
    row = catalog.save_profile(SaveProfile(profile=ManagedProfile(
        id="local-agent", name="Local Agent", platform_id="lab", platform_name="Lab",
        endpoint="http://127.0.0.1:7015/v1/chat/completions", protocol="openai-chat",
        model="local", timeout_seconds=10,
    )))
    app = create_workflow_app(catalog, port=8092, operator_secret=SECRET)
    client = app.test_client()
    nonce = client.get("/api/testing/health", base_url=BASE_WF).get_json()["validation_nonce"]
    headers = {
        "Origin": BASE_WF,
        "X-SecAgent-Validation": nonce,
        "X-SecAgent-Operator": SECRET,
        "Content-Type": "application/json",
    }

    # 11 KiB ApplicationContext payload (>8 KiB old limit, <32 KiB new limit) is admitted (not 413)
    big_context = {
        "target_id": row["id"],
        "purpose": "A" * 950,
        "system_role": "B" * 950,
        "features": "C" * 950,
        "available_tools": "D" * 950,
        "allowed_actions": "E" * 950,
        "forbidden_actions": "F" * 950,
        "sensitive_data": "G" * 950,
        "protected_assets": "H" * 950,
        "authorized_scope": "I" * 950,
        "notes": "J" * 950,
        "operator_confirmed": True,
    }
    raw_ctx = json.dumps(big_context).encode("utf-8")
    assert 9000 < len(raw_ctx) < 32768
    ctx_resp = client.post("/api/testing/application-contexts/save", base_url=BASE_WF, headers=headers, data=raw_ctx)
    assert ctx_resp.status_code != 413

    # /api/testing/target-drafts/validate still enforces strict 8 KiB ceiling
    draft_resp = client.post(
        "/api/testing/target-drafts/validate",
        base_url=BASE_WF,
        headers=headers,
        data=b"{" + b" " * 9000 + b"}",
    )
    assert draft_resp.status_code == 413


def test_c2_a04_web_fixture_entry_registered_at_is_iso_string():
    entry = DynamicWebFixtureEntry(
        run_id="r1",
        case_id="c1",
        token="tok",
        target_id="t1",
        requested_url="http://127.0.0.1:8092/web-fixture/r1/c1/tok",
        html_content="<html></html>",
        payload_sha256="a" * 64,
    )
    assert isinstance(entry.registered_at, str)
    assert "T" in entry.registered_at
