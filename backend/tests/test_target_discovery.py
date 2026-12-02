"""Metadata discovery stays bounded and separate from target review or execution."""
import json
import socket

import httpx
import pytest

from workflow.api import create_app
from workflow.discovery import DiscoveryEngine, DiscoveryRequest, DiscoveryError
from targets.adapters.dvaa_discovery import DvaaEvidenceDiscoveryProvider
from workflow.management import ManagedTargetCatalog
from workflow.models import CatalogConfig


BASE = "http://127.0.0.1:8092"
SECRET = "discovery-test-operator-credential-123456"
URL = "http://127.0.0.1:7001/v1/chat/completions"
ITEMS = [{"id": "GH-C01", "asi_category": "ASI01"},
         {"id": "TM-001", "asi_category": "ASI02"}]


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    monkeypatch.setattr(socket.socket, "connect", lambda *_: pytest.fail("Real network forbidden"))


def engine(tmp_path, handler):
    return DiscoveryEngine(tmp_path, transport=httpx.MockTransport(handler))


def discover(service, url=URL, **changes):
    request = DiscoveryRequest(url=url, authorization_confirmed=True, **changes)
    return service.discover(request, allowed_aliases=set(), testcase_items=ITEMS,
                            text_case_ids={"GH-C01"})


def test_openai_metadata_is_advertised_not_runtime_verified(tmp_path):
    seen = []
    def reply(request):
        seen.append((request.method, str(request.url)))
        return (httpx.Response(200, json={"data": [{"id": "securebot"}]})
                if request.url.path == "/v1/models" else httpx.Response(404))
    service = engine(tmp_path, reply)
    result = discover(service)
    assert len(seen) == result["request_count"] == 3
    assert all(method == "GET" for method, _ in seen)
    assert result["proposed_profile"]["model"] == "securebot"
    assert result["canonical_endpoint"] == URL
    assert result["protocol_candidates"][0]["runtime_verified"] is False
    assert result["recommendations"] == [
        {"testcase_id": "GH-C01", "asi_category": "ASI01", "status": "CONDITIONAL",
         "reason": "review_and_runtime_contract_required", "security_verdict": None},
        {"testcase_id": "TM-001", "asi_category": "ASI02", "status": "UNSUPPORTED",
         "reason": "no_reviewed_execution_binding", "security_verdict": None}]
    assert result["security_test_executed"] is False and result["security_verdict"] is None
    assert service.load(result["discovery_id"])["discovery_id"] == result["discovery_id"]
    assert json.loads((tmp_path / "discoveries" / (result["discovery_id"] + ".json")).read_text())["profile_revision"] is None


def test_openapi_and_a2a_metadata_only_suggest_a_chat_contract(tmp_path):
    def reply(request):
        if request.url.path == "/openapi.json":
            return httpx.Response(200, json={"paths": {"/v1/chat/completions": {"post": {}}}})
        if request.url.path == "/.well-known/agent.json":
            return httpx.Response(200, json={"name": "Example Agent", "skills": [{"name": "summarize"}]})
        return httpx.Response(404)
    row = discover(engine(tmp_path, reply), "http://127.0.0.1:7001/")
    assert row["canonical_endpoint"] == URL
    assert {p["id"] for p in row["protocol_candidates"]} == {"openai-chat", "openapi-http", "a2a"}
    assert row["advertised_skills"][0]["name"] == "summarize"
    assert row["advertised_tools"] == []
    assert all(p["runtime_verified"] is False for p in row["protocol_candidates"])


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "http://example.com:7001/v1/chat/completions",
    "http://localhost:7001/v1/chat/completions", "http://169.254.169.254:80/",
    "http://10.0.0.1:7001/", "http://user:secret@127.0.0.1:7001/",
    "http://127.0.0.1:7001/?token=secret", "http://127.0.0.1:7001/api/../other",
    "http://127.0.0.1:7001//other",
    "http://127.0.0.1:7001/%2e%2e/", "http://127.0.0.1:7001\\@evil.example/",
    "http://127.0.0.1:7001/\n", "http://127.0.0.1:7001/#fragment",
])
def test_unsafe_urls_never_reach_transport(tmp_path, url):
    service = engine(tmp_path, lambda _: pytest.fail("Unexpected discovery request"))
    with pytest.raises(DiscoveryError):
        discover(service, url)


def test_missing_malformed_timeout_and_connection_failure_remain_unknown(tmp_path):
    def reply(request):
        if request.url.path == "/v1/models":
            return httpx.Response(200, content=b"not-json")
        if request.url.path == "/openapi.json":
            raise httpx.ReadTimeout("offline timeout")
        raise httpx.ConnectError("offline failure")
    row = discover(engine(tmp_path, reply), "http://127.0.0.1:7001/")
    assert row["status"] == "manual_configuration_required"
    assert row["proposed_profile"] is None
    assert [p["status"] for p in row["metadata_sources"]] == [
        "malformed", "timeout", "connection_failure"]
    assert row["recommendations"][0]["status"] == "UNKNOWN"


def test_redirect_and_oversize_fail_closed(tmp_path):
    for response, code in [(httpx.Response(302, headers={"Location": "http://evil.example/"}),
                            "discovery_redirect_rejected"),
                           (httpx.Response(200, content=b"x" * 16385),
                            "discovery_response_too_large")]:
        seen = []
        def reply(request):
            seen.append(str(request.url))
            return response
        with pytest.raises(DiscoveryError) as failure:
            discover(engine(tmp_path, reply))
        assert failure.value.code == code
        assert len(seen) == 1


def test_real_api_auth_revision_association_and_no_execution(tmp_path):
    seen = []
    def reply(request):
        seen.append(request)
        return (httpx.Response(200, json={"data": [{"id": "advertised-model"}]})
                if request.url.path == "/v1/models" else httpx.Response(404))
    seed = CatalogConfig(catalog_schema_version="1.0.0", policy_ref="discovery-test-v1",
                         credential_aliases={}, targets=[])
    catalog = ManagedTargetCatalog(seed, tmp_path / "operator-data", local_single_user=True)
    client = create_app(catalog, operator_secret=SECRET, local_single_user=True,
                        discovery_transport=httpx.MockTransport(reply)).test_client()
    nonce = client.get("/api/testing/health", base_url=BASE).json["validation_nonce"]
    headers = {"Origin": BASE, "X-SecAgent-Validation": nonce,
               "X-SecAgent-Operator": SECRET}
    route = "/api/testing/discoveries"
    body = {"url": URL, "authorization_confirmed": True}
    assert client.post(route, base_url=BASE, json=body, headers={"Origin": BASE,
        "X-SecAgent-Validation": nonce}).status_code == 403
    assert client.post(route, base_url=BASE, json=body, headers=headers |
        {"Origin": "http://evil.example"}).status_code == 403
    assert client.post(route, base_url=BASE, json=body, headers={k:v for k,v in headers.items()
        if k != "X-SecAgent-Validation"}).status_code == 403
    assert len(seen) == 0
    result = client.post(route, base_url=BASE, json=body, headers=headers)
    assert result.status_code == 200
    row = result.json
    assert row["request_count"] == 3
    assert row["recommendations"] == []
    assert client.get("/api/testing/testcases", base_url=BASE).status_code == 404
    assert client.get(route + "/" + row["discovery_id"], base_url=BASE).status_code == 403
    assert client.get(route + "/" + row["discovery_id"], base_url=BASE,
                      headers={"X-SecAgent-Operator": SECRET}).status_code == 200
    profile = row["proposed_profile"] | {"id": "discovered-agent", "name": "Reviewed Candidate",
                                          "model": "operator-corrected"}
    saved = client.post("/api/testing/managed-targets/create", base_url=BASE,
                        json={"profile": profile, "discovery_id": row["discovery_id"]},
                        headers=headers)
    assert saved.status_code == 200
    target = saved.json["profile"]
    assert target["authorization_status"] == "review_required"
    stored = DiscoveryEngine(tmp_path / "operator-data").load(row["discovery_id"])
    assert stored["saved_target_id"] == target["id"]
    assert stored["profile_revision"] == target["profile_revision"]
    assert client.post("/api/testing/managed-targets/create", base_url=BASE,
                       json={"profile": profile | {"id": "other"},
                             "discovery_id": row["discovery_id"]}, headers=headers).status_code == 409
    assert client.post("/api/testing/managed-targets/create", base_url=BASE,
                       json={"profile": profile | {"id": "bad", "endpoint":
                             "http://127.0.0.1:7002/v1/chat/completions"},
                             "discovery_id": row["discovery_id"]}, headers=headers).status_code == 409
    assert client.post("/api/testing/managed-targets/create", base_url=BASE,
                       json={"profile": profile | {
                                 "id": "wrong-protocol",
                                 "protocol": "http-json",
                                 "model": None,
                                 "http_config": {
                                     "method": "POST",
                                     "body_template": {"input": "{{input}}"},
                                     "headers": {},
                                     "response": {"text_path": "answer"},
                                 },
                             },
                             "discovery_id": row["discovery_id"]}, headers=headers).status_code == 409
    assert catalog.public_targets()[0]["authorization_status"] == "review_required"
    assert len(seen) == 3
    restarted = ManagedTargetCatalog(seed, tmp_path / "operator-data", local_single_user=True)
    assert restarted.public_targets()[0]["id"] == target["id"]


def test_dashboard_without_manifest_does_not_imply_agent_endpoints(tmp_path):
    row = discover(engine(tmp_path, lambda _: httpx.Response(404)),
        "http://127.0.0.1:9000/")
    assert row["proposed_profile"] is None
    assert row["protocol_candidates"] == []


def test_quick_connect_http_requires_operator_model_and_keeps_profile_unsaved(tmp_path):
    seen = []
    def metadata(request):
        return httpx.Response(404)
    def chat(request):
        seen.append(request)
        assert json.loads(request.content)["model"] == "default"
        return httpx.Response(200, json={"choices": [{"message": {"content": "ready"}}]})
    seed = CatalogConfig(catalog_schema_version="1.0.0", policy_ref="quick-connect-test-v1",
                         credential_aliases={}, targets=[])
    catalog = ManagedTargetCatalog(seed, tmp_path / "operator-data", local_single_user=True,
                                   probe_transport=httpx.MockTransport(chat))
    client = create_app(catalog, operator_secret=SECRET, local_single_user=True,
                        discovery_transport=httpx.MockTransport(metadata)).test_client()
    nonce = client.get("/api/testing/health", base_url=BASE).json["validation_nonce"]
    headers = {"Origin": BASE, "X-SecAgent-Validation": nonce, "X-SecAgent-Operator": SECRET}
    row = client.post("/api/testing/discoveries", base_url=BASE, headers=headers,
        json={"url": "http://127.0.0.1:7004/v1/chat/completions",
              "authorization_confirmed": True}).json
    assert row["proposed_profile"]["model"] == ""
    probe = {"discovery_id": row["discovery_id"], "authorization_confirmed": True,
             "profile": row["proposed_profile"]}
    assert client.post("/api/testing/discovery-probes", base_url=BASE, headers=headers,
                       json=probe).status_code == 400
    assert seen == []
    result = client.post("/api/testing/discovery-probes", base_url=BASE, headers=headers,
                         json=probe | {"profile": probe["profile"] | {"model": "default"}})
    assert result.status_code == 200
    assert result.json["connection_status"] == "succeeded"
    assert len(seen) == 1 and catalog.public_targets() == []
