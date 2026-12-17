"""Offline tests for isolated credential administration; all secrets synthetic."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import socket
from threading import Barrier
from unittest.mock import Mock

import pytest

from workflow.api import create_app
from workflow.catalog import TargetCatalog
from workflow.dataset_repository import DatasetRepository
from workflow.models import CatalogConfig
from workflow.provider_credentials import (
    MAX_PROVIDER_CREDENTIALS, MAX_PROVIDER_SECRET_LENGTH,
    ProviderCredentialError, ProviderCredentialStore,
)

BASE = "http://127.0.0.1:8092"
ROUTE = "/api/testing/provider-credentials"
KEY = "synthetic-provider-key-never-real"
OPERATOR = "synthetic-operator-" + "x" * 32
MISSING = {"credential_available": False, "generation": None, "updated_at": None}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected network or execution activity")
    from testing.executor import Executor
    from tools.http import HttpClient
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(HttpClient, "request", forbidden)
    monkeypatch.setattr(Executor, "execute", forbidden)


@pytest.fixture
def api(tmp_path, monkeypatch):
    store = ProviderCredentialStore()
    monkeypatch.setattr("workflow.api.ProviderCredentialStore", lambda: store)
    catalog = TargetCatalog(CatalogConfig(
        catalog_schema_version="1.0.0", policy_ref="test", targets=[]))
    app = create_app(catalog, operator_secret=OPERATOR,
                     dataset_repository=DatasetRepository(tmp_path), generator_provider=Mock())
    client = app.test_client()
    nonce = client.get("/api/testing/health", base_url=BASE).json["validation_nonce"]
    headers = {"Origin": BASE, "X-SecAgent-Operator": OPERATOR, "X-SecAgent-Validation": nonce}
    return client, headers, store


def send(api, method, **kwargs):
    client, headers, _ = api
    return client.open(ROUTE, method=method, base_url=BASE,
                       headers=kwargs.pop("headers", headers), **kwargs)


def test_store_lifecycle_and_isolation(monkeypatch, caplog, capsys):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "synthetic-env-value")
    before = dict(os.environ)
    store = ProviderCredentialStore()
    assert store.resolve("deepseek") is None
    assert store.public_metadata("deepseek") == MISSING
    first = store.set("deepseek", KEY)
    assert store.resolve("deepseek") == KEY
    assert store.sensitive_values() == (KEY,)
    assert set(first) == set(MISSING)
    assert first["credential_available"] is True
    assert first["updated_at"].endswith("+00:00")
    second = store.set("deepseek", KEY + "-new")
    assert first["generation"] != second["generation"]
    second["credential_available"] = False
    assert store.public_metadata("deepseek")["credential_available"] is True
    assert KEY not in repr(store._records)
    assert ProviderCredentialStore().resolve("deepseek") is None
    assert store.clear("deepseek") == MISSING
    assert store.clear("deepseek") == MISSING
    assert store.resolve("deepseek") is None
    assert store.sensitive_values() == ()
    assert dict(os.environ) == before
    assert KEY not in caplog.text + repr(capsys.readouterr()) + repr(first)


@pytest.mark.parametrize("value", [None, {}, [], 1, "", " ", KEY + "\n", KEY + "\x00", "é", "x" * (MAX_PROVIDER_SECRET_LENGTH + 1)])
def test_invalid_values_are_safe_and_do_not_replace(value):
    store = ProviderCredentialStore()
    store.set("deepseek", KEY)
    with pytest.raises(ProviderCredentialError) as error:
        store.set("deepseek", value)
    assert str(error.value) == "Invalid provider credential value."
    assert error.value.__cause__ is None
    assert store.resolve("deepseek") == KEY


@pytest.mark.parametrize("method", ["set", "clear", "resolve", "public_metadata"])
def test_invalid_provider_never_echoed(method):
    store = ProviderCredentialStore()
    with pytest.raises(ProviderCredentialError) as error:
        getattr(store, method)(KEY + "\n", *([KEY] if method == "set" else []))
    assert KEY not in repr(error.value)


def test_capacity_and_clear_releases_slot():
    store = ProviderCredentialStore()
    for i in range(MAX_PROVIDER_CREDENTIALS):
        store.set(f"provider{i}", "x" * MAX_PROVIDER_SECRET_LENGTH)
    store.set("provider0", KEY)
    with pytest.raises(ProviderCredentialError, match="capacity"):
        store.set("extra", KEY)
    store.clear("provider0")
    store.set("extra", KEY)
    assert len(store.sensitive_values()) == MAX_PROVIDER_CREDENTIALS


def test_store_does_not_write_files_or_environment(monkeypatch):
    from pathlib import Path
    forbidden = Mock(side_effect=AssertionError("Persistence forbidden"))
    with monkeypatch.context() as patch:
        patch.setattr("builtins.open", forbidden)
        patch.setattr(Path, "open", forbidden)
        patch.setattr(os, "putenv", forbidden)
        store = ProviderCredentialStore()
        store.set("deepseek", KEY)
        store.public_metadata("deepseek")
        store.resolve("deepseek")
        store.sensitive_values()
        store.clear("deepseek")
    forbidden.assert_not_called()


def test_thread_safe_mutations_and_snapshots():
    store = ProviderCredentialStore()
    barrier = Barrier(8)

    def worker(index):
        provider = f"provider{index}"
        barrier.wait(timeout=10)
        for iteration in range(50):
            value = f"{KEY}-{index}-{iteration}"
            store.set(provider, value)
            assert store.resolve(provider) == value
            assert store.public_metadata(provider)["credential_available"] is True
            assert isinstance(store.sensitive_values(), tuple)
            # Contend on one shared record too; snapshots must remain coherent.
            store.set("shared", value)
            snapshot = store.public_metadata("shared")
            assert bool(snapshot["generation"]) == snapshot["credential_available"]
            store.clear("shared")
            store.clear(provider)
            assert store.resolve(provider) is None

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, range(8)))
    assert store.sensitive_values() == ()


@pytest.mark.parametrize("method", ["PUT", "POST"])
def test_api_status_only_lifecycle(api, method, caplog, capsys):
    assert send(api, "GET").json["credential"] == MISSING
    response = send(api, method, json={"provider": "deepseek", "value": KEY})
    assert response.status_code == 200
    assert api[2].resolve("deepseek") == KEY
    assert send(api, "GET").json == response.json
    assert set(response.json["credential"]) == set(MISSING)
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert KEY not in response.get_data(as_text=True) + caplog.text + repr(capsys.readouterr())
    assert send(api, "DELETE", json={"provider": "deepseek"}).json["credential"] == MISSING
    assert api[2].resolve("deepseek") is None


@pytest.mark.parametrize("method", ["GET", "PUT", "POST", "DELETE"])
@pytest.mark.parametrize("change", [
    {"X-SecAgent-Operator": None}, {"X-SecAgent-Operator": "wrong"},
    {"Origin": "http://other.invalid"}, {"Sec-Fetch-Site": "cross-site"},
])
def test_auth_and_origin_fail_closed(api, method, change):
    headers = dict(api[1])
    for name, value in change.items():
        if value is None:
            headers.pop(name, None)
        else:
            headers[name] = value
    kwargs = {} if method == "GET" else {"json": {"provider": "deepseek", "value": KEY}}
    response = send(api, method, headers=headers, **kwargs)
    assert response.status_code == 403
    assert KEY not in response.get_data(as_text=True)
    assert api[2].resolve("deepseek") is None


@pytest.mark.parametrize("method", ["PUT", "POST", "DELETE"])
@pytest.mark.parametrize("missing", ["Origin", "X-SecAgent-Validation"])
def test_mutations_require_origin_and_nonce(api, method, missing):
    headers = {k: v for k, v in api[1].items() if k != missing}
    assert send(api, method, headers=headers, json={"provider": "deepseek", "value": KEY}).status_code == 403


@pytest.mark.parametrize("body", [
    {"provider": KEY, "value": KEY}, {"provider": "deepseek", "value": KEY, "extra": KEY},
    {"provider": "deepseek", "value": {KEY: KEY}}, {"provider": "deepseek"},
    [KEY], None,
])
def test_bad_payload_not_echoed(api, body, caplog):
    response = send(api, "PUT", data=json.dumps(body), content_type="application/json")
    assert response.status_code == 400
    assert KEY not in response.get_data(as_text=True) + caplog.text


def test_transport_errors_and_unexpected_exception_are_sanitized(api, monkeypatch, caplog, capsys):
    assert send(api, "PUT", data=KEY, content_type="application/json").status_code == 400
    assert send(api, "PUT", data=KEY, content_type="text/plain").status_code == 415
    large = send(api, "PUT", json={"provider": "deepseek", "value": KEY * 500})
    assert large.status_code == 413
    assert send(api, "GET", data=KEY).status_code == 400
    assert send(api, "PATCH", json={"value": KEY}).status_code == 405
    for method, member in [("PUT", "set"), ("GET", "public_metadata"), ("DELETE", "clear")]:
        with monkeypatch.context() as patch:
            patch.setattr(api[2], member, Mock(side_effect=RuntimeError(KEY)))
            kwargs = {} if method == "GET" else {"json": {"provider": "deepseek", **({"value": KEY} if method == "PUT" else {})}}
            response = send(api, method, **kwargs)
            assert response.status_code == 500
            assert KEY not in response.get_data(as_text=True)
    assert KEY not in caplog.text + repr(capsys.readouterr()) + large.get_data(as_text=True)
