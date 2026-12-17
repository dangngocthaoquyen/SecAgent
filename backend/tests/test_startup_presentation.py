"""Startup labels with synthetic status responses and inert child processes only."""
import io
import json
from types import SimpleNamespace

import pytest

import start_secagent_local as launcher

# The shared isolation fixture stubs this helper for launcher tests.
_check_storage_free_space = launcher.check_storage_free_space


@pytest.fixture(autouse=True)
def offline(isolated_launcher):
    return isolated_launcher


@pytest.mark.parametrize("status,judge,expected", [
    (None, False, "unknown (status unavailable)"),
    ({}, True, "unknown (incomplete status)"),
    ({"ready": "true"}, False, "unknown (incomplete status)"),
    ({"ready": True, "configured": True}, False, "unknown (incomplete status)"),
    ({"ready": True, "configured": True, "credential_available": False}, False, "unknown (incomplete status)"),
    ({"ready": True, "configured": True, "credential_available": True}, False, "configured (local checks only)"),
    ({"judge_ready": True, "judge_configured": True, "credential_available": True}, True, "configured (local checks only)"),
    ({"judge_ready": False, "judge_configured": False}, True, "unavailable (not configured)"),
    ({"ready": False, "configured": True, "credential_available": False}, False, "unavailable (credential missing)"),
    ({"judge_ready": False, "judge_configured": True, "credential_available": True, "reason": "executable_missing"}, True, "unavailable (executable missing)"),
    ({"ready": False, "reason": "SYNTHETIC_PRIVATE_VALUE\nunsafe"}, False, "unavailable (local checks incomplete)"),
])
def test_configuration_labels_do_not_overclaim_or_echo_status(status, judge, expected):
    assert launcher.configuration_status_label(status, judge=judge) == expected


class StatusResponse(io.BytesIO):
    status = 200


@pytest.mark.parametrize("body,status,expected", [
    (b'{"provider":{"ready":false}}', 200, {"provider": {"ready": False}}),
    (b'[]', 200, None),
    (b'not-json SYNTHETIC_PRIVATE_VALUE', 200, None),
    (b'\xff', 200, None),
    pytest.param(b' ' * 65537, 200, None, id="oversized-status-body"),
    (b'{"error":"SYNTHETIC_PRIVATE_VALUE"}', 403, None),
    (b'{}', 302, None),
])
def test_optional_status_get_is_local_bounded_and_silent(monkeypatch, capsys, body, status, expected):
    calls = []

    def open_request(request, timeout):
        assert request.full_url == "http://127.0.0.1:8092/api/testing/generator/status"
        assert request.get_method() == "GET" and request.data is None
        assert request.get_header("X-secagent-operator") == "synthetic-operator"
        assert request.get_header("X-secagent-validation") == "n" * 43
        assert timeout == 1
        calls.append(request)
        response = StatusResponse(body)
        response.status = status
        return response

    def build(*handlers):
        assert isinstance(handlers[0], launcher.urllib.request.ProxyHandler)
        assert handlers[0].proxies == {}
        assert isinstance(handlers[1], launcher._NoStatusRedirect)
        return SimpleNamespace(open=open_request)

    monkeypatch.setattr(launcher.urllib.request, "build_opener", build)
    assert launcher.generator_status_snapshot(8092, "synthetic-operator", "n" * 43) == expected
    assert len(calls) == 1
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("error", [
    TimeoutError("SYNTHETIC_PRIVATE_VALUE"),
    launcher.http.client.IncompleteRead(b"SYNTHETIC_PRIVATE_VALUE", 100),
    launcher.http.client.BadStatusLine("SYNTHETIC_PRIVATE_VALUE"),
])
def test_status_timeout_and_redirect_do_not_leak_or_follow(monkeypatch, capsys, error):
    def fail(*_args, **_kwargs):
        raise error

    monkeypatch.setattr(launcher.urllib.request, "build_opener", lambda *_: SimpleNamespace(open=fail))
    assert launcher.generator_status_snapshot(8092, "synthetic-operator", "n" * 43) is None
    assert launcher._NoStatusRedirect().redirect_request(None, None, 302, "", {}, "https://invalid.example/") is None
    assert capsys.readouterr() == ("", "")


HEALTH = {
    "status": "ok", "operator_mode": "local_single_user",
    "mode": "controlled_execution_enabled", "generic_runner_enabled": True,
    "evaluation_modes": ["hybrid"], "validation_nonce": "n" * 43,
    "judge_status": {"judge_ready": False, "judge_configured": True, "credential_available": False},
}


@pytest.fixture
def console(tmp_path, monkeypatch):
    state = SimpleNamespace(health=dict(HEALTH), failed_service=None, children=[], status_reads=[], ready_calls=[])
    monkeypatch.setattr(launcher, "local_data_dir", lambda _: tmp_path)
    monkeypatch.setattr(launcher, "reporting_manifest", lambda _: tmp_path / "synthetic-selection.json")
    monkeypatch.setattr(launcher, "runtime_settings", lambda *_: {})
    monkeypatch.setattr(launcher, "resolve_target_credential_env_names", lambda *_: set())
    monkeypatch.setattr(launcher, "available_port", lambda preferred, _: preferred)
    monkeypatch.setattr(launcher.shutil, "which", lambda name: "node" if name == "node" else None)

    class InertChild:
        def __init__(self, command, **kwargs):
            self.command, self.kwargs = command, kwargs
            self.terminated, self.waited = False, False
            state.children.append(self)

        def poll(self):
            return 0 if self.terminated else None

        def terminate(self):
            self.terminated = True

        def wait(self, timeout):
            assert timeout == 5
            self.waited = True
            return 0

    def ready(url, predicate, **kwargs):
        state.ready_calls.append((url, kwargs))
        if "reports/health" in url:
            service, response = "reporting", io.StringIO('{"status":"ok"}')
        elif "testing/health" in url:
            service, response = "workflow", io.StringIO(json.dumps(state.health))
        else:
            service, response = "frontend", SimpleNamespace(status=200)
        return False if state.failed_service == service else predicate(response)

    def status(port, token, nonce):
        assert port == 8092 and len(token) >= 32 and nonce == "n" * 43
        state.status_reads.append(port)
        return state.generator

    def interrupt(_):
        raise KeyboardInterrupt

    state.generator = {"provider": {"configured": True, "ready": False, "credential_available": False}}
    monkeypatch.setattr(launcher.subprocess, "Popen", InertChild)
    monkeypatch.setattr(launcher, "ready", ready)
    monkeypatch.setattr(launcher, "generator_status_snapshot", status)
    monkeypatch.setattr(launcher.time, "sleep", interrupt)
    return state


def test_console_ready_does_not_mean_execution_ready(console, capsys, isolated_launcher):
    assert launcher.main(["--no-browser"]) == 0
    isolated_launcher.assert_started([p.command for p in console.children])
    assert all(p.terminated and p.waited for p in console.children)
    assert console.status_reads == [8092]
    out, err = capsys.readouterr()
    for line in ["Reporting API: ready", "Workflow API: ready", "Frontend: ready",
                 "Judge configuration: unavailable (credential missing)",
                 "Generator configuration: unavailable (credential missing)",
                 "Provider connectivity / target readiness: not checked",
                 "SecAgent console is ready", "does not authorize execution"]:
        assert line in out
    assert err == ""
    token = console.children[1].kwargs["env"]["SECAGENT_WORKFLOW_OPERATOR_TOKEN"]
    assert token not in out and "n" * 43 not in out


@pytest.mark.parametrize("nonce,expected_reads,expected", [
    ("n" * 43, [8092], "unknown (status unavailable)"),
    (None, [], "not checked (status capability unavailable)"),
    ("SYNTHETIC_PRIVATE_VALUE\r\nHeader: value", [], "not checked (status capability unavailable)"),
])
def test_missing_status_does_not_change_successful_console_start(console, capsys, nonce, expected_reads, expected):
    console.health = dict(HEALTH, validation_nonce=nonce, judge_status=None)
    console.generator = None
    assert launcher.main(["--no-browser"]) == 0
    assert console.status_reads == expected_reads
    out, err = capsys.readouterr()
    assert "Judge configuration: unknown" in out
    assert "Generator configuration: " + expected in out
    assert "SYNTHETIC_PRIVATE_VALUE" not in out + err
    assert "SecAgent console is ready" in out


def test_configured_labels_do_not_echo_provider_metadata(console, capsys):
    marker = "SYNTHETIC_PRIVATE_VALUE"
    console.health = dict(HEALTH, judge_status={
        "judge_ready": True, "judge_configured": True, "credential_available": True,
        "provider": marker, "model": marker, "reason": marker,
    })
    console.generator = {"provider": {
        "ready": True, "configured": True, "credential_available": True,
        "model": marker, "reason": marker,
    }, "extra": marker}
    assert launcher.main(["--no-browser"]) == 0
    out, err = capsys.readouterr()
    assert out.count("configured (local checks only)") == 2
    assert marker not in out + err
    assert "Provider connectivity / target readiness: not checked" in out


@pytest.mark.parametrize("service,expected", [("reporting", "Reporting API"), ("workflow", "Workflow API"), ("frontend", "Frontend")])
def test_service_failure_keeps_rejection_and_cleanup(console, capsys, service, expected):
    console.failed_service = service
    assert launcher.main(["--no-browser"]) == 2
    out, err = capsys.readouterr()
    assert expected + ": unavailable" in out and expected in err
    assert "console is ready" not in out and console.status_reads == []
    assert all(p.terminated and p.waited for p in console.children)


@pytest.mark.parametrize("field,value", [
    ("status", "unavailable"), ("operator_mode", "authenticated"),
    ("mode", "offline_configuration_only"), ("generic_runner_enabled", False),
    ("evaluation_modes", ["rule_only"]),
])
def test_workflow_console_gate_is_unchanged(console, capsys, field, value):
    console.health = dict(HEALTH, **{field: value})
    assert launcher.main(["--no-browser"]) == 2
    assert "Workflow API did not become ready in bounded local mode." in capsys.readouterr().err
    assert console.status_reads == []


def test_disk_warning_describes_both_roots(monkeypatch, tmp_path):
    monkeypatch.setattr(launcher.shutil, "disk_usage", lambda _: SimpleNamespace(free=1))
    free, message = _check_storage_free_space(tmp_path)
    assert free == 1
    assert "results/local-controlled-runs" in message and "--data-dir does not move" in message
