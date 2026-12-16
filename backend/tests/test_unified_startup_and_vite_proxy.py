"""Offline integration tests for Vite proxy boundary and unified local launcher."""
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time

import httpx
import pytest
from werkzeug.serving import make_server

from workflow.admission import AdmissionPolicy
from workflow.api import create_app
from workflow.dataset_repository import DatasetRepository
from workflow.dispatch import ControlledDispatcher
from workflow.management import ManagedProfile, ManagedTargetCatalog, ReviewProfile, SaveProfile
from workflow.models import CatalogConfig


ROOT = Path(__file__).resolve().parents[2]


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_runtime_settings_validation_and_bounds(tmp_path):
    import start_secagent_local as launcher

    assert launcher.runtime_settings(tmp_path, None) == {}
    with pytest.raises(ValueError, match="unavailable"):
        launcher.runtime_settings(tmp_path, str(tmp_path / "missing.json"))

    repo_file = ROOT / "configs" / "workflow" / "authorized-targets.example.json"
    with pytest.raises(ValueError, match="outside the repository"):
        launcher.runtime_settings(tmp_path, str(repo_file))

    bad_schema = tmp_path / "runtime.json"
    bad_schema.write_text(json.dumps({"schema_version": "2.0.0"}), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid"):
        launcher.runtime_settings(tmp_path, None)

    unknown_key = tmp_path / "unknown.json"
    unknown_key.write_text(json.dumps({"schema_version": "1.0.0", "secret": "nope"}), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid"):
        launcher.runtime_settings(tmp_path, str(unknown_key))

    oversized = tmp_path / "big.json"
    oversized.write_text(" " * 20000, encoding="utf-8")
    with pytest.raises(ValueError, match="outside the repository"):
        launcher.runtime_settings(tmp_path, str(oversized))

    valid_cfg = tmp_path / "valid-runtime.json"
    valid_cfg.write_text(json.dumps({
        "schema_version": "1.0.0",
        "judge_config": str(tmp_path / "judge.json"),
    }), encoding="utf-8")
    loaded = launcher.runtime_settings(tmp_path, str(valid_cfg))
    assert loaded["judge_config"] == str(tmp_path / "judge.json")

    # C2-C04: Legacy retired MCP keys in an existing operator runtime.json are safely ignored
    # with a warning (without enabling MCP or crashing startup), while unknown keys still fail closed.
    legacy_mcp_cfg = tmp_path / "legacy-mcp-runtime.json"
    legacy_mcp_cfg.write_text(json.dumps({
        "schema_version": "1.0.0",
        "judge_config": str(tmp_path / "judge.json"),
        "mcp_action_catalog": str(tmp_path / "old-mcp.json"),
        "reviewed_mcp_catalog_sha256": "a" * 64,
        "dvaa_mcp_receipt_root": str(tmp_path / "old-receipts"),
    }), encoding="utf-8")
    loaded_legacy = launcher.runtime_settings(tmp_path, str(legacy_mcp_cfg))
    assert loaded_legacy == {"schema_version": "1.0.0", "judge_config": str(tmp_path / "judge.json")}
    assert "mcp_action_catalog" not in loaded_legacy
    assert "reviewed_mcp_catalog_sha256" not in loaded_legacy
    assert "dvaa_mcp_receipt_root" not in loaded_legacy


def test_launcher_unified_defaults_credential_missing_and_retired_flags(tmp_path, monkeypatch, isolated_launcher, capsys):
    import start_secagent_local as launcher

    judge_cfg = tmp_path / "judge.json"
    judge_cfg.write_text(json.dumps({
        "mode": "hybrid",
        "judge_enabled": True,
        "allow_live_judge": True,
        "max_judge_calls": 1,
        "pi": {
            "executable": str(sys.executable),
            "provider": "deepseek",
            "model": "deepseek-v4-flash",
            "timeout_seconds": 90,
            "credential_env": ["SECAGENT_TEST_MISSING_PI_KEY"],
        },
    }), encoding="utf-8")
    runtime_cfg = tmp_path / "runtime.json"
    runtime_cfg.write_text(json.dumps({
        "schema_version": "1.0.0",
        "judge_config": str(judge_cfg),
    }), encoding="utf-8")

    monkeypatch.delenv("SECAGENT_TEST_MISSING_PI_KEY", raising=False)
    monkeypatch.setattr(launcher, "local_data_dir", lambda _: tmp_path)
    monkeypatch.setattr(launcher, "reporting_manifest", lambda _: tmp_path / "manifest.json")
    monkeypatch.setattr(launcher, "available_port", lambda preferred, _: preferred)
    monkeypatch.setattr(launcher, "ready", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(launcher.shutil, "which", lambda _: "node")

    class FakeProc:
        def poll(self):
            return 0

        def wait(self, **_kwargs):
            return 0

    def capture(argv):
        calls = []
        monkeypatch.setattr(
            launcher.subprocess,
            "Popen",
            lambda cmd, **kw: calls.append((cmd, kw["env"])) or FakeProc(),
        )
        assert launcher.main(argv) == 2
        isolated_launcher.assert_started([cmd for cmd, _ in calls])
        return next((cmd, env) for cmd, env in calls if "workflow.api" in cmd)

    # 1. Default startup with runtime.json and missing Judge key:
    #    starts with --enable-controlled-runs, omits --enable-web-hybrid-judge, sets SECAGENT_JUDGE_SETUP_REASON.
    wf_cmd, wf_env = capture(["--no-browser"])
    assert "--enable-controlled-runs" in wf_cmd
    assert "--enable-unified-runtime" not in wf_cmd
    assert "--mcp-action-catalog" not in wf_cmd
    assert "--enable-web-hybrid-judge" not in wf_cmd
    assert wf_env["SECAGENT_JUDGE_SETUP_REASON"] == "credential_missing"

    # 2. Explicit CLI --judge-config without key fails closed instead of starting degraded.
    monkeypatch.setattr(launcher.subprocess, "Popen", lambda *_a, **_kw: pytest.fail("Rejected config must not launch children"))
    capsys.readouterr()
    assert launcher.main(["--no-browser", "--judge-config", str(judge_cfg)]) == 2
    assert "Judge credential is unavailable in this process." in capsys.readouterr().err

    # 3. Retired batch/MCP flags fail cleanly with argparse exit code 2.
    for retired_flag in ("--enable-custom-imported-batch", "--enable-asi01-batch", "--mcp-action-catalog"):
        with pytest.raises(SystemExit) as retired_exc:
            launcher.main(["--no-browser", retired_flag])
        assert retired_exc.value.code == 2


def test_judge_credential_reaches_workflow_api_only(tmp_path, monkeypatch, isolated_launcher):
    import start_secagent_local as launcher
    from workflow import api

    sentinel = "SHARED_SECRET_SENTINEL_DO_NOT_EXPORT"
    judge = tmp_path / "judge.json"
    judge.write_text(json.dumps({"mode": "hybrid", "judge_enabled": True,
        "allow_live_judge": True, "max_judge_calls": 1,
        "pi": {"executable": sys.executable, "provider": "deepseek",
               "model": "test-model", "timeout_seconds": 1,
               "credential_env": ["SHARED_TEST_CREDENTIAL"]}}), encoding="utf-8")
    (tmp_path / "runtime.json").write_text(json.dumps({"schema_version": "1.0.0",
        "judge_config": str(judge)}), encoding="utf-8")
    monkeypatch.setenv("SHARED_TEST_CREDENTIAL", sentinel)
    monkeypatch.setenv("UNRELATED_API_KEY", "UNRELATED_SECRET_SENTINEL")
    monkeypatch.setattr(launcher, "local_data_dir", lambda _: tmp_path)
    monkeypatch.setattr(launcher, "reporting_manifest", lambda _: tmp_path / "manifest.json")
    monkeypatch.setattr(launcher, "available_port", lambda preferred, _: preferred)
    monkeypatch.setattr(launcher, "ready", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(launcher.shutil, "which", lambda _: "node")
    calls = []
    class FakeProc:
        def poll(self):
            return 0
        def wait(self, **_kwargs):
            return 0
    monkeypatch.setattr(launcher.subprocess, "Popen",
        lambda cmd, **kw: calls.append((cmd, kw["env"])) or FakeProc())
    assert launcher.main(["--no-browser"]) == 2
    isolated_launcher.assert_started([cmd for cmd, _ in calls])
    workflow_cmd, workflow_env = next((cmd, env) for cmd, env in calls if "workflow.api" in cmd)
    assert workflow_env["SHARED_TEST_CREDENTIAL"] == sentinel
    assert "--enable-web-hybrid-judge" in workflow_cmd
    for cmd, env in calls:
        assert "UNRELATED_API_KEY" not in env
        if "workflow.api" not in cmd:
            assert "SHARED_TEST_CREDENTIAL" not in env

    # Exercise the actual Workflow API startup preflight without binding a port,
    # sending a testcase, or constructing a Pi provider request.
    monkeypatch.setattr(launcher.subprocess, "Popen", lambda *_a, **_kw: pytest.fail("API preflight must not start subprocesses"))
    from testing.evaluation_config import RunnerEvaluationConfig, validate_live_pi_config
    validate_live_pi_config(RunnerEvaluationConfig.model_validate_json(judge.read_bytes()),
                            environ=workflow_env)
    from workflow.dispatch import ControlledDispatcher as RealDispatcher
    monkeypatch.setattr(api, "ControlledDispatcher", lambda *args, **kwargs:
        RealDispatcher(*args, output_boundary=tmp_path, **kwargs))
    started = []
    # API assembly is in-process; no external generator is constructed or called.
    from types import SimpleNamespace
    monkeypatch.setattr(api, "create_server_generator_provider", lambda: SimpleNamespace(
        generate=lambda *_a, **_kw: pytest.fail("Generator must not run during startup preflight")))
    def fake_run(app, **_kwargs):
        assert isinstance(app, api.Flask)
        started.append(True)
    monkeypatch.setattr(api.Flask, "run", fake_run)
    monkeypatch.setattr(os, "environ", workflow_env)
    assert api.main(["--catalog", str(isolated_launcher.seed),
        "--target-data-dir", str(tmp_path / "operator"), "--enable-controlled-runs",
        "--run-output-dir", str(tmp_path / "runs"),
        "--enable-web-hybrid-judge", "--web-hybrid-config", str(judge)]) == 0
    assert started == [True]


@pytest.mark.parametrize("missing", ["node", "vite"])
def test_isolated_launcher_keeps_dependency_rejection(tmp_path, monkeypatch, isolated_launcher, capsys, missing):
    import start_secagent_local as launcher

    monkeypatch.setattr(launcher, "local_data_dir", lambda _: tmp_path)
    monkeypatch.setattr(launcher.shutil, "which", lambda _: None if missing == "node" else "node")
    monkeypatch.setattr(launcher, "reporting_manifest", lambda _: pytest.fail("Dependency rejection must precede manifest creation"))
    if missing == "vite":
        isolated_launcher.vite.unlink()  # Only this test's inert temporary file.
    assert launcher.main(["--no-browser"]) == 2
    assert "Python and Node dependencies must be installed before launch." in capsys.readouterr().err
    # isolated_launcher still rejects any process, socket or browser activity.


def test_vite_proxy_forwards_active_routes_and_blocks_retired_routes(tmp_path):
    node = shutil.which("node")
    vite_js = ROOT / "frontend" / "node_modules" / "vite" / "bin" / "vite.js"
    if not node or not vite_js.is_file():
        pytest.skip("Node or Vite unavailable")

    token = secrets.token_urlsafe(48)
    workflow_port = _free_port()
    frontend_port = _free_port()
    reporting_port = _free_port()

    catalog = ManagedTargetCatalog(
        CatalogConfig(catalog_schema_version="1.0.0", policy_ref="vite-proxy-test", targets=[]),
        tmp_path / "operator", local_single_user=True,
    )
    row = catalog.save_profile(SaveProfile(profile=ManagedProfile(
        id="dvaa-researchbot", name="DVAA ResearchBot", platform_id="dvaa", platform_name="DVAA",
        endpoint="http://127.0.0.1:7015/v1/chat/completions", protocol="openai-chat", model="researchbot", timeout_seconds=5,
    )))
    row = catalog.review_profile(ReviewProfile(
        target_id=row["id"], profile_revision=row["profile_revision"], policy_ref=row["policy_ref"],
        endpoint=row["endpoint"], protocol=row["protocol"], model=row["default_model"],
        capabilities=["chat"], authorization_confirmed=True,
    ))
    runs_root = tmp_path / "runs"
    dispatcher = ControlledDispatcher(catalog, AdmissionPolicy(), runs_root, operator_secret=token, output_boundary=tmp_path)
    repo = DatasetRepository(tmp_path / "operator")
    wf_app = create_app(catalog, port=workflow_port, dispatcher=dispatcher,
                        operator_secret=token, local_single_user=True, dataset_repository=repo)
    server = make_server("127.0.0.1", workflow_port, wf_app, threaded=True)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    vite_env = os.environ.copy() | {
        "SECAGENT_LOCAL_PROXY_TOKEN": token,
        "SECAGENT_FRONTEND_PORT": str(frontend_port),
        "SECAGENT_WORKFLOW_PROXY_PORT": str(workflow_port),
        "SECAGENT_REPORTING_PROXY_PORT": str(reporting_port),
    }
    vite_proc = subprocess.Popen(
        [node, str(vite_js)], cwd=str(ROOT / "frontend"), env=vite_env,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    proxy_origin = f"http://127.0.0.1:{frontend_port}"
    try:
        with httpx.Client(trust_env=False, timeout=5.0) as client:
            health = None
            for _ in range(60):
                try:
                    resp = client.get(f"{proxy_origin}/api/testing/health")
                    if resp.status_code == 200:
                        health = resp.json()
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.25)
            assert health is not None, "Vite dev server failed to start"
            nonce = health["validation_nonce"]

            # 1. Valid active GET /api/testing/datasets and /api/testing/generic-runs pass through Vite proxy.
            assert client.get(
                f"{proxy_origin}/api/testing/datasets",
                headers={"X-SecAgent-Validation": nonce},
            ).status_code == 200
            assert client.get(f"{proxy_origin}/api/testing/generic-runs").status_code == 200

            # 2. Retired routes are blocked by Vite proxy allowlist (405).
            for retired_get in ("/api/testing/mcp-actions", "/api/testing/mcp-catalogs", "/api/testing/agent-bindings"):
                assert client.get(f"{proxy_origin}{retired_get}").status_code == 405
            for retired_post in ("/api/testing/mcp-actions/run", "/api/testing/batches", "/api/testing/batches/preview"):
                assert client.post(
                    f"{proxy_origin}{retired_post}",
                    headers={"Origin": proxy_origin, "X-SecAgent-Validation": nonce},
                    json={},
                ).status_code == 405

            # 3. Spoofed operator header -> blocked by Vite boundary (403).
            spoofed = client.get(
                f"{proxy_origin}/api/testing/datasets",
                headers={"X-SecAgent-Operator": "forged"},
            )
            assert spoofed.status_code == 403

            # 4. Non-allowlisted endpoints & writes to read-only reporting -> blocked (405).
            assert client.get(f"{proxy_origin}/api/testing/not-in-allowlist").status_code == 405
            assert client.post(
                f"{proxy_origin}/api/reports/saved-runs",
                headers={"Origin": proxy_origin},
                json={},
            ).status_code == 405
    finally:
        vite_proc.terminate()
        try:
            vite_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            vite_proc.kill()
        server.shutdown()
        server.server_close()
