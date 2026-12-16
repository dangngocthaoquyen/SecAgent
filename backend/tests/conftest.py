"""Pytest bootstrap ensuring CWD-independent imports for both repo-root and backend/ invocations."""

from pathlib import Path
import sys

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_BACKEND_SRC = _REPO_ROOT / "backend" / "src"

for _entry in (str(_BACKEND_SRC), str(_REPO_ROOT)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)


@pytest.fixture
def isolated_launcher(tmp_path, monkeypatch):
    """Opt-in launcher prerequisites; no installed frontend or ambient secrets.

    Tests retain their own process captures and credential assertions. Unexpected
    network/process/browser activity fails instead of reaching a real service.
    """
    import json
    import os
    import socket
    import threading
    from types import SimpleNamespace

    import start_secagent_local as launcher

    # Replace the mapping, rather than copying/filtering host credential values.
    monkeypatch.setattr(os, "environ", {})
    frontend = tmp_path / "synthetic-frontend"
    vite = frontend / "node_modules" / "vite" / "bin" / "vite.js"
    vite.parent.mkdir(parents=True)
    vite.write_text("// Inert fixture; must never execute.\n", encoding="utf-8")
    seed = tmp_path / "synthetic-seed.json"
    seed.write_text(json.dumps({
        "catalog_schema_version": "1.0.0", "policy_ref": "synthetic-launcher",
        "targets": [],
    }), encoding="utf-8")
    monkeypatch.setattr(launcher, "FRONTEND", frontend)
    monkeypatch.setattr(launcher, "SEED", seed)
    monkeypatch.setattr(launcher, "RUNS", tmp_path / "synthetic-runs")
    monkeypatch.setattr(launcher, "check_storage_free_space", lambda _: (1024**3, None))

    def forbidden(*_args, **_kwargs):
        pytest.fail("External activity forbidden in isolated launcher test")

    monkeypatch.setattr(launcher.subprocess, "Popen", forbidden)
    monkeypatch.setattr(launcher.webbrowser, "open", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket.socket, "connect_ex", forbidden)
    monkeypatch.setattr(socket.socket, "bind", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(threading.Thread, "start", forbidden)

    def assert_started(commands):
        # Exit code 2 alone also accepts an early dependency failure.
        assert len(commands) == 3
        assert commands[0][1:3] == ["-m", "reporting.api"]
        assert commands[1][1:3] == ["-m", "workflow.api"]
        assert commands[2] == ["node", str(vite)]

    return SimpleNamespace(seed=seed, vite=vite, assert_started=assert_started)
