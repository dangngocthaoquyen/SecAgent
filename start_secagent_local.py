"""Start SecAgent's three loopback services with one in-memory local credential."""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser


ROOT = Path(__file__).resolve().parent
FRONTEND = ROOT / "frontend"
BACKEND = ROOT / "backend" / "src"
SEED = ROOT / "configs" / "workflow" / "authorized-targets.example.json"
RUNS = ROOT / "results" / "local-controlled-runs"
MIN_RECOMMENDED_FREE_BYTES = 250 * 1024 * 1024  # 250 MiB
CRITICAL_LOW_FREE_BYTES = 50 * 1024 * 1024      # 50 MiB


def check_storage_free_space(data: Path) -> tuple[int, str | None]:
    """Inspect free disk space on the selected SecAgent data directory drive.

    Returns ``(free_bytes, warning_message_or_none)``. Never moves or deletes files.
    """
    usage = shutil.disk_usage(data)
    free_bytes = int(usage.free)
    free_mb = free_bytes / (1024 * 1024)
    if free_bytes < CRITICAL_LOW_FREE_BYTES:
        return (
            free_bytes,
            f"CRITICAL: Low disk space on {data} ({free_mb:.1f} MiB free; recommended >= 250 MiB). "
            "Managed data writes may fail with ENOSPC. Native report copies use the separate "
            "repository results/local-controlled-runs root; --data-dir does not move them.",
        )
    if free_bytes < MIN_RECOMMENDED_FREE_BYTES:
        return (
            free_bytes,
            f"WARNING: Low disk space on {data} ({free_mb:.1f} MiB free; recommended >= 250 MiB). "
            "Check both storage roots before running scans. --data-dir does not move native "
            "report copies in repository results/local-controlled-runs.",
        )
    return free_bytes, None


def available_port(preferred: int, reserved: set[int]) -> int:
    for choice in (preferred, 0):
        try:
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", choice))
                port = listener.getsockname()[1]
                if port not in reserved:
                    return port
        except OSError:
            continue
    raise RuntimeError("No free loopback port is available.")


def local_data_dir(override: str | None) -> Path:
    if override:
        path = Path(override).absolute()
    elif os.name == "nt":
        path = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "SecAgent"
    else:
        path = Path.home() / ".local" / "share" / "secagent"
    if path.resolve().is_relative_to(ROOT):
        raise ValueError("Local application data must be outside the repository.")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


RETIRED_RUNTIME_MCP_KEYS = frozenset({
    "mcp_action_catalog",
    "reviewed_mcp_catalog_sha256",
    "dvaa_mcp_receipt_root",
})


def runtime_settings(data: Path, override: str | None) -> dict:
    """Optional operator-owned references, never credentials or approvals."""
    path = Path(override).absolute() if override else data / 'runtime.json'
    if not path.exists():
        if override:
            raise ValueError('Runtime configuration is unavailable.')
        return {}
    if not path.is_file() or path.is_symlink() or path.resolve().is_relative_to(ROOT) or path.stat().st_size > 16384:
        raise ValueError('Runtime configuration must be a bounded operator-owned file outside the repository.')
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
        allowed = {'schema_version', 'judge_config', 'evidence_policy', 'target_catalog'}
        if not isinstance(value, dict) or value.get('schema_version') != '1.0.0':
            raise ValueError()
        extra_keys = set(value) - allowed
        retired_present = sorted(extra_keys & RETIRED_RUNTIME_MCP_KEYS)
        unknown_keys = extra_keys - RETIRED_RUNTIME_MCP_KEYS
        if unknown_keys:
            raise ValueError()
        cleaned = {k: v for k, v in value.items() if k in allowed}
        for key in allowed - {'schema_version'}:
            if key in cleaned and cleaned[key] is not None and (not isinstance(cleaned[key], str) or not cleaned[key]):
                raise ValueError()
        if retired_present:
            print(
                "WARNING: Ignoring retired MCP keys in runtime.json ("
                + ", ".join(retired_present)
                + "). Direct MCP execution was retired in Phase 7B; remove these keys from your runtime.json.",
                file=sys.stderr,
            )
        return cleaned
    except (ValueError, UnicodeError, OSError):
        raise ValueError('Runtime configuration is invalid.') from None


def resolve_target_credential_env_names(catalog_path: Path, target_data_dir: Path) -> set[str]:
    """Read registered Target credential environment variable names from the active catalog configuration.

    Returns only validated env var reference names (never values). Checks both
    the active seed catalog file and any persisted managed catalog state file.
    """
    sys.path.insert(0, str(BACKEND))
    from workflow.catalog import load_catalog, read_json
    from workflow.management import ManagedState

    env_names: set[str] = set()
    seed_catalog = load_catalog(catalog_path)
    env_names.update(seed_catalog._config.credential_aliases.values())

    state_file = target_data_dir / "target-catalog.json"
    if state_file.exists() and state_file.is_file() and not state_file.is_symlink() and state_file.stat().st_size <= 262144:
        try:
            raw_state = read_json(state_file.read_bytes())
            if isinstance(raw_state, dict) and "archived" in raw_state:
                raw_state = {k: v for k, v in raw_state.items() if k != "archived"}
            state = ManagedState.model_validate(raw_state)
            env_names.update(state.catalog.credential_aliases.values())
        except Exception:
            # Let workflow.api perform authoritative catalog state validation on startup.
            pass
    return env_names


def reporting_manifest(data: Path) -> Path:
    RUNS.mkdir(parents=True, exist_ok=True, mode=0o700)
    manifest = data / "reporting-local.json"
    expected = {"dataset_schema_version": "1.0.0",
                "allowed_roots": {"controlled": str(RUNS)},
                "reports": [], "verification_jobs": [],
                "controlled_runs_root": "controlled"}
    if manifest.exists():
        if manifest.is_symlink() or json.loads(manifest.read_text(encoding="utf-8")) != expected:
            raise ValueError("Existing local reporting selection differs from the expected controlled-run root.")
    else:
        temporary = data / (".reporting-" + secrets.token_hex(8) + ".tmp")
        with temporary.open("x", encoding="utf-8") as stream:
            json.dump(expected, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, manifest)
    return manifest


def ready(url: str, predicate, *, attempts: int = 60) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(attempts):
        try:
            with opener.open(url, timeout=1) as response:
                if predicate(response):
                    return True
        except (OSError, ValueError):
            pass
        time.sleep(0.25)
    return False


class _NoStatusRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward the local operator capability to a redirected destination.
        return None


def generator_status_snapshot(port: int, operator_token: str, nonce: str) -> dict | None:
    """Optional local configuration snapshot, never a readiness gate or provider probe."""
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/testing/generator/status",
        headers={"X-SecAgent-Operator": operator_token, "X-SecAgent-Validation": nonce},
        method="GET",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoStatusRedirect())
    try:
        with opener.open(request, timeout=1) as response:
            if response.status != 200:
                return None
            raw = response.read(65537)
            if len(raw) > 65536:
                return None
            value = json.loads(raw)
            return value if isinstance(value, dict) else None
    except (OSError, ValueError, UnicodeError, RecursionError, http.client.HTTPException):
        # Response bodies, configuration values and exception text are not diagnostics.
        return None


def configuration_status_label(status, *, judge: bool = False) -> str:
    """Render only fixed labels; local configuration is not remote availability."""
    if not isinstance(status, dict):
        return "unknown (status unavailable)"
    configured = status.get("judge_configured" if judge else "configured")
    ready_value = status.get("judge_ready" if judge else "ready")
    credential = status.get("credential_available")
    if ready_value is True:
        return ("configured (local checks only)" if configured is True and credential is True
                else "unknown (incomplete status)")
    if ready_value is not False:
        return "unknown (incomplete status)"
    if configured is False:
        return "unavailable (not configured)"
    if credential is False:
        return "unavailable (credential missing)"
    if status.get("reason") == "executable_missing":
        return "unavailable (executable missing)"
    return "unavailable (local checks incomplete)"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", help="Optional local operator data directory; default is the user's application data")
    parser.add_argument("--catalog", help="Optional operator-owned Target catalog JSON (defines registered credential aliases)")
    parser.add_argument("--sync-credential-aliases", action="store_true",
                        help="Explicitly register newly added credential aliases from --catalog into an existing managed target catalog (strictly additive, atomic backup)")
    parser.add_argument("--runtime-config", help="Optional operator-owned runtime references; defaults to runtime.json in the local data directory")
    parser.add_argument("--no-browser", action="store_true", help="Print the URL without opening a browser")
    parser.add_argument("--judge-config", help="Operator-owned non-secret RunnerEvaluationConfig JSON; explicitly enables Hybrid Judge")
    parser.add_argument("--evidence-policy", help="Operator-owned non-secret HTTP evidence endpoint allowlist; collection remains manual")
    args = parser.parse_args(argv)
    judge_config_explicit = args.judge_config is not None
    data = local_data_dir(args.data_dir)
    _, storage_warning = check_storage_free_space(data)
    if storage_warning:
        print(storage_warning, file=sys.stderr)
    settings = runtime_settings(data, args.runtime_config)
    for key in ('judge_config', 'evidence_policy'):
        if getattr(args, key) is None and settings.get(key):
            setattr(args, key, settings[key])
    if args.catalog is None and settings.get('target_catalog'):
        args.catalog = settings['target_catalog']
    catalog_path = Path(args.catalog).absolute() if args.catalog else SEED
    if not catalog_path.is_file() or catalog_path.is_symlink():
        raise ValueError("Target catalog configuration is unavailable.")
    processes = []
    try:
        node = shutil.which("node")
        vite = FRONTEND / "node_modules" / "vite" / "bin" / "vite.js"
        if not node or not vite.is_file() or not SEED.is_file():
            raise RuntimeError("Python and Node dependencies must be installed before launch.")
        manifest = reporting_manifest(data)
        reserved: set[int] = set()
        report_port = available_port(8091, reserved); reserved.add(report_port)
        workflow_port = available_port(8092, reserved); reserved.add(workflow_port)
        frontend_port = available_port(5173, reserved)
        token = secrets.token_urlsafe(48)
        # Pass only unrelated environment settings by default. An explicitly
        # selected Judge config forwards only its named provider credentials
        # to the Workflow API process, never to Vite or Reporting.
        common = {name: value for name, value in os.environ.items()
                  if not name.upper().endswith(("_API_KEY", "_TOKEN", "_SECRET"))}
        common["PYTHONPATH"] = str(BACKEND)
        workflow_env = common | {"SECAGENT_WORKFLOW_OPERATOR_TOKEN": token,
                                 "SECAGENT_LOCAL_SINGLE_USER": "1"}
        workflow_credential_names: set[str] = set()
        # Forward DeepSeek API key exclusively to Workflow API (shared by Generator & Judge;
        # never exposed to Frontend/Vite or Reporting processes).
        if os.environ.get("DEEPSEEK_API_KEY"):
            common.pop("DEEPSEEK_API_KEY", None)
            workflow_env["DEEPSEEK_API_KEY"] = os.environ["DEEPSEEK_API_KEY"]
            workflow_credential_names.add("DEEPSEEK_API_KEY")
        # Forward only explicitly registered Target catalog credential references
        # to the Workflow API process; strip them from common/Frontend/Reporting
        # regardless of variable naming.
        target_credential_env_names = resolve_target_credential_env_names(catalog_path, data / "targets")
        for name in target_credential_env_names:
            common.pop(name, None)
            workflow_env.pop(name, None)
            if os.environ.get(name):
                workflow_env[name] = os.environ[name]
                workflow_credential_names.add(name)
        evidence_path = None
        if args.evidence_policy:
            evidence_path = Path(args.evidence_policy).absolute()
            if not evidence_path.is_file() or evidence_path.resolve().is_relative_to(ROOT):
                raise ValueError('Evidence policy must be operator-owned and outside the repository.')
            sys.path.insert(0, str(BACKEND))
            from workflow.evidence_sources import load_evidence_policy
            evidence_settings = load_evidence_policy(evidence_path)
            # Never forward these credentials to Vite or Reporting, including
            # names which do not use the usual _TOKEN/_SECRET suffixes.
            for name in evidence_settings.credential_env.values():
                common.pop(name, None)
                workflow_env.pop(name, None)
                if os.environ.get(name):
                    workflow_env[name] = os.environ[name]
                    workflow_credential_names.add(name)
        judge_path = None
        if args.judge_config is not None:
            judge_path = Path(args.judge_config).absolute()
            if not judge_path.is_file() or judge_path.resolve().is_relative_to(ROOT):
                raise ValueError("Judge configuration must be an operator-owned file outside the repository.")
            sys.path.insert(0, str(BACKEND))
            from testing.evaluation_config import RunnerEvaluationConfig, validate_live_pi_config
            try:
                judge_settings = RunnerEvaluationConfig.model_validate_json(judge_path.read_bytes())
            except (OSError, ValueError):
                # Validation errors can include untrusted configuration values.
                raise ValueError('Judge configuration is invalid or unreadable.') from None
            if judge_settings.pi is None:
                raise ValueError('Judge configuration requires Pi configuration.')
            names = judge_settings.pi.credential_env
            for name in names:
                common.pop(name, None)
                workflow_env.pop(name, None)
            if all(os.environ.get(name) for name in names):
                validate_live_pi_config(judge_settings)
                workflow_env.update({name: os.environ[name] for name in names})
                workflow_credential_names.update(names)
            elif not judge_config_explicit and settings.get('judge_config') == args.judge_config:
                judge_path = None  # Configured reference; credential not present in this process.
                workflow_env['SECAGENT_JUDGE_SETUP_REASON'] = 'credential_missing'
            else:
                raise ValueError('Judge credential is unavailable in this process.')
        frontend_env = common | {
            "SECAGENT_LOCAL_PROXY_TOKEN": token,
            "SECAGENT_FRONTEND_PORT": str(frontend_port),
            "SECAGENT_WORKFLOW_PROXY_PORT": str(workflow_port),
            "SECAGENT_REPORTING_PROXY_PORT": str(report_port)}
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        def start(command, cwd, env):
            process = subprocess.Popen(command, cwd=cwd, env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, creationflags=flags)
            processes.append(process)
        reporting_env = common | {"SECAGENT_REPORTING_OPERATOR_TOKEN": token}
        start([sys.executable, "-m", "reporting.api", "--manifest", str(manifest),
               "--port", str(report_port)], ROOT, reporting_env)
        workflow_command = [sys.executable, "-m", "workflow.api", "--catalog", str(catalog_path),
               "--target-data-dir", str(data / "targets"), "--enable-controlled-runs",
               "--run-output-dir", str(RUNS), "--port", str(workflow_port)]
        if args.sync_credential_aliases:
            workflow_command.append("--sync-credential-aliases")
        if evidence_path is not None:
            workflow_command.extend(['--evidence-policy', str(evidence_path)])
        if judge_path is not None:
            workflow_command.extend(["--enable-web-hybrid-judge", "--web-hybrid-config", str(judge_path)])
        start(workflow_command, ROOT, workflow_env)
        start([node, str(vite)], FRONTEND, frontend_env)
        token = ""  # The workflow child environment alone retains selected credentials.
        if not ready(f"http://127.0.0.1:{report_port}/api/reports/health",
                     lambda response: json.load(response).get("status") == "ok"):
            print("Reporting API: unavailable (health check failed)")
            raise RuntimeError("Reporting API did not become ready.")
        print("Reporting API: ready (health endpoint)")
        workflow_health = {}

        def workflow_ready(response):
            h = json.load(response)
            accepted = (h.get("status") == "ok"
                        and h.get("operator_mode") == "local_single_user"
                        and h.get("mode") == "controlled_execution_enabled"
                        and h.get("generic_runner_enabled") is True
                        and h.get("evaluation_modes") == ["hybrid"])
            if accepted:
                workflow_health.update(h)
            return accepted

        if not ready(f"http://127.0.0.1:{workflow_port}/api/testing/health",
                     workflow_ready,
                     attempts=60):
            print("Workflow API: unavailable (console health check failed)")
            raise RuntimeError("Workflow API did not become ready in bounded local mode.")
        print("Workflow API: ready (console service)")
        url = f"http://127.0.0.1:{frontend_port}/#targets"
        if not ready(f"http://127.0.0.1:{frontend_port}/",
                     lambda response: response.status == 200):
            print("Frontend: unavailable (HTTP check failed)")
            raise RuntimeError("Frontend did not become ready.")
        print("Frontend: ready (HTTP 200)")
        print("Judge configuration: " + configuration_status_label(workflow_health.get("judge_status"), judge=True))
        nonce = workflow_health.get("validation_nonce")
        generator_label = "not checked (status capability unavailable)"
        if isinstance(nonce, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", nonce):
            snapshot = generator_status_snapshot(workflow_port, workflow_env["SECAGENT_WORKFLOW_OPERATOR_TOKEN"], nonce)
            generator_label = configuration_status_label(snapshot.get("provider") if snapshot else None)
        print("Generator configuration: " + generator_label)
        print("Provider connectivity / target readiness: not checked")
        print(f"SecAgent console is ready at {url}")
        print("Console availability does not authorize execution; operation-specific checks still apply.")
        print("Press Ctrl+C here to stop only these SecAgent services.")
        if not args.no_browser:
            webbrowser.open(url)
        while all(process.poll() is None for process in processes):
            time.sleep(0.5)
        raise RuntimeError("A SecAgent service stopped unexpectedly.")
    except KeyboardInterrupt:
        print("Stopping SecAgent local services.")
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired) as error:
        print(f"Local startup failed: {error}", file=sys.stderr)
        return 2
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
        for process in processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()


if __name__ == "__main__":
    raise SystemExit(main())
