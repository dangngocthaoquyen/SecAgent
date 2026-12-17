# SecAgent

AI Agent Security Testing Framework — empirical security evaluation workbench for black-box HTTP AI Agent targets (e.g., DVAA, AIGoat) covering OWASP ASI01 (Agent Goal Hijack), ASI02 (Tool Misuse & Exploitation), ASI03 (Identity & Privilege Abuse), and ASI05 (Unexpected Code Execution).

## Local architecture (3 loopback services)

- **Reporting backend** (`127.0.0.1:8091`, `reporting.api`): read-only reporting API, historical report readers, and saved-runs index.
- **Workflow backend** (`127.0.0.1:8092`, `workflow.api`): managed HTTP targets (`http_chat` / `http_json`), application context, testcase generation (server-owned DeepSeek HTTP provider), dataset management, Generic Runner execution, cancel/resume, evidence collection, and DeepSeek HTTP Judge evaluation (sharing `DEEPSEEK_API_KEY` via the process-local RAM credential store or backend environment).
- **Frontend UI** (`127.0.0.1:5173`, `frontend/`): React + TypeScript + Vite single-page workbench proxying `/api/reports/` and `/api/testing/` to loopback backends with per-session operator credentials.

## Start the local application

With Python and Node on `PATH`, install dependencies once and start all three loopback services:

```powershell
python -m pip install -r backend/requirements.txt -r backend/requirements-reporting.txt
Push-Location frontend
npm ci
Pop-Location
python start_secagent_local.py
```

The launcher manages three loopback web services, opens the browser, and reports their readiness separately. Preferred ports are 8091, 8092 and 5173; it selects free alternatives when needed. It generates an ephemeral operator credential and injects it through the Vite proxy. Default startup enables the DeepSeek HTTP Judge automatically without requiring `--judge-config`.

### Providing `DEEPSEEK_API_KEY` (RAM session or environment)

- **Recommended (UI RAM session):** Open the **New Scan** tab, expand **DeepSeek API key (RAM session)**, paste your `DEEPSEEK_API_KEY`, and click **Save**. The key is held exclusively in Workflow backend RAM (never written to disk, `localStorage`, or `sessionStorage`) and is cleared when you click **Clear** or stop/restart the backend. Both Testcase Generator and DeepSeek HTTP Judge share this key.
- **Environment fallback:** You may alternatively export `DEEPSEEK_API_KEY` in the shell before running `python start_secagent_local.py` (the launcher forwards it only to the Workflow API process, never to Vite or Reporting). Note that clicking **Clear** in the UI clears only the RAM store; it does not unset an inherited backend environment variable.
- **Local checks only:** Judge and Generator readiness statuses reflect local configuration and credential presence/syntax only. No remote DeepSeek connectivity probe or target probe is performed by the startup summary or readiness check.

`SecAgent console is ready` means the web-service health checks passed. It does not authorize execution or establish that every component is ready. `configured (local checks only)`, `unavailable`, `unknown` and `not checked` retain different meanings; see the [local startup guide](docs/local-startup.md).

Use **one launcher per runtime store**. Alternate ports do not make concurrent writers safe. Ctrl+C requests cleanup of the three direct children; graceful shutdown of an active workload and its whole process tree is not established. Do not treat launcher exit alone as proof that all writers have stopped.

The release deliberately keeps **two storage roots**: managed runtime state under the selected data directory and native report copies under repository `results/local-controlled-runs`. `--data-dir` changes only the managed root. Read the [storage and backup contract](docs/storage-backup.md) before planning backup or restore.

### Runtime configuration (`runtime.json`)

The default data directory is `%LOCALAPPDATA%\SecAgent` on Windows (with a home-directory fallback), or `~/.local/share/secagent` on non-Windows systems. The optional reference file is **`<data-dir>/runtime.json`**, without an extra `config` directory. The launcher does not use `XDG_CONFIG_HOME`.

`--data-dir` selects another absolute directory outside the repository; `--runtime-config` explicitly selects a reference file. Explicit command-line configuration references take precedence over runtime references. Relative references resolve from the launcher's working directory, not from the JSON file. To use the default flow with `DEEPSEEK_API_KEY` entered through the UI RAM panel, omit both the CLI flag `--judge-config` and the `judge_config` key in `runtime.json`: the launcher automatically loads the runtime reference when the CLI flag is absent. If an explicit `--judge-config` (or `judge_config` in `runtime.json`) is supplied, it must be a valid bounded DeepSeek HTTP `RunnerEvaluationConfig` JSON outside the repository and requires `DEEPSEEK_API_KEY` in the process environment at startup. The explicit-config path currently also requires `max_judge_calls == 1`, enforced by `backend/src/workflow/dispatch.py:165`.

Retired MCP reference keys are ignored with a migration warning; unknown keys remain rejected. Configuration references do not grant execution permission.

## Evaluation methodology and scope

- **Sole active production evaluation methodology:** **Unified Hybrid** (`HybridEvaluator`), combining deterministic rule checks with skill-driven DeepSeek HTTP Judge evaluation (`DeepSeekJudgeProvider`) over target responses and collected evidence (structured target-reported evidence and independently verified evidence where available).
- **Canonical verdicts:** `PASS`, `FAIL`, and `ERROR` (standalone Rule-only execution is retired; historical `INCONCLUSIVE` and legacy reports remain readable for offline analysis).
- **Supported targets & workflows:** HTTP Chat and HTTP JSON target adapters (`HttpTargetAdapter`), Target Management with explicit review before live execution, Testcase Generator (maximum total 50 testcases per batch) and Import, Generate-and-Run, Generic Runner with cancel/resume, and Offline Replay.
- **Roadmap status:** Phase 7C.1 (Unified Hybrid alignment) and Phase 7C.2 (Reliability, Security Hardening & Pre-Live Readiness) prepare the architecture for live smoke testing and formal DVAA/AIGoat experiments. **Phase 7C.3 (larger structural refactors) is explicitly deferred.**

## Offline verification commands

Use synthetic fixtures and mocked external boundaries for local verification (do not supply live credentials to offline tests; verify GitHub Actions results directly on the branch rather than assuming CI status from local runs):

```powershell
# Backend tests (from repository root)
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = '1'
$env:SECAGENT_NO_DOCKER = '1'
python -B -m pytest backend/tests -q -p no:cacheprovider

# Backend CWD portability check (from backend/)
Push-Location backend
python -B -m pytest tests/test_g11_generator_service.py tests/test_phase7c1_unified_hybrid_acceptance.py -q -p no:cacheprovider
Pop-Location

# Frontend typecheck, unit tests, production build, and mocked Playwright specs
Push-Location frontend
npx tsc --noEmit -p tsconfig.json
npx vitest run
npm run build
npx playwright test browser-tests/dashboard.spec.ts browser-tests/targets.spec.ts browser-tests/target-management.spec.ts browser-tests/target-configuration-redesign.spec.ts browser-tests/evidence-sources.spec.ts browser-tests/mcp-and-saved-reports.spec.ts browser-tests/report-downloads.spec.ts
Pop-Location
```

Additional design and historical reference notes live under `docs/` (for example, [local target management](docs/target-management.md), [ASI03/ASI05 attack assets](docs/asi03-asi05-attack-development.md), and [Runner Judge integration](docs/runner-judge-integration.md)).

