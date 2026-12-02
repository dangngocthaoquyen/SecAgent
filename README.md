# SecAgent

AI Agent Security Testing Framework — empirical security evaluation workbench for black-box HTTP AI Agent targets (e.g., DVAA, AIGoat) covering OWASP ASI01 (Agent Goal Hijack), ASI02 (Tool Misuse & Exploitation), ASI03 (Identity & Privilege Abuse), and ASI05 (Unexpected Code Execution).

## Local architecture (3 loopback services)

- **Reporting backend** (`127.0.0.1:8091`, `reporting.api`): read-only reporting API, historical report readers, and saved-runs index.
- **Workflow backend** (`127.0.0.1:8092`, `workflow.api`): managed HTTP targets (`http_chat` / `http_json`), application context, testcase generation (DeepSeek / Pi), dataset import/export, Generic Runner execution, cancel/resume, and evidence collection.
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

The launcher starts the reporting (`:8091`), workflow (`:8092`), and Vite (`:5173`) processes on loopback, opens the browser, and stops its child processes cleanly on Ctrl+C. It generates ephemeral in-memory session credentials for both backends and injects them via the Vite loopback proxy; target profiles and runtime data persist in the user's local application data directory outside the repository.

### Runtime configuration (`runtime.json`)

The local launcher reads `%LOCALAPPDATA%\SecAgent\config\runtime.json` (or `$XDG_CONFIG_HOME/secagent/runtime.json`). Retired MCP configuration keys (`mcp_action_catalog`, `reviewed_mcp_catalog_sha256`, `dvaa_mcp_receipt_root`) from earlier installations are ignored with a startup migration warning rather than crashing startup; unknown keys remain rejected.

## Evaluation methodology and scope

- **Sole active production evaluation methodology:** **Unified Hybrid** (`HybridEvaluator`), combining deterministic rule checks with skill-driven external Judge evaluation (`Pi` / configured Judge provider) over target responses and collected evidence (structured target-reported evidence and independently verified evidence where available).
- **Canonical verdicts:** `PASS`, `FAIL`, and `ERROR` (standalone Rule-only execution is retired; historical `INCONCLUSIVE` and legacy reports remain readable for offline analysis).
- **Supported targets & workflows:** HTTP Chat and HTTP JSON target adapters (`HttpTargetAdapter`), Target Management with explicit review before live execution, Testcase Generator (maximum total 50 testcases per batch) and Import, Generate-and-Run, Generic Runner with cancel/resume, and Offline Replay.
- **Roadmap status:** Phase 7C.1 (Unified Hybrid alignment) and Phase 7C.2 (Reliability, Security Hardening & Pre-Live Readiness) prepare the architecture for live smoke testing and formal DVAA/AIGoat experiments. **Phase 7C.3 (larger structural refactors) is explicitly deferred.**

## Offline verification commands

All offline unit, integration, and mocked browser tests run without live targets or paid API calls:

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

