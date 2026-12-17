# Local startup and release handoff

This is the current startup guide for the TLCN local-console release. It supersedes
older launcher commands and machine-specific examples, including historical notes
in the frontend documentation. Default startup enables the DeepSeek HTTP Judge
without requiring `--judge-config` or any external CLI binary; no remote provider
call is made at startup.

## Start from the repository root

Use the Python environment with `backend/requirements-reporting.txt` installed
(it includes the base requirements), and the existing frontend installation from
`npm ci`. Node must be on PATH. The launcher starts Vite, not the production build.

```powershell
python start_secagent_local.py
```

For an already selected operator data directory, replace the placeholder below
with its absolute path outside the repository. This selects a store; it does not
move or copy existing data.

```powershell
python start_secagent_local.py --data-dir "<absolute-runtime-directory>" --no-browser
```

The launcher manages Reporting API, Workflow API and Frontend/Vite on loopback.
Preferred ports are 8091, 8092 and 5173; occupied ports can cause free alternatives
to be selected. Use the URL printed by the launcher. Judge and Generator are
Workflow components with separate configuration status, not independently
supervised web services. Targets are external to the launcher.

## Read the startup summary

Example with synthetic, unavailable component configuration:

```text
Reporting API: ready (health endpoint)
Workflow API: ready (console service)
Frontend: ready (HTTP 200)
Judge configuration: unavailable (credential missing)
Generator configuration: unavailable (credential missing)
Provider connectivity / target readiness: not checked
SecAgent console is ready at http://127.0.0.1:5173/#targets
Console availability does not authorize execution; operation-specific checks still apply.
```

- **Web service ready:** its existing startup predicate passed. Reporting can be
  ready with an empty dataset. Workflow must still advertise the existing bounded
  local console mode. Frontend must return HTTP 200.
- **Configured (local checks only):** the component reports local configuration
  and credential prerequisites available. This is not a provider call, successful
  generation/evaluation, or proof of remote availability.
- **Unavailable:** an explicit component prerequisite is missing or local checks
  are incomplete. Fixed labels distinguish missing configuration or missing
  credential where the existing response provides that information.
- **Unknown:** a status response is absent, malformed, incomplete or could not be
  read. Unknown does not mean unavailable, ready, or zero.
- **Not checked:** no check of that capability was performed. Generator status is
  not requested if the existing health response lacks a usable validation capability.
  Provider connectivity and target readiness are always not checked by this summary.

Judge configuration uses the Workflow health response already received at startup.
Generator configuration uses one optional authenticated GET to the existing
loopback `/api/testing/generator/status` route after all three service checks pass.
That route checks local provider configuration without calling a model; it also
reads local skill/status metadata. The launcher prints only fixed configuration
labels, not provider names, model names, raw reasons, nonce or operator token.
The GET has a one-second timeout, a 64 KiB response limit, no proxy and no redirects.
Failure produces `unknown` and does not change startup acceptance. This snapshot
is not refreshed continuously and is not the full operation-specific preflight.

No scan, target probe, Judge call or generation request is made by the summary.
Execution authorization, revision binding, confirmation and readiness gates remain
server-owned and unchanged. Console availability does not override them.

## Supplying `DEEPSEEK_API_KEY` (RAM session or environment)

Default startup (`python start_secagent_local.py`, without `--judge-config`)
automatically configures the DeepSeek HTTP Judge (`deepseek_http`) alongside the
DeepSeek HTTP Generator. If no key is present in the environment at launch, both
start as `unavailable (credential missing)` and the console still opens cleanly.

- **UI RAM session (recommended):** Navigate to **New Scan**, open **DeepSeek API
  key (RAM session)**, paste `DEEPSEEK_API_KEY`, and click **Save**. The key is
  stored strictly in Workflow backend RAM (never persisted to disk, `localStorage`,
  or `sessionStorage`) and is cleared when you click **Clear** or stop/restart the
  backend. Both Generator and Judge read from this RAM store immediately.
- **Environment variable fallback:** Alternatively, set `DEEPSEEK_API_KEY` in the
  launching shell before running `python start_secagent_local.py`. The launcher
  forwards it only to the Workflow API child process (never to Vite or Reporting).
  Clicking **Clear** in the UI clears only the backend RAM store and does **not**
  unset an inherited environment variable.
- **Local checks only:** Saving a key or seeing `configured (local checks only)`
  verifies local key presence and syntax only; it does not probe remote network
  connectivity or authenticate with DeepSeek until an actual generation or scan runs.

## Configuration selection

The default data directory **D** is `%LOCALAPPDATA%\SecAgent` on Windows, with
`~/AppData/Local/SecAgent` as the fallback when LOCALAPPDATA is absent. On non-Windows
systems it is `~/.local/share/secagent`. `--data-dir` overrides D. Neither
`XDG_CONFIG_HOME` nor a directory named for this project is inferred automatically.

The default optional reference file is **D/runtime.json**, not D/config/runtime.json.
`--runtime-config` selects an explicit reference file. Explicit catalog, Judge and
evidence-policy CLI references override runtime references; the catalog otherwise
falls back to the tracked seed. Relative references are interpreted against the
current working directory, not against the JSON file's directory. Prefer absolute
references for an operator installation.

Missing explicit runtime files and invalid references are rejected. To use the
default flow with `DEEPSEEK_API_KEY` entered through the UI RAM panel, omit both
the CLI flag `--judge-config` and the `judge_config` key in `runtime.json`. The
launcher automatically loads `judge_config` from `runtime.json` when the CLI flag
is absent. If an explicit `--judge-config` (or `judge_config` in `runtime.json`) is
supplied, it must be a valid bounded DeepSeek HTTP `RunnerEvaluationConfig` JSON
outside the repository, and Workflow API validates `DEEPSEEK_API_KEY` from the
process environment during startup (so omitting the environment variable rejects
child startup). The explicit-config path currently also requires
`max_judge_calls == 1`, enforced by `backend/src/workflow/dispatch.py:165`.
Retired MCP reference keys are ignored with a warning; unknown keys remain rejected.

## Storage, operation and shutdown limits

The approved release uses [two storage roots](storage-backup.md). Changing D does
not relocate native report copies in repository `results/local-controlled-runs`.
The launcher's disk warning measures D's drive only; inspect capacity for both
roots operationally. Do not move runtime/history files as a startup repair.

Support **one launcher per runtime store**, including its shared repository report
root. Alternate ports do not provide cross-process writer or target-lock isolation.
This is a trusted local single-user console, not a multi-user hosted service.

Ctrl+C requests cleanup of the three direct child services. Existing cleanup calls
terminate, waits up to five seconds per child and kills a timed-out child. It does
not establish graceful draining of active work, whole-process-tree shutdown,
cross-platform descendant cleanup or crash-consistent backup. Prefer stopping only
when work is idle; independently establish writer quiescence before backup. The
presentation tests use inert direct children, not real process trees.

Service health-check failures still reject startup and trigger existing cleanup.
Child stdout/stderr remain suppressed, so some dependency/config errors appear as
generic readiness failures. Early configuration checks can still raise outside the
main diagnostic handler. This change does not redesign failure handling.

## Verification note

Startup clarity and documentation updates are not a substitute for automated test
runs. Run the offline backend and frontend verification suites locally and inspect
the latest CI workflow results directly on the branch before claiming release
readiness. Do not supply live credentials, skip tests, or weaken assertions to make
offline checks pass.
