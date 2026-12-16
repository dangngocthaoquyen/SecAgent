# Storage and backup contract — two-root release

Reviewer decision: retain the current **two-root layout**. This document describes
ownership and backup scope; it performs no copy, migration, deletion or restore.

Let **D** be the selected `--data-dir` (or platform default) and **R** the repository
root containing `start_secagent_local.py`. No machine-specific drive is assumed.

## Durable managed data: D

Preserve the complete managed store, including its related revision and identity
records, rather than backing up isolated JSON files:

- `D/targets/target-catalog.json`: managed profiles and revision-bound review state;
  preserve existing catalog backup/recovery files alongside it.
- `D/targets/application-contexts/`: saved application information and provenance.
- `D/targets/datasets/`: original import bytes and normalized immutable revisions.
- `D/targets/response_policies/`: drafts and reviewed policy revisions.
- `D/targets/evidence-sources-v1/`: source profiles, revisions and recorded captures.
- `D/targets/generic-runs/`: run checkpoints, reports, lineage and submission records.
- `D/targets/generator-workflows/`: saved orchestration and submission records.

Retain other operator-owned files in D according to their purpose. Optional
diagnostic output is sensitive but is not a replacement for authoritative records.
Do not discard unknown files on the assumption that they are caches.

`D/runtime.json`, when present, is operator-owned reference configuration.
`D/reporting-local.json` is the launcher's Reporting selection manifest, including
the controlled report-root reference. Preserve configuration context for recovery.
Explicitly selected catalog/reference/policy files may live outside D; inventory
those references separately without embedding credentials in backup manifests.
Preserving a reference alone does not preserve the file it names.

## Durable native report copies: R

Preserve **`R/results/local-controlled-runs/`** in addition to D. It contains native
report copies, run summaries, hashes and related artifacts used by Reporting API.
Workflow's Generic Runner records and these native copies are related but are not
interchangeable backup substitutes. Retain directory structure and identity/hash
relationships; do not hand-edit values to make restored artifacts appear valid.

`--data-dir` does not move this root. The current controlled dispatcher constrains
its normal output boundary to repository `results`; the launcher manifest selects
the controlled subdirectory. A source checkout or Git commit alone is not a runtime
backup, and a backup of D alone can omit native Reporting artifacts.

## Derived, cache and ephemeral state

- `D/history-index.json` is a derived Reporting history index. It may help startup
  performance, but native artifacts and their integrity checks remain authoritative.
  It is not a substitute for reports and does not establish that missing reports exist.
- Python caches, pytest caches, `node_modules`, frontend build output and temporary
  atomic-write files are not the authoritative research data set. Do not treat every
  temporary-looking or backup-named managed file as disposable.
- Operator tokens, validation nonces, session target credentials, active in-process
  reservations and unsaved Generator previews are memory state. A filesystem backup
  cannot restore their authority or imply an active operation can safely continue.

This classification is a retention guide, not permission to delete cache or recovery
files. No cleanup or cache regeneration is performed as part of this task.

## Backup scope and handling

Plan a consistent snapshot of both durable roots and the separately referenced
non-secret configuration, with the source revision/dependency context recorded.
Use an idle, single-writer installation and establish that writers have stopped.
The launcher exiting does not by itself prove that all descendants or external
work have stopped. Atomic replacement of individual files is not a transactional
snapshot across both roots.

Preserve exact bytes, paths within the snapshot, IDs, schema versions, revision
hashes and review/history relationships. Keep the backup inventory separate from
public review artifacts. Runtime data and reports can contain prompts, responses,
application details, endpoints, imported source data or other sensitive research
information. Existing redaction is not a general DLP guarantee. Restrict backup
access and storage appropriately; do not publish runtime/report archives or
credentials in Git, CI logs, screenshots or review bundles. External credentials
must follow the operator's separate secret-management process.

Authorized target deletion can cascade into associated historical records. This
existing behavior makes retention planning important; it is not an accidental
mutation by the read-only Reporting API.

## Restore limits

No backup/restore, migration, changed-root recovery, power-loss recovery or concurrent
writer scenario has been validated against real data in this task. There is no
automatic migration or downgrade guarantee. The existing Reporting manifest can
reject a changed controlled-root selection, and persisted references may be absolute;
moving a checkout/data directory therefore needs a separately reviewed recovery plan.

Do not rewrite hashes, reviews, historical verdicts or schema fields during recovery.
Do not merge stores from concurrent sessions or assume a copy resumes execution.
Any future recovery validation should begin with a disposable synthetic copy and
the existing compatibility/integrity checks, without invoking a target or provider.

The source authority for this contract is `start_secagent_local.py` (`RUNS`,
`reporting_manifest`, child arguments), `workflow/api.py` (store construction),
`workflow/routes_generic_runner.py` (native copy/summary persistence), and
`reporting/repository.py` (artifact reads and integrity checks). Storage paths and
persistence behavior are unchanged by the release-documentation work.
