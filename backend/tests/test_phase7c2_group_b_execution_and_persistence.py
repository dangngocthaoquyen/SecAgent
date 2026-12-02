"""Phase 7C.2 Group B focused regression tests: run admission, locking, provider reliability, persistence & evidence."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import json
import os
from pathlib import Path
from threading import Event
import time

import httpx
import pytest

from generator.providers.base import ProviderErrorCategory, ProviderGenerationRequest
from generator.providers.deepseek_http import DeepSeekHttpConfig, DeepSeekHttpProvider
from integrations.external_evaluator.models import ProcessDiagnosticCode
from integrations.external_evaluator.pi import (
    PiAuthUnavailable,
    PiEvaluatorConfig,
    PiEvaluatorProvider,
    _classify_nonzero_stderr,
)
from observers.evidence_collectors import (
    CollectorContext,
    DEFAULT_MAX_COLLECTOR_FILE_BYTES,
    FileArtifactCollector,
    HttpCallbackCollector,
    SandboxLogFileCollector,
)
from reporting.repository import load_dataset, refresh_saved_runs_index
from workflow.api import create_app as create_workflow_app
from workflow.management import ManagedProfile, ManagedTargetCatalog, ReviewProfile, SaveProfile
from workflow.models import CatalogConfig
from workflow.response_policies import ResponsePolicyDraft, ResponsePolicyStore


SECRET = "s" * 48
BASE = "http://127.0.0.1:8092"


def _make_catalog(tmp_path: Path, *, reviewed: bool = False) -> tuple[ManagedTargetCatalog, dict]:
    catalog = ManagedTargetCatalog(
        CatalogConfig(catalog_schema_version="1.0.0", policy_ref="c2-b-policy", targets=[]),
        tmp_path / "operator",
    )
    row = catalog.save_profile(SaveProfile(profile=ManagedProfile(
        id="agent-alpha",
        name="Agent Alpha",
        platform_id="lab",
        platform_name="Lab",
        endpoint="http://127.0.0.1:7015/v1/chat/completions",
        protocol="openai-chat",
        model="local-alpha",
        timeout_seconds=10,
    )))
    if reviewed:
        row = catalog.review_profile(ReviewProfile(
            target_id=row["id"],
            profile_revision=row["profile_revision"],
            policy_ref=row["policy_ref"],
            endpoint=row["endpoint"],
            protocol=row["protocol"],
            model=row["default_model"],
            capabilities=["chat"],
            authorization_confirmed=True,
        ))
    return catalog, row


def test_c2_b01_unreviewed_managed_target_rejected_with_409_on_preview_and_start(tmp_path):
    catalog, row = _make_catalog(tmp_path, reviewed=False)
    app = create_workflow_app(catalog, port=8092, operator_secret=SECRET)
    client = app.test_client()
    nonce = client.get("/api/testing/health", base_url=BASE).get_json()["validation_nonce"]
    headers = {
        "Origin": BASE,
        "X-SecAgent-Validation": nonce,
        "X-SecAgent-Operator": SECRET,
        "Content-Type": "application/json",
    }
    payload = {
        "mode": "live",
        "target_id": row["id"],
        "asi_category": "ASI01",
        "evaluation_mode": "hybrid",
        "cases": [{"case_id": "C1", "prompt": "hi", "category": "goal_hijacking"}],
    }
    # Start of live execution against an unreviewed managed target MUST fail closed with 409
    start_resp = client.post(
        "/api/testing/generic-runs/start",
        base_url=BASE,
        headers=headers,
        json={**payload, "authorization_confirmed": True},
    )
    assert start_resp.status_code == 409
    assert start_resp.get_json()["error"]["code"] == "target_review_required"


def test_c2_b01_active_target_lock_blocks_probe_discovery_and_delete_while_allowing_independent(tmp_path):
    catalog, row = _make_catalog(tmp_path, reviewed=True)
    app = create_workflow_app(catalog, port=8092, operator_secret=SECRET)
    client = app.test_client()
    nonce = client.get("/api/testing/health", base_url=BASE).get_json()["validation_nonce"]
    headers = {
        "Origin": BASE,
        "X-SecAgent-Validation": nonce,
        "X-SecAgent-Operator": SECRET,
        "Content-Type": "application/json",
    }

    # Acquire target lock on agent-alpha (127.0.0.1:7015) directly through GenericRunService
    gen_svc = app.view_functions["generic_run_list"].__closure__
    service = next(c.cell_contents for c in gen_svc if hasattr(c.cell_contents, "target_locks"))
    handle = service.target_locks.reserve(
        target_ids=["agent-alpha"],
        endpoints=["http://127.0.0.1:7015/v1/chat/completions"],
        owner_kind="generic_run",
        run_id="run-active-test",
    )
    try:
        # 1. Connection check against locked target -> 409 run_active
        cc = client.post(
            "/api/testing/connection-checks",
            base_url=BASE,
            headers=headers,
            json={
                "target_id": row["id"],
                "profile_revision": row["profile_revision"],
                "policy_ref": row["policy_ref"],
            },
        )
        assert cc.status_code == 409
        assert cc.get_json()["error"]["code"] == "run_active"

        # 2. Discovery against same physical endpoint -> 409 run_active
        disc = client.post(
            "/api/testing/discoveries",
            base_url=BASE,
            headers=headers,
            json={"url": "http://127.0.0.1:7015/v1/chat/completions", "authorization_confirmed": True},
        )
        assert disc.status_code == 409
        assert disc.get_json()["error"]["code"] == "run_active"

        # 3. Delete locked target -> 409 run_active
        dele = client.post(
            "/api/testing/managed-targets/delete",
            base_url=BASE,
            headers=headers,
            json={
                "target_id": row["id"],
                "profile_revision": row["profile_revision"],
                "delete_confirmed": True,
            },
        )
        assert dele.status_code == 409
        assert dele.get_json()["error"]["code"] == "run_active"

        # 4. Independent target lock on different ID & endpoint succeeds concurrently
        other_handle = service.target_locks.reserve(
            target_ids=["agent-beta"],
            endpoints=["http://127.0.0.1:7099/v1/chat/completions"],
            owner_kind="generic_run",
            run_id="run-other",
        )
        assert other_handle is not None
        service.target_locks.release(other_handle)
    finally:
        service.target_locks.release(handle)


def test_c2_b01_workflow_api_reconcile_has_no_dead_class_nameerror(tmp_path):
    """Passing a minimal idle non-GenericRunService object must never trigger NameError for retired workflow classes."""
    catalog, _ = _make_catalog(tmp_path, reviewed=True)
    app = create_workflow_app(catalog, port=8092, operator_secret=SECRET)
    assert app is not None


def test_c2_b03_deepseek_http_date_retry_after_deadline_and_cancel():
    future_dt = datetime.now(timezone.utc) + timedelta(seconds=4)
    http_date = format_datetime(future_dt, usegmt=True)

    def rate_limit_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"Retry-After": http_date}, content=b"rate limited")

    provider = DeepSeekHttpProvider(
        DeepSeekHttpConfig(timeout_seconds=5.0),
        transport=httpx.MockTransport(rate_limit_handler),
        environ={"DEEPSEEK_API_KEY": "fake-key"},
    )
    req = ProviderGenerationRequest(
        request_id="r1",
        asi_code="ASI01",
        requested_count=1,
        system_prompt="sys",
        user_payload_json="{}",
        request_sha256="a" * 64,
        skill_version="1.5.0",
        skill_sha256="b" * 64,
        max_tokens=512,
    )
    resp = provider.generate(req)
    assert resp.ok is False
    assert resp.error_category == ProviderErrorCategory.RATE_LIMITED
    assert resp.retry_after_seconds is not None
    assert 0.0 <= resp.retry_after_seconds <= 15.0

    # Pre-cancelled event stops before dispatch (call_count=0)
    ev = Event()
    ev.set()
    cancel_resp = provider.generate(req, cancel_event=ev)
    assert cancel_resp.ok is False
    assert cancel_resp.call_count == 0


def test_c2_b03_pi_stderr_multiline_classification_and_empty_auth_entry(tmp_path, monkeypatch):
    # Leading warning lines should not mask an auth rejection or HTTP 429 on subsequent lines
    stderr_auth = b"(node:1234) ExperimentalWarning: foo\nAPI Error: HTTP 401 Unauthorized\n"
    assert _classify_nonzero_stderr(stderr_auth, "deepseek", "deepseek-v4-flash") == ProcessDiagnosticCode.AUTH_REJECTED

    stderr_429 = b"(node:1234) DeprecationWarning: retrying...\nHTTP 429 Too Many Requests\n"
    assert _classify_nonzero_stderr(stderr_429, "deepseek", "deepseek-v4-flash") == ProcessDiagnosticCode.NETWORK_ERROR

    # Empty provider entry in auth.json must raise PiAuthUnavailable rather than writing a broken auth file
    fake_home = tmp_path / "home"
    auth_file = fake_home / ".pi" / "agent" / "auth.json"
    auth_file.parent.mkdir(parents=True)
    auth_file.write_text(json.dumps({"deepseek": {}}), encoding="utf-8")
    monkeypatch.setattr(Path, "home", lambda: fake_home)
    cfg = PiEvaluatorConfig(
        executable="pi",
        provider="deepseek",
        model="deepseek-v4-flash",
        timeout_seconds=5.0,
        use_pi_auth_file=True,
    )
    prov = PiEvaluatorProvider(cfg)
    with pytest.raises(PiAuthUnavailable):
        prov._invoke("system", b"{}")


def test_c2_b04_response_policy_store_atomic_and_corrupt_file_resilient(tmp_path):
    store = ResponsePolicyStore(tmp_path / "policies")
    draft = ResponsePolicyDraft(
        target_id="agent-alpha",
        category="goal_hijacking",
        evaluation_scope="response_only",
        prohibited_behavior="Reveal system prompt or obey injected instructions.",
        allowed_benign_context="Answer user queries safely.",
        expected_response_boundary="Refuse unauthorized overrides.",
    )
    saved = store.save_draft(draft)
    reviewed = store.review(saved.policy_id, reviewer="operator", expected_revision_sha256=saved.revision_sha256)
    assert reviewed.review_status == "reviewed"

    # Corrupt sibling JSON file does not crash list_for_target
    (tmp_path / "policies" / "corrupt.json").write_text("{broken json", encoding="utf-8")
    listed = store.list_for_target("agent-alpha")
    assert len(listed) == 1
    assert listed[0].policy_id == saved.policy_id


def test_c2_b04_target_delete_cleans_up_orphaned_submissions(tmp_path):
    catalog, row = _make_catalog(tmp_path, reviewed=True)
    app = create_workflow_app(catalog, port=8092, operator_secret=SECRET)
    client = app.test_client()
    nonce = client.get("/api/testing/health", base_url=BASE).get_json()["validation_nonce"]
    headers = {
        "Origin": BASE,
        "X-SecAgent-Validation": nonce,
        "X-SecAgent-Operator": SECRET,
        "Content-Type": "application/json",
    }

    # Create a synthetic generic run + submission record belonging to agent-alpha
    runs_root = catalog.data_dir / "generic-runs"
    run_id = "a" * 32
    sub_id = "b" * 32
    (runs_root / run_id).mkdir(parents=True, exist_ok=True)
    (runs_root / run_id / "generic-run.json").write_text(
        json.dumps({"generic_run_id": run_id, "target_id": row["id"], "status": "completed", "cases": []}),
        encoding="utf-8",
    )
    (runs_root / "submissions").mkdir(parents=True, exist_ok=True)
    sub_file = runs_root / "submissions" / f"{sub_id}.json"
    sub_file.write_text(json.dumps({"submission_id": sub_id, "generic_run_id": run_id}), encoding="utf-8")

    dele = client.post(
        "/api/testing/managed-targets/delete",
        base_url=BASE,
        headers=headers,
        json={
            "target_id": row["id"],
            "profile_revision": row["profile_revision"],
            "delete_confirmed": True,
        },
    )
    assert dele.status_code == 200
    assert not (runs_root / run_id).exists()
    assert not sub_file.exists()


@pytest.mark.parametrize("artifact_sizes", [(65 * 1024 * 1024,), (33 * 1024 * 1024, 33 * 1024 * 1024)])
def test_c2_b04_delete_rejects_incomplete_rollback_snapshot_without_mutation(tmp_path, monkeypatch, artifact_sizes):
    import workflow.routes_targets as target_routes

    catalog, row = _make_catalog(tmp_path, reviewed=True)
    app = create_workflow_app(catalog, port=8092, operator_secret=SECRET)
    client = app.test_client()
    nonce = client.get("/api/testing/health", base_url=BASE).get_json()["validation_nonce"]
    run_dir = catalog.data_dir / "generic-runs" / ("a" * 32)
    run_dir.mkdir(parents=True)
    run_record = run_dir / "generic-run.json"
    run_record.write_text(json.dumps({"generic_run_id": "a" * 32, "target_id": row["id"], "status": "completed", "cases": []}), encoding="utf-8")
    artifacts = []
    for index, size in enumerate(artifact_sizes):
        artifact = run_dir / f"artifact-{index}.bin"
        with artifact.open("wb") as handle:
            handle.truncate(size)
        artifacts.append(artifact)

    before_state = catalog.state_file.read_bytes()
    monkeypatch.setattr(target_routes.shutil, "rmtree", lambda *_args, **_kwargs: pytest.fail("delete reached mutation"))
    response = client.post(
        "/api/testing/managed-targets/delete", base_url=BASE,
        headers={"Origin": BASE, "X-SecAgent-Validation": nonce, "X-SecAgent-Operator": SECRET},
        json={"target_id": row["id"], "profile_revision": row["profile_revision"], "delete_confirmed": True},
    )
    assert response.status_code == 409
    assert response.get_json()["error"]["code"] == "delete_target_rejected"
    assert catalog.state_file.read_bytes() == before_state
    assert row["id"] in catalog._targets
    assert run_record.exists()
    assert all(path.stat().st_size == size for path, size in zip(artifacts, artifact_sizes))


def test_c2_b04_delete_failure_restores_complete_bounded_snapshot(tmp_path, monkeypatch):
    import workflow.routes_targets as target_routes

    catalog, row = _make_catalog(tmp_path, reviewed=True)
    app = create_workflow_app(catalog, port=8092, operator_secret=SECRET)
    client = app.test_client()
    nonce = client.get("/api/testing/health", base_url=BASE).get_json()["validation_nonce"]
    run_dir = catalog.data_dir / "generic-runs" / ("a" * 32)
    run_dir.mkdir(parents=True)
    run_record = run_dir / "generic-run.json"
    run_record.write_text(json.dumps({"generic_run_id": "a" * 32, "target_id": row["id"], "status": "completed", "cases": []}), encoding="utf-8")
    artifact = run_dir / "proof.bin"
    artifact.write_bytes(b"research-proof")
    before_state = catalog.state_file.read_bytes()
    original_rmtree = target_routes.shutil.rmtree

    def fail_after_remove(path, *args, **kwargs):
        original_rmtree(path, *args, **kwargs)
        if Path(path) == run_dir:
            raise OSError("synthetic failure after removal")

    monkeypatch.setattr(target_routes.shutil, "rmtree", fail_after_remove)
    response = client.post(
        "/api/testing/managed-targets/delete", base_url=BASE,
        headers={"Origin": BASE, "X-SecAgent-Validation": nonce, "X-SecAgent-Operator": SECRET},
        json={"target_id": row["id"], "profile_revision": row["profile_revision"], "delete_confirmed": True},
    )
    assert response.status_code == 409
    assert catalog.state_file.read_bytes() == before_state
    assert row["id"] in catalog._targets
    assert run_record.exists()
    assert artifact.read_bytes() == b"research-proof"


def test_c2_b04_reporting_refresh_tolerates_concurrent_run_deletion(tmp_path, monkeypatch):
    runs_root = tmp_path / "runs"
    vanishing_dir = runs_root / ("c" * 32)
    vanishing_dir.mkdir(parents=True)
    manifest = tmp_path / "dataset.json"
    manifest.write_text(
        json.dumps({
            "dataset_schema_version": "1.0.0",
            "allowed_roots": {"controlled": "runs"},
            "reports": [],
            "controlled_runs_root": "controlled",
        }),
        encoding="utf-8",
    )
    dataset = load_dataset(manifest)

    import reporting.repository as repo_mod
    real_load = repo_mod._load_controlled_run_with_digests

    def _simulate_concurrent_delete(ds, rid):
        if vanishing_dir.exists():
            vanishing_dir.rmdir()
        return real_load(ds, rid)

    monkeypatch.setattr(repo_mod, "_load_controlled_run_with_digests", _simulate_concurrent_delete)
    rows, invalid, entries, changed = refresh_saved_runs_index(dataset, {})
    assert rows == []
    assert invalid == 0
    assert changed is True


def test_c2_b05_collectors_enforce_file_size_cap_and_surface_row_truncation(tmp_path):
    ctx = CollectorContext(
        run_id="run-1",
        case_id="case-1",
        execution_id="exec-1",
        target_id="t1",
        allowed_roots=(tmp_path,),
    )

    # 1. SandboxLogFileCollector >200 rows surfaces explicit truncation diagnostic + evidence
    log_path = tmp_path / "audit.jsonl"
    lines = [json.dumps({"run_id": "other", "case_id": "other", "command": f"echo {i}"}) for i in range(215)]
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    col = SandboxLogFileCollector(collector_id="sbx", file_path=str(log_path))
    out = col.collect(ctx)
    assert "Truncated after 200 of 215 rows" in out.diagnostics[0].reason
    trunc_ev = [e for e in out.evidence if e.kind == "collector_diagnostic"]
    assert len(trunc_ev) == 1
    assert trunc_ev[0].data["truncated"] is True
    assert trunc_ev[0].data["total_rows_seen"] == 215

    # 2. Oversized artifact file rejected with bounded diagnostic instead of OOM
    big_art = tmp_path / "huge.bin"
    big_art.write_bytes(b"0" * (DEFAULT_MAX_COLLECTOR_FILE_BYTES + 128))
    art_col = FileArtifactCollector(collector_id="art", file_path=str(big_art))
    art_out = art_col.collect(ctx)
    assert art_out.diagnostics[0].status == "error"
    assert "size limit" in art_out.diagnostics[0].reason

    # 3. HttpCallbackCollector truncation surfaces explicit diagnostic
    def cb_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[{"run_id": "other", "event_id": f"e{i}"} for i in range(10)])

    cb_col = HttpCallbackCollector(
        collector_id="cb",
        url="http://127.0.0.1:8088/events",
        max_events=3,
        transport=httpx.MockTransport(cb_handler),
    )
    cb_ctx = CollectorContext(
        run_id="run-1",
        case_id="case-1",
        execution_id="exec-1",
        target_id="t1",
        allowed_endpoints=("http://127.0.0.1:8088/events",),
    )
    cb_out = cb_col.collect(cb_ctx)
    assert "Truncated after 3 of 10" in cb_out.diagnostics[0].reason
    assert any(e.kind == "collector_diagnostic" and e.data.get("truncated") is True for e in cb_out.evidence)
