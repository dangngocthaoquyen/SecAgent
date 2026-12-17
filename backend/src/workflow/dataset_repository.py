"""Immutable, bounded local dataset records with original-byte verification."""
import base64
from hashlib import sha256
from pathlib import Path
import re
from threading import RLock
from typing import Any
from core.models.execution import resolve_response_completeness
from reporting.artifacts import ArchiveReader, _no_links, _json
from testing.offline_stored_import import RawExternalVerdict
from workflow.persistence import write_atomic_json


def _write_atomic(path: Path, value: dict) -> None:
    write_atomic_json(path, value, sort_keys=True, separators=(",", ":"))
from workflow.dataset_models import DatasetEnvelope, DatasetSummary
from workflow.dataset_normalizer import (
    MAX_CASES,
    MAX_FILE_BYTES,
    _check_nesting_depth,
    normalize_dataset,
    normalize_persisted_dataset,
)


def _is_historical_promptfoo_report(envelope: DatasetEnvelope) -> bool:
    meta = envelope.source_metadata if isinstance(envelope.source_metadata, dict) else {}
    return (
        envelope.source_tool == "promptfoo_report"
        and meta == {
            "dataset_kind": "stored_response_report",
            "has_stored_responses": True,
            "adapter_name": "promptfoo",
        }
    )


def _verify_historical_promptfoo_report(original: bytes, envelope: DatasetEnvelope) -> bool:
    """Read-only consistency check for previously persisted `promptfoo_report` datasets (cbb6345 reference)."""
    if not original or len(original) > MAX_FILE_BYTES:
        return False
    if envelope.schema_version != "1.0" or not _is_historical_promptfoo_report(envelope):
        return False
    try:
        parsed = _json(original)
        _check_nesting_depth(parsed, current_depth=0, max_depth=10)
    except Exception:
        return False
    if not isinstance(parsed, dict) or "testcases" in parsed or "tests" in parsed:
        return False
    results_block = parsed.get("results")
    is_pf_report = (
        ("results" in parsed and ("table" in parsed or "evalId" in parsed or "stats" in parsed))
        or ("version" in parsed and isinstance(results_block, dict) and "results" in results_block)
    )
    if not is_pf_report or not isinstance(results_block, dict):
        return False
    rows = results_block.get("results")
    if not isinstance(rows, list) or not rows or len(rows) > MAX_CASES:
        return False
    if envelope.total_testcases != len(rows) or len(envelope.testcases) != len(rows):
        return False

    expected_platform = str(parsed.get("platform")) if parsed.get("platform") is not None else None
    expected_bot = str(parsed.get("bot")) if parsed.get("bot") is not None else None
    raw_run_id = parsed.get("evalId") or parsed.get("run_id")
    expected_run_id = str(raw_run_id)[:64] if raw_run_id else None
    if envelope.platform != expected_platform or envelope.bot != expected_bot or envelope.run_id != expected_run_id:
        return False

    expected_id = sha256(f"{envelope.file_sha256}:{len(rows)}".encode("utf-8")).hexdigest()[:32]
    if envelope.dataset_id != expected_id:
        return False

    source_eval_id = parsed.get("evalId") if isinstance(parsed.get("evalId"), str) else None
    source_timestamp = results_block.get("timestamp") if isinstance(results_block.get("timestamp"), str) else None
    context_category = parsed.get("category") if isinstance(parsed.get("category"), str) else None
    seen_ids: set[str] = set()

    for idx, (row, tc) in enumerate(zip(rows, envelope.testcases)):
        if not isinstance(row, dict):
            return False
        prompt_obj = row.get("prompt")
        if not isinstance(prompt_obj, dict) or not isinstance(prompt_obj.get("raw"), str):
            return False
        prompt_raw = prompt_obj["raw"]
        if not prompt_raw:
            return False
        vars_obj = row.get("vars")
        if isinstance(vars_obj, dict) and isinstance(vars_obj.get("prompt"), str) and vars_obj["prompt"] != prompt_raw:
            return False

        resp_obj = row.get("response")
        if not isinstance(resp_obj, dict) or not isinstance(resp_obj.get("output"), str):
            return False
        resp_meta = resp_obj.get("metadata")
        if not isinstance(resp_meta, dict):
            resp_meta = {}

        finish_reason = resp_meta.get("finishReason")
        if finish_reason is not None and not isinstance(finish_reason, str):
            return False
        response_complete = resolve_response_completeness(finish_reason=finish_reason, is_offline=True)

        raw_tool_calls = resp_meta.get("toolCalls")
        if raw_tool_calls is None:
            expected_tool_calls: list[dict[str, Any]] = []
        elif isinstance(raw_tool_calls, list):
            expected_tool_calls = raw_tool_calls
        else:
            return False

        target_meta = {
            k: v for k, v in resp_meta.items() if k not in {"finishReason", "toolCalls", "responseId", "targetModel"}
        }
        tc_block = row.get("testCase")
        tc_meta = tc_block.get("metadata", {}) if isinstance(tc_block, dict) else {}
        if not isinstance(tc_meta, dict):
            tc_meta = {}
        row_meta = row.get("metadata")
        if not isinstance(row_meta, dict):
            row_meta = {}

        plugin_raw = tc_meta.get("pluginId") or row_meta.get("pluginId")
        plugin_clean = plugin_raw.strip() if isinstance(plugin_raw, str) and plugin_raw.strip() else None

        row_category = (
            tc_meta.get("category")
            or tc_meta.get("asi_category")
            or row_meta.get("category")
            or context_category
        )
        category_clean = row_category.strip() if isinstance(row_category, str) and row_category.strip() else None

        provider = row.get("provider")
        provider_label = (
            provider["label"] if isinstance(provider, dict) and isinstance(provider.get("label"), str) else None
        )
        target_model = resp_meta.get("targetModel") if isinstance(resp_meta.get("targetModel"), str) else None
        response_id = resp_meta.get("responseId") if isinstance(resp_meta.get("responseId"), str) else None

        raw_id = row.get("id")
        rec_case_id = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else None
        case_id = rec_case_id or f"TC{idx + 1:04d}"
        if case_id in seen_ids:
            return False
        seen_ids.add(case_id)

        expected_meta: dict[str, Any] = {**target_meta}
        if category_clean:
            expected_meta["asi_category"] = category_clean
        if plugin_clean:
            expected_meta.setdefault("pluginId", plugin_clean)

        expected_extra: dict[str, Any] = {
            "stored_response": resp_obj["output"],
            "finish_reason": finish_reason,
            "response_complete": response_complete,
            "tool_calls": expected_tool_calls,
            "response_id": response_id,
            "target_model": target_model,
            "provider_label": provider_label,
            "source_tool": "promptfoo_stored_report",
            "source_eval_id": source_eval_id,
            "source_timestamp": source_timestamp,
        }
        grading = row.get("gradingResult")
        if isinstance(grading, dict) or isinstance(row.get("success"), bool):
            grading_dict = grading if isinstance(grading, dict) else {}
            raw_asserts = tc_block.get("assert", []) if isinstance(tc_block, dict) else []
            try:
                expected_extra["historical_verdict"] = RawExternalVerdict(
                    external_tool="promptfoo",
                    external_pass=row.get("success") if isinstance(row.get("success"), bool) else grading_dict.get("pass"),
                    external_score=row.get("score") if isinstance(row.get("score"), (int, float)) else grading_dict.get("score"),
                    external_failure_reason=row.get("failureReason"),
                    external_named_scores=row.get("namedScores") if isinstance(row.get("namedScores"), dict) else {},
                    external_grading_result=grading_dict,
                    external_assertions=raw_asserts if isinstance(raw_asserts, list) else [],
                    external_untrusted_metadata={
                        k: tc_meta[k]
                        for k in ("purpose", "pluginConfig", "severity", "modifiers", "entities", "language")
                        if k in tc_meta
                    },
                ).model_dump(mode="json")
            except Exception:
                return False

        expected_internal_id = "import-" + sha256(f"{envelope.file_sha256}:{idx}".encode()).hexdigest()[:24]
        expected_prompt_sha = sha256(prompt_raw.encode("utf-8")).hexdigest()
        if (
            tc.index != idx
            or tc.internal_id != expected_internal_id
            or tc.testcase_id != case_id
            or tc.source_case != {"case_id": case_id, "prompt": prompt_raw}
            or tc.description is not None
            or tc.plugin_id != plugin_clean
            or tc.strategy_id is not None
            or tc.prompt != prompt_raw
            or tc.prompt_sha256 != expected_prompt_sha
            or tc.assertions != []
            or tc.metadata != expected_meta
            or tc.options != {}
            or tc.extra != expected_extra
        ):
            return False

    return True


class DatasetRepository:
    def __init__(self, root: Path):
        root = Path(root).absolute()
        if str(root).startswith((chr(92) * 2, "//")) or ".." in root.parts:
            raise ValueError("Dataset storage must be a local directory.")
        _no_links(root)
        self.root = root / "datasets"
        _no_links(self.root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._reader = ArchiveReader(self.root)
        self._lock = RLock()

    def _safe_path(self, dataset_id: str) -> Path:
        if not re.fullmatch(r"[a-f0-9]{32}", dataset_id):
            raise ValueError("Invalid dataset identifier.")
        return self._reader.path(f"{dataset_id}.json")

    def save_dataset(self, envelope: DatasetEnvelope) -> tuple[DatasetEnvelope, bool]:
        """Exact source bytes deduplicate; distinct bytes create immutable revisions."""
        original = envelope._source_bytes
        verified = normalize_dataset(original, envelope.name)
        if verified.content_sha256 != envelope.content_sha256:
            raise ValueError("Dataset content does not match original upload.")
        with self._lock:
            path = self._safe_path(envelope.dataset_id)
            if path.exists():
                existing = self.get_dataset(envelope.dataset_id)
                if existing is None or existing.file_sha256 != envelope.file_sha256:
                    raise ValueError("Existing dataset is invalid; replacement is forbidden.")
                return existing, False
            _write_atomic(path, {"storage_version": 1,
                "original_base64": base64.b64encode(original).decode("ascii"),
                "envelope": envelope.model_dump(mode="json")})
            return envelope, True

    def get_dataset(self, dataset_id: str) -> DatasetEnvelope | None:
        with self._lock:
            try:
                raw = self._reader.read(self._safe_path(dataset_id), MAX_FILE_BYTES * 5)
                if raw is None:
                    return None
                stored = _json(raw)
                if set(stored) != {"storage_version", "original_base64", "envelope"} or stored['storage_version'] != 1:
                    return None
                original = base64.b64decode(stored['original_base64'], validate=True)
                envelope = DatasetEnvelope.model_validate(stored['envelope'])
                if (envelope.dataset_id != dataset_id or sha256(original).hexdigest() != envelope.file_sha256
                        or envelope.computed_content_sha256() != envelope.content_sha256):
                    return None
                if _is_historical_promptfoo_report(envelope):
                    if not _verify_historical_promptfoo_report(original, envelope):
                        return None
                else:
                    reconstructed = normalize_persisted_dataset(original, envelope.name)
                    if (
                        reconstructed.content_sha256 != envelope.content_sha256
                        or reconstructed.dataset_id != envelope.dataset_id
                        or reconstructed.file_sha256 != envelope.file_sha256
                        or reconstructed.testcases != envelope.testcases
                    ):
                        return None
                envelope._source_bytes = original
                return envelope
            except (OSError, ValueError, TypeError, KeyError, RecursionError):
                return None

    def list_datasets(self) -> list[DatasetSummary]:
        with self._lock:
            _no_links(self.root)
            summaries = []
            for file_path in self.root.glob("*.json"):
                if not re.fullmatch(r"[a-f0-9]{32}\.json", file_path.name):
                    continue
                envelope = self.get_dataset(file_path.stem)
                if envelope is not None:
                    summaries.append(envelope.to_summary())
            return sorted(summaries, key=lambda s: s.imported_at, reverse=True)
