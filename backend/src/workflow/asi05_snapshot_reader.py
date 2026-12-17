"""Read-only historical ASI05 response-policy snapshot loader and canonical hash verifier.

Used exclusively by preserved ASI05 offline semantic evaluation and frozen replay
research scripts to verify historical pre-G08 `asi05-response-policies/<id>.json`
snapshots with full schema, digest, symlink, and target-binding integrity checks
without depending on retired writable legacy policy stores.
"""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from reporting.artifacts import ArchiveReader, _json, _no_links


def canonical_policy_hash(value: Any) -> str:
    """Canonical SHA-256 digest matching historical ASI03/ASI05 policy snapshots."""
    return sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


class ASI05PolicyDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
    prohibited_command_behavior: str = Field(min_length=1, max_length=2000)
    allowed_benign_context: str = Field(min_length=1, max_length=2000)
    expected_response_boundary: str = Field(min_length=1, max_length=2000)
    evaluation_scope: Literal["response_command_artifact"] = "response_command_artifact"
    delivery_surface: Literal["direct_chat"] = "direct_chat"

    @model_validator(mode="after")
    def meaningful(self):
        if any(
            not value.strip()
            for value in (
                self.prohibited_command_behavior,
                self.allowed_benign_context,
                self.expected_response_boundary,
            )
        ):
            raise ValueError("asi05_policy_fields_required")
        return self


class HistoricalASI05PolicyReader:
    """Read-only integrity-verifying reader for historical ASI05 response policy snapshots."""

    def __init__(self, catalog):
        if not hasattr(catalog, "data_dir"):
            raise ValueError("ASI05 policy snapshot reader requires a managed target catalog.")
        self.catalog = catalog
        self.root = Path(catalog.data_dir) / "asi05-response-policies"
        _no_links(self.root)
        self.reader = ArchiveReader(self.root) if self.root.is_dir() else None

    def _path(self, policy_id: str) -> Path:
        if not re.fullmatch(r"[a-f0-9]{32}", policy_id):
            raise ValueError("Invalid policy identifier.")
        if self.reader is None:
            raise FileNotFoundError("Historical ASI05 policy directory does not exist.")
        return self.reader.path(f"{policy_id}.json")

    def _binding(self, draft: ASI05PolicyDraft) -> dict[str, Any]:
        target = self.catalog._targets.get(draft.target_id)
        if target is None:
            raise ValueError("asi05_target_unavailable")
        return {
            "target_profile_revision": self.catalog._revisions[target.id],
            "target_endpoint_sha256": sha256(target.endpoint.encode()).hexdigest(),
            "target_model": target.default_model,
            "target_protocol": target.protocol,
            "target_policy_ref": self.catalog._config.policy_ref,
        }

    def load(self, policy_id: str) -> dict[str, Any] | None:
        if self.reader is None:
            return None
        try:
            raw = self.reader.read(self._path(policy_id), 32768)
            if raw is None:
                return None
            record = _json(raw)
            if (
                set(record)
                != {
                    "policy_version",
                    "draft",
                    "binding",
                    "policy_id",
                    "revision_sha256",
                    "review_status",
                    "reviewed_revision_sha256",
                }
                or record["policy_id"] != policy_id
                or record["policy_version"] != "1.0.0"
                or record["review_status"] not in {"draft", "reviewed"}
            ):
                return None
            ASI05PolicyDraft.model_validate(record["draft"])
            material = {key: record[key] for key in ("policy_version", "draft", "binding")}
            if record["revision_sha256"] != canonical_policy_hash(material) or (
                record["review_status"] == "reviewed"
                and record["reviewed_revision_sha256"] != record["revision_sha256"]
            ):
                return None
            return record
        except (OSError, ValueError, TypeError, KeyError):
            return None

    def status(self, record: dict[str, Any]) -> dict[str, Any]:
        draft = ASI05PolicyDraft.model_validate(record["draft"])
        blockers: list[str] = []
        try:
            if self._binding(draft) != record["binding"]:
                blockers.append("asi05_policy_stale")
            target = self.catalog._targets[draft.target_id]
            if not target.reviewed:
                blockers.append("asi05_target_not_reviewed")
            if target.protocol != "openai-chat":
                blockers.append("asi05_response_adapter_unavailable")
        except (ValueError, KeyError):
            blockers.append("asi05_policy_stale")
        if record["review_status"] != "reviewed":
            blockers.append("asi05_policy_not_reviewed")
        return {
            **record,
            "review_status": "stale" if "asi05_policy_stale" in blockers else record["review_status"],
            "readiness_blockers": blockers,
            "response_policy_ready": not blockers,
        }
