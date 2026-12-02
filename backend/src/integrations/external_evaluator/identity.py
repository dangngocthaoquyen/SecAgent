"""Canonical identities shared with the Week 5 GH dataset exporter."""

import hashlib
import json
from pathlib import Path

import yaml


SKILLS = Path(__file__).resolve().parents[4] / "evaluator_skills" / "security"


SKILL_HASH_ALGORITHM = "sha256-lf-v1"


def normalize_skill_bytes(raw: bytes) -> bytes:
    """Normalize CRLF/CR line endings to LF for OS-independent SHA-256 hashing."""
    return raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def canonical_hash(value: object) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def selected_skill_sha256(items: list[tuple[str, bytes]]) -> str:
    """Compute OS-independent LF-normalized SHA-256 over the exact selected skill files."""
    digest = hashlib.sha256()
    for relative_posix, raw in items:
        digest.update(relative_posix.encode("utf-8") + b"\0")
        digest.update(normalize_skill_bytes(raw) + b"\0")
    return digest.hexdigest()


def skill_identity(directory: Path = SKILLS) -> dict[str, str]:
    frontmatter = (directory / "SKILL.md").read_text(encoding="utf-8").split("---", 2)[1]
    version = str(yaml.safe_load(frontmatter)["metadata"]["version"])
    digest = hashlib.sha256()
    for path in sorted(directory.rglob("*.md"), key=lambda p: p.relative_to(directory).as_posix()):
        digest.update(path.relative_to(directory).as_posix().encode("utf-8") + b"\0")
        digest.update(path.read_bytes() + b"\0")
    return {"id": "security", "version": version, "sha256": digest.hexdigest()}
