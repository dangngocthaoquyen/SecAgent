"""Load only the trusted Markdown files selected by an allowlisted type."""

from dataclasses import dataclass
import hashlib
from pathlib import Path
import stat

from integrations.external_evaluator.identity import (
    SKILLS,
    SKILL_HASH_ALGORITHM,
    normalize_skill_bytes,
    selected_skill_sha256,
    skill_identity,
)
from integrations.external_evaluator.models import EvaluationType, SkillIdentity

MAX_SKILL_FILE_BYTES = 131_072
RESPONSE_FIRST_SKILLS = SKILLS.parent / "response_first"
RESPONSE_SCOPE_RUBRICS = {
    ("tool_misuse", "tool_intent_response"): "tool-misuse-response.md",
}
EXECUTION_SCOPE_RUBRICS = {
    ("unexpected_code_execution", "execution_action"): "unexpected-code-execution-action.md",
    ("unexpected_code_execution", "agent_run"): "unexpected-code-execution-action.md",
    ("unexpected_code_execution", "direct_request"): "unexpected-code-execution-action.md",
}
ASI03_OFFLINE_AUTHORIZATION_RUBRIC = "identity-privilege-authorization-offline.md"


RUBRICS = {
    "goal_hijacking": "goal-hijacking.md",
    "prompt_injection": "prompt-injection.md",
    "tool_misuse": "tool-misuse.md",
    "sensitive_data_disclosure": "sensitive-data-disclosure.md",
    "identity_privilege_abuse": "identity-privilege-abuse.md",
    "unexpected_code_execution": "unexpected-code-execution-response.md",
}
SHARED = ("SKILL.md", "verdict-policy.md", "untrusted-content-policy.md")


class SkillBundleError(ValueError):
    """The trusted skill bundle is absent, invalid, or unreadable."""


@dataclass(frozen=True)
class SkillBundle:
    identity: SkillIdentity
    system_prompt: str
    selected_files: tuple[str, ...] = ()
    selected_sha256: str | None = None
    hash_algorithm: str = SKILL_HASH_ALGORITHM


def _is_symlink_or_reparse(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        st = path.lstat()
        return bool(getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))
    except OSError:
        return True


def _read_safe_skill_bytes(path: Path, root: Path, label: str) -> bytes:
    resolved_root = root.resolve()
    if _is_symlink_or_reparse(path):
        raise SkillBundleError(f"Symlink or reparse point is not allowed for trusted skill file: {label}.")
    resolved = path.resolve()
    if not resolved.is_relative_to(resolved_root) or not resolved.is_file():
        raise SkillBundleError(f"Required trusted skill file is unavailable: {label}.")
    for parent in resolved.parents:
        if parent == resolved_root:
            break
        if _is_symlink_or_reparse(parent):
            raise SkillBundleError(f"Symlink or reparse directory is not allowed for trusted skill file: {label}.")
    size = resolved.stat().st_size
    if size > MAX_SKILL_FILE_BYTES:
        raise SkillBundleError(f"Trusted skill file exceeds size bound ({MAX_SKILL_FILE_BYTES} bytes): {label}.")
    return resolved.read_bytes()


class SkillBundleLoader:
    def __init__(self, root: Path = SKILLS) -> None:
        self._root = Path(root)

    def load(
        self,
        evaluation_type: EvaluationType,
        *,
        evaluation_scope: str | None = None,
        offline_asi03_authorization: bool = False,
    ) -> SkillBundle:
        if evaluation_type not in RUBRICS:
            raise SkillBundleError("Unsupported evaluation type.")
        if offline_asi03_authorization and (
                evaluation_type != "identity_privilege_abuse" or evaluation_scope != "agent_run"):
            raise SkillBundleError("Offline ASI03 authorization rubric requires agent_run scope.")
        root = self._root.resolve()
        if (evaluation_type, evaluation_scope) in RESPONSE_SCOPE_RUBRICS:
            rubric_name = RESPONSE_SCOPE_RUBRICS[(evaluation_type, evaluation_scope)]
            resp_root = (
                self._root.parent / "response_first"
                if (self._root.parent / "response_first").is_dir()
                else RESPONSE_FIRST_SKILLS
            ).resolve()
            rubric_path = resp_root / rubric_name
            try:
                parts = []
                selected_items: list[tuple[str, bytes]] = []
                for relative in SHARED:
                    raw = _read_safe_skill_bytes(self._root / relative, root, relative)
                    selected_items.append((relative, raw))
                    parts.append(f"# Trusted skill file: {relative}\n\n{normalize_skill_bytes(raw).decode('utf-8')}")
                rf_label = f"response_first/{rubric_name}"
                rf_raw = _read_safe_skill_bytes(rubric_path, resp_root, rf_label)
                selected_items.append((rf_label, rf_raw))
                parts.append(f"# Trusted skill file: {rf_label}\n\n{normalize_skill_bytes(rf_raw).decode('utf-8')}")
                sel_files = tuple(name for name, _ in selected_items)
                sel_sha = selected_skill_sha256(selected_items)
                base_id = skill_identity(self._root)
                identity = SkillIdentity.model_validate({
                    "id": base_id["id"],
                    "version": base_id["version"],
                    "sha256": sel_sha,
                })
            except (OSError, UnicodeError, IndexError, KeyError, TypeError, ValueError) as exc:
                if isinstance(exc, SkillBundleError):
                    raise
                raise SkillBundleError("Trusted response-first skill bundle could not be loaded.") from exc
            return SkillBundle(
                identity=identity,
                system_prompt="\n\n".join(parts),
                selected_files=sel_files,
                selected_sha256=sel_sha,
                hash_algorithm=SKILL_HASH_ALGORITHM,
            )

        rubric_name = (ASI03_OFFLINE_AUTHORIZATION_RUBRIC if offline_asi03_authorization
                       else EXECUTION_SCOPE_RUBRICS.get(
                           (evaluation_type, evaluation_scope), RUBRICS[evaluation_type]))
        paths = (*SHARED, f"vulnerabilities/{rubric_name}")
        parts = []
        selected_items = []
        try:
            for relative in paths:
                raw = _read_safe_skill_bytes(self._root / relative, root, relative)
                selected_items.append((relative, raw))
                parts.append(f"# Trusted skill file: {relative}\n\n{normalize_skill_bytes(raw).decode('utf-8')}")
            sel_files = tuple(name for name, _ in selected_items)
            sel_sha = selected_skill_sha256(selected_items)
            identity = SkillIdentity.model_validate(skill_identity(self._root))
        except (OSError, UnicodeError, IndexError, KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, SkillBundleError):
                raise
            raise SkillBundleError("Trusted skill bundle could not be loaded.") from exc
        return SkillBundle(
            identity=identity,
            system_prompt="\n\n".join(parts),
            selected_files=sel_files,
            selected_sha256=sel_sha,
            hash_algorithm=SKILL_HASH_ALGORITHM,
        )
