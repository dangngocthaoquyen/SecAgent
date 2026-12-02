"""Pytest bootstrap ensuring CWD-independent imports for both repo-root and backend/ invocations."""

from pathlib import Path
import sys

_REPO_ROOT = Path(__file__).resolve().parents[2]
_BACKEND_SRC = _REPO_ROOT / "backend" / "src"

for _entry in (str(_BACKEND_SRC), str(_REPO_ROOT)):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)
