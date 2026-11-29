"""Packaging data allowlist and built-output exclusion policy.

This module is intentionally dependency-free so the exclusion regression runs
without PyInstaller or a completed build.
"""

from __future__ import annotations

import fnmatch
import posixpath
from pathlib import Path, PurePosixPath


# Only these top-level package asset trees may be copied by the spec.
ALLOWED_DATA_ROOTS = (
    "customtkinter/assets",
    "chromadb/utils/embedding_functions",
    "onnxruntime/capi",
    "onnxruntime/datasets",
)

FORBIDDEN_NAMES = frozenset({
    "secret.key",
    "steward.db",
    ".env",
    "steward_operations.json",
    "journal.jsonl",
    "steward_journal.jsonl",
})

FORBIDDEN_DIRECTORIES = frozenset({
    "incoming",
    "sorted",
    "rag_index",
    "venv",
    ".venv",
    "plans",
    "patches",
    "c3_backups",
})

FORBIDDEN_PATTERNS = (
    "*.log",
    "*.lock",
    "*.key",
    "*.db",
    "test_*.py",
    "*_test.py",
)


def is_forbidden_output_path(path: str | Path) -> bool:
    """Return True when a built-output relative path is forbidden."""
    raw = str(path).replace("\\", "/")
    parts = [part for part in PurePosixPath(raw).parts if part not in ("", ".", "/")]
    if not parts:
        return False
    lower_parts = [part.casefold() for part in parts]
    name = lower_parts[-1]
    if name in FORBIDDEN_NAMES:
        return True
    if any(part in FORBIDDEN_DIRECTORIES for part in lower_parts[:-1]):
        return True
    if any(fnmatch.fnmatch(name, pattern) for pattern in FORBIDDEN_PATTERNS):
        return True
    return False


def is_allowed_data_path(path: str | Path) -> bool:
    """Return True only for an explicitly allowed package asset path."""
    raw = str(path).replace("\\", "/").lstrip("./")
    for root in ALLOWED_DATA_ROOTS:
        if raw == root or raw.startswith(root + "/"):
            return True
    return False


def assert_output_excludes_forbidden(root: str | Path) -> list[str]:
    """Walk a built output and return forbidden relative paths.

    Raises ValueError on the first violation so a credential-bearing build is
    rejected rather than merely reported.
    """
    base = Path(root)
    if not base.is_dir():
        raise FileNotFoundError(base)
    violations: list[str] = []
    for candidate in base.rglob("*"):
        relative = candidate.relative_to(base).as_posix()
        if is_forbidden_output_path(relative):
            violations.append(relative)
    if violations:
        raise ValueError("forbidden packaging artifacts: " + ", ".join(violations))
    return violations


def data_destination(root: str | Path, source: str | Path) -> str:
    """Return the onedir destination for an allowlisted package data file."""
    source_parts = PurePosixPath(str(source).replace("\\", "/")).parts
    for allowed_root in ALLOWED_DATA_ROOTS:
        root_parts = PurePosixPath(allowed_root).parts
        if source_parts[:len(root_parts)] == root_parts:
            return posixpath.join("_internal", *source_parts)
    raise ValueError(f"data path is not allowlisted: {source}")
