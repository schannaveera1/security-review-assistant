"""Confined, read-only access to the repository snapshot.

Single choke point for path handling: every model-supplied path goes through
``resolve_in_repo`` which rejects absolute paths, ``..`` escapes, and symlinks
that resolve outside the snapshot root.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

IGNORED_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "env",
    "__pycache__", "target", ".next", ".nuxt", "coverage", ".tox", ".mypy_cache",
    ".pytest_cache", ".gradle", ".idea", ".vscode", "bower_components", ".terraform",
}
MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024


class PathError(ValueError):
    pass


def normalize_rel(path: str) -> str:
    p = (path or "").strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/") or "."


def resolve_in_repo(root: Path, path: str) -> Path:
    rel = normalize_rel(path)
    if any(part == ".." for part in rel.split("/")):
        raise PathError(f"path escapes repository: {path!r}")
    candidate = (root / rel)
    try:
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise PathError(f"cannot resolve {path!r}: {exc}") from exc
    root_resolved = root.resolve()
    if resolved != root_resolved and root_resolved not in resolved.parents:
        raise PathError(f"path resolves outside repository: {path!r}")
    return resolved


def rel_path(root: Path, path: Path) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


def is_probably_text(path: Path) -> bool:
    try:
        if path.stat().st_size > MAX_TEXT_FILE_BYTES:
            return False
        with path.open("rb") as fh:
            chunk = fh.read(4096)
    except OSError:
        return False
    return b"\x00" not in chunk


def read_lines(root: Path, path: str) -> list[str]:
    """Read a repo text file as lines (no trailing newlines). Raises PathError."""
    resolved = resolve_in_repo(root, path)
    if not resolved.is_file():
        raise PathError(f"not a file: {path!r}")
    if not is_probably_text(resolved):
        raise PathError(f"binary or oversized file: {path!r}")
    return _read_lines_cached(str(resolved), resolved.stat().st_mtime_ns)


@lru_cache(maxsize=512)
def _read_lines_cached(path: str, _mtime: int) -> list[str]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read().splitlines()


def iter_repo_files(root: Path):
    """Yield (relative_path, absolute_path) for regular files, skipping vendored dirs."""
    root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS and not d.endswith(".egg-info"))
        for name in sorted(filenames):
            abs_path = Path(dirpath) / name
            if abs_path.is_symlink():
                continue
            yield abs_path.relative_to(root).as_posix(), abs_path
