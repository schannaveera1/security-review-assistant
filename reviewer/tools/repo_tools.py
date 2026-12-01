"""Read-only, confined repository tools for the repo-reading agents.

Every path is resolved through ``resolve_in_repo`` (no escapes, no symlink
breakouts), outputs are size-capped, secret-shaped strings are masked, and
identical repeat calls are answered from cache with a note, which stops
weaker models from looping.
"""

from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, ValidationError

from ..ingest.files import IGNORED_DIRS, PathError, is_probably_text, iter_repo_files, normalize_rel, read_lines, rel_path, resolve_in_repo
from ..ingest.scanners import ScannerHit, redact_line

MAX_READ_LINES = 400
MAX_GREP_RESULTS = 80
MAX_LIST_ENTRIES = 300


class ListDirArgs(BaseModel):
    path: str = Field(default=".", description="Directory relative to repo root.")
    depth: int = Field(default=1, description="1-3 levels.")


class ReadFileArgs(BaseModel):
    path: str
    start_line: int = 1
    end_line: int | None = None


class GrepArgs(BaseModel):
    pattern: str = Field(description="Python regular expression (case-insensitive).")
    path_glob: str | None = Field(default=None, description="Optional glob such as '**/*.py' or 'src/**'.")
    max_results: int = 50


class FindFilesArgs(BaseModel):
    glob: str


class ScannerHitsArgs(BaseModel):
    severity: str | None = Field(default=None, description="Filter: critical|high|medium|low|info.")
    file: str | None = Field(default=None, description="Filter by file path prefix.")
    scanner: str | None = None
    offset: int = 0
    limit: int = 40


def _schema(name: str, description: str, properties: dict, required: list[str]) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "strict": True,
        # Inputs stream as generated; we validate every input with Pydantic
        # before running the tool, so tolerant partial parses never execute.
        "eager_input_streaming": True,
        "input_schema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": False,
        },
    }


_NULLABLE_STR = {"anyOf": [{"type": "string"}, {"type": "null"}]}
_NULLABLE_INT = {"anyOf": [{"type": "integer"}, {"type": "null"}]}

TOOL_DEFS = {
    "list_dir": _schema(
        "list_dir",
        "List files and subdirectories (vendored/build dirs are hidden). Use to orient before reading.",
        {"path": {"type": "string"}, "depth": {"type": "integer"}},
        ["path", "depth"],
    ),
    "read_file": _schema(
        "read_file",
        f"Read a text file with 1-based line numbers (max {MAX_READ_LINES} lines per call). "
        "Cite these exact line numbers in evidence.",
        {"path": {"type": "string"}, "start_line": {"type": "integer"}, "end_line": _NULLABLE_INT},
        ["path", "start_line", "end_line"],
    ),
    "grep": _schema(
        "grep",
        "Search file contents with a case-insensitive regex. Returns 'path:line: text' matches.",
        {"pattern": {"type": "string"}, "path_glob": _NULLABLE_STR, "max_results": {"type": "integer"}},
        ["pattern", "path_glob", "max_results"],
    ),
    "find_files": _schema(
        "find_files",
        "Find files whose repository-relative path matches a glob, e.g. '**/auth*.py'.",
        {"glob": {"type": "string"}},
        ["glob"],
    ),
    "get_scanner_hits": _schema(
        "get_scanner_hits",
        "Page through deterministic scanner hits (Semgrep, secrets, dependency CVEs), with optional filters.",
        {
            "severity": _NULLABLE_STR, "file": _NULLABLE_STR, "scanner": _NULLABLE_STR,
            "offset": {"type": "integer"}, "limit": {"type": "integer"},
        },
        ["severity", "file", "scanner", "offset", "limit"],
    ),
}
_ARG_MODELS = {
    "list_dir": ListDirArgs, "read_file": ReadFileArgs, "grep": GrepArgs,
    "find_files": FindFilesArgs, "get_scanner_hits": ScannerHitsArgs,
}


class RepoToolBox:
    def __init__(self, root: Path, *, scanner_hits: list[ScannerHit] | None = None, include_scanner_tool: bool = False, budget=None):
        self.root = root.resolve()
        self.max_read_lines = budget.read_file_lines if budget else MAX_READ_LINES
        self.max_grep = budget.grep_results if budget else MAX_GREP_RESULTS
        self.scanner_hits = scanner_hits or []
        self.names = ["list_dir", "read_file", "grep", "find_files"] + (["get_scanner_hits"] if include_scanner_tool else [])
        self._cache: dict[str, str] = {}
        self.files_read: set[str] = set()

    def definitions(self) -> list[dict[str, Any]]:
        return [TOOL_DEFS[n] for n in self.names]

    def execute(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
        from ..guardrails.policy import PASSIVE_TOOLS

        if name not in PASSIVE_TOOLS:
            return f"BLOCKED by passive-only policy: {name!r} is not an approved read-only tool.", True
        if name not in self.names:
            return f"Unknown tool {name!r}. Available: {', '.join(self.names)}", True
        try:
            parsed = _ARG_MODELS[name].model_validate(args)
        except ValidationError as exc:
            return f"Invalid arguments: {exc.errors()[:3]}", True
        key = f"{name}:{json.dumps(parsed.model_dump(), sort_keys=True)}"
        if key in self._cache:
            return "[duplicate call — same result as before; avoid repeating calls]\n" + self._cache[key], False
        try:
            out = getattr(self, f"_{name}")(parsed)
            is_error = False
        except PathError as exc:
            out, is_error = f"Error: {exc}", True
        except re.error as exc:
            out, is_error = f"Invalid regex: {exc}", True
        self._cache[key] = out
        return out, is_error

    # ── tools ────────────────────────────────────────────────────────────

    def _list_dir(self, a: ListDirArgs) -> str:
        base = resolve_in_repo(self.root, a.path)
        if not base.is_dir():
            raise PathError(f"not a directory: {a.path!r}")
        depth = min(max(a.depth, 1), 3)
        entries: list[str] = []
        base_depth = len(base.relative_to(self.root).parts) if base != self.root else 0

        def walk(d: Path) -> None:
            for child in sorted(d.iterdir(), key=lambda p: (p.is_file(), p.name)):
                if len(entries) >= MAX_LIST_ENTRIES:
                    return
                if child.name in IGNORED_DIRS or child.is_symlink():
                    continue
                rel = rel_path(self.root, child)
                level = len(child.relative_to(self.root).parts) - base_depth
                if child.is_dir():
                    entries.append(f"{rel}/")
                    if level < depth:
                        walk(child)
                else:
                    entries.append(f"{rel}  ({child.stat().st_size} B)")

        walk(base)
        suffix = "\n…[truncated]" if len(entries) >= MAX_LIST_ENTRIES else ""
        return "\n".join(entries) + suffix if entries else "(empty)"

    def _read_file(self, a: ReadFileArgs) -> str:
        lines = read_lines(self.root, a.path)
        rel = rel_path(self.root, resolve_in_repo(self.root, a.path))
        self.files_read.add(rel)
        start = max(1, a.start_line)
        end = min(len(lines), a.end_line or start + self.max_read_lines - 1, start + self.max_read_lines - 1)
        if start > len(lines):
            return f"{rel} has only {len(lines)} lines."
        body = "\n".join(f"{n:>5}| {redact_line(lines[n - 1])[:1000]}" for n in range(start, end + 1))
        more = f"\n… ({len(lines) - end} more lines; call again with start_line={end + 1})" if end < len(lines) else ""
        return f"<file path=\"{rel}\" lines=\"{start}-{end}\" total=\"{len(lines)}\">\n{body}\n</file>{more}"

    def _grep(self, a: GrepArgs) -> str:
        if len(a.pattern) > 300:
            return "Pattern too long (max 300 chars)."
        regex = re.compile(a.pattern, re.IGNORECASE)
        limit = min(max(a.max_results, 1), self.max_grep)
        results: list[str] = []
        for rel, abs_path in iter_repo_files(self.root):
            if a.path_glob and not _glob_match(rel, a.path_glob):
                continue
            if not is_probably_text(abs_path):
                continue
            try:
                lines = read_lines(self.root, rel)
            except PathError:
                continue
            for n, line in enumerate(lines, start=1):
                if len(line) <= 2000 and regex.search(line):
                    results.append(f"{rel}:{n}: {redact_line(line.strip())[:240]}")
                    if len(results) >= limit:
                        return "\n".join(results) + f"\n…[stopped at {limit} results; narrow the pattern or glob]"
        return "\n".join(results) if results else "No matches."

    def _find_files(self, a: FindFilesArgs) -> str:
        matches = [rel for rel, _ in iter_repo_files(self.root) if _glob_match(rel, a.glob)]
        if not matches:
            return "No files matched."
        return "\n".join(matches[:MAX_LIST_ENTRIES]) + ("\n…[truncated]" if len(matches) > MAX_LIST_ENTRIES else "")

    def _get_scanner_hits(self, a: ScannerHitsArgs) -> str:
        hits = self.scanner_hits
        if a.severity:
            hits = [h for h in hits if h.severity == a.severity.lower()]
        if a.file:
            hits = [h for h in hits if h.file.startswith(normalize_rel(a.file))]
        if a.scanner:
            hits = [h for h in hits if h.scanner == a.scanner]
        limit = min(max(a.limit, 1), 80)
        page = hits[a.offset:a.offset + limit]
        if not page:
            return f"No scanner hits for this filter (total matching: {len(hits)})."
        body = "\n".join(
            h.compact() + (f"\n      code: {h.snippet[:200]}" if h.snippet else "") for h in page
        )
        return f"{len(hits)} matching hits; showing {a.offset + 1}-{a.offset + len(page)}\n{body}"


def _glob_match(rel: str, pattern: str) -> bool:
    pattern = pattern.strip().lstrip("/")
    if pattern.startswith("./"):
        pattern = pattern[2:]
    if fnmatch.fnmatch(rel, pattern):
        return True
    if pattern.startswith("**/") and fnmatch.fnmatch(rel, pattern[3:]):
        return True
    if pattern.endswith("/**") and rel.startswith(pattern[:-3].rstrip("/") + "/"):
        return True
    return "/" not in pattern and fnmatch.fnmatch(rel.rsplit("/", 1)[-1], pattern)
