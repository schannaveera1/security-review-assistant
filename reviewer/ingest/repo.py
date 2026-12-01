"""Acquire the repository snapshot under review.

The repository is untrusted input. We never execute anything from it:
no install scripts, no builds, no git hooks, no submodules, no LFS smudge
filters. Only git itself and read-only scanners touch the files.
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from ..config import ALLOW_LOCAL_REPOS, ALLOWED_GIT_HOSTS, CLONE_TIMEOUT_S, MAX_REPO_MB

_OWNER_REPO = re.compile(r"^/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?(?:\.git)?/?$")
_REF = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")


class RepoError(ValueError):
    pass


@dataclass
class RepoSnapshot:
    root: Path
    url: str | None
    ref: str | None
    commit_sha: str | None
    owned: bool  # True when we cloned it and may delete it afterwards

    def cleanup(self) -> None:
        if self.owned and self.root.exists():
            shutil.rmtree(self.root, ignore_errors=True)


def validate_repo_url(url: str) -> str:
    """Allow only https URLs of the form https://<allowed-host>/<owner>/<repo>."""
    url = (url or "").strip()
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise RepoError("repository URL must use https://")
    if parsed.username or parsed.password:
        raise RepoError("do not embed credentials in the URL; set GITHUB_TOKEN instead")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_GIT_HOSTS:
        raise RepoError(f"host {host!r} is not allowed (REVIEW_ALLOWED_GIT_HOSTS={','.join(ALLOWED_GIT_HOSTS)})")
    if parsed.port not in (None, 443) or parsed.query or parsed.fragment:
        raise RepoError("unexpected port, query, or fragment in repository URL")
    if not _OWNER_REPO.match(parsed.path):
        raise RepoError("expected https://<host>/<owner>/<repo>")
    return f"https://{host}{parsed.path.rstrip('/')}"


def validate_ref(ref: str | None) -> str | None:
    if not ref:
        return None
    ref = ref.strip()
    if not _REF.match(ref) or ref.startswith("-") or ".." in ref:
        raise RepoError(f"invalid git ref {ref!r}")
    return ref


def _git_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ASKPASS": "/bin/echo",
    }
    return env


def _safe_git_config(token: str | None, host: str) -> list[str]:
    cfg = [
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.symlinks=true",
        "-c", "protocol.allow=never",
        "-c", "protocol.https.allow=always",
        "-c", "submodule.recurse=false",
        "-c", "credential.helper=",
    ]
    if token and host == "github.com":
        # Passed per-invocation so it is never written into .git/config.
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        cfg += ["-c", f"http.https://github.com/.extraheader=Authorization: Basic {basic}"]
    return cfg


def clone_repo(url: str, ref: str | None, workspace: Path) -> RepoSnapshot:
    url = validate_repo_url(url)
    ref = validate_ref(ref)
    host = urlparse(url).hostname or ""
    workspace.mkdir(parents=True, exist_ok=True)
    dest = workspace / "repo"
    if dest.exists():
        shutil.rmtree(dest)
    token = os.environ.get("GITHUB_TOKEN") or None
    cmd = ["git", *_safe_git_config(token, host), "clone", "--depth", "1", "--no-tags", "--single-branch"]
    if ref:
        cmd += ["--branch", ref]
    cmd += ["--", url, str(dest)]
    try:
        proc = subprocess.run(cmd, env=_git_env(), capture_output=True, text=True, timeout=CLONE_TIMEOUT_S)
    except subprocess.TimeoutExpired as exc:
        raise RepoError(f"git clone timed out after {CLONE_TIMEOUT_S}s") from exc
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip().splitlines()
        message = err[-1] if err else f"exit code {proc.returncode}"
        if token:
            message = message.replace(token, "***")
        raise RepoError(f"git clone failed: {message}")
    size_mb = _dir_size_mb(dest)
    if size_mb > MAX_REPO_MB:
        shutil.rmtree(dest, ignore_errors=True)
        raise RepoError(f"repository is {size_mb:.0f} MB, above the {MAX_REPO_MB} MB limit")
    return RepoSnapshot(root=dest.resolve(), url=url, ref=ref, commit_sha=_head_sha(dest), owned=True)


def open_local_repo(path: str) -> RepoSnapshot:
    if not ALLOW_LOCAL_REPOS:
        raise RepoError("local repository paths are disabled (set REVIEW_ALLOW_LOCAL_REPOS=true)")
    root = Path(path).expanduser().resolve()
    if not root.is_dir():
        raise RepoError(f"{root} is not a directory")
    return RepoSnapshot(root=root, url=None, ref=None, commit_sha=_head_sha(root), owned=False)


def _head_sha(root: Path) -> str | None:
    if not (root / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "-C", str(root), "rev-parse", "HEAD"],
            env=_git_env(), capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    sha = proc.stdout.strip()
    return sha if proc.returncode == 0 and re.fullmatch(r"[0-9a-f]{40,64}", sha) else None


def _dir_size_mb(root: Path) -> float:
    total = 0
    for dirpath, _dirs, files in os.walk(root, followlinks=False):
        for name in files:
            try:
                total += os.lstat(os.path.join(dirpath, name)).st_size
            except OSError:
                pass
    return total / (1024 * 1024)
