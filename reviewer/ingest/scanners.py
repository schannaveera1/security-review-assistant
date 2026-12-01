"""Deterministic scanners: Semgrep (SAST), Gitleaks (secrets), OSV (dependencies).

Each external scanner is optional. When a binary is missing we record
``status="unavailable"`` in provenance and, where possible, fall back to a
built-in equivalent (regex secret patterns; OSV.dev API for pinned deps) so
the report always says exactly what coverage it had.

Secret values are redacted before they are stored or shown to any LLM.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import requests

from ..config import ALLOW_NETWORK_LOOKUPS, SCANNER_TIMEOUT_S, SEMGREP_CONFIG
from ..schemas import SEVERITY_ORDER, ScannerRunInfo
from .files import is_probably_text, iter_repo_files, normalize_rel


@dataclass
class ScannerHit:
    scanner: str
    rule_id: str
    severity: str
    message: str
    file: str
    start_line: int
    end_line: int
    snippet: str = ""
    cwe: list[str] = field(default_factory=list)
    category: str = "other"
    id: str = ""  # assigned after collection: S1, S2, ...
    # Dependency advisories only (OSV): used to group hits per package in code.
    package: str = ""
    version: str = ""
    aliases: list[str] = field(default_factory=list)   # advisory ID + aliases (GHSA-…, PYSEC-…, CVE-…)
    fixed: list[str] = field(default_factory=list)     # versions that fix it, per OSV "fixed" range events
    direct: bool = True                                 # False: not in the manifest (resolved transitively)

    def to_dict(self) -> dict:
        return asdict(self)

    def compact(self) -> str:
        cwe = f" {','.join(self.cwe)}" if self.cwe else ""
        return f"[{self.id}] {self.severity.upper()} {self.scanner}:{self.rule_id}{cwe} {self.file}:{self.start_line} — {self.message[:220]}"


def _run(cmd: list[str], *, cwd: Path | None = None, timeout: int = SCANNER_TIMEOUT_S) -> subprocess.CompletedProcess:
    env = {**os.environ, "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)


def _version(binary: str, *args: str) -> str | None:
    try:
        out = _run([binary, *args], timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    lines = [l.strip() for l in (out.stdout or out.stderr).splitlines() if l.strip() and "Warning" not in l]
    return lines[-1][:80] if lines else None


def _error_tail(text: str) -> str:
    lines = [l.strip() for l in (text or "").splitlines() if l.strip()]
    lines = [l for l in lines if "Warning" not in l and not l.startswith("warnings.warn")]
    return (lines[-1] if lines else "no output")[:300]


def redact(secret: str) -> str:
    secret = secret.strip()
    if len(secret) <= 8:
        return "****"
    return secret[:4] + "****" + f"(len={len(secret)})"


# ── Semgrep ──────────────────────────────────────────────────────────────────

_SEMGREP_SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low", "CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


BUNDLED_SEMGREP_RULES = Path(__file__).resolve().parent.parent.parent / "rules" / "semgrep" / "bundled.yml"


def run_semgrep(root: Path) -> tuple[list[ScannerHit], ScannerRunInfo]:
    started = time.monotonic()
    binary = shutil.which("semgrep")
    if not binary:
        return [], ScannerRunInfo(name="semgrep", status="unavailable", error="semgrep not installed (brew install semgrep)")
    hits, info = _semgrep_once(binary, root, SEMGREP_CONFIG, started)
    if info.status == "error" and SEMGREP_CONFIG != str(BUNDLED_SEMGREP_RULES) and BUNDLED_SEMGREP_RULES.exists():
        # Registry unreachable (offline, proxy, rate limit): fall back to the small bundled ruleset.
        hits, fallback = _semgrep_once(binary, root, str(BUNDLED_SEMGREP_RULES), started)
        fallback.error = f"{SEMGREP_CONFIG} failed ({info.error}); used bundled offline rules — coverage is reduced"
        fallback.name = "semgrep-bundled"
        return hits, fallback
    return hits, info


def _semgrep_once(binary: str, root: Path, config: str, started: float) -> tuple[list[ScannerHit], ScannerRunInfo]:
    cmd = [binary, "scan", "--config", config, "--json", "--metrics=off", "--disable-version-check",
           "--quiet", "--no-git-ignore", "--timeout", "30", "--max-target-bytes", "1000000", "--", str(root)]
    try:
        proc = _run(cmd, cwd=root)
    except subprocess.TimeoutExpired:
        return [], ScannerRunInfo(name="semgrep", status="error", error="timed out", took_ms=_ms(started))
    try:
        data = json.loads(proc.stdout or "")
    except json.JSONDecodeError:
        tail = _error_tail(proc.stderr) if (proc.stderr or "").strip() else f"no JSON output (exit {proc.returncode}); rule registry may be unreachable"
        return [], ScannerRunInfo(name="semgrep", status="error", error=tail, took_ms=_ms(started))
    hits = []
    for r in data.get("results", []):
        extra = r.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        cwe = meta.get("cwe") or []
        if isinstance(cwe, str):
            cwe = [cwe]
        cwe_ids = sorted({m.group(0) for c in cwe for m in [re.search(r"CWE-\d+", str(c))] if m})
        sev = str(meta.get("impact") or extra.get("severity") or "WARNING").upper()
        lines = extra.get("lines") or ""
        hits.append(ScannerHit(
            scanner="semgrep",
            rule_id=str(r.get("check_id", "unknown")).split(".")[-1][:120],
            severity=_SEMGREP_SEV.get(sev, "medium"),
            message=str(extra.get("message", ""))[:600],
            file=_rel(root, r.get("path", "")),
            start_line=int((r.get("start") or {}).get("line") or 1),
            end_line=int((r.get("end") or {}).get("line") or 1),
            snippet="" if lines == "requires login" else lines[:500],
            cwe=cwe_ids,
            category=_category_from_semgrep(meta),
        ))
    errors = [e for e in data.get("errors") or [] if isinstance(e, dict)]
    fatal = proc.returncode not in (0, 1) and not hits
    err = None
    if fatal:
        err = (errors[0].get("message") if errors else None) or _error_tail(proc.stderr)
    elif errors:
        err = f"{len(errors)} file(s) could not be fully parsed"
    return hits, ScannerRunInfo(name="semgrep", status="error" if fatal else "ok", version=_version(binary, "--version"),
                                hit_count=len(hits), took_ms=_ms(started), error=err)


def _category_from_semgrep(meta: dict) -> str:
    text = " ".join(str(v) for v in [meta.get("category"), meta.get("subcategory"), meta.get("vulnerability_class"), meta.get("owasp")]).lower()
    for key, cat in [("sql", "injection"), ("injection", "injection"), ("xss", "xss"), ("cross-site scripting", "xss"),
                     ("ssrf", "ssrf"), ("deserial", "deserialization"), ("path traversal", "path_traversal"),
                     ("crypto", "cryptography"), ("secret", "secrets"), ("auth", "authentication")]:
        if key in text:
            return cat
    return "other"


# ── Secrets: Gitleaks or built-in patterns ───────────────────────────────────

_SECRET_PATTERNS = [
    ("aws-access-key", "high", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("private-key", "critical", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)")),
    ("github-token", "high", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b")),
    ("slack-token", "high", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("stripe-live-key", "high", re.compile(r"\b(sk_live_[A-Za-z0-9]{20,})\b")),
    ("google-api-key", "high", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b")),
    ("anthropic-api-key", "high", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b")),
    ("generic-credential", "medium", re.compile(
        r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key)\b\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]")),
]
_PLACEHOLDER = re.compile(r"(?i)^(?:x+|\*+|changeme|change_me|example|placeholder|your[_-].*|<.*>|\$\{.*\}|\{\{.*\}\}|test|dummy|password|secret)$")


def redact_line(line: str) -> str:
    """Mask anything secret-shaped in text that may reach an LLM or the report."""
    for rule, _sev, pattern in _SECRET_PATTERNS:
        def _mask(m: re.Match) -> str:
            value = m.group(1)
            if rule == "generic-credential" and _PLACEHOLDER.match(value):
                return m.group(0)
            return m.group(0).replace(value, redact(value)) if rule != "private-key" else m.group(0)
        line = pattern.sub(_mask, line)
    return line


def run_builtin_secrets(root: Path) -> tuple[list[ScannerHit], ScannerRunInfo]:
    started = time.monotonic()
    hits: list[ScannerHit] = []
    for rel, abs_path in iter_repo_files(root):
        if not is_probably_text(abs_path) or abs_path.suffix.lower() in {".lock", ".svg", ".map", ".min.js"}:
            continue
        try:
            lines = abs_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for lineno, line in enumerate(lines, start=1):
            if len(line) > 4000:
                continue
            for rule, severity, pattern in _SECRET_PATTERNS:
                m = pattern.search(line)
                if not m:
                    continue
                value = m.group(1)
                if rule == "generic-credential" and _PLACEHOLDER.match(value):
                    continue
                hits.append(ScannerHit(
                    scanner="builtin-secrets", rule_id=rule, severity=severity,
                    message=f"Possible hard-coded secret ({rule})", file=rel,
                    start_line=lineno, end_line=lineno,
                    snippet=line.replace(value, redact(value)).strip()[:300],
                    cwe=["CWE-798"], category="secrets",
                ))
                break
            if len(hits) >= 300:
                break
    return hits, ScannerRunInfo(name="builtin-secrets", status="ok", version="1", hit_count=len(hits), took_ms=_ms(started))


def run_gitleaks(root: Path) -> tuple[list[ScannerHit], ScannerRunInfo]:
    started = time.monotonic()
    binary = shutil.which("gitleaks")
    if not binary:
        return [], ScannerRunInfo(name="gitleaks", status="unavailable", error="gitleaks not installed (brew install gitleaks); using built-in patterns")
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gitleaks.json"
        cmd = [binary, "detect", "--no-git", "--source", str(root), "--report-format", "json",
               "--report-path", str(report), "--redact", "--no-banner", "--exit-code", "0"]
        try:
            proc = _run(cmd)
        except subprocess.TimeoutExpired:
            return [], ScannerRunInfo(name="gitleaks", status="error", error="timed out", took_ms=_ms(started))
        try:
            data = json.loads(report.read_text() or "[]")
        except (OSError, json.JSONDecodeError):
            return [], ScannerRunInfo(name="gitleaks", status="error", error=_error_tail(proc.stderr), took_ms=_ms(started))
    hits = [
        ScannerHit(
            scanner="gitleaks", rule_id=str(item.get("RuleID", "secret")), severity="high",
            message=str(item.get("Description", "Hard-coded secret"))[:300], file=_rel(root, item.get("File", "")),
            start_line=int(item.get("StartLine") or 1), end_line=int(item.get("EndLine") or item.get("StartLine") or 1),
            snippet=str(item.get("Match", ""))[:300], cwe=["CWE-798"], category="secrets",
        )
        for item in data if isinstance(item, dict)
    ]
    return hits, ScannerRunInfo(name="gitleaks", status="ok", version=_version(binary, "version"), hit_count=len(hits), took_ms=_ms(started))


# ── Dependencies: osv-scanner or OSV.dev API ─────────────────────────────────


def run_osv_scanner(root: Path) -> tuple[list[ScannerHit], ScannerRunInfo]:
    started = time.monotonic()
    binary = shutil.which("osv-scanner")
    if not binary:
        return [], ScannerRunInfo(name="osv-scanner", status="unavailable", error="osv-scanner not installed (brew install osv-scanner)")
    try:
        proc = _run([binary, "scan", "source", "-r", "--format", "json", str(root)])
        if proc.returncode not in (0, 1) and not proc.stdout.strip().startswith("{"):
            proc = _run([binary, "--format", "json", "-r", str(root)])  # v1 CLI syntax
    except subprocess.TimeoutExpired:
        return [], ScannerRunInfo(name="osv-scanner", status="error", error="timed out", took_ms=_ms(started))
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return [], ScannerRunInfo(name="osv-scanner", status="error", error=_error_tail(proc.stderr), took_ms=_ms(started))
    hits = []
    for result in data.get("results", []) or []:
        source = _rel(root, ((result.get("source") or {}).get("path")) or "")
        lines = _safe_lines(root / source) if source else []
        for pkg in result.get("packages", []) or []:
            info = pkg.get("package") or {}
            name, version = info.get("name", "?"), info.get("version", "?")
            for vuln in pkg.get("vulnerabilities", []) or []:
                hits.append(_dep_hit("osv-scanner", vuln, name, version, source, lines))
    return hits, ScannerRunInfo(name="osv-scanner", status="ok", version=_version(binary, "--version"), hit_count=len(hits), took_ms=_ms(started))


_REQ_PIN = re.compile(r"^\s*([A-Za-z0-9_.\-\[\]]+?)\s*==\s*([A-Za-z0-9_.+\-]+)")
_GO_REQ = re.compile(r"^\s*(?:require\s+)?([a-z0-9.\-_/]+\.[a-z]{2,}/[^\s]+)\s+(v[0-9][^\s]*)")


def collect_pinned_dependencies(root: Path) -> list[dict]:
    deps: list[dict] = []
    for rel, abs_path in iter_repo_files(root):
        name = abs_path.name
        if re.fullmatch(r"requirements[^/]*\.txt", name):
            for i, line in enumerate(_safe_lines(abs_path), start=1):
                m = _REQ_PIN.match(line)
                if m:
                    deps.append({"ecosystem": "PyPI", "name": re.sub(r"\[.*\]", "", m.group(1)), "version": m.group(2), "file": rel, "line": i})
        elif name == "package-lock.json":
            try:
                data = json.loads(abs_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            for key, meta in (data.get("packages") or {}).items():
                if not key or not isinstance(meta, dict) or not meta.get("version"):
                    continue
                pkg = key.split("node_modules/")[-1]
                deps.append({"ecosystem": "npm", "name": pkg, "version": meta["version"], "file": rel, "line": 1})
        elif name == "go.mod":
            for i, line in enumerate(_safe_lines(abs_path), start=1):
                m = _GO_REQ.match(line)
                if m:
                    deps.append({"ecosystem": "Go", "name": m.group(1), "version": m.group(2), "file": rel, "line": i})
        if len(deps) > 3000:
            break
    return deps


def run_osv_api(root: Path) -> tuple[list[ScannerHit], ScannerRunInfo]:
    started = time.monotonic()
    if not ALLOW_NETWORK_LOOKUPS:
        return [], ScannerRunInfo(name="osv-api", status="skipped", error="network lookups disabled")
    deps = collect_pinned_dependencies(root)
    if not deps:
        return [], ScannerRunInfo(name="osv-api", status="ok", version="v1", hit_count=0, took_ms=_ms(started))
    hits: list[ScannerHit] = []
    detail_cache: dict[str, dict] = {}
    try:
        for chunk_start in range(0, len(deps), 500):
            chunk = deps[chunk_start:chunk_start + 500]
            resp = requests.post(
                "https://api.osv.dev/v1/querybatch",
                json={"queries": [{"package": {"name": d["name"], "ecosystem": d["ecosystem"]}, "version": d["version"]} for d in chunk]},
                timeout=60,
            )
            resp.raise_for_status()
            for dep, result in zip(chunk, resp.json().get("results", [])):
                for vuln in (result or {}).get("vulns", []) or []:
                    vid = vuln.get("id")
                    if vid and vid not in detail_cache and len(detail_cache) < 150:
                        d = requests.get(f"https://api.osv.dev/v1/vulns/{vid}", timeout=30)
                        detail_cache[vid] = d.json() if d.ok else {"id": vid}
                    detail = detail_cache.get(vid, {"id": vid})
                    lines = _safe_lines(root / dep["file"])
                    hit = _dep_hit("osv-api", detail, dep["name"], dep["version"], dep["file"], lines)
                    if dep["line"] > 1:
                        hit.start_line = hit.end_line = dep["line"]
                    hits.append(hit)
    except requests.RequestException as exc:
        return hits, ScannerRunInfo(name="osv-api", status="error", error=str(exc)[:300], hit_count=len(hits), took_ms=_ms(started))
    return hits, ScannerRunInfo(name="osv-api", status="ok", version="v1", hit_count=len(hits), took_ms=_ms(started))


def _dep_hit(scanner: str, vuln: dict, name: str, version: str, file: str, lines: list[str]) -> ScannerHit:
    vid = vuln.get("id", "OSV")
    aliases = [a for a in vuln.get("aliases", []) or [] if a.startswith("CVE-")]
    sev_raw = str(((vuln.get("database_specific") or {}).get("severity")) or "").upper()
    severity = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}.get(sev_raw, "medium")
    cwe = [c for c in ((vuln.get("database_specific") or {}).get("cwe_ids") or []) if str(c).startswith("CWE-")]
    line_no = _manifest_line(lines, name)
    direct = line_no is not None
    line_no = line_no or 1
    summary = vuln.get("summary") or vuln.get("details", "")[:200] or "Known vulnerability"
    return ScannerHit(
        scanner=scanner, rule_id=vid, severity=severity,
        message=f"{name}@{version}: {summary}" + (f" ({', '.join(aliases[:3])})" if aliases else ""),
        file=file, start_line=line_no, end_line=line_no,
        snippet=(lines[line_no - 1].strip()[:300] if lines and line_no <= len(lines) else ""),
        cwe=cwe, category="dependency",
        package=name, version=version,
        aliases=list(dict.fromkeys([vid, *(vuln.get("aliases") or [])])),
        fixed=_fixed_versions(vuln, name),
        direct=direct,
    )


def _manifest_line(lines: list[str], name: str) -> int | None:
    """Line declaring ``name`` (``name==1.0``, ``"name": "1.0"``, ``name v1.0``…), or None if it isn't declared.

    Exact-name match: substring matching put every transitive package on the first line that
    happened to contain its name (or on line 1), so unrelated packages looked like the same finding.
    """
    key = re.escape(_pkg_key(name)).replace("\\-", "[-_.]")
    pattern = re.compile(rf"""(?:^|["'\s/])({key})(?:["'\s=<>~!\[;@:,]|$)""", re.I)
    for i, line in enumerate(lines, start=1):
        if not line.lstrip().startswith("#") and pattern.search(line):
            return i
    return None


def _pkg_key(name: str) -> str:
    return re.sub(r"[-_.]+", "-", (name or "").lower())  # PyPI-style normalization; harmless elsewhere


def _fixed_versions(vuln: dict, name: str) -> list[str]:
    """Versions that fix ``vuln`` for package ``name`` (OSV ``affected[].ranges[].events[].fixed``)."""
    affected = vuln.get("affected") or []
    mine = [a for a in affected if _pkg_key(((a.get("package") or {}).get("name")) or "") == _pkg_key(name)] or affected
    out: list[str] = []
    for a in mine:
        for rng in a.get("ranges") or []:
            for ev in rng.get("events") or []:
                if ev.get("fixed"):
                    out.append(str(ev["fixed"]))
    return list(dict.fromkeys(out))


# ── orchestration ────────────────────────────────────────────────────────────


# Files inside the (untrusted) repo that tell scanners what to skip. A malicious
# or careless repo can use them to hide code from SAST/secret scanning.
SCANNER_CONTROL_FILES = {".semgrepignore", ".gitleaksignore", ".gitleaks.toml", "gitleaks.toml", ".semgrep.yml"}


def neutralize_scanner_controls(root: Path, *, owned: bool) -> list[str]:
    """Remove (owned clone) or report (local repo) in-repo scanner ignore/config files."""
    notes: list[str] = []
    for rel, abs_path in iter_repo_files(root):
        if abs_path.name in SCANNER_CONTROL_FILES:
            if owned:
                abs_path.unlink(missing_ok=True)
                notes.append(f"Removed in-repo scanner control file {rel} before scanning so it could not hide code.")
            else:
                notes.append(f"Repository contains scanner control file {rel}; it may have excluded code from scanning (local repo left unmodified).")
    return notes


def run_all_scanners(root: Path, *, owned: bool = False) -> tuple[list[ScannerHit], list[ScannerRunInfo], list[str]]:
    hits: list[ScannerHit] = []
    runs: list[ScannerRunInfo] = []
    notes = neutralize_scanner_controls(root, owned=owned)

    for fn in (run_semgrep,):
        h, info = fn(root)
        hits += h
        runs.append(info)

    h, info = run_gitleaks(root)
    runs.append(info)
    if info.status == "ok":
        hits += h
    else:
        h2, info2 = run_builtin_secrets(root)
        hits += h2
        runs.append(info2)

    h, info = run_osv_scanner(root)
    runs.append(info)
    if info.status == "ok":
        hits += h
    else:
        h2, info2 = run_osv_api(root)
        hits += h2
        runs.append(info2)

    hits = _dedupe(hits)
    for hit in hits:
        hit.snippet = redact_line(hit.snippet)
    hits.sort(key=lambda h: (-SEVERITY_ORDER.get(h.severity, 0), h.file, h.start_line))
    for i, hit in enumerate(hits, start=1):
        hit.id = f"S{i}"
    return hits, runs, notes


def _dedupe(hits: list[ScannerHit]) -> list[ScannerHit]:
    seen: set[tuple] = set()
    out = []
    for h in hits:
        key = (h.file, h.start_line, h.rule_id)
        if key not in seen:
            seen.add(key)
            out.append(h)
    return out


def _rel(root: Path, path: str) -> str:
    p = Path(path)
    try:
        return p.resolve().relative_to(root.resolve()).as_posix() if p.is_absolute() else normalize_rel(p.as_posix())
    except ValueError:
        return p.as_posix()


def _safe_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)
