"""Deterministic repository inventory — the "gather" step before any LLM reads code.

Produces a compact, factual map of the repo (languages, manifests, frameworks,
IaC, candidate entry points, security-keyword hotspots) so the architecture
and code-scan agents start from facts instead of exploring blind.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .files import is_probably_text, iter_repo_files

LANGUAGE_BY_EXT = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".go": "Go", ".java": "Java", ".kt": "Kotlin",
    ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".rs": "Rust", ".swift": "Swift", ".scala": "Scala",
    ".c": "C", ".h": "C", ".cpp": "C++", ".cc": "C++", ".hpp": "C++", ".m": "Objective-C",
    ".sh": "Shell", ".sql": "SQL", ".tf": "Terraform", ".vue": "Vue", ".svelte": "Svelte",
}
MANIFEST_NAMES = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "requirements.txt",
    "requirements-dev.txt", "pyproject.toml", "poetry.lock", "uv.lock", "Pipfile", "Pipfile.lock",
    "setup.py", "go.mod", "go.sum", "pom.xml", "build.gradle", "build.gradle.kts", "Gemfile",
    "Gemfile.lock", "Cargo.toml", "Cargo.lock", "composer.json", "composer.lock",
}
FRAMEWORK_MARKERS = {
    "flask": "Flask", "django": "Django", "fastapi": "FastAPI", "starlette": "Starlette",
    "express": "Express", "koa": "Koa", "@nestjs/core": "NestJS", "next": "Next.js",
    "react": "React", "vue": "Vue", "@angular/core": "Angular", "spring-boot": "Spring Boot",
    "gin-gonic/gin": "Gin", "labstack/echo": "Echo", "gorilla/mux": "Gorilla mux", "rails": "Rails",
    "laravel/framework": "Laravel", "sqlalchemy": "SQLAlchemy", "prisma": "Prisma",
    "sequelize": "Sequelize", "mongoose": "Mongoose", "jsonwebtoken": "jsonwebtoken",
    "pyjwt": "PyJWT", "passport": "Passport", "boto3": "boto3", "aws-sdk": "AWS SDK",
    "graphql": "GraphQL", "celery": "Celery", "redis": "Redis", "psycopg2": "PostgreSQL driver",
    "symfony/framework-bundle": "Symfony", "grpcio": "gRPC", "google.golang.org/grpc": "gRPC", "@grpc/grpc-js": "gRPC",
}
_ROUTE_PATTERNS = [
    ("python", re.compile(r"@\w+\.(?:route|get|post|put|patch|delete|api_route|websocket)\(\s*['\"]([^'\"]*)")),
    ("python", re.compile(r"\b(?:path|re_path|url)\(\s*r?['\"]([^'\"]*)['\"]")),
    ("js", re.compile(r"\b(?:app|router|server|api)\.(?:get|post|put|patch|delete|all|use)\(\s*['\"`]([^'\"`]*)")),
    ("java", re.compile(r"@(?:Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?\"?([^\")]*)")),
    ("go", re.compile(r"\.(?:HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE)\(\s*\"([^\"]*)")),
    ("ruby", re.compile(r"^\s*(?:get|post|put|patch|delete)\s+['\"]([^'\"]+)")),
]
_HOTSPOT_PATTERNS = {
    "authentication": re.compile(r"\b(?:login|logout|authenticate|password|passwd|session|jwt|oauth|saml|mfa|totp)\b", re.I),
    "authorization": re.compile(r"\b(?:is_admin|isAdmin|role|permission|authorize|acl|policy|owner_id|tenant)\b", re.I),
    "crypto": re.compile(r"\b(?:md5|sha1|hashlib|bcrypt|argon2|pbkdf2|encrypt|decrypt|cipher|AES|RSA|random\.random|Math\.random)\b"),
    "command_exec": re.compile(r"\b(?:subprocess|os\.system|popen|exec\(|eval\(|child_process|Runtime\.getRuntime|shell=True)"),
    "sql": re.compile(r"(?:execute\(\s*f?['\"]|\.raw\(|SELECT\s.+\sFROM\s|INSERT\s+INTO|cursor\.execute)", re.I),
    "deserialization": re.compile(r"\b(?:pickle\.loads?|yaml\.load\(|marshal\.loads|ObjectInputStream|unserialize\(|jsonpickle)"),
    "file_io": re.compile(r"\b(?:open\(|send_file|sendFile|readFile|path\.join|os\.path\.join|FileInputStream)\b"),
    "outbound_http": re.compile(r"\b(?:requests\.(?:get|post)|urllib|fetch\(|axios|http\.Get|HttpClient|urlopen)\b"),
    "secrets_config": re.compile(r"\b(?:SECRET|API_KEY|PRIVATE_KEY|ACCESS_KEY|TOKEN)\b"),
}
_IAC_RE = re.compile(r"(?:^|/)(?:Dockerfile[^/]*|docker-compose[^/]*\.ya?ml|[^/]+\.tf|Chart\.yaml|kustomization\.ya?ml|serverless\.ya?ml|\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.yml|Jenkinsfile)$")
_CONFIG_RE = re.compile(r"(?:^|/)(?:\.env[^/]*|[^/]*settings[^/]*\.py|config[^/]*\.(?:py|js|ts|json|ya?ml|toml)|application[^/]*\.(?:ya?ml|properties)|[^/]+\.ini|nginx[^/]*\.conf)$", re.I)

MAX_TREE_PATHS = 600
MAX_ROUTES = 250
MAX_HOTSPOT_FILES = 80


@dataclass
class Inventory:
    file_count: int = 0
    text_file_count: int = 0
    total_lines: int = 0
    languages: dict[str, int] = field(default_factory=dict)
    manifests: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    iac_files: list[str] = field(default_factory=list)
    config_files: list[str] = field(default_factory=list)
    candidate_routes: list[dict] = field(default_factory=list)
    hotspot_files: list[dict] = field(default_factory=list)
    tree: list[str] = field(default_factory=list)
    tree_truncated: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    def to_prompt(self, *, include_tree: bool = True, budget=None) -> str:
        data = self.to_dict()
        if not include_tree:
            data.pop("tree", None)
        if budget is not None:
            if "tree" in data and len(data["tree"]) > budget.tree_paths:
                data["tree"] = data["tree"][: budget.tree_paths]
                data["tree_truncated"] = True
            data["candidate_routes"] = data["candidate_routes"][: budget.routes]
            data["hotspot_files"] = data["hotspot_files"][: budget.hotspots]
            for key in ("manifests", "iac_files", "config_files"):
                data[key] = data[key][:40]
        return json.dumps(data, ensure_ascii=False)


def build_inventory(root: Path) -> Inventory:
    inv = Inventory()
    lang_lines: Counter[str] = Counter()
    hotspot_scores: dict[str, Counter[str]] = {}
    manifests_text: list[str] = []

    for rel, abs_path in iter_repo_files(root):
        inv.file_count += 1
        if len(inv.tree) < MAX_TREE_PATHS:
            inv.tree.append(rel)
        else:
            inv.tree_truncated = True
        name = abs_path.name
        if name in MANIFEST_NAMES:
            inv.manifests.append(rel)
        if _IAC_RE.search(rel):
            inv.iac_files.append(rel)
        elif _CONFIG_RE.search(rel):
            inv.config_files.append(rel)
        if not is_probably_text(abs_path):
            continue
        inv.text_file_count += 1
        try:
            text = abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        inv.total_lines += len(lines)
        lang = LANGUAGE_BY_EXT.get(abs_path.suffix.lower())
        if lang:
            lang_lines[lang] += len(lines)
        if name in {"package.json", "requirements.txt", "pyproject.toml", "go.mod", "pom.xml", "build.gradle", "Gemfile", "composer.json", "Pipfile"}:
            manifests_text.append(text.lower())
        if not lang or lang in {"SQL", "Terraform"}:
            continue
        _scan_routes(rel, lines, inv)
        scores = Counter()
        for label, pattern in _HOTSPOT_PATTERNS.items():
            n = sum(1 for line in lines if len(line) < 2000 and pattern.search(line))
            if n:
                scores[label] = n
        if scores:
            hotspot_scores[rel] = scores

    inv.languages = dict(lang_lines.most_common())
    blob = "\n".join(manifests_text)
    inv.frameworks = sorted({label for marker, label in FRAMEWORK_MARKERS.items() if re.search(rf"(?:^|[\"'\s/]){re.escape(marker)}[\"'\s=<>~^@\[]", blob, re.M)})
    ranked = sorted(hotspot_scores.items(), key=lambda kv: (len(kv[1]), sum(kv[1].values())), reverse=True)
    inv.hotspot_files = [
        {"file": rel, "signals": dict(scores.most_common())} for rel, scores in ranked[:MAX_HOTSPOT_FILES]
    ]
    return inv


def _scan_routes(rel: str, lines: list[str], inv: Inventory) -> None:
    if len(inv.candidate_routes) >= MAX_ROUTES:
        return
    for lineno, line in enumerate(lines, start=1):
        if len(line) > 1000:
            continue
        for _family, pattern in _ROUTE_PATTERNS:
            m = pattern.search(line)
            if m:
                inv.candidate_routes.append({"file": rel, "line": lineno, "route": m.group(1)[:200], "code": line.strip()[:200]})
                if len(inv.candidate_routes) >= MAX_ROUTES:
                    return
                break
