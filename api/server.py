"""FastAPI server: review job API + the built React app.

    uv run uvicorn api.server:app --port 8100

Intended for local / internal use. It clones arbitrary allow-listed repos and
runs LLM work on request, so do not expose it publicly without adding
authentication in front of it.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from reviewer.config import ALLOW_LOCAL_REPOS, AGENTS, ALLOWED_GIT_HOSTS, DEFAULT_MODEL, MAX_DOC_BYTES, PROJECT_ROOT, PROVIDER, agent_settings
from reviewer.ingest.documents import DocumentError, load_document, load_text_document
from reviewer.ingest.repo import RepoError, validate_ref, validate_repo_url
from reviewer.pipeline import ReviewInputs

from .runs import RunStore

FRONTEND_DIR = PROJECT_ROOT / "frontend" / "dist"
_EFFORTS = {"low", "medium", "high", "xhigh", "max"}
_OLLAMA_MODEL_RE = re.compile(r"^[A-Za-z0-9][\w.\-:/]{0,120}$")


def _default_client():
    from reviewer.llm import make_client

    return make_client()


def create_app(client_factory=_default_client) -> FastAPI:
    app = FastAPI(title="Security Review Assistant")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[o for o in (os.environ.get("CORS_ORIGINS") or "http://localhost:5173,http://127.0.0.1:5173").split(",") if o],
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )
    store = RunStore(client_factory)
    app.state.store = store
    app.state.health_client = None

    @app.get("/api/health")
    def health():
        llm: dict = {"provider": PROVIDER, "model": DEFAULT_MODEL}
        if PROVIDER == "anthropic":
            llm["credentials"] = bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))
            llm["ready"] = llm["credentials"]
        else:
            client = app.state.health_client
            if client is None:
                client = app.state.health_client = client_factory()
            llm.update(client.health(DEFAULT_MODEL) if hasattr(client, "health") else {"reachable": True, "model_available": True})
            llm["ready"] = bool(llm.get("reachable") and llm.get("model_available"))
        return {
            "ok": True,
            "llm": llm,
            "asvs": _asvs_status(),
            "cheatsheets": _cheatsheet_status(),
            "scanners": {name: bool(shutil.which(name)) for name in ("semgrep", "gitleaks", "osv-scanner")},
            "allowed_git_hosts": list(ALLOWED_GIT_HOSTS),
            "allow_local_repos": ALLOW_LOCAL_REPOS,
            "agents": {a: {"model": s.model, "effort": s.effort, "max_turns": s.max_turns} for a in AGENTS for s in [agent_settings(a)]},
        }

    @app.get("/api/reviews")
    def list_reviews():
        return store.list()

    @app.post("/api/reviews", status_code=202)
    async def create_review(
        repo_url: str = Form(""),
        repo_ref: str = Form(""),
        repo_path: str = Form(""),
        erd_text: str = Form(""),
        prd_text: str = Form(""),
        model: str = Form(""),
        effort: str = Form(""),
        asvs_level: str = Form(""),
        hypotheses: str = Form(""),
        erd_file: UploadFile | None = File(None),
        prd_file: UploadFile | None = File(None),
    ):
        try:
            if repo_path:
                if not ALLOW_LOCAL_REPOS:
                    raise HTTPException(422, "local repository paths are disabled on this server")
                url = None
            else:
                url = validate_repo_url(repo_url)
            ref = validate_ref(repo_ref or None)
            erd = await _doc("erd", erd_file, erd_text)
            prd = await _doc("prd", prd_file, prd_text)
        except (RepoError, DocumentError) as exc:
            raise HTTPException(422, str(exc)) from exc
        if effort and effort not in _EFFORTS:
            raise HTTPException(422, f"effort must be one of {sorted(_EFFORTS)}")
        if model and PROVIDER == "anthropic" and not model.startswith("claude-"):
            raise HTTPException(422, "model must be a Claude model ID")
        if model and PROVIDER == "ollama" and not _OLLAMA_MODEL_RE.match(model):
            raise HTTPException(422, "model must be an Ollama model name such as gemma4:12b")
        if asvs_level and asvs_level not in {"0", "1", "2", "3"}:
            raise HTTPException(422, "asvs_level must be 0, 1, 2 or 3")
        override = {k: v for k, v in (("model", model), ("effort", effort)) if v}
        inputs = ReviewInputs(
            repo_url=url, repo_ref=ref, repo_path=repo_path or None, erd=erd, prd=prd,
            model_overrides={a: override for a in AGENTS} if override else {},
            asvs_level=int(asvs_level) if asvs_level else None,
            hypotheses=False if hypotheses.lower() in {"0", "false", "off", "no"} else None,
        )
        run = store.create(inputs)
        return {"id": run.id}

    @app.get("/api/reviews/{run_id}")
    def get_review(run_id: str):
        run = _get(store, run_id)
        return {**run.summary(), "report": run.report}

    @app.get("/api/reviews/{run_id}/report.md", response_class=PlainTextResponse)
    def report_markdown(run_id: str):
        run = _get(store, run_id)
        path = run.dir / "report.md"
        if not path.exists():
            raise HTTPException(404, "report not ready")
        return PlainTextResponse(path.read_text(), headers={"Content-Disposition": f'attachment; filename="security-review-{run_id}.md"'})

    @app.get("/api/reviews/{run_id}/events")
    async def review_events(run_id: str, request: Request, since: int = 0):
        run = _get(store, run_id)
        last = request.headers.get("last-event-id")
        start = int(last) + 1 if last and last.isdigit() else max(0, since)

        async def stream():
            seq = start
            idle = 0
            while True:
                batch = run.events_from(seq)
                for ev in batch:
                    yield f"id: {ev['seq']}\ndata: {json.dumps(ev, default=str)}\n\n"
                seq += len(batch)
                if run.finished and not run.events_from(seq):
                    break
                if await request.is_disconnected():
                    break
                idle = 0 if batch else idle + 1
                if idle and idle % 60 == 0:
                    yield ": keep-alive\n\n"
                await asyncio.sleep(0.25)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    # ── SPA ──
    if FRONTEND_DIR.exists():
        app.mount("/assets", StaticFiles(directory=FRONTEND_DIR / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str):
            candidate = (FRONTEND_DIR / path).resolve()
            if path and candidate.is_file() and FRONTEND_DIR.resolve() in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(FRONTEND_DIR / "index.html")

    return app


def _cheatsheet_status() -> dict:
    from reviewer.config import CHEATSHEETS_DIR, HYPOTHESIS_ENABLED

    n = len(list(CHEATSHEETS_DIR.glob("*.md"))) if CHEATSHEETS_DIR.exists() else 0
    return {"hypotheses_enabled": HYPOTHESIS_ENABLED, "count": n,
            **({} if n else {"hint": "uv run python scripts/fetch_cheatsheets.py"})}


def _asvs_status() -> dict:
    from reviewer.asvs import AsvsError, load_catalog
    from reviewer.config import ASVS_ENABLED, ASVS_LEVEL

    try:
        cat = load_catalog()
    except AsvsError as exc:
        return {"enabled": ASVS_ENABLED, "available": False, "error": str(exc)}
    if cat is None:
        return {"enabled": ASVS_ENABLED, "available": False, "default_level": ASVS_LEVEL,
                "hint": "uv run python scripts/fetch_asvs.py"}
    return {"enabled": ASVS_ENABLED, "available": True, "version": cat.version, "default_level": ASVS_LEVEL,
            "counts_by_level": cat.counts_by_level()}


async def _doc(role: str, upload: UploadFile | None, text: str):
    if upload is not None and upload.filename:
        data = await upload.read(MAX_DOC_BYTES + 1)
        return load_document(role, Path(upload.filename).name, data)
    if text.strip():
        return load_text_document(role, text)
    return None


def _get(store: RunStore, run_id: str):
    run = store.get(run_id)
    if run is None:
        raise HTTPException(404, "review not found")
    return run


app = create_app()
