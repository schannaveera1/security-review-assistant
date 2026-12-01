"""Run store: background review jobs with a persisted, replayable event log.

Event shapes (all carry ``seq`` and ``ts``):

  run_started  {id, repo_url, ref, documents}
  stage        {stage, status: started|done|error|skipped, took_ms?, summary?, model?, effort?, usage?}
  inventory    {data}
  scanner      {data: ScannerRunInfo}
  tool_call    {agent, step, tool, args}
  tool_result  {agent, step, tool, status, output, took_ms}
  thinking     {agent, text}            — summarized reasoning
  agent_output {agent, data}            — each agent's structured output
  discarded    {agent, title, reason}   — finding rejected by evidence validation
  warning      {agent?, message}
  result       {report}                 — FinalReport
  error        {message}
  done         {status}
"""

from __future__ import annotations

import json
import secrets
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from reviewer.config import DATA_DIR, KEEP_WORKSPACES, MAX_CONCURRENT_RUNS
from reviewer.llm import LLMClient
from reviewer.pipeline import ReviewInputs, run_review
from reviewer.render import render_markdown

RUNS_DIR = DATA_DIR / "runs"
WORKSPACES_DIR = DATA_DIR / "workspaces"


@dataclass
class Run:
    id: str
    meta: dict[str, Any]
    dir: Path
    status: str = "queued"  # queued | running | done | error
    events: list[dict] = field(default_factory=list)
    report: dict | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)

    def append(self, event: dict) -> None:
        with self.lock:
            event = {**event, "seq": len(self.events), "ts": time.time()}
            self.events.append(event)
            with (self.dir / "events.jsonl").open("a") as fh:
                fh.write(json.dumps(event, default=str) + "\n")

    def events_from(self, seq: int) -> list[dict]:
        with self.lock:
            return self.events[seq:]

    @property
    def finished(self) -> bool:
        return self.status in {"done", "error"}

    def summary(self) -> dict:
        report = self.report or {}
        return {
            "id": self.id, "status": self.status, **self.meta,
            "overall_risk": report.get("overall_risk"),
            "severity_counts": report.get("severity_counts"),
            "finding_count": len(report.get("findings", [])) if report else None,
        }


class RunStore:
    def __init__(self, client_factory: Callable[[], LLMClient]):
        self.client_factory = client_factory
        self.runs: dict[str, Run] = {}
        self._pool = ThreadPoolExecutor(max_workers=MAX_CONCURRENT_RUNS, thread_name_prefix="review")
        RUNS_DIR.mkdir(parents=True, exist_ok=True)
        self._load_existing()

    def _load_existing(self) -> None:
        for d in sorted(RUNS_DIR.iterdir()) if RUNS_DIR.exists() else []:
            meta_path = d / "meta.json"
            if not meta_path.exists():
                continue
            try:
                meta = json.loads(meta_path.read_text())
                events = [json.loads(l) for l in (d / "events.jsonl").read_text().splitlines() if l.strip()] if (d / "events.jsonl").exists() else []
                report = json.loads((d / "report.json").read_text()) if (d / "report.json").exists() else None
            except (OSError, json.JSONDecodeError):
                continue
            status = meta.pop("status", "error")
            if status not in {"done", "error"}:
                status = "error"  # interrupted by a restart
            run = Run(id=d.name, meta=meta, dir=d, status=status, events=events, report=report)
            self.runs[run.id] = run

    def list(self) -> list[dict]:
        return sorted((r.summary() for r in self.runs.values()), key=lambda s: s.get("created_at", 0), reverse=True)

    def get(self, run_id: str) -> Run | None:
        return self.runs.get(run_id)

    def create(self, inputs: ReviewInputs) -> Run:
        run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
        d = RUNS_DIR / run_id
        d.mkdir(parents=True)
        meta = {
            "created_at": time.time(),
            "repo_url": inputs.repo_url or inputs.repo_path,
            "repo_ref": inputs.repo_ref,
            "documents": [doc.filename for doc in (inputs.erd, inputs.prd) if doc],
        }
        run = Run(id=run_id, meta=meta, dir=d)
        self.runs[run_id] = run
        self._write_meta(run)
        run.append({"type": "run_started", "id": run_id, **meta})
        self._pool.submit(self._execute, run, inputs)
        return run

    def _write_meta(self, run: Run) -> None:
        (run.dir / "meta.json").write_text(json.dumps({**run.meta, "status": run.status}))

    def _execute(self, run: Run, inputs: ReviewInputs) -> None:
        run.status = "running"
        self._write_meta(run)
        workspace = WORKSPACES_DIR / run.id
        try:
            report = run_review(inputs, client=self.client_factory(), workspace=workspace, emit=run.append, keep_workspace=KEEP_WORKSPACES)
            data = report.model_dump()
            (run.dir / "report.json").write_text(json.dumps(data, indent=2))
            (run.dir / "report.md").write_text(render_markdown(report))
            run.report = data
            run.append({"type": "result", "report": data})
            run.status = "done"
        except Exception as exc:
            run.append({"type": "error", "message": f"{type(exc).__name__}: {exc}"})
            run.status = "error"
        finally:
            if not KEEP_WORKSPACES:
                shutil.rmtree(workspace, ignore_errors=True)
            self._write_meta(run)
            run.append({"type": "done", "status": run.status})
