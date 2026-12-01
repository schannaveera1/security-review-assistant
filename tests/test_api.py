"""API: job creation, validation, SSE replay, report download (fake LLM, offline scanners)."""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from reviewer.ingest import scanners as scanners_mod
from reviewer.schemas import CodeScanResult, DesignReview

from .fakes import FakeClient, final
from .test_pipeline import _arch

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def api(tmp_path: Path, monkeypatch):
    repo = tmp_path / "repo"
    shutil.copytree(FIXTURES / "vuln_app", repo)
    monkeypatch.setattr("api.runs.RUNS_DIR", tmp_path / "runs")
    monkeypatch.setattr("api.runs.WORKSPACES_DIR", tmp_path / "ws")
    monkeypatch.setattr("api.server.ALLOW_LOCAL_REPOS", True)
    monkeypatch.setattr("reviewer.ingest.repo.ALLOW_LOCAL_REPOS", True)

    def offline_scanners(root, owned=False):
        hits, info = scanners_mod.run_builtin_secrets(root)
        for i, h in enumerate(hits, start=1):
            h.id = f"S{i}"
        return hits, [info], []

    monkeypatch.setattr("reviewer.pipeline.run_all_scanners", offline_scanners)

    def factory():
        return FakeClient({
            "architecture": [final(_arch())],
            "code_scan": [final(CodeScanResult(summary="ok", findings=[], scanner_dispositions=[], coverage_notes=[]))],
            "design_review": [final(DesignReview(summary="ok", threats=[], findings=[], requirement_coverage=[], open_questions=[]))],
            "lead_review": [lambda req: (_ for _ in ()).throw(RuntimeError("lead offline"))],
        })

    from api.server import create_app

    return TestClient(create_app(client_factory=factory)), repo


def _wait(client: TestClient, run_id: str) -> dict:
    for _ in range(200):
        data = client.get(f"/api/reviews/{run_id}").json()
        if data["status"] in {"done", "error"}:
            return data
        time.sleep(0.05)
    raise AssertionError("run did not finish")


def test_review_lifecycle_and_sse_replay(api):
    client, repo = api
    resp = client.post("/api/reviews", data={"repo_path": str(repo), "prd_text": ""})
    assert resp.status_code == 202
    run_id = resp.json()["id"]
    data = _wait(client, run_id)
    assert data["status"] == "done" and data["report"]["findings"]

    with client.stream("GET", f"/api/reviews/{run_id}/events") as stream:
        events = [json.loads(line[6:]) for line in stream.iter_lines() if line.startswith("data: ")]
    types = [e["type"] for e in events]
    assert types[0] == "run_started" and types[-1] == "done" and "result" in types
    assert [e["seq"] for e in events] == list(range(len(events)))

    # Resume from the middle with Last-Event-ID.
    mid = len(events) // 2
    with client.stream("GET", f"/api/reviews/{run_id}/events", headers={"Last-Event-ID": str(mid)}) as stream:
        tail = [json.loads(line[6:]) for line in stream.iter_lines() if line.startswith("data: ")]
    assert tail[0]["seq"] == mid + 1

    md = client.get(f"/api/reviews/{run_id}/report.md")
    assert md.status_code == 200 and "Security Review Report" in md.text
    assert any(r["id"] == run_id for r in client.get("/api/reviews").json())


@pytest.mark.parametrize("form,detail", [
    ({"repo_url": "https://evil.example/org/repo"}, "not allowed"),
    ({"repo_url": "https://github.com/org/repo", "repo_ref": "--upload-pack=x"}, "invalid git ref"),
    ({"repo_url": "https://github.com/org/repo", "effort": "ludicrous"}, "effort"),
    ({"repo_url": "https://github.com/org/repo", "model": "bad model; rm -rf"}, "model"),
    ({"repo_url": "https://github.com/org/repo", "asvs_level": "7"}, "asvs_level"),
])
def test_rejects_bad_input(api, form, detail):
    client, _ = api
    resp = client.post("/api/reviews", data=form)
    assert resp.status_code == 422 and detail in resp.text


def test_rejects_bad_document_upload(api):
    client, repo = api
    resp = client.post("/api/reviews", data={"repo_path": str(repo)}, files={"erd_file": ("erd.exe", b"MZ", "application/octet-stream")})
    assert resp.status_code == 422 and "unsupported" in resp.text


def test_health_and_unknown_run(api):
    client, _ = api
    health = client.get("/api/health").json()
    from reviewer import config

    assert health["llm"]["provider"] == config.PROVIDER and health["agents"]["lead_review"]["model"] == config.DEFAULT_MODEL
    assert client.get("/api/reviews/nope").status_code == 404
    assert health["asvs"]["available"] is False and "fetch_asvs.py" in health["asvs"]["hint"]


def test_cli_run_import_shows_in_ui(api, tmp_path: Path, monkeypatch):
    """scripts/import_run.py turns a command-line output folder into a run the web app lists and replays."""
    import importlib.util

    client, repo = api
    run_id = client.post("/api/reviews", data={"repo_path": str(repo)}).json()["id"]
    _wait(client, run_id)
    ui_run = tmp_path / "runs" / run_id

    # Fake a CLI output folder from that run: CLI logs carry no seq/ts and no run_started/result/done.
    out = tmp_path / "out-cli"
    out.mkdir()
    shutil.copy(ui_run / "report.json", out / "report.json")
    raw = [json.loads(l) for l in (ui_run / "events.jsonl").read_text().splitlines()]
    cli_events = [{k: v for k, v in e.items() if k not in ("seq", "ts")} for e in raw if e["type"] not in ("run_started", "result", "done")]
    (out / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in cli_events))

    spec = importlib.util.spec_from_file_location("import_run", Path(__file__).parent.parent / "scripts" / "import_run.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "DATA_DIR", tmp_path)
    mod.main(str(out))

    from api.server import create_app
    fresh = TestClient(create_app(client_factory=lambda: None))      # a restarted server loads it from disk
    runs = {r["id"]: r for r in fresh.get("/api/reviews").json()}
    imported = next(r for r in runs.values() if r["id"].endswith("-cli-out-cli"))
    assert imported["status"] == "done" and imported["finding_count"] is not None
    detail = fresh.get(f"/api/reviews/{imported['id']}").json()
    assert detail["report"]["overall_risk"] == json.loads((out / "report.json").read_text())["overall_risk"]
    events = [json.loads(l) for l in (tmp_path / "runs" / imported["id"] / "events.jsonl").read_text().splitlines()]
    assert events[0]["type"] == "run_started" and events[-1] == {**events[-1], "type": "done", "status": "done"}
    assert [e["seq"] for e in events] == list(range(len(events)))
