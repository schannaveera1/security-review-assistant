"""Show a finished command-line review in the web UI.

Usage:  uv run python scripts/import_run.py out-teamledger
Then (re)start the web app; the review appears in its run list.
"""
from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from reviewer.config import DATA_DIR  # noqa: E402


def main(out_dir: str) -> None:
    src = Path(out_dir).resolve()
    report_path, events_path = src / "report.json", src / "events.jsonl"
    if not events_path.exists():
        sys.exit(f"{events_path} not found — is this a review output folder?")
    report = json.loads(report_path.read_text()) if report_path.exists() else None

    started = events_path.stat().st_ctime
    run_id = time.strftime("%Y%m%d-%H%M%S", time.localtime(started)) + "-cli-" + src.name
    dest = DATA_DIR / "runs" / run_id
    if dest.exists():
        sys.exit(f"already imported: {dest}")
    dest.mkdir(parents=True)

    prov = (report or {}).get("provenance") or {}
    meta = {
        "created_at": started,
        "repo_url": prov.get("repo_url") or src.name,
        "repo_ref": prov.get("repo_ref"),
        "documents": [d.get("filename") for d in prov.get("documents", []) if d.get("filename")],
        "status": "done" if report else "error",
        "source": "cli",
    }
    events = [json.loads(line) for line in events_path.read_text().splitlines() if line.strip()]
    events.insert(0, {"type": "run_started", "id": run_id, **{k: meta[k] for k in ("created_at", "repo_url", "repo_ref", "documents")}})
    if report:
        events.append({"type": "result", "report": report})
    else:
        events.append({"type": "error", "message": "The command-line run did not finish (no report.json)."})
    events.append({"type": "done", "status": meta["status"]})

    with (dest / "events.jsonl").open("w") as fh:
        for seq, ev in enumerate(events):
            fh.write(json.dumps({**ev, "seq": seq, "ts": ev.get("ts", started)}, default=str) + "\n")
    (dest / "meta.json").write_text(json.dumps(meta))
    for name in ("report.json", "report.md"):
        if (src / name).exists():
            shutil.copy(src / name, dest / name)
    print(f"imported → {dest}\nrestart the web app to see it: uv run uvicorn api.server:app --port 8100")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
