"""Download the OWASP Cheat Sheet Series (Markdown) for hypothesis generation.

    uv run python scripts/fetch_cheatsheets.py              # latest from github.com/OWASP/CheatSheetSeries
    uv run python scripts/fetch_cheatsheets.py --dir ~/src/CheatSheetSeries/cheatsheets   # import a local copy

Only ``cheatsheets/*.md`` files are read from the archive (by name, into memory);
nothing else from the download is written to disk.
© OWASP Foundation, licensed CC BY-SA 4.0.
"""

from __future__ import annotations

import argparse
import io
import re
import sys
import tarfile
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from reviewer.config import CHEATSHEETS_DIR  # noqa: E402
from reviewer.knowledge import cheatsheet_chunks  # noqa: E402

TARBALL = "https://codeload.github.com/OWASP/CheatSheetSeries/tar.gz/refs/heads/master"
_MEMBER = re.compile(r"^[^/]+/cheatsheets/([A-Za-z0-9_\-]+\.md)$")
MAX_FILE_BYTES = 2 * 1024 * 1024


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", type=Path, help="import .md files from a local cheatsheets directory instead of downloading")
    args = ap.parse_args()

    files: dict[str, bytes] = {}
    if args.dir:
        for p in sorted(args.dir.expanduser().glob("*.md")):
            if re.fullmatch(r"[A-Za-z0-9_\-]+\.md", p.name) and p.stat().st_size <= MAX_FILE_BYTES:
                files[p.name] = p.read_bytes()
        source = str(args.dir)
    else:
        print(f"downloading {TARBALL} …")
        resp = requests.get(TARBALL, headers={"User-Agent": "security-review-assistant"}, timeout=180)
        resp.raise_for_status()
        with tarfile.open(fileobj=io.BytesIO(resp.content), mode="r:gz") as tar:
            for member in tar:
                m = _MEMBER.match(member.name)
                if not m or not member.isfile() or member.size > MAX_FILE_BYTES:
                    continue
                fh = tar.extractfile(member)
                if fh:
                    files[m.group(1)] = fh.read()
        source = TARBALL
    if not files:
        raise SystemExit("✗ no cheat sheet .md files found")

    CHEATSHEETS_DIR.mkdir(parents=True, exist_ok=True)
    for old in CHEATSHEETS_DIR.glob("*.md"):
        old.unlink()
    chunks = 0
    for name, data in files.items():
        dest = CHEATSHEETS_DIR / name
        dest.write_bytes(data)
        chunks += len(cheatsheet_chunks(dest))
    (CHEATSHEETS_DIR / "SOURCE.txt").write_text(
        f"OWASP Cheat Sheet Series\nSource: {source}\nFiles: {len(files)}\n\n"
        "© OWASP Foundation. Licensed under Creative Commons Attribution-ShareAlike 4.0 (CC BY-SA 4.0).\n"
    )
    print(f"✓ installed {len(files)} cheat sheets ({chunks} searchable sections) → {CHEATSHEETS_DIR}")
    for name in sorted(files)[:8]:
        print(f"    {name}")
    print("    …")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
