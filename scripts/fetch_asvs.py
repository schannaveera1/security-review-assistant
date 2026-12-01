"""Download the official OWASP ASVS requirement export and install it for reviews.

    uv run python scripts/fetch_asvs.py                 # latest release from github.com/OWASP/ASVS
    uv run python scripts/fetch_asvs.py --tag v4.0.3    # a specific release
    uv run python scripts/fetch_asvs.py --file ~/Downloads/asvs.json   # import a file you downloaded

The file is validated with the same parser the reviewer uses; counts and sample
requirements are printed so you can confirm it loaded correctly before use.
ASVS is © OWASP Foundation, licensed CC BY-SA 4.0.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import sys
import tempfile
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from reviewer.asvs import AsvsError, load_catalog  # noqa: E402
from reviewer.config import ASVS_FILE  # noqa: E402

RELEASES_API = "https://api.github.com/repos/OWASP/ASVS/releases?per_page=20"


def pick_asset(assets: list[dict]) -> dict | None:
    """Pick the nested JSON export (or the CSV) from a release's files.

    Releases ship the same requirements in several formats, e.g. ``…_en.json``,
    ``…_en.flat.json``, ``…_en.cdx.json`` (CycloneDX), ``…_en.csv``. Only the nested
    JSON and the CSV match the parser, so derived JSON formats are skipped rather
    than taken just because they sort first.
    """
    def english(name: str) -> bool:
        return bool(re.search(r"(?:^|[_\-. ])en(?:[_\-. ]|$)", name.lower()))

    def usable(name: str, ext: str) -> bool:
        n = name.lower()
        if not n.endswith(ext):
            return False
        # CycloneDX and flat JSON have a different structure; flat CSV is the normal CSV export
        return ext != ".json" or not any(tag in n for tag in (".cdx.", "cyclonedx", "flat"))

    for require_english in (True, False):  # second pass: single-language releases
        for ext in (".json", ".csv"):
            for a in assets:
                if usable(a["name"], ext) and (english(a["name"]) or not require_english):
                    return a
    return None


def download(tag: str | None, dest_dir: Path) -> tuple[Path, str, str]:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "security-review-assistant"}
    resp = requests.get(RELEASES_API, headers=headers, timeout=30)
    resp.raise_for_status()
    releases = [r for r in resp.json() if not r.get("draft")]
    if tag:
        releases = [r for r in releases if r["tag_name"] == tag]
        if not releases:
            raise SystemExit(f"release {tag!r} not found")
    else:
        releases = [r for r in releases if not r.get("prerelease")] or releases
    for rel in releases:
        asset = pick_asset(rel.get("assets") or [])
        if asset:
            print(f"release {rel['tag_name']} ({rel['published_at'][:10]}): downloading {asset['name']}")
            data = requests.get(asset["browser_download_url"], headers={"User-Agent": "security-review-assistant"}, timeout=120)
            data.raise_for_status()
            path = dest_dir / asset["name"]
            path.write_bytes(data.content)
            return path, rel["tag_name"], asset["browser_download_url"]
        print(f"release {rel['tag_name']}: no JSON/CSV export attached (assets: {[a['name'] for a in rel.get('assets') or []]})")
        if tag:
            break
    raise SystemExit(
        "No machine-readable ASVS export found in the GitHub releases.\n"
        "Download the JSON or CSV export manually from https://github.com/OWASP/ASVS (releases or the\n"
        "docs folder for your version) and run:  uv run python scripts/fetch_asvs.py --file <path>"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tag", help="release tag, e.g. v5.0.0 or v4.0.3 (default: latest)")
    ap.add_argument("--file", type=Path, help="import a local ASVS .json or .csv export instead of downloading")
    ap.add_argument("--version", help="version label to record (defaults to the release tag)")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        if args.file:
            src, tag, url = args.file.expanduser(), args.version or "local file", str(args.file)
        else:
            src, tag, url = download(args.tag, Path(tmp))
        try:
            cat = load_catalog(src)
        except (AsvsError, ValueError) as exc:
            raise SystemExit(f"✗ {src.name} is not a usable ASVS export: {exc}")
        if cat is None:
            raise SystemExit(f"✗ {src} not found")

        dest = ASVS_FILE.with_suffix(src.suffix.lower())
        dest.parent.mkdir(parents=True, exist_ok=True)
        for old in (ASVS_FILE.with_suffix(".json"), ASVS_FILE.with_suffix(".csv")):
            old.unlink(missing_ok=True)  # avoid a stale file of the other format winning
        shutil.copyfile(src, dest)
        version = args.version or (cat.version if cat.version != "unknown" else tag)
        (dest.parent / "VERSION").write_text(version.lstrip("v") + "\n")
        sha = hashlib.sha256(dest.read_bytes()).hexdigest()
        (dest.parent / "SOURCE.md").write_text(
            f"OWASP Application Security Verification Standard {version}\n\n"
            f"Source: {url}\nsha256: {sha}\n\n"
            "© OWASP Foundation. Licensed under Creative Commons Attribution-ShareAlike 4.0 (CC BY-SA 4.0).\n"
        )

    cat = load_catalog(dest)
    chapters = sorted({f"{r.chapter_id} {r.chapter}" for r in cat.requirements}, key=lambda c: int(c.split()[0][1:]))
    lv = cat.counts_by_level()
    print(f"✓ installed ASVS {cat.version} → {dest}")
    print(f"  requirements: L1 {lv[1]} · L2 {lv[2]} · L3 {lv[3]} across {len(chapters)} chapters")
    for c in chapters:
        print(f"    {c}")
    print("  samples:")
    for r in cat.requirements[:: max(1, len(cat.requirements) // 3)][:3]:
        print(f"    {r.id} (L{r.level}) {r.text[:110]}")
    print("Check these look right (IDs like V6.2.1, sensible text and levels) before relying on reviews.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
