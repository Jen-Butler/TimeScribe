"""Build helper: download the ActivityWatch portable zip and extract it to
aw_dist/activitywatch/ so PyInstaller + Inno can bundle it.

Usage:  python fetch_aw.py [version]
Default version pinned below; pass e.g. `python fetch_aw.py v0.14.3` to bump.

ActivityWatch is MPL-2.0; bundling the unmodified official build with
attribution is permitted. See https://activitywatch.net
"""
from __future__ import annotations
import io
import sys
import zipfile
from pathlib import Path

import httpx

PINNED = "v0.14.3"
SHA256 = {"v0.14.3": "f86fb8b226103d412d64c71a781817775180e71cd27a79481a0e4653d2da18c3"}


def main():
    version = sys.argv[1] if len(sys.argv) > 1 else PINNED
    url = (f"https://github.com/ActivityWatch/activitywatch/releases/download/"
           f"{version}/activitywatch-{version}-windows-x86_64.zip")
    dest = Path(__file__).parent / "aw_dist"
    if (dest / "activitywatch" / "aw-qt.exe").exists():
        print(f"aw_dist already populated; delete {dest} to re-fetch")
        return
    print(f"Downloading {url} (100+ MB, be patient)...")
    with httpx.stream("GET", url, follow_redirects=True, timeout=600) as r:
        r.raise_for_status()
        buf = io.BytesIO()
        for chunk in r.iter_bytes():
            buf.write(chunk)
    import hashlib
    want = SHA256.get(version)
    got = hashlib.sha256(buf.getvalue()).hexdigest()
    if want and got != want:
        raise SystemExit(f"Checksum mismatch for {version}: got {got}, expected {want}. Nothing installed.")
    if not want:
        print(f"WARNING: no pinned checksum for {version}; downloaded file sha256 = {got}")
    print("Extracting...")
    dest.mkdir(exist_ok=True)
    with zipfile.ZipFile(buf) as z:
        z.extractall(dest)
    exe = dest / "activitywatch" / "aw-qt.exe"
    print(f"Done: {exe} exists = {exe.exists()}")


if __name__ == "__main__":
    main()
