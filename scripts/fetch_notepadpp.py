#!/usr/bin/env python3
"""Fetch Notepad++ x64 portable into build/notepadpp/ (cached, not committed).

Usage: python scripts/fetch_notepadpp.py [--force]
"""
import os
import sys
import urllib.request
import zipfile

VERSION = "8.9.9.1"
URL = f"https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v{VERSION}/npp.{VERSION}.portable.x64.zip"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, "build", "notepadpp")


def main():
    force = "--force" in sys.argv
    os.makedirs(CACHE, exist_ok=True)
    zip_path = os.path.join(CACHE, f"npp.{VERSION}.portable.x64.zip")
    out_dir = os.path.join(CACHE, "extracted")
    marker = os.path.join(out_dir, "notepad++.exe")
    if os.path.isfile(marker) and not force:
        print(f"cached: {out_dir}")
        return 0
    if force or not os.path.isfile(zip_path):
        print(f"downloading {URL}")
        req = urllib.request.Request(URL, headers={"User-Agent": "rustos-fetch/1.0"})
        with urllib.request.urlopen(req, timeout=120) as r, open(zip_path, "wb") as f:
            while True:
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                f.write(chunk)
        print(f"saved {zip_path} ({os.path.getsize(zip_path)} bytes)")
    os.makedirs(out_dir, exist_ok=True)
    with zipfile.ZipFile(zip_path) as z:
        z.extractall(out_dir)
    print(f"extracted: {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
