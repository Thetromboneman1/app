#!/usr/bin/env python3
"""Download an IPA for the "Sign IPA" workflow and check that it is one.

    python3 cloud/scripts/fetch_ipa.py --url-file link.txt --out unsigned.ipa

Accepts a direct https link or a Google Drive share link
(https://drive.google.com/file/d/<id>/view?...), which must be shared as
"Anyone with the link". The link is never printed: Actions logs on this fork
are public.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import sys
import urllib.request
import zipfile
from pathlib import Path

DRIVE_ID = re.compile(r"^https://(?:drive|docs)\.google\.com/(?:file/d/([\w-]{10,})|(?:open|uc)\?(?:.*&)?id=([\w-]{10,}))")


class FetchError(Exception):
    pass


def download_url(url: str) -> str:
    """The URL to download from: Drive share links become their direct download."""
    url = url.strip()
    if not url.startswith("https://"):
        raise FetchError("The link must start with https://.")
    match = DRIVE_ID.match(url)
    if match:
        file_id = match.group(1) or match.group(2)
        return f"https://drive.usercontent.google.com/download?id={file_id}&export=download&confirm=t"
    return url


def check_ipa(path: Path) -> str:
    """Return the app's folder name, or explain why this isn't an IPA."""
    if not zipfile.is_zipfile(path):
        head = path.read_bytes()[:200].lower()
        if b"<html" in head or b"<!doctype" in head:
            raise FetchError("The link returned a web page, not the IPA. For Google Drive, share the file as "
                             "'Anyone with the link'.")
        raise FetchError("The download isn't an IPA (not a zip file).")
    with zipfile.ZipFile(path) as archive:
        apps = {m.group(1) for n in archive.namelist() if (m := re.match(r"Payload/([^/]+\.app)/Info\.plist$", n))}
    if len(apps) != 1:
        raise FetchError(f"Expected one Payload/*.app in the IPA, found {len(apps)}.")
    return apps.pop()


def check_sha256(path: Path, expected: str) -> None:
    with path.open("rb") as handle:
        actual = hashlib.file_digest(handle, "sha256").hexdigest()
    if actual != expected.strip().lower():
        raise FetchError("The download's SHA-256 isn't the one in the request.")


def fetch(url: str, out: Path, opener=urllib.request.urlopen, sha256: str | None = None) -> str:
    req = urllib.request.Request(download_url(url), headers={"user-agent": "apollo-cloud-signing"})
    out.parent.mkdir(parents=True, exist_ok=True)
    with opener(req, timeout=600) as response, out.open("wb") as handle:
        shutil.copyfileobj(response, handle, 1024 * 1024)
    if sha256:
        check_sha256(out, sha256)
    app = check_ipa(out)
    print(f"Downloaded {app}, {out.stat().st_size / 1048576:.1f} MB.", flush=True)
    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--url")
    source.add_argument("--url-file", help="file holding the link (keeps it off the command line)")
    parser.add_argument("--out", required=True)
    parser.add_argument("--sha256", help="refuse the download unless it has this SHA-256")
    args = parser.parse_args(argv)
    try:
        url = args.url if args.url else Path(args.url_file).read_text().strip()
        fetch(url, Path(args.out), sha256=args.sha256)
    except FetchError as error:
        print(f"::error title=Download IPA::{error}", flush=True)
        return 2
    except OSError as error:
        print(f"::error title=Download IPA::Download failed ({type(error).__name__}).", flush=True)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
