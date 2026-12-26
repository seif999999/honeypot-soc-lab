#!/usr/bin/env python3
"""Build threat-report.pdf from threat-report.md using headless Chrome."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import markdown

DOCS = Path(__file__).resolve().parent
SOURCE, OUTPUT = DOCS / "threat-report.md", DOCS / "threat-report.pdf"


def find_chrome() -> str:
    """Return a Chrome or Chromium executable (set CHROME to override)."""
    candidates = [
        os.environ.get("CHROME"),
        shutil.which("google-chrome"), shutil.which("chromium"), shutil.which("chrome"),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ]
    for item in candidates:
        if item and Path(item).is_file():
            return item
    sys.exit("Chrome not found. Set the CHROME environment variable to its path.")


def main() -> None:
    body = markdown.markdown(SOURCE.read_text(encoding="utf-8"), extensions=["tables", "fenced_code", "sane_lists"])
    page = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><base href="{DOCS.as_uri()}/">'
            f'<title>Threat report HTI-2026-001</title><link rel="stylesheet" href="pdf.css"></head>'
            f"<body>{body}</body></html>")
    chrome = find_chrome()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        html, pdf = Path(tmp, "report.html"), Path(tmp, "report.pdf")
        html.write_text(page, encoding="utf-8")
        subprocess.run([chrome, "--headless", "--disable-gpu", f"--user-data-dir={tmp}/profile",
                        "--no-pdf-header-footer", f"--print-to-pdf={pdf}", html.as_uri()],
                       check=True, capture_output=True, timeout=60)
        shutil.copyfile(pdf, OUTPUT)
    print(f"Wrote {OUTPUT} ({OUTPUT.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
