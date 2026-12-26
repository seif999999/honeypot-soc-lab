#!/usr/bin/env python3
"""
Shared Cowrie log reader, plus a quick summary of any log file.

Every other script in this folder reads logs through :func:`read_cowrie_logs`,
which streams one event at a time, so a 360 MB log does not need to fit in memory.
"""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS = REPO_ROOT / "docs"
SAMPLE_LOG = REPO_ROOT / "honeypot" / "sample-logs" / "sample-100-events.json"


def resolve_log_path(path: Path) -> Path:
    """Return the log file for ``path``, which may be a folder holding one log."""
    if path.is_file():
        return path
    if path.is_dir():
        found = sorted(path.glob("*.json")) + sorted(path.glob("*.json.gz"))
        files = [item for item in found if item.is_file()]
        if len(files) == 1:
            return files[0]
        raise FileNotFoundError(f"Expected exactly one log in {path}, found {len(files)}")
    raise FileNotFoundError(f"Log file not found: {path}")


def read_cowrie_logs(log_path: Path) -> Iterator[dict[str, Any]]:
    """
    Yield events from a Cowrie JSON log (one object per line, ``.gz`` accepted).

    Invalid lines are skipped with a warning on stderr.
    """
    log_path = resolve_log_path(Path(log_path))
    opener = gzip.open if log_path.suffix == ".gz" else open
    with opener(log_path, "rt", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                print(f"Warning: skipping invalid JSON at line {line_no}: {exc}", file=sys.stderr)


def parse_timestamp(raw: Any) -> datetime | None:
    """Parse a Cowrie timestamp to an aware UTC datetime, or None if invalid."""
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def add_input_argument(parser: argparse.ArgumentParser) -> None:
    """Add the ``--input`` option used by every script."""
    parser.add_argument(
        "--input",
        "-i",
        type=Path,
        default=SAMPLE_LOG,
        help="Cowrie JSON log, .json.gz, or a folder holding one (default: bundled sample)",
    )


def run_cli(main) -> None:
    """Run ``main`` with UTF-8 output and short error messages for file problems."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    try:
        sys.exit(main())
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


def summarize_events(events: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Count events by type, unique source IPs and the time range."""
    event_ids: Counter[str] = Counter()
    source_ips: set[str] = set()
    first = last = None

    for event in events:
        event_ids[event.get("eventid", "unknown")] += 1
        if event.get("src_ip"):
            source_ips.add(str(event["src_ip"]))
        ts = event.get("timestamp")
        if ts:
            first = ts if first is None else min(first, ts)
            last = ts if last is None else max(last, ts)

    return {
        "total_events": sum(event_ids.values()),
        "unique_source_ips": len(source_ips),
        "events_by_type": dict(event_ids.most_common()),
        "first_seen": first,
        "last_seen": last,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Summarise a Cowrie JSON log.")
    add_input_argument(parser)
    summary = summarize_events(read_cowrie_logs(parser.parse_args().input))

    print(f"Total events:      {summary['total_events']:,}")
    print(f"Unique source IPs: {summary['unique_source_ips']:,}")
    print(f"First event:       {summary['first_seen']}")
    print(f"Last event:        {summary['last_seen']}")
    print("\nEvents by type:")
    for event_id, count in summary["events_by_type"].items():
        print(f"  {event_id:<40} {count:>9,}")
    return 0


if __name__ == "__main__":
    run_cli(main)
