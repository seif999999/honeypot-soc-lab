#!/usr/bin/env python3
"""
Group Cowrie sessions into attack campaigns using explicit, checkable rules.

Each session is matched against the rules below in order; the first match wins.
A rule only uses evidence recorded in the session itself (commands, uploads,
credentials, client fingerprint). Nothing is assigned by country or by guesswork,
and sessions that match no rule stay in "unclassified".
"""

from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from itertools import combinations
from pathlib import Path
from typing import Any, Iterable

from parse_logs import add_input_argument, read_cowrie_logs, run_cli

MDRFCKR = "mdrfckr"
GO_BRUTE = "go-bruteforce"
BENDI = "bendi-komari"
REDTAIL = "redtail"
BINS_DROPPER = "10gbins-dropper"
UNCLASSIFIED = "unclassified"
CAMPAIGNS = (MDRFCKR, GO_BRUTE, BENDI, REDTAIL, BINS_DROPPER)

# Paired check credentials used from the same IPs that plant the mdrfckr key.
MDRFCKR_CHECK_CREDENTIALS = frozenset({"345gs5662d34", "3245gs5662d34"})
# Key-exchange fingerprint (HASSH) shared by the four Go brute-force IPs.
GO_BRUTE_HASSH = "01ca35584ad5a1b66cf6a9846b5b2821"
# Passwords tried by the paramiko-based worm.
BENDI_PASSWORDS = frozenset({"LeitboGi0ro", "123@@@", "smo@@kkklss"})
REDTAIL_KEY_COMMENT = "rsa-key-20230629"
BINS_HOST = "45.81.234.64"


@dataclass
class Session:
    """The parts of one Cowrie session needed for classification."""

    session_id: str
    src_ip: str = "unknown"
    first_seen: str = ""
    last_seen: str = ""
    events: int = 0
    client: str = ""
    hassh: str = ""
    logins: list[tuple[bool, str, str]] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    uploads: list[str] = field(default_factory=list)


def build_sessions(events: Iterable[dict[str, Any]]) -> dict[str, Session]:
    """Collapse an event stream into one :class:`Session` per session ID."""
    sessions: dict[str, Session] = {}
    for event in events:
        sid = str(event.get("session", "unknown"))
        session = sessions.setdefault(sid, Session(sid))
        session.events += 1
        ts = str(event.get("timestamp", ""))
        session.first_seen = min(session.first_seen or ts, ts)
        session.last_seen = max(session.last_seen, ts)
        if event.get("src_ip"):
            session.src_ip = str(event["src_ip"])

        kind = event.get("eventid")
        if kind == "cowrie.client.version":
            session.client = str(event.get("version") or "")
        elif kind == "cowrie.client.kex":
            session.hassh = str(event.get("hassh") or "")
        elif kind in ("cowrie.login.success", "cowrie.login.failed"):
            session.logins.append((
                kind.endswith("success"),
                str(event.get("username") or ""),
                str(event.get("password") or ""),
            ))
        elif kind == "cowrie.command.input":
            session.commands.append(str(event.get("input") or ""))
        elif kind == "cowrie.session.file_download":
            session.urls.append(str(event.get("url") or ""))
        elif kind == "cowrie.session.file_upload":
            session.uploads.append(str(event.get("filename") or ""))
    return sessions


def classify(session: Session) -> str:
    """Return the campaign name for a session."""
    commands = "\n".join(session.commands)
    passwords = {password for _, _, password in session.logins}

    if "mdrfckr" in commands or passwords & MDRFCKR_CHECK_CREDENTIALS:
        return MDRFCKR
    if REDTAIL_KEY_COMMENT in commands or any("redtail" in name for name in session.uploads):
        return REDTAIL
    if "bendi.py" in commands or (
        "paramiko" in session.client and passwords & BENDI_PASSWORDS
    ):
        return BENDI
    if BINS_HOST in commands or any(BINS_HOST in url for url in session.urls):
        return BINS_DROPPER
    if session.hassh == GO_BRUTE_HASSH:
        return GO_BRUTE
    return UNCLASSIFIED


def group_by_campaign(sessions: Iterable[Session]) -> dict[str, list[Session]]:
    """Map campaign name to its sessions."""
    groups: dict[str, list[Session]] = defaultdict(list)
    for session in sessions:
        groups[classify(session)].append(session)
    return dict(groups)


def write_ip_csv(groups: dict[str, list[Session]], output: Path) -> int:
    """Write one row per (campaign, IP); returns the number of rows."""
    rows = []
    for name in CAMPAIGNS:
        by_ip: dict[str, list[Session]] = defaultdict(list)
        for session in groups.get(name, []):
            by_ip[session.src_ip].append(session)
        for ip, items in sorted(by_ip.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            rows.append([
                name, ip, len(items), sum(s.events for s in items),
                min(s.first_seen for s in items), max(s.last_seen for s in items),
            ])
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["campaign", "ip", "sessions", "events", "first_seen", "last_seen"])
        writer.writerows(rows)
    return len(rows)


def main() -> int:
    parser = argparse.ArgumentParser(description="Group Cowrie sessions into campaigns.")
    add_input_argument(parser)
    parser.add_argument("--csv", type=Path, help="Also write the IPs of each campaign to this file")
    args = parser.parse_args()

    sessions = build_sessions(read_cowrie_logs(args.input))
    groups = group_by_campaign(sessions.values())
    total = sum(s.events for s in sessions.values()) or 1

    print(f"{'Campaign':<18}{'Sessions':>9}{'IPs':>7}{'Events':>10}{'Share':>8}  Main SSH client")
    for name in (*CAMPAIGNS, UNCLASSIFIED):
        items = groups.get(name, [])
        events = sum(s.events for s in items)
        client = Counter(s.client for s in items).most_common(1)
        print(f"{name:<18}{len(items):>9,}{len({s.src_ip for s in items}):>7,}{events:>10,}"
              f"{events / total:>8.1%}  {client[0][0][:40] if client else '-'}")

    print("\nIPs seen in more than one campaign:")
    ips = {name: {s.src_ip for s in groups.get(name, [])} for name in CAMPAIGNS}
    overlaps = [(a, b, ips[a] & ips[b]) for a, b in combinations(CAMPAIGNS, 2) if ips[a] & ips[b]]
    for a, b, shared in overlaps:
        print(f"  {a} / {b}: {len(shared)}")
    if not overlaps:
        print("  none")

    if args.csv:
        print(f"\nWrote {write_ip_csv(groups, args.csv):,} rows to {args.csv}")
    return 0


if __name__ == "__main__":
    run_cli(main)
