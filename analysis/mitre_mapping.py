#!/usr/bin/env python3
"""
Map Cowrie activity to MITRE ATT&CK techniques.

A technique is counted only when an event shows that behaviour. Routine protocol
events (key exchange, session closed, terminal size) are not attacks and are
reported as "not mapped" instead of being forced into a technique.
"""

from __future__ import annotations

import argparse
import re
from collections import Counter
from typing import Any, Iterable, NamedTuple

from parse_logs import add_input_argument, read_cowrie_logs, run_cli


class Technique(NamedTuple):
    technique_id: str
    name: str
    tactic: str


BRUTE_FORCE = Technique("T1110", "Brute Force", "Credential Access")
VALID_ACCOUNTS = Technique("T1078", "Valid Accounts", "Initial Access")
SHELL = Technique("T1059.004", "Unix Shell", "Execution")
TOOL_TRANSFER = Technique("T1105", "Ingress Tool Transfer", "Command and Control")
PROXY = Technique("T1090", "Proxy", "Command and Control")
SSH_KEYS = Technique("T1098.004", "SSH Authorized Keys", "Persistence")
PASSWORD_CHANGE = Technique("T1098", "Account Manipulation", "Persistence")
SYSTEM_INFO = Technique("T1082", "System Information Discovery", "Discovery")
IMPAIR = Technique("T1562", "Impair Defenses", "Defense Evasion")
ATTRIBUTES = Technique("T1222.002", "Linux File Permissions Modification", "Defense Evasion")
CLEANUP = Technique("T1070.004", "File Deletion", "Defense Evasion")

EVENT_TECHNIQUES: dict[str, Technique] = {
    "cowrie.login.failed": BRUTE_FORCE,
    "cowrie.login.success": VALID_ACCOUNTS,
    "cowrie.command.input": SHELL,
    "cowrie.session.file_upload": TOOL_TRANSFER,
    "cowrie.direct-tcpip.request": PROXY,
}

COMMAND_TECHNIQUES: tuple[tuple[re.Pattern[str], Technique], ...] = (
    (re.compile(r"authorized_keys"), SSH_KEYS),
    (re.compile(r"\bchpasswd\b"), PASSWORD_CHANGE),
    (re.compile(r"\buname\b|/proc/(cpuinfo|uptime)|\blscpu\b|\bfree -m\b|\bdf -h\b"), SYSTEM_INFO),
    (re.compile(r"\bpkill\b|hosts\.deny"), IMPAIR),
    (re.compile(r"\bchattr\b"), ATTRIBUTES),
    (re.compile(r"\brm (-rf? )?(/tmp/)?(bendi\.py|clean\.sh|setup\.sh)"), CLEANUP),
    (re.compile(r"\b(curl|wget|tftp)\b.*\d+\.\d+\.\d+\.\d+|\bcurl\b.*https?://"), TOOL_TRANSFER),
)


def techniques_for_event(event: dict[str, Any]) -> set[Technique]:
    """Return every technique shown by one event (possibly none)."""
    kind = event.get("eventid", "")
    found = {EVENT_TECHNIQUES[kind]} if kind in EVENT_TECHNIQUES else set()
    if kind == "cowrie.command.input":
        command = str(event.get("input") or "")
        found.update(tech for pattern, tech in COMMAND_TECHNIQUES if pattern.search(command))
    # Cowrie also logs shell redirects (echo x > file) as "downloads".
    # Only events with a URL are real transfers from another host.
    if kind == "cowrie.session.file_download" and event.get("url"):
        found.add(TOOL_TRANSFER)
    return found


def count_techniques(events: Iterable[dict[str, Any]]) -> tuple[Counter[Technique], int]:
    """Return (events per technique, number of events with no technique)."""
    counts: Counter[Technique] = Counter()
    unmapped = 0
    for event in events:
        found = techniques_for_event(event)
        counts.update(found)
        unmapped += not found
    return counts, unmapped


def main() -> int:
    parser = argparse.ArgumentParser(description="Map Cowrie events to MITRE ATT&CK.")
    add_input_argument(parser)
    counts, unmapped = count_techniques(read_cowrie_logs(parser.parse_args().input))

    print(f"{'ID':<11}{'Tactic':<22}{'Technique':<38}{'Events':>9}")
    for tech, count in counts.most_common():
        print(f"{tech.technique_id:<11}{tech.tactic:<22}{tech.name:<38}{count:>9,}")
    print(f"\nTechniques observed: {len(counts)}")
    print(f"Events not mapped (routine protocol events): {unmapped:,}")
    return 0


if __name__ == "__main__":
    run_cli(main)
