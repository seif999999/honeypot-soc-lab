#!/usr/bin/env python3
"""Print what attackers typed, in order, for the busiest sessions or one session."""

from __future__ import annotations

import argparse
from collections import defaultdict

from parse_logs import add_input_argument, read_cowrie_logs, run_cli


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay the commands of Cowrie sessions.")
    add_input_argument(parser)
    parser.add_argument("--session", "-s", help="Show only this session ID")
    parser.add_argument("--top", type=int, default=5, help="Busiest sessions to show (default: 5)")
    args = parser.parse_args()

    sessions: dict[str, list[dict]] = defaultdict(list)
    for event in read_cowrie_logs(args.input):
        if event.get("eventid") != "cowrie.command.input":
            continue
        if args.session and event.get("session") != args.session:
            continue
        sessions[str(event.get("session"))].append(event)

    if not sessions:
        print("No matching commands found.")
        return 0

    for sid, events in sorted(sessions.items(), key=lambda kv: -len(kv[1]))[: args.top]:
        print(f"Session {sid} | IP {events[0].get('src_ip')} | {len(events)} commands")
        for event in events:
            print(f"  {event.get('timestamp')}  {event.get('input')}")
        print()
    return 0


if __name__ == "__main__":
    run_cli(main)
