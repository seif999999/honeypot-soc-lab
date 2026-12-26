#!/usr/bin/env python3
"""
Recompute every number used in the threat report from the raw log.

Writes ``docs/report-facts.json``. ``tests/test_docs.py`` then checks that the
report and README quote exactly these numbers, so text and data cannot drift.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from statistics import median

from campaigns import CAMPAIGNS, UNCLASSIFIED, build_sessions, group_by_campaign
from parse_logs import DOCS, add_input_argument, parse_timestamp, read_cowrie_logs, run_cli

SPIKE_DAY = "2026-05-25"
SPIKE_IPS = ("102.113.245.130", "202.29.70.1")


def collect(log_path: Path) -> dict:
    """Return all report numbers as a nested dictionary."""
    kinds: Counter[str] = Counter()
    days: Counter[str] = Counter()
    hours: Counter[str] = Counter()
    real_downloads = 0

    def scan():
        nonlocal real_downloads
        for event in read_cowrie_logs(log_path):
            kinds[event["eventid"]] += 1
            days[event["timestamp"][:10]] += 1
            hours[event["timestamp"][:13]] += 1
            real_downloads += event["eventid"] == "cowrie.session.file_download" and bool(event.get("url"))
            yield event

    sessions = list(build_sessions(scan()).values())
    groups = group_by_campaign(sessions)
    logins = [login for s in sessions for login in s.logins]
    spike = [s for s in sessions if s.src_ip in SPIKE_IPS]
    injected = [s for s in sessions if "mdrfckr" in "\n".join(s.commands)]
    total = sum(kinds.values())
    injected_ips = {s.src_ip for s in injected}

    # Time from planting the key to the next session from the same IP that uses the check pair.
    by_ip: dict[str, list] = {}
    for s in sorted(sessions, key=lambda s: s.first_seen):
        by_ip.setdefault(s.src_ip, []).append(s)
    gaps = [
        (parse_timestamp(after.first_seen) - parse_timestamp(before.first_seen)).total_seconds()
        for ip in injected_ips
        for before, after in zip(by_ip[ip], by_ip[ip][1:])
        if "mdrfckr" in "\n".join(before.commands)
        and any(password.endswith("45gs5662d34") for _, _, password in after.logins)
    ]
    worm = [s for s in sessions if any("bendi.py" in c for c in s.commands)]
    redtail = groups["redtail"]
    check_ips = {s.src_ip for s in sessions if any(user == "345gs5662d34" for _, user, _ in s.logins)}

    return {
        "log": {
            "events": total,
            "sessions": len(sessions),
            "unique_ips": len({s.src_ip for s in sessions}),
            "first_event": min(s.first_seen for s in sessions),
            "last_event": max(s.last_seen for s in sessions),
            "login_attempts": len(logins),
            "logins_accepted": kinds["cowrie.login.success"],
            "logins_failed": kinds["cowrie.login.failed"],
            "unique_usernames": len({user.strip() for _, user, _ in logins if user.strip()}),
            "unique_passwords": len({pw.strip() for _, _, pw in logins if pw.strip()}),
            "root_attempts": sum(user == "root" for _, user, _ in logins),
            "commands": kinds["cowrie.command.input"],
            "sessions_with_commands": sum(bool(s.commands) for s in sessions),
            "uploads": kinds["cowrie.session.file_upload"],
            "download_events": kinds["cowrie.session.file_download"],
            "downloads_with_url": real_downloads,
        },
        "events_by_day": dict(sorted(days.items())),
        "spike": {
            "day_events": days[SPIKE_DAY],
            "two_ip_events": sum(s.events for s in spike),
            "two_ip_share_of_day": f"{sum(s.events for s in spike) / (days[SPIKE_DAY] or 1):.1%}",
            "two_ip_share_of_log": f"{sum(s.events for s in spike) / total:.1%}",
            "sessions": len(spike),
            "distinct_passwords": len({pw for s in spike for _, _, pw in s.logins}),
            "first_seen": min((s.first_seen for s in spike), default=None),
            "last_seen": max((s.last_seen for s in spike), default=None),
            "peak_hour": hours.most_common(1)[0][0],
            "peak_hour_events": hours.most_common(1)[0][1],
        },
        "campaigns": {
            name: {
                "sessions": len(groups.get(name, [])),
                "ips": len({s.src_ip for s in groups.get(name, [])}),
                "events": sum(s.events for s in groups.get(name, [])),
                "share": f"{sum(s.events for s in groups.get(name, [])) / total:.1%}",
            }
            for name in (*CAMPAIGNS, UNCLASSIFIED)
        },
        "mdrfckr": {
            "key_injections": len(injected),
            "key_ips": len(injected_ips),
            "injections_by_client": dict(Counter(s.client for s in injected).most_common()),
            "sessions_with_only_two_commands": sum(len(s.commands) == 2 for s in injected),
            "password_changes": sum("chpasswd" in c for s in sessions for c in s.commands),
            "check_ips": len(check_ips),
            "check_ips_that_planted_key": len(check_ips & injected_ips),
            "median_seconds_to_check": round(median(gaps), 1) if gaps else None,
        },
        "worm": {
            "runs": len(worm),
            "run_ips": len({s.src_ip for s in worm}),
            "runs_that_installed_komari": sum("komari" in "\n".join(s.commands) for s in worm),
        },
        "redtail": {"first_seen": min((s.first_seen for s in redtail), default=None)},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Recompute the numbers used in the report.")
    add_input_argument(parser)
    parser.add_argument("--output", "-o", type=Path, help=f"Write JSON here, e.g. {DOCS / 'report-facts.json'}")
    args = parser.parse_args()
    text = json.dumps(collect(args.input), indent=2)
    if args.output:
        args.output.write_text(text + "\n", encoding="utf-8", newline="\n")
        print(f"Wrote {args.output}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    run_cli(main)
