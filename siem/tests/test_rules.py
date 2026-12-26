#!/usr/bin/env python3
"""
Test the rules in ``siem/rules/`` against the real Wazuh 4.9.0 engine.

Starts a temporary Wazuh manager container, loads the rules, sends each case to
``wazuh-logtest`` and compares the rule that fired. Needs only Docker.

    python siem/tests/test_rules.py
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import uuid
from pathlib import Path

from cases import CASES

IMAGE = "wazuh/wazuh-manager:4.9.0"
RULES = Path(__file__).resolve().parent.parent / "rules"
OSSEC = "/var/ossec"


def docker(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], input=stdin, capture_output=True,
                          text=True, encoding="utf-8", timeout=120)


def fired_rules(name: str, events: list[dict]) -> list[str | None]:
    """Send events in one logtest session; return the rule ID fired by each."""
    lines = "".join(json.dumps(e) + "\n" for e in events)
    result = docker("exec", "-i", name, f"{OSSEC}/bin/wazuh-logtest", stdin=lines)
    blocks = (result.stdout + result.stderr).split("**Phase 1:")[1:]
    matches = [re.search(r"Phase 3.*?id: '(\d+)'", block, re.S) for block in blocks]
    return [m.group(1) if m else None for m in matches]


def main() -> int:
    name = f"wazuh-rule-test-{uuid.uuid4().hex[:8]}"
    # Only the analysis engine and its database are needed, not the full stack.
    # The file limit matches Wazuh's own docker-compose.yml; some hosts default lower.
    started = docker("run", "-d", "--rm", "--name", name, "--ulimit", "nofile=655360:655360",
                     "--entrypoint", "sleep", IMAGE, "600")
    if started.returncode:
        print(started.stderr, file=sys.stderr)
        return 1
    try:
        # The image unpacks these folders on first boot, which we skip.
        docker("exec", name, "sh", "-c",
               f"for d in permanent exclusion; do cp -a {OSSEC}/data_tmp/$d{OSSEC}/. {OSSEC}/; done")
        for rule_file in sorted(RULES.glob("*.xml")):
            docker("cp", str(rule_file), f"{name}:{OSSEC}/etc/rules/{rule_file.name}")
        docker("exec", name, "sh", "-c", f"chown -R wazuh:wazuh {OSSEC}/etc/rules; chmod 660 {OSSEC}/etc/rules/*")

        check = docker("exec", name, f"{OSSEC}/bin/wazuh-analysisd", "-t")
        output = check.stdout + check.stderr
        if check.returncode or "ERROR" in output or "WARNING" in output:
            print(f"Rules do not load cleanly:\n{output}")
            return 1
        print("Rules load cleanly")
        docker("exec", name, f"{OSSEC}/bin/wazuh-db")
        docker("exec", name, f"{OSSEC}/bin/wazuh-analysisd")
        docker("exec", name, "sh", "-c",
               f"for i in $(seq 30); do [ -S {OSSEC}/queue/sockets/logtest ] && break; sleep 1; done")

        failures = 0
        for title, expected, events in CASES:
            fired = fired_rules(name, events)
            actual = fired[-1] if len(fired) == len(events) else f"only {len(fired)} results"
            if expected is None:
                ok = actual is None or not str(actual).startswith("2000")
            else:
                ok = actual == expected
            failures += not ok
            print(f"{'PASS' if ok else 'FAIL'}  {title}: expected {expected}, got {actual}")
        print(f"\n{len(CASES) - failures} of {len(CASES)} cases passed")
        return 1 if failures else 0
    finally:
        docker("rm", "-f", name)


if __name__ == "__main__":
    sys.exit(main())
