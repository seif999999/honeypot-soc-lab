#!/usr/bin/env python3
"""
Country and network (ASN) breakdown of attacker IPs, fully offline.

Uses the free DB-IP Lite CSV files, so attacker IPs are never sent to a third
party and the result is repeatable. Download both files from
https://db-ip.com/db/lite.php into a ``geoip/`` folder at the repository root:

    dbip-country-lite-YYYY-MM.csv.gz    dbip-asn-lite-YYYY-MM.csv.gz

IP geolocation by DB-IP (https://db-ip.com), licensed CC BY 4.0.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import ipaddress
from bisect import bisect_right
from collections import Counter
from pathlib import Path

from parse_logs import REPO_ROOT, add_input_argument, read_cowrie_logs, run_cli

DEFAULT_GEO_DIR = REPO_ROOT / "geoip"


class RangeTable:
    """IPv4 range lookup backed by a sorted DB-IP CSV file."""

    def __init__(self, path: Path) -> None:
        self.starts: list[int] = []
        self.ends: list[int] = []
        self.values: list[tuple[str, ...]] = []
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8", newline="") as handle:
            for row in csv.reader(handle):
                if ":" in row[0]:  # IPv6 ranges follow the IPv4 ones
                    break
                self.starts.append(int(ipaddress.IPv4Address(row[0])))
                self.ends.append(int(ipaddress.IPv4Address(row[1])))
                self.values.append(tuple(row[2:]))

    def get(self, ip: str) -> tuple[str, ...] | None:
        """Return the value for ``ip``, or None if unknown or not a valid IPv4."""
        try:
            number = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return None
        index = bisect_right(self.starts, number) - 1
        if index >= 0 and number <= self.ends[index]:
            return self.values[index]
        return None


def load_table(geo_dir: Path, kind: str) -> RangeTable:
    """Load the newest ``dbip-<kind>-lite`` file in ``geo_dir``."""
    files = sorted(geo_dir.glob(f"dbip-{kind}-lite-*.csv*"))
    if not files:
        raise FileNotFoundError(
            f"No dbip-{kind}-lite file in {geo_dir}. Download it from https://db-ip.com/db/lite.php"
        )
    return RangeTable(files[-1])


def print_table(title: str, counts: Counter[str], total: int, top: int) -> None:
    print(f"\n{title} ({len(counts)} total)")
    for name, count in counts.most_common(top):
        print(f"  {name[:56]:<58}{count:>6,}{count / total:>8.1%}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Country and ASN breakdown of attacker IPs.")
    add_input_argument(parser)
    parser.add_argument("--geo-dir", type=Path, default=DEFAULT_GEO_DIR)
    parser.add_argument("--top", type=int, default=10)
    args = parser.parse_args()

    countries, networks = load_table(args.geo_dir, "country"), load_table(args.geo_dir, "asn")
    ips = {str(e["src_ip"]) for e in read_cowrie_logs(args.input) if e.get("src_ip")}
    by_country = Counter((countries.get(ip) or ("unknown",))[0] for ip in ips)
    by_network = Counter(" ".join(networks.get(ip) or ("unknown",)) for ip in ips)

    print(f"Unique IPs: {len(ips):,}")
    print_table("Countries", by_country, len(ips) or 1, args.top)
    print_table("Networks (ASN)", by_network, len(ips) or 1, args.top)
    return 0


if __name__ == "__main__":
    run_cli(main)
