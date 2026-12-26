#!/usr/bin/env python3
"""
Export indicators of compromise (IOCs) from a Cowrie log to CSV.

Writes to ``docs/``:

    ioc-ips.csv      every source IP, with its AbuseIPDB result if it was looked up
    ioc-urls.csv     URLs attackers downloaded from or passed to curl/wget
    ioc-hashes.csv   SHA-256 of every file Cowrie captured, and how it arrived
    ioc-export.csv   one row per IP that belongs to a campaign or touched a URL/file

AbuseIPDB lookups are optional (``ABUSEIPDB_API_KEY``). Without a key, results
already stored in ``ioc-ips.csv`` are kept, so a re-run never loses them.
"""

from __future__ import annotations

import argparse
import csv
import os
import re
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from campaigns import UNCLASSIFIED, build_sessions, classify
from parse_logs import DOCS, add_input_argument, read_cowrie_logs, run_cli

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
LOOKUP_LIMIT = 100
MALICIOUS_SCORE = 50
URL_PATTERN = re.compile(r"https?://[^\s\"'<>|;&)]+", re.IGNORECASE)
FETCH_PATTERN = re.compile(r"\b(wget|curl)\b", re.IGNORECASE)

ENRICHMENT = ["country", "isp", "abuseipdb_score", "total_reports"]
KNOWN_FILES = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": "empty file, not malware",
    "01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b": "single newline, not malware",
}


def extract_urls(command: str) -> list[str]:
    """Return the HTTP(S) URLs in a command that uses wget or curl."""
    return URL_PATTERN.findall(command) if FETCH_PATTERN.search(command) else []


class Indicators:
    """Indicators collected in one pass over the log."""

    def __init__(self, events: Iterable[dict[str, Any]]) -> None:
        self.ip_events: Counter[str] = Counter()
        self.url_seen: Counter[str] = Counter()
        self.url_ips: dict[str, set[str]] = defaultdict(set)
        self.hash_seen: Counter[str] = Counter()
        self.hash_ips: dict[str, set[str]] = defaultdict(set)
        self.hash_names: dict[str, set[str]] = defaultdict(set)
        self.hash_how: dict[str, set[str]] = defaultdict(set)
        self.campaigns: dict[str, set[str]] = defaultdict(set)

        for session in build_sessions(self._scan(events)).values():
            name = classify(session)
            if name != UNCLASSIFIED:
                self.campaigns[session.src_ip].add(name)

    def _scan(self, events: Iterable[dict[str, Any]]) -> Iterable[dict[str, Any]]:
        for event in events:
            ip = str(event.get("src_ip") or "")
            if ip:
                self.ip_events[ip] += 1
            kind = event.get("eventid")
            if kind == "cowrie.command.input":
                for url in extract_urls(str(event.get("input") or "")):
                    self._add_url(url, ip)
            elif kind == "cowrie.session.file_download":
                url = event.get("url")
                if url:
                    self._add_url(url, ip)
                self._add_hash(event, ip, url or event.get("destfile"),
                               "download" if url else "shell redirect")
            elif kind == "cowrie.session.file_upload":
                self._add_hash(event, ip, event.get("filename"), "upload")
            yield event

    def _add_url(self, url: str, ip: str) -> None:
        self.url_seen[url] += 1
        self.url_ips[url].add(ip)

    def _add_hash(self, event: dict[str, Any], ip: str, name: Any, how: str) -> None:
        digest = event.get("shasum")
        if digest:
            self.hash_seen[digest] += 1
            self.hash_ips[digest].add(ip)
            self.hash_names[digest].add(str(name or ""))
            self.hash_how[digest].add(how)


def load_enrichment(path: Path) -> dict[str, dict[str, str]]:
    """Read AbuseIPDB results saved by an earlier run."""
    if not path.is_file():
        return {}
    with path.open(encoding="utf-8", newline="") as handle:
        return {
            row["ip"]: {key: row[key] for key in ENRICHMENT}
            for row in csv.DictReader(handle)
            if row["abuseipdb_score"] not in ("", "N/A")
        }


def lookup_abuseipdb(ips: list[str], api_key: str) -> dict[str, dict[str, str]]:
    """Look up each IP on AbuseIPDB; failed lookups are left out."""
    import httpx  # only needed for this optional step

    results: dict[str, dict[str, str]] = {}
    with httpx.Client(timeout=10, headers={"Key": api_key, "Accept": "application/json"}) as client:
        for ip in ips:
            try:
                response = client.get(ABUSEIPDB_URL, params={"ipAddress": ip, "maxAgeInDays": 90})
                response.raise_for_status()
                data = response.json()["data"]
            except (httpx.HTTPError, ValueError, KeyError) as exc:
                print(f"Lookup failed for {ip}: {type(exc).__name__}")
                continue
            results[ip] = {
                "country": str(data.get("countryCode") or ""),
                "isp": str(data.get("isp") or ""),
                "abuseipdb_score": str(data.get("abuseConfidenceScore", "")),
                "total_reports": str(data.get("totalReports", "")),
            }
            time.sleep(0.5)
    return results


def malicious_label(score: str) -> str:
    """Return True/False for a known score, or blank if the IP was never checked."""
    return str(int(score) >= MALICIOUS_SCORE) if score.isdigit() else ""


def write_csv(path: Path, header: list[str], rows: list[list[Any]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        writer.writerows(rows)
    print(f"{path.name}: {len(rows):,} rows")


def export(found: Indicators, enrichment: dict[str, dict[str, str]], out: Path) -> None:
    """Write the four CSV files."""
    blank = dict.fromkeys(ENRICHMENT, "")
    by_ip_urls: dict[str, set[str]] = defaultdict(set)
    by_ip_hashes: dict[str, set[str]] = defaultdict(set)
    for url, ips in found.url_ips.items():
        for ip in ips:
            by_ip_urls[ip].add(url)
    for digest, ips in found.hash_ips.items():
        for ip in ips:
            by_ip_hashes[ip].add(digest)

    ip_rows, combined = [], []
    for ip, count in found.ip_events.most_common():
        info = enrichment.get(ip, blank)
        ip_rows.append([ip, count, *(info[key] for key in ENRICHMENT),
                        malicious_label(info["abuseipdb_score"])])
        if found.campaigns.get(ip) or by_ip_urls.get(ip) or by_ip_hashes.get(ip):
            combined.append([ip, count, ";".join(sorted(found.campaigns.get(ip, ()))),
                             info["abuseipdb_score"], ";".join(sorted(by_ip_urls.get(ip, ()))),
                             ";".join(sorted(by_ip_hashes.get(ip, ())))])

    write_csv(out / "ioc-ips.csv", ["ip", "event_count", *ENRICHMENT, "is_malicious"], ip_rows)
    write_csv(out / "ioc-urls.csv", ["url", "times_seen", "associated_ips"],
              [[url, n, ";".join(sorted(found.url_ips[url]))] for url, n in found.url_seen.most_common()])
    write_csv(out / "ioc-hashes.csv", ["sha256", "times_seen", "unique_ips", "arrived_by", "names", "note"],
              [[digest, n, len(found.hash_ips[digest]), ";".join(sorted(found.hash_how[digest])),
                ";".join(sorted(found.hash_names[digest])), KNOWN_FILES.get(digest, "")]
               for digest, n in found.hash_seen.most_common()])
    write_csv(out / "ioc-export.csv",
              ["ip", "event_count", "campaigns", "abuseipdb_score", "urls", "file_sha256"], combined)


def main() -> int:
    parser = argparse.ArgumentParser(description="Export IOCs from a Cowrie log to CSV.")
    add_input_argument(parser)
    parser.add_argument("--output-dir", "-o", type=Path, default=DOCS)
    args = parser.parse_args()

    found = Indicators(read_cowrie_logs(args.input))
    enrichment = load_enrichment(DOCS / "ioc-ips.csv")
    api_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if api_key:
        top = [ip for ip, _ in found.ip_events.most_common(LOOKUP_LIMIT)]
        enrichment.update(lookup_abuseipdb(top, api_key))
    args.output_dir.mkdir(parents=True, exist_ok=True)
    export(found, enrichment, args.output_dir)
    return 0


if __name__ == "__main__":
    run_cli(main)
