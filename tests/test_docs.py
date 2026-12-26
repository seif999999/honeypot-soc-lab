"""Check that the documents match the data, the rules and the files in the repository."""

import csv
import json
import re
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
sys.path.insert(0, str(ROOT / "siem" / "tests"))
from cases import CASES  # noqa: E402

FACTS = json.loads((DOCS / "report-facts.json").read_text(encoding="utf-8"))
REPORT = (DOCS / "threat-report.md").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")


def rule_ids():
    ids = []
    for path in (ROOT / "siem" / "rules").glob("*.xml"):
        ids += [rule.get("id") for rule in ET.fromstring(path.read_text(encoding="utf-8")).iter("rule")]
    return ids


class Numbers(unittest.TestCase):
    def test_report_quotes_the_recomputed_numbers(self):
        log, spike, mdr, worm = FACTS["log"], FACTS["spike"], FACTS["mdrfckr"], FACTS["worm"]
        expected = [log[k] for k in (
            "events", "sessions", "unique_ips", "login_attempts", "logins_accepted", "logins_failed",
            "unique_usernames", "unique_passwords", "root_attempts", "commands", "sessions_with_commands", "uploads")]
        expected += [spike[k] for k in ("day_events", "sessions", "distinct_passwords", "peak_hour_events",
                                        "two_ip_share_of_day", "two_ip_share_of_log")]
        expected += [mdr[k] for k in ("key_injections", "key_ips", "sessions_with_only_two_commands",
                                      "check_ips", "check_ips_that_planted_key", "median_seconds_to_check")]
        expected += [worm["runs"], worm["run_ips"]]
        for value in expected:
            text = f"{value:,}" if isinstance(value, int) else str(value)
            with self.subTest(text):
                self.assertRegex(REPORT, rf"(?<![\d,.]){re.escape(text)}(?![\d])")

    def test_campaign_tables(self):
        labels = {"go-bruteforce": "Go brute-forcer", "mdrfckr": "mdrfckr", "bendi-komari": "bendi.py worm",
                  "redtail": "Redtail", "10gbins-dropper": "10Gbins dropper", "unclassified": "Not classified"}
        for name, label in labels.items():
            data = FACTS["campaigns"][name]
            share = "under 0.1%" if data["share"] == "0.0%" else data["share"]
            with self.subTest(name):
                row = next(line for line in REPORT.splitlines() if line.startswith(f"| {label} |"))
                self.assertTrue(row.endswith(f"| {data['ips']:,} | {data['sessions']:,} | {share} |"), row)
                if name != "unclassified":
                    row = next(line for line in README.splitlines() if line.startswith(f"| {label} |"))
                    self.assertTrue(row.endswith(f"| {data['ips']:,} | {share} |"), row)

    def test_totals_add_up(self):
        self.assertEqual(sum(c["events"] for c in FACTS["campaigns"].values()), FACTS["log"]["events"])
        self.assertEqual(sum(FACTS["events_by_day"].values()), FACTS["log"]["events"])

    def test_csv_files_agree(self):
        def rows(name):
            with (DOCS / name).open(encoding="utf-8", newline="") as handle:
                return list(csv.DictReader(handle))
        ips = rows("ioc-ips.csv")
        self.assertEqual(len(ips), FACTS["log"]["unique_ips"])
        self.assertEqual(sum(int(r["event_count"]) for r in ips), FACTS["log"]["events"])
        campaign_rows = rows("campaign-ips.csv")
        self.assertEqual(len({r["ip"] for r in campaign_rows}), len(campaign_rows), "an IP is in two campaigns")
        hashes = {r["sha256"] for r in rows("ioc-hashes.csv")}
        for short in re.findall(r"^\| `([0-9a-f]{12})` \|", REPORT, re.M):
            self.assertTrue(any(h.startswith(short) for h in hashes), short)


class Rules(unittest.TestCase):
    def test_ids_are_unique_and_all_tested(self):
        ids = rule_ids()
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(ids), {expected for _, expected, _ in CASES if expected})

    def test_documented_counts(self):
        for text in (REPORT, README):
            self.assertRegex(text, rf"{len(rule_ids())} (Wazuh detection )?rules")
            self.assertRegex(text, rf"{len(CASES)} test cases")


class Links(unittest.TestCase):
    def test_relative_links_exist(self):
        for page in ROOT.rglob("*.md"):
            for target in re.findall(r"\]\((?!https?://|#|mailto:)([^)#\s]+)", page.read_text(encoding="utf-8")):
                with self.subTest(page=page.name, target=target):
                    self.assertTrue((page.parent / target).exists())

    def test_no_private_details(self):
        pattern = re.compile(r"C:\\Users\\(?!<)\w+|\b100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+\b(?!/)")
        for page in ROOT.rglob("*.md"):
            with self.subTest(page.name):
                self.assertIsNone(pattern.search(page.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
