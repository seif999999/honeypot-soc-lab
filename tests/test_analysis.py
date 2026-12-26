"""Unit tests for the analysis scripts. They use small made-up events, not real logs."""

import gzip
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ANALYSIS = ROOT / "analysis"
sys.path.insert(0, str(ANALYSIS))

import campaigns  # noqa: E402
import geo_analysis  # noqa: E402
import ioc_export  # noqa: E402
import mitre_mapping  # noqa: E402
import parse_logs  # noqa: E402


def event(kind, session="s1", ip="203.0.113.1", **fields):
    return {"eventid": f"cowrie.{kind}", "session": session, "src_ip": ip,
            "timestamp": "2026-05-25T10:00:00.000000Z", **fields}


def campaign_of(*events):
    (session,) = campaigns.build_sessions(events).values()
    return campaigns.classify(session)


class ReadLogs(unittest.TestCase):
    def test_reads_plain_gzip_and_folder_and_skips_bad_lines(self):
        text = json.dumps(event("session.connect")) + "\n\nnot json\n" + json.dumps(event("session.closed")) + "\n"
        with tempfile.TemporaryDirectory() as tmp, redirect_stderr(io.StringIO()) as warnings:
            plain = Path(tmp, "log.json")
            plain.write_text(text, encoding="utf-8")
            self.assertEqual(len(list(parse_logs.read_cowrie_logs(plain))), 2)
            self.assertEqual(len(list(parse_logs.read_cowrie_logs(Path(tmp)))), 2)
            plain.unlink()
            with gzip.open(Path(tmp, "log.json.gz"), "wt", encoding="utf-8") as handle:
                handle.write(text)
            self.assertEqual(len(list(parse_logs.read_cowrie_logs(Path(tmp, "log.json.gz")))), 2)
        self.assertIn("line 3", warnings.getvalue())

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            list(parse_logs.read_cowrie_logs(Path("does-not-exist.json")))


class Classify(unittest.TestCase):
    def test_each_campaign(self):
        cases = {
            campaigns.MDRFCKR: [event("command.input", input='echo "ssh-rsa AAAA mdrfckr">>.ssh/authorized_keys')],
            campaigns.BENDI: [event("command.input", input="python3 /tmp/bendi.py")],
            campaigns.REDTAIL: [event("session.file_upload", filename="redtail.arm7")],
            campaigns.BINS_DROPPER: [event("session.file_download", url="http://45.81.234.64/mips")],
            campaigns.GO_BRUTE: [event("client.kex", hassh=campaigns.GO_BRUTE_HASSH)],
            campaigns.UNCLASSIFIED: [event("login.failed", username="root", password="123456")],
        }
        for expected, events in cases.items():
            with self.subTest(expected):
                self.assertEqual(campaign_of(*events), expected)

    def test_check_credentials_belong_to_mdrfckr(self):
        for password in ("345gs5662d34", "3245gs5662d34"):
            self.assertEqual(campaign_of(event("login.failed", username="root", password=password)), campaigns.MDRFCKR)

    def test_common_worm_password_needs_the_worm_client(self):
        login = event("login.success", username="root", password="123@@@")
        self.assertEqual(campaign_of(event("client.version", version="SSH-2.0-Go"), login), campaigns.UNCLASSIFIED)
        self.assertEqual(campaign_of(event("client.version", version="SSH-2.0-paramiko_4.0.0"), login), campaigns.BENDI)


class Mitre(unittest.TestCase):
    def ids(self, **kwargs):
        return {t.technique_id for t in mitre_mapping.techniques_for_event(event(**kwargs))}

    def test_routine_events_are_not_attacks(self):
        self.assertEqual(self.ids(kind="session.closed"), set())

    def test_shell_redirect_is_not_a_download(self):
        self.assertEqual(self.ids(kind="session.file_download", destfile="/etc/hosts.deny"), set())
        self.assertEqual(self.ids(kind="session.file_download", url="http://x/y"), {"T1105"})

    def test_key_injection(self):
        self.assertEqual(self.ids(kind="command.input", input="echo k >> .ssh/authorized_keys"), {"T1059.004", "T1098.004"})


class Iocs(unittest.TestCase):
    def test_url_in_process_substitution_has_no_trailing_bracket(self):
        self.assertEqual(ioc_export.extract_urls("bash <(curl -sL https://example.com/install.sh) -e x"),
                         ["https://example.com/install.sh"])

    def test_unchecked_ip_is_blank_not_safe(self):
        self.assertEqual([ioc_export.malicious_label(s) for s in ("", "49", "50")], ["", "False", "True"])


class Geo(unittest.TestCase):
    def test_range_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "x.csv")
            path.write_text("1.0.0.0,1.0.0.255,AU\n1.0.4.0,1.0.4.255,CN\n::,::1,ZZ\n", encoding="utf-8")
            table = geo_analysis.RangeTable(path)
        self.assertEqual(table.get("1.0.0.7"), ("AU",))
        self.assertEqual(table.get("1.0.4.255"), ("CN",))
        for unknown in ("1.0.2.1", "0.0.0.1", "141.148.xxx.xxx"):
            self.assertIsNone(table.get(unknown))


class Scripts(unittest.TestCase):
    def test_every_standard_library_script_runs_on_the_sample(self):
        names = ("parse_logs campaigns command_tracker credential_analysis extract_ssh_keys find_client_versions "
                 "find_downloads find_download_sessions investigate_spike mitre_mapping session_replay").split()
        for name in names:
            with self.subTest(name):
                run = subprocess.run([sys.executable, str(ANALYSIS / f"{name}.py")], capture_output=True, timeout=60)
                self.assertEqual(run.returncode, 0, run.stderr.decode(errors="replace"))

    def test_map_needs_no_tile_provider(self):
        try:
            import map_generator
        except ImportError:
            self.skipTest("folium or httpx not installed")
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp, "map.html")
            map_generator.build_map([("203.0.113.1", 5, "DE", 50.0, 8.0), ("203.0.113.2", 9, "US", 40.0, -70.0)], page)
            html = page.read_text(encoding="utf-8")
        self.assertEqual(html.count("L.circleMarker("), 2)
        self.assertNotIn("L.tileLayer(", html)

    def test_push_to_opensearch_sends_valid_bulk_requests(self):
        try:
            import httpx  # noqa: F401
        except ImportError:
            self.skipTest("httpx not installed")
        docs = {}

        class Fake(BaseHTTPRequestHandler):
            def reply(self, status, body=b"{}"):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def do_HEAD(self):
                self.reply(404)

            def do_PUT(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.reply(200)

            def do_POST(self):
                lines = self.rfile.read(int(self.headers["Content-Length"])).decode().splitlines()
                for action, doc in zip(lines[::2], lines[1::2]):
                    docs[json.loads(action)["index"]["_id"]] = json.loads(doc)
                self.reply(200, b'{"errors": false, "items": []}')

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            env = {**os.environ, "OPENSEARCH_USER": "u", "OPENSEARCH_PASSWORD": "p", "NO_PROXY": "127.0.0.1"}
            for _ in range(2):  # a second run must not create duplicates
                run = subprocess.run([sys.executable, str(ANALYSIS / "push_to_opensearch.py"), "--batch-size", "30",
                                      "--url", f"http://127.0.0.1:{server.server_port}"],
                                     capture_output=True, env=env, timeout=60)
                self.assertEqual(run.returncode, 0, run.stderr.decode(errors="replace"))
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(len(docs), 100)


if __name__ == "__main__":
    unittest.main()
