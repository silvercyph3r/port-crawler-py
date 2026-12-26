"""Run with: python3 -m unittest discover tests"""

import csv
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("port_crawler", HERE.parent / "port-crawler.py")
pc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pc)

SCAN = (HERE / "scan.json").read_text()  # Real output of masscan 1.3.2, from two test web servers.


def result(ip, port, **service):
    return {"ip": ip, "timestamp": "1", "ports": [{"port": port, "proto": "tcp", **({"service": service} if service else {"status": "open"})}]}


class Reading(unittest.TestCase):
    def test_real_output(self):
        found = pc.merge(pc.parse_masscan(SCAN))
        self.assertEqual([(e["ip"], e["port"], e["service"], e["banner"]) for e in found], [
            ("10.77.0.2", 80, "http", "SimpleHTTP/0.6 Python/3.13.18"), ("10.77.0.3", 8080, "", "")])

    def test_other_versions_and_interrupted_scans(self):
        row = json.dumps(result("10.0.0.1", 22))
        for text in (f"[\n{row},\n{row}\n]", f"[\n{row}\n,\n{{finished: 1}}\n]", f"{row},\n{row[:30]}", f"{row}\n"):
            with redirect_stderr(io.StringIO()):
                self.assertEqual(pc.parse_masscan(text)[0]["ip"], "10.0.0.1")

    def test_empty(self):
        self.assertEqual(pc.parse_masscan(""), [])
        self.assertEqual(pc.parse_masscan("[\n]"), [])

    def test_order_is_by_number_not_text(self):
        found = pc.merge([result("10.0.0.10", 80), result("10.0.0.9", 443), result("10.0.0.9", 80)])
        self.assertEqual([(e["ip"], e["port"]) for e in found], [("10.0.0.9", 80), ("10.0.0.9", 443), ("10.0.0.10", 80)])

    def test_banners_cannot_play_tricks_in_a_terminal(self):
        self.assertEqual(pc.clean("SSH-2.0\x1b[2J\r\nx\x07"), "SSH-2.0 [2J  x")


class Comparing(unittest.TestCase):
    def test_changes(self):
        def at(ip, port, banner=""):
            return {"ip": ip, "port": port, "proto": "tcp", "service": "", "banner": banner}

        diff = pc.compare([at("a", 1), at("a", 2, "v1"), at("a", 3, "up since 10:00")], [at("a", 2, "v2"), at("a", 3, "up since 11:30"), at("b", 9)])
        self.assertEqual([[(e["ip"], e["port"]) for e in diff[k]] for k in ("opened", "gone", "changed")], [[("b", 9)], [("a", 1)], [("a", 2)]])
        self.assertEqual(diff["changed"][0]["was"], "v1")

    def test_public_addresses_are_noticed(self):
        self.assertEqual(pc.public_targets(["192.168.0.0/16", "10.0.0.1,8.8.8.8", "1.1.1.0-1.1.1.9", "nonsense"]), ["8.8.8.8", "1.1.1.0-1.1.1.9"])


class Page(unittest.TestCase):
    def test_a_hostile_banner_is_only_text(self):
        evil = '<script>alert(1)</script><img src=x onerror="alert(2)">'
        found = pc.merge([result("10.0.0.1", 80, name="title", banner=evil)])
        text = pc.page(found, (0.0, {"opened": found, "gone": [], "changed": [found[0] | {"was": evil}]}), evil, 0.0)
        self.assertEqual(text.count("<script>"), 1)  # The page's own filter.
        self.assertNotIn("<img", text)
        self.assertIn("&lt;script&gt;alert(1)", text)


class Command(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "scan.json").write_text(SCAN)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SUDO_", "PORT_CRAWLER_"))}
        self.env = env | {"FAKE_JSON": str(self.dir / "scan.json"), "FAKE_ARGS": str(self.dir / "args.json"), "PORT_CRAWLER_ELASTIC": "none"}

    def crawl(self, *args, **env):
        cmd = [sys.executable, str(HERE.parent / "port-crawler.py"), "--masscan", str(HERE / "fake_masscan.py"), "--data", str(self.dir / "data"), *map(str, args)]
        return subprocess.run(cmd, env=self.env | env, cwd=self.dir, capture_output=True, text=True, timeout=60)

    def passed(self):
        return json.loads((self.dir / "args.json").read_text())

    def test_old_command_lines_still_work(self):
        done = self.crawl("--rate", "500", "--ip", "192.168.0.1", "192.168.2.0/24", "--ports", "0-1024", "3389", "--index_prefix", "portscans")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.passed()[:7], ["192.168.0.1,192.168.2.0/24", "-p", "0-1024,3389", "--rate", "500", "--banners", "-oJ"])
        (self.dir / "masscan.conf").write_text("rate = 1000\nrange = 192.168.0.1\n")
        done = self.crawl("--config", "masscan.conf", "--index_prefix", "portscans")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.passed()[:2], ["-c", os.path.realpath(self.dir / "masscan.conf")] if os.path.realpath(self.dir) == str(self.dir) else self.passed()[:2])

    def test_a_missing_rate_is_not_passed_on_as_none(self):
        self.crawl("--ip", "10.0.0.1", "--ports", "80")
        self.assertIn("1000", self.passed())
        self.assertNotIn("None", self.passed())

    def test_extra_masscan_options(self):
        self.crawl("--ip", "10.0.0.1", "--ports", "80", "--", "-e", "eth0")
        self.assertEqual(self.passed()[-2:], ["-e", "eth0"])

    def test_second_scan_says_what_changed(self):
        first = self.crawl("--ip", "10.77.0.0/24", "--ports", "1-9000")
        self.assertIn("2 open ports on 2 hosts", first.stdout)
        self.assertNotIn("ince", first.stdout)
        self.assertIn("Nothing changed since", self.crawl("--ports", "1-9000", "--ip", "10.77.0.0/24").stdout)
        rows = [result("10.77.0.2", 80, name="http.server", banner="nginx/1.29"), result("10.77.0.2", 23)]
        (self.dir / "scan.json").write_text("[\n" + "\n,\n".join(map(json.dumps, rows)) + "\n]\n")
        third = self.crawl("--ip", "10.77.0.0/24", "--ports", "1-9000", "--html", "r.html", "--csv", "r.csv")
        self.assertRegex(third.stdout, r"new +10\.77\.0\.2 23/tcp")
        self.assertRegex(third.stdout, r"gone +10\.77\.0\.3 8080/tcp")
        self.assertRegex(third.stdout, r"changed +10\.77\.0\.2 80/tcp SimpleHTTP/0\.6 Python/3\.13\.18 -> nginx/1\.29")
        self.assertIn("nginx/1.29", (self.dir / "r.html").read_text())
        with open(self.dir / "r.csv", newline="") as f:
            self.assertEqual([(r["ip"], r["port"]) for r in csv.DictReader(f)], [("10.77.0.2", "23"), ("10.77.0.2", "80")])
        self.assertEqual(len(self.crawl("--history").stdout.splitlines()), 3)

    def test_a_different_scan_is_not_compared(self):
        self.crawl("--ip", "10.77.0.0/24", "--ports", "1-9000")
        self.assertNotIn("ince", self.crawl("--ip", "10.77.0.0/24", "--ports", "80").stdout)

    def test_test_mode_stores_nothing(self):
        self.assertIn("2 open ports", self.crawl("--ip", "10.77.0.2", "--ports", "80", "--test").stdout)
        self.assertFalse((self.dir / "data").exists())

    def test_a_masscan_that_never_exits(self):
        done = self.crawl("--ip", "10.77.0.2", "--ports", "80", FAKE_MASSCAN="hang")
        self.assertIn("2 open ports on 2 hosts", done.stdout, done.stderr)

    def test_mistakes_get_an_explanation(self):
        for args, env, words in (
            (["--ports", "80"], {}, "--ip"), (["--ip", "10.0.0.1"], {}, "--ports"), (["--config", "nope.conf"], {}, "not found"),
            (["--ip", "10.0.0.1", "--ports", "80"], {"FAKE_MASSCAN": "denied"}, "sudo"),
            (["--masscan", "no-such-program", "--ip", "10.0.0.1", "--ports", "80"], {}, "not installed"),
            (["--from-json", "nope.json"], {}, "nope.json"),
        ):
            done = self.crawl(*args, **env)
            self.assertEqual(done.returncode, 1, args)
            self.assertIn(words, done.stderr)
            self.assertNotIn("Traceback", done.stderr)

    def test_a_warning_for_public_addresses(self):
        self.assertIn("public internet", self.crawl("--ip", "8.8.8.8", "--ports", "53").stderr)
        self.assertNotIn("public", self.crawl("--ip", "10.0.0.8", "--ports", "53").stderr)

    def test_spreadsheet_cells_cannot_be_formulas(self):
        (self.dir / "scan.json").write_text(json.dumps(result("10.0.0.1", 80, name="title", banner="=HYPERLINK(1)")))
        self.crawl("--ip", "10.0.0.1", "--ports", "80", "--csv", "r.csv")
        self.assertIn("'=HYPERLINK(1)", (self.dir / "r.csv").read_text())


class FakeElastic(BaseHTTPRequestHandler):
    """Applies the rules Elasticsearch 7 and later enforce on index names, templates and bulk uploads."""

    def answer(self, code, body):
        self.send_response(code)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        self.answer(200, {"version": {"number": "9.0.0"}})

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path.startswith("/_index_template/") and self.server.old:
            return self.answer(405, {})
        self.server.templates[self.path] = body
        self.answer(200, {"acknowledged": True})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"])).decode()
        self.server.auth = self.headers.get("Authorization")
        if self.headers["Content-Type"] != "application/x-ndjson" or not raw.endswith("\n"):
            return self.answer(400, {"error": "The bulk request must be terminated by a newline"})
        lines = [json.loads(x) for x in raw.splitlines()]
        items = []
        for action, doc in zip(lines[::2], lines[1::2]):
            name = action["index"]["_index"]
            bad = self.server.full or name != name.lower() or re.search(r'[\\/*?"<>| ,#:]', name) or name[0] in "-_+" or "_type" in action["index"]
            items.append({"index": {"error": {"type": "invalid_index_name_exception"}} if bad else {"status": 201}})
            if not bad:
                self.server.docs[(name, action["index"]["_id"])] = doc
        self.answer(200, {"errors": any("error" in i["index"] for i in items), "items": items})

    def log_message(self, *a):
        pass


class Uploading(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), FakeElastic)
        self.server.templates, self.server.docs, self.server.old, self.server.full, self.server.auth = {}, {}, False, False, None
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.rows = pc.parse_masscan(SCAN)

    def url(self, login=""):
        return f"http://{login}127.0.0.1:{self.server.server_port}"

    def test_documents_keep_their_old_shape(self):
        index = pc.Elastic(self.url()).upload("portscans", 1_700_000_000, self.rows)
        self.assertRegex(index, r"^portscans\d{4}-\d\d-\d\d_\d\d-\d\d$")
        self.assertEqual([self.server.docs[(index, str(n))] for n in range(len(self.rows))], self.rows)
        self.assertEqual(self.server.templates["/_index_template/portscans"]["template"]["mappings"]["properties"]["timestamp"]["format"], "epoch_second")

    def test_older_servers(self):
        self.server.old = True
        pc.Elastic(self.url()).upload("portscans", 0, self.rows)
        self.assertIn("/_template/portscans", self.server.templates)

    def test_large_scans_go_in_pieces(self):
        index = pc.Elastic(self.url()).upload("p", 0, [result("10.0.0.1", n) for n in range(2500)])
        self.assertEqual(len([k for k in self.server.docs if k[0] == index]), 2500)

    def test_logins(self):
        pc.Elastic(self.url("me:p%40ss@")).upload("p", 0, self.rows)
        self.assertEqual(self.server.auth, "Basic bWU6cEBzcw==")
        with mock.patch.dict(os.environ, {"PORT_CRAWLER_API_KEY": "k"}):
            pc.Elastic(self.url()).upload("p", 0, self.rows)
        self.assertEqual(self.server.auth, "ApiKey k")

    def test_a_refusal_is_reported(self):
        with self.assertRaisesRegex(pc.Problem, "lower-case"):
            pc.Elastic(self.url()).upload("Bad Name", 0, self.rows)
        self.server.full = True
        with self.assertRaisesRegex(pc.Problem, "refused"):
            pc.Elastic(self.url()).upload("good", 0, self.rows)

    def test_only_if_wanted(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as said:
            with mock.patch.object(pc, "LOCAL_ELASTIC", self.url()), mock.patch.dict(os.environ, {"PORT_CRAWLER_ELASTIC": ""}):
                pc.run(["--from-json", str(HERE / "scan.json"), "--data", tmp, "--elastic", "none"])
                self.assertFalse(self.server.docs)
                pc.run(["--from-json", str(HERE / "scan.json"), "--data", tmp, "--test"])
                self.assertFalse(self.server.docs)
                pc.run(["--from-json", str(HERE / "scan.json"), "--data", tmp])  # One is running on this machine: use it, as before.
                self.assertEqual(len(self.server.docs), len(self.rows))
                self.assertIn("Uploaded 4 results", said.getvalue())
            with mock.patch.object(pc, "LOCAL_ELASTIC", "http://127.0.0.1:9"), mock.patch.dict(os.environ, {"PORT_CRAWLER_ELASTIC": ""}):
                self.assertEqual(pc.run(["--from-json", str(HERE / "scan.json"), "--data", tmp]), 0)
            with self.assertRaisesRegex(pc.Problem, "could not reach"):
                pc.run(["--from-json", str(HERE / "scan.json"), "--data", tmp, "--elastic", "http://127.0.0.1:9"])


if __name__ == "__main__":
    unittest.main()
