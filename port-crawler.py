#!/usr/bin/env python3
"""Scan your network with masscan, keep the history, and see what changed.

Needs Python 3.9 or later and masscan. Nothing to pip install.
Originally written by Spencer Heywood: https://github.com/heywoodlh/port-crawler-py
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import csv
import datetime
import hashlib
import html
import ipaddress
import json
import os
import re
import shutil
import signal
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

LOCAL_ELASTIC = "http://localhost:9200"
EXAMPLES = """examples:
  sudo ./port-crawler.py --ip 192.168.1.0/24 --ports 22 80 443
  sudo ./port-crawler.py --config masscan.conf --html report.html
  sudo ./port-crawler.py --ip 10.0.0.5 --ports 0-1024 -- -e eth0
  ./port-crawler.py --history

Only scan networks you own or have permission to scan.
"""


class Problem(Exception):
    """Something the person running this can fix. Shown without a traceback."""


# -- scanning -------------------------------------------------------------------


def masscan_command(args: argparse.Namespace, out: str) -> list[str]:
    cmd = [args.masscan]
    if args.config:
        if not Path(args.config).is_file():
            raise Problem(f"config file not found: {args.config}")
        cmd += ["-c", os.path.abspath(args.config)]
        if args.rate:
            cmd += ["--rate", f"{args.rate:.10g}"]
    else:
        if not args.ip:
            raise Problem('say what to scan with --ip, for example "--ip 192.168.1.0/24", or use --config')
        if not args.ports:
            raise Problem('say which ports with --ports, for example "--ports 22 80 443"')
        cmd += [",".join(args.ip), "-p", ",".join(args.ports), "--rate", f"{args.rate or 1000:.10g}", "--banners"]
    return cmd + ["-oJ", out, *(os.path.abspath(x) if os.path.isfile(x) else x for x in args.extra)]


def scan(args: argparse.Namespace) -> list[dict]:
    if not shutil.which(args.masscan):
        raise Problem("masscan is not installed. On Debian or Ubuntu: sudo apt install masscan. On Fedora: sudo dnf install masscan. On a Mac: brew install masscan.")
    for target in public_targets(args.ip or config_targets(args.config)):
        print(f"warning: {target} is on the public internet. Only scan addresses you own or have permission to scan.", file=sys.stderr)
    with tempfile.TemporaryDirectory(prefix="port-crawler-") as tmp:
        out = os.path.join(tmp, "scan.json")
        code, said = run_masscan(masscan_command(args, out), tmp)
        text = Path(out).read_text(encoding="utf-8", errors="replace") if os.path.exists(out) else ""
    if code and not text.strip():
        hint = " Try again with sudo: raw network access needs it." if re.search(r"permission|root|denied", said, re.I) else ""
        raise Problem(f"masscan failed (exit code {code}).{hint}\n{said.strip()}")
    return parse_masscan(text)


def run_masscan(cmd: list[str], cwd: str) -> tuple[int, str]:
    """Run masscan and show its progress. On a quiet network some versions finish but never exit, so end those."""
    done = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    said, buf = "", b""
    try:
        while chunk := os.read(done.stderr.fileno(), 4096):
            buf += chunk
            *lines, buf = re.split(rb"[\r\n]+", buf)
            for line in (x.decode(errors="replace") for x in lines):
                overdue = re.search(r"waiting -(\d+)-secs", line)
                if overdue and int(overdue.group(1)) > 10:
                    done.send_signal(signal.SIGINT)
                if re.match(r"rate:", line):
                    if sys.stderr.isatty():
                        print("\r" + line[:100], end="", file=sys.stderr, flush=True)
                else:
                    said += line + "\n"
    except KeyboardInterrupt:
        done.send_signal(signal.SIGINT)
    finally:
        done.stderr.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            done.wait(20)
        if done.poll() is None:
            done.kill()
            done.wait()
        if sys.stderr.isatty():
            print("\r" + " " * 100 + "\r", end="", file=sys.stderr)
    return done.returncode, said


def config_targets(path: str) -> list[str]:
    """Addresses named in a masscan config file, which writes one "range = ..." per line."""
    text = Path(path).read_text(errors="replace") if path and Path(path).is_file() else ""
    return [t.strip() for m in re.findall(r"(?m)^\s*range\s*=\s*(.+?)\s*(?:#.*)?$", text) for t in m.split(",")]


def public_targets(targets: list[str]) -> list[str]:
    out = []
    for t in (t for group in targets for t in group.split(",")):
        first = t.strip().split("-")[0]
        try:
            net = ipaddress.ip_network(first, strict=False)
        except ValueError:
            continue
        if net.is_global:
            out.append(t.strip())
    return out


def parse_masscan(text: str) -> list[dict]:
    """Read masscan's JSON, whatever version wrote it and even if the scan was cut short.

    Versions differ in where they put commas, and an interrupted file has no closing
    bracket, so each result is read on its own.
    """
    out, skipped = [], 0
    for line in text.splitlines():
        line = line.strip().strip(",")
        if not line.startswith("{") or "finished" in line[:14]:
            continue
        try:
            row = json.loads(line)
            row["ip"], row["ports"][0]["port"]
        except (ValueError, KeyError, IndexError, TypeError):
            skipped += 1
            continue
        out.append(row)
    if skipped:
        print(f"warning: {skipped} unreadable lines in masscan's output were skipped", file=sys.stderr)
    return out


def merge(rows: list[dict]) -> list[dict]:
    """One entry per open port. masscan reports the port and each banner separately."""
    found: dict[tuple, dict] = {}
    for row in rows:
        for p in row["ports"]:
            key = (row["ip"], int(p["port"]), p.get("proto", "tcp"))
            entry = found.setdefault(key, {"ip": key[0], "port": key[1], "proto": key[2], "service": "", "banner": ""})
            service = p.get("service") or {}
            name, banner = service.get("name", ""), clean(service.get("banner", ""))
            # "http.server" and "title" say more in fewer words than the whole "http" reply.
            if banner and (not entry["banner"] or name in ("http.server", "ssh")):
                entry["service"], entry["banner"] = "http" if name == "title" else name.split(".")[0], banner
    return sorted(found.values(), key=lambda e: (ip_key(e["ip"]), e["port"], e["proto"]))


def clean(text: str) -> str:
    """Banners come from strangers' machines. Keep one printable line, so they cannot play tricks in a terminal."""
    return "".join(c if c.isprintable() else " " for c in str(text)).strip()[:200]


def ip_key(ip: str) -> tuple:
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a), "")
    except ValueError:
        return (9, 0, ip)


# -- history --------------------------------------------------------------------


class History:
    """Every scan, in one SQLite file. Scans of the same targets and ports are compared with each other."""

    def __init__(self, folder: str | None) -> None:
        self.path = Path(folder) if folder else default_folder()
        self.path.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path / "scans.db")
        hand_back(self.path, self.path / "scans.db")
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, started REAL, target TEXT, key TEXT);
            CREATE TABLE IF NOT EXISTS ports (scan INTEGER, ip TEXT, port INTEGER, proto TEXT, service TEXT, banner TEXT);
            CREATE INDEX IF NOT EXISTS ports_by_scan ON ports (scan);
        """)

    def previous(self, key: str) -> tuple[float, list[dict]] | None:
        last = self.db.execute("SELECT id, started FROM scans WHERE key = ? ORDER BY started DESC, id DESC LIMIT 1", (key,)).fetchone()
        return (last["started"], self.ports(last["id"])) if last else None

    def ports(self, scan_id: int) -> list[dict]:
        rows = [dict(r) for r in self.db.execute("SELECT ip, port, proto, service, banner FROM ports WHERE scan = ?", (scan_id,))]
        return sorted(rows, key=lambda e: (ip_key(e["ip"]), e["port"], e["proto"]))

    def save(self, started: float, target: str, key: str, found: list[dict]) -> int:
        with self.db:
            n = self.db.execute("INSERT INTO scans (started, target, key) VALUES (?, ?, ?)", (started, target, key)).lastrowid
            self.db.executemany("INSERT INTO ports VALUES (:scan, :ip, :port, :proto, :service, :banner)", [{"scan": n, **e} for e in found])
        return n

    def scans(self) -> list[sqlite3.Row]:
        return self.db.execute("SELECT s.*, count(p.port) AS open FROM scans s LEFT JOIN ports p ON p.scan = s.id GROUP BY s.id ORDER BY s.started").fetchall()


def default_folder() -> Path:
    """Your own home, also when you scan with sudo, so that --history finds the scans without it."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        person = os.environ.get("SUDO_USER")
        if not person or person == "root":
            return Path("/var/lib/port-crawler")
        return Path(os.path.expanduser(f"~{person}")) / ".port-crawler"
    return Path.home() / ".port-crawler"


def hand_back(*paths: str | Path) -> None:
    """Files made under sudo should still belong to the person who typed it."""
    if hasattr(os, "geteuid") and os.geteuid() == 0 and os.environ.get("SUDO_UID"):
        for path in paths:
            with contextlib.suppress(OSError):
                os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", -1)))


def compare(before: list[dict], now: list[dict]) -> dict[str, list[dict]]:
    def by_port(entries):
        return {(e["ip"], e["port"], e["proto"]): e for e in entries}

    old, new = by_port(before), by_port(now)
    return {
        "opened": [e for k, e in new.items() if k not in old],
        "gone": [e for k, e in old.items() if k not in new],
        "changed": [e | {"was": old[k]["banner"]} for k, e in new.items() if k in old and e["banner"] and old[k]["banner"] and steady(e["banner"]) != steady(old[k]["banner"])],
    }


def steady(banner: str) -> str:
    """A banner without its clock, so a page that prints the time does not count as a change."""
    return re.sub(r"\d{1,2}:\d{2}(:\d{2})?|\d{4}-\d{2}-\d{2}|\d{1,2} \w{3} \d{4}", "", banner)


# -- showing --------------------------------------------------------------------


def stamp(t: float) -> str:
    return datetime.datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M")


def name_of(e: dict) -> str:
    return f"{e['port']}/{e['proto']}"


def show(found: list[dict], since: tuple[float, dict] | None) -> str:
    lines, ip = [], None
    for e in found:
        if e["ip"] != ip:
            ip = e["ip"]
            lines.append(ip)
        lines.append(f"  {name_of(e):<10} {e['service']:<8} {e['banner'][:70]}".rstrip())
    hosts = len({e["ip"] for e in found})
    lines.append(f"\n{len(found)} open port{'s' * (len(found) != 1)} on {hosts} host{'s' * (hosts != 1)}" if found else "No open ports found")
    if since:
        when, diff = since
        if any(diff.values()):
            lines.append(f"\nSince {stamp(when)}:")
            lines += [f"  new      {e['ip']} {name_of(e)} {e['banner'][:60]}".rstrip() for e in diff["opened"]]
            lines += [f"  gone     {e['ip']} {name_of(e)} (did not answer this time)" for e in diff["gone"]]
            lines += [f"  changed  {e['ip']} {name_of(e)} {e['was'][:40]} -> {e['banner'][:40]}" for e in diff["changed"]]
        else:
            lines.append(f"Nothing changed since {stamp(when)}")
    return "\n".join(lines)


PAGE = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Open ports, {when}</title><style>
:root{{color-scheme:light dark;--line:#8884;--soft:#888;--new:#d9480f;--gone:#868e96}}
body{{font:16px/1.5 system-ui,sans-serif;max-width:62rem;margin:0 auto;padding:1.5rem 1rem}}
h1{{font-size:1.5rem;margin:0}}p{{margin:.3rem 0 1rem}}.soft{{color:var(--soft)}}
input{{font:inherit;width:100%;box-sizing:border-box;padding:.6rem .8rem;border:1px solid var(--line);border-radius:.5rem;background:transparent;color:inherit}}
.wrap{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;margin-top:1rem}}th,td{{text-align:left;padding:.45rem .6rem;border-bottom:1px solid var(--line);vertical-align:top}}
td:nth-child(2){{white-space:nowrap;font-variant-numeric:tabular-nums}}td:last-child{{word-break:break-word}}
b.new{{color:var(--new)}}b.gone{{color:var(--gone)}}ul{{padding-left:1.1rem}}
@media(max-width:34rem){{th:nth-child(3),td:nth-child(3){{display:none}}td:last-child{{word-break:normal;overflow-wrap:anywhere}}}}</style>
<h1>{count}</h1><p class="soft">{target}, scanned {when}</p>{changes}
<input id="q" placeholder="Filter by address, port or banner" aria-label="Filter">
<div class="wrap"><table><thead><tr><th>Address<th>Port<th>Service<th>Banner</thead><tbody>{rows}</tbody></table></div>
<script>q.oninput=()=>{{const w=q.value.toLowerCase();for(const r of document.querySelectorAll("tbody tr"))r.hidden=!r.textContent.toLowerCase().includes(w)}}</script></html>
"""


def page(found: list[dict], since: tuple[float, dict] | None, target: str, when: float) -> str:
    """A report that opens in any browser. Everything from the network is escaped: a banner is a stranger's text."""
    esc = html.escape
    changes, fresh = "", set()
    if since:
        fresh = {(e["ip"], e["port"], e["proto"]) for e in since[1]["opened"]}
        items = [f'<li><b class="new">New</b> {esc(e["ip"])} {name_of(e)}' for e in since[1]["opened"]]
        items += [f'<li><b class="gone">Gone</b> {esc(e["ip"])} {name_of(e)}, did not answer this time' for e in since[1]["gone"]]
        items += [f'<li><b>Changed</b> {esc(e["ip"])} {name_of(e)}: {esc(e["was"][:60])} → {esc(e["banner"][:60])}' for e in since[1]["changed"]]
        changes = f"<p>Since {stamp(since[0])}:</p><ul>{''.join(items)}</ul>" if items else f"<p>Nothing changed since {stamp(since[0])}.</p>"
    rows = "".join(
        f"<tr><td>{esc(e['ip'])}<td>{name_of(e)}{' <b class=new>new</b>' if (e['ip'], e['port'], e['proto']) in fresh else ''}<td>{esc(e['service'])}<td>{esc(e['banner'])}"
        for e in found
    )
    hosts = len({e["ip"] for e in found})
    count = f"{len(found)} open port{'s' * (len(found) != 1)} on {hosts} host{'s' * (hosts != 1)}"
    return PAGE.format(when=stamp(when), count=count, target=esc(target), changes=changes, rows=rows)


# -- Elasticsearch and OpenSearch, if you use them ------------------------------


class Elastic:
    def __init__(self, url: str, ca: str | None = None) -> None:
        parts = urllib.parse.urlsplit(url if "://" in url else "http://" + url)
        self.url = f"{parts.scheme}://{parts.hostname}:{parts.port or 9200}{parts.path.rstrip('/')}"
        self.headers = {}
        key = os.environ.get("PORT_CRAWLER_API_KEY")
        if key:
            self.headers["Authorization"] = "ApiKey " + key
        elif parts.username:
            login = f"{urllib.parse.unquote(parts.username)}:{urllib.parse.unquote(parts.password or '')}"
            self.headers["Authorization"] = "Basic " + base64.b64encode(login.encode()).decode()
        self.tls = ssl.create_default_context(cafile=ca) if parts.scheme == "https" else None

    def call(self, method: str, path: str, body: bytes = b"", kind: str = "application/json") -> dict:
        req = urllib.request.Request(self.url + path, body or None, {"Content-Type": kind, **self.headers}, method=method)
        with urllib.request.urlopen(req, timeout=30, context=self.tls) as r:
            return json.loads(r.read() or b"{}")

    def upload(self, prefix: str, started: float, rows: list[dict]) -> str:
        """Store one document per result, in the same shape as before, so existing dashboards keep working."""
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", prefix):
            raise Problem(f"--index_prefix {prefix!r} cannot start an index name: use lower-case letters, digits, dots, dashes and underscores")
        when = {"properties": {"timestamp": {"type": "date", "format": "epoch_second"}}}
        try:
            self.call("PUT", f"/_index_template/{prefix}", json.dumps({"index_patterns": [prefix + "*"], "template": {"mappings": when}}).encode())
        except urllib.error.HTTPError as e:
            if e.code not in (400, 404, 405):
                raise
            self.call("PUT", f"/_template/{prefix}", json.dumps({"index_patterns": [prefix + "*"], "mappings": when}).encode())  # Before 7.8.
        # Names used to contain a colon, which Elasticsearch 7 and later refuse.
        index = prefix + datetime.datetime.fromtimestamp(started).strftime("%Y-%m-%d_%H-%M")
        for at in range(0, len(rows), 1000):
            lines = []
            for n, row in enumerate(rows[at : at + 1000], at):
                lines += [json.dumps({"index": {"_index": index, "_id": str(n)}}), json.dumps(row)]
            said = self.call("POST", "/_bulk", ("\n".join(lines) + "\n").encode(), "application/x-ndjson")
            if said.get("errors") or said.get("error"):
                bad = next((i["index"]["error"] for i in said.get("items", []) if i.get("index", {}).get("error")), said.get("error"))
                raise Problem(f"Elasticsearch refused some results: {bad}")
        return index


def upload(args: argparse.Namespace, started: float, rows: list[dict]) -> None:
    where = args.elastic or os.environ.get("PORT_CRAWLER_ELASTIC") or ""
    if where == "none":
        return
    server = Elastic(where or LOCAL_ELASTIC, args.elastic_ca)
    if not where:
        try:
            server.call("GET", "/")
        except (OSError, ValueError):
            return  # Nobody asked for Elasticsearch and none is running here.
    try:
        print(f"Uploaded {len(rows)} results to {server.url}/{server.upload(args.index_prefix, started, rows)}")
    except urllib.error.HTTPError as e:
        raise Problem(f"{server.url} answered {e.code}: {e.read(300).decode(errors='replace')}") from e
    except OSError as e:
        raise Problem(f"could not reach {server.url}: {e}") from e


# -- the command ----------------------------------------------------------------


def arguments(argv: list[str]) -> argparse.Namespace:
    argv, extra = (argv[: argv.index("--")], argv[argv.index("--") + 1 :]) if "--" in argv else (argv, [])
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0], epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    what = ap.add_argument_group("what to scan")
    what.add_argument("--ip", nargs="+", help="addresses, ranges or networks to scan")
    what.add_argument("-p", "--ports", nargs="+", help="ports to scan, such as 22 80 8000-9000")
    what.add_argument("-r", "--rate", type=float, help="packets per second (default 1000)")
    what.add_argument("-c", "--config", help="masscan config file, instead of --ip and --ports")
    what.add_argument("--from-json", metavar="FILE", help="read a masscan JSON file instead of scanning")
    what.add_argument("--masscan", default="masscan", help=argparse.SUPPRESS)
    keep = ap.add_argument_group("where results go")
    keep.add_argument("--html", metavar="FILE", help="write a report for the browser")
    keep.add_argument("--csv", metavar="FILE", help="write a spreadsheet")
    keep.add_argument("--data", metavar="FOLDER", help="where to keep the history (default ~/.port-crawler, or /var/lib/port-crawler as root)")
    keep.add_argument("--test", action="store_true", help="print the results and store nothing")
    keep.add_argument("--history", action="store_true", help="list past scans and stop")
    keep.add_argument("--elastic", metavar="URL", help=f'also upload to Elasticsearch or OpenSearch ("none" to never; default: {LOCAL_ELASTIC} if one is running there)')
    keep.add_argument("--elastic-ca", metavar="FILE", help="certificate authority for a private https:// server")
    keep.add_argument("-i", "--index_prefix", "--index-prefix", default="portscan", help="start of the index name (default portscan)")
    args = ap.parse_args(argv)
    args.extra = extra
    return args


def describe(args: argparse.Namespace) -> tuple[str, str]:
    """What was scanned, in words, and a key that is the same for every scan of the same thing."""
    if args.config:
        text = Path(args.config).read_text(errors="replace") if Path(args.config).is_file() else ""
        settings = sorted(line.split("#")[0].replace(" ", "") for line in text.splitlines() if line.split("#")[0].strip() and not line.strip().startswith("rate"))
        return ", ".join(config_targets(args.config)) or args.config, hashlib.sha256("\n".join(settings).encode()).hexdigest()
    if args.ip:
        ips, ports = (sorted(set(",".join(x or []).split(","))) for x in (args.ip, args.ports))
        return f"{', '.join(ips)} ports {', '.join(ports)}", hashlib.sha256(json.dumps([ips, ports]).encode()).hexdigest()
    return Path(args.from_json).name, "file"


def run(argv: list[str]) -> int:
    args = arguments(argv)
    if args.history:
        history = History(args.data)
        for s in history.scans():
            print(f"{stamp(s['started'])}  {s['open']:5} open  {s['target']}")
        if not history.scans():
            print(f"No scans yet in {history.path}")
        return 0
    started = time.time()
    if args.from_json:
        rows = parse_masscan(Path(args.from_json).read_text(encoding="utf-8", errors="replace"))
    else:
        rows = scan(args)
    found = merge(rows)
    target, key = describe(args)
    since = None
    if not args.test:
        history = History(args.data)
        last = history.previous(key)
        since = (last[0], compare(last[1], found)) if last else None
        history.save(started, target, key, found)
    print(show(found, since))
    if args.html:
        Path(args.html).write_text(page(found, since, target, started), encoding="utf-8")
        hand_back(args.html)
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            out = csv.DictWriter(f, ["ip", "port", "proto", "service", "banner"])
            out.writeheader()
            # A cell that starts with one of these would run as a formula in a spreadsheet.
            out.writerows({k: "'" + v if isinstance(v, str) and v[:1] in "=+-@" and v else v for k, v in e.items()} for e in found)
        hand_back(args.csv)
    if not args.test and rows:
        upload(args, started, rows)
    return 0


def main() -> None:
    try:
        sys.exit(run(sys.argv[1:]))
    except (Problem, OSError) as e:
        sys.exit(f"port-crawler: {e}")
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
