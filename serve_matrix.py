#!/usr/bin/env python3
"""
Local viewer server for the UniFi firewall policy matrix.

Scans a directory for unifi_audit_YYYY-MM-DD.json / unifi-audit-YYYY-MM-DD.json,
picks the file with the latest date in its name, and serves it with the page.

* Read-only, Python 3.8+ standard library only.
* Binds to 127.0.0.1 and rejects other Host headers.

Usage:
    python3 serve_matrix.py                 # scan the current directory
    python3 serve_matrix.py --dir ~/audits --port 8765 --open
"""

import argparse
import datetime as dt
import json
import os
import re
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

NAME_RE = re.compile(r"^(?:unifi_audit_|unifi-audit-)(\d{4}-\d{2}-\d{2})\.json$")
HERE = Path(__file__).resolve().parent
STATIC = {"/": ("firewall_matrix.html", "text/html; charset=utf-8"),
          "/matrix.js": ("matrix.js", "text/javascript; charset=utf-8")}


def parse_audit_name(name):
    """Return the date in an audit file name, or None if the name or date is invalid."""
    m = NAME_RE.match(name)
    if not m:
        return None
    try:
        return dt.date.fromisoformat(m.group(1))
    except ValueError:
        return None


def scan(directory):
    """List valid audit files, oldest first. Same-date ties sort by name."""
    found = []
    for p in Path(directory).iterdir():
        d = parse_audit_name(p.name)
        if d and p.is_file():
            found.append({"name": p.name, "date": d.isoformat()})
    found.sort(key=lambda f: (f["date"], f["name"]))
    return found


def latest(files):
    """Newest file by date in the name; a note when several share that date."""
    if not files:
        return None, None
    top = files[-1]
    same = [f["name"] for f in files if f["date"] == top["date"]]
    note = None
    if len(same) > 1:
        note = f"{len(same)} files share the date {top['date']}; using {top['name']}."
    return top, note


def make_handler(directory):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status, body, ctype):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status, obj):
            self._send(status, json.dumps(obj).encode(), "application/json")

        def do_GET(self):
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
            if host not in ("127.0.0.1", "localhost"):
                return self._json(403, {"error": "forbidden host"})
            path = self.path.split("?", 1)[0]
            if path in STATIC:
                fname, ctype = STATIC[path]
                return self._send(200, (HERE / fname).read_bytes(), ctype)
            if path == "/api/latest":
                files = scan(directory)
                top, note = latest(files)
                return self._json(200, {"latest": top, "note": note, "files": files, "directory": str(directory)})
            if path.startswith("/api/file/"):
                name = path[len("/api/file/"):]
                if parse_audit_name(name) is None or not (Path(directory) / name).is_file():
                    return self._json(404, {"error": "no such audit file"})
                return self._send(200, (Path(directory) / name).read_bytes(), "application/json")
            return self._json(404, {"error": "not found"})

        def log_message(self, fmt, *args):
            pass

    return Handler


def open_browser(url):
    # The browser inherits our environment; GTK 4 prints a warning if told to load atk-bridge.
    modules = os.environ.get("GTK_MODULES")
    if modules:
        os.environ["GTK_MODULES"] = ":".join(m for m in modules.split(":") if m != "atk-bridge")
    webbrowser.open(url)


def main():
    ap = argparse.ArgumentParser(description="Serve the firewall policy matrix viewer.")
    ap.add_argument("--dir", default=".", help="Directory holding the audit files (default: current)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--open", action="store_true", help="Open the page in the default browser")
    args = ap.parse_args()

    directory = Path(args.dir).resolve()
    if not directory.is_dir():
        raise SystemExit(f"Not a directory: {directory}")
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(directory))
    url = f"http://127.0.0.1:{args.port}/"
    top, _ = latest(scan(directory))
    print(f"Scanning {directory}")
    print(f"Latest audit file: {top['name'] if top else 'none found'}")
    print(f"Serving {url}  (Ctrl+C to stop)")
    if args.open:
        open_browser(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
