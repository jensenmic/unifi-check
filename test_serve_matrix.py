"""Run: python3 -m unittest test_serve_matrix"""
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import serve_matrix as sm


class NameTests(unittest.TestCase):
    def test_accepts_both_separators_and_valid_dates(self):
        self.assertEqual(sm.parse_audit_name("unifi_audit_2026-12-20.json").isoformat(), "2026-12-20")
        self.assertEqual(sm.parse_audit_name("unifi-audit-2026-02-28.json").isoformat(), "2026-02-28")

    def test_rejects_impossible_dates_and_other_names(self):
        for bad in ("unifi_audit_2026-13-40.json", "unifi_audit_2026-02-30.json", "unifi_audit_2026-1-5.json",
                    "unifi_audit-2026-12-20.json", "unifi_audit_2026-12-20.json.bak", "x/unifi_audit_2026-12-20.json",
                    "unifi_audit_export.py", "../unifi_audit_2026-12-20.json"):
            self.assertIsNone(sm.parse_audit_name(bad), bad)


class ScanTests(unittest.TestCase):
    def test_latest_is_by_name_date_not_mtime(self):
        with tempfile.TemporaryDirectory() as d:
            newer_name = Path(d, "unifi_audit_2026-12-20.json")
            older_name = Path(d, "unifi-audit-2026-01-05.json")
            newer_name.write_text("{}")
            older_name.write_text("{}")  # written last, so newest mtime
            Path(d, "unifi_audit_2026-99-99.json").write_text("{}")
            Path(d, "notes.txt").write_text("")
            files = sm.scan(d)
            self.assertEqual([f["name"] for f in files], [older_name.name, newer_name.name])
            top, note = sm.latest(files)
            self.assertEqual(top["name"], newer_name.name)
            self.assertIsNone(note)

    def test_same_date_picks_last_name_and_notes_it(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "unifi_audit_2026-12-20.json").write_text("{}")
            Path(d, "unifi-audit-2026-12-20.json").write_text("{}")
            top, note = sm.latest(sm.scan(d))
            self.assertEqual(top["name"], "unifi_audit_2026-12-20.json")
            self.assertIn("share the date", note)

    def test_empty_directory(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(sm.latest(sm.scan(d)), (None, None))


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        Path(self.tmp.name, "unifi_audit_2026-12-20.json").write_text('{"a": 1}')
        Path(self.tmp.name, "secret.txt").write_text("nope")
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), sm.make_handler(self.tmp.name))
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def get(self, path, host=None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}")
        if host:
            req.add_header("Host", host)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_latest_and_file(self):
        status, body = self.get("/api/latest")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["latest"]["name"], "unifi_audit_2026-12-20.json")
        status, body = self.get("/api/file/unifi_audit_2026-12-20.json")
        self.assertEqual((status, json.loads(body)), (200, {"a": 1}))

    def test_only_audit_files_are_served(self):
        self.assertEqual(self.get("/api/file/secret.txt")[0], 404)
        self.assertEqual(self.get("/api/file/..%2Fserve_matrix.py")[0], 404)
        self.assertEqual(self.get("/api/file/unifi_audit_2026-12-21.json")[0], 404)

    def test_foreign_host_header_is_refused(self):
        self.assertEqual(self.get("/api/latest", host="evil.example")[0], 403)


if __name__ == "__main__":
    unittest.main()
