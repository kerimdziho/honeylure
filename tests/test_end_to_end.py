"""Start a real sensor on an ephemeral port, hit it, then run the analyzer."""

import http.client
import json
import os
import socket
import tempfile
import threading
import unittest

from honeylure.config import Config
from honeylure.report import gather, render
from honeylure.server import HoneypotServer
from honeylure.sink import JsonlSink
from honeylure.store import connect, ingest


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.log_dir = os.path.join(cls.tmp.name, "logs")
        cfg = Config(bind="127.0.0.1", port=0, log_dir=cls.log_dir, tarpit_seconds=0)
        cls.sink = JsonlSink(cfg.log_dir, cfg.log_max_bytes, cfg.log_backups)
        cls.srv = HoneypotServer(cfg, cls.sink)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.sink.close()
        cls.tmp.cleanup()

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request(method, path, body=body, headers=headers or {})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r, data

    def events(self):
        with open(os.path.join(self.log_dir, "events.jsonl"), encoding="utf-8") as fh:
            return [json.loads(line) for line in fh]

    def test_decoys(self):
        r, body = self.req("GET", "/.git/HEAD")
        self.assertEqual(r.status, 200)
        self.assertEqual(body, b"ref: refs/heads/main\n")
        self.assertEqual(r.getheader("Server"), "Apache/2.4.52 (Ubuntu)")
        r, body = self.req("GET", "/.env")
        self.assertIn(b"HONEYLURE-DECOY", body)
        r, _ = self.req("GET", "/api/v1/users")
        self.assertEqual(r.status, 401)
        r, _ = self.req("GET", "/nope")
        self.assertEqual(r.status, 404)

    def test_no_reflection(self):
        evil = "/<script>alert(1)</script>"
        _, body = self.req("GET", evil, headers={"Host": "<b>evil</b>"})
        self.assertNotIn(b"<script>", body)
        self.assertNotIn(b"<b>evil", body)

    def test_credentials_captured(self):
        self.req("POST", "/wp-login.php", body="log=admin&pwd=hunter2",
                 headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.req("POST", "/api/v1/auth/login", body=json.dumps({"username": "root", "password": "toor"}),
                 headers={"Content-Type": "application/json"})
        creds = [e["credentials"] for e in self.events() if e.get("credentials")]
        self.assertIn({"username": "admin", "password": "hunter2"}, creds)
        self.assertIn({"username": "root", "password": "toor"}, creds)

    def test_arbitrary_method_and_malformed(self):
        r, _ = self.req("PROPFIND", "/")
        self.assertEqual(r.status, 404)
        s = socket.create_connection(("127.0.0.1", self.port), timeout=3)
        s.sendall(b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03garbage\r\n\r\n")
        reply = s.recv(2048)
        s.close()
        self.assertTrue(reply.startswith(b"HTTP/1.1 400 Bad Request\r\n"))
        self.assertNotIn(b"garbage", reply)                  # no reflection of client bytes
        evs = self.events()
        self.assertTrue(any(e.get("method") == "PROPFIND" for e in evs))
        self.assertTrue(any(e["event"] == "malformed_request" and "tls_on_http" in e["tags"] for e in evs))

    def test_zz_analyzer_pipeline(self):
        self.req("GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E")
        db = connect(os.path.join(self.tmp.name, "h.db"))
        first = ingest(db, self.log_dir)
        self.assertGreater(first, 0)
        self.assertEqual(ingest(db, self.log_dir), 0)       # idempotent
        html = render(gather(db))
        self.assertIn("honeylure threat report", html)
        self.assertNotIn("<script>alert", html)             # attacker data is escaped
        self.assertIn("default-src 'none'", html)           # CSP blocks all script


if __name__ == "__main__":
    unittest.main()
