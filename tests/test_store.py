import os
import tempfile
import unittest
import uuid

from honeylure.sink import JsonlSink
from honeylure.store import connect, ingest


def ev(i):
    return {"id": uuid.uuid4().hex, "ts": f"2026-01-01T00:00:{i % 60:02d}Z", "event": "http_request",
            "src_ip": "198.51.100.7", "path": f"/p{i}", "tags": ["admin_probe"], "padding": "x" * 200}


class RotationIngest(unittest.TestCase):
    def test_rotation_is_ingested_exactly_once(self):
        with tempfile.TemporaryDirectory() as d:
            logs = os.path.join(d, "logs")
            sink = JsonlSink(logs, max_bytes=2000, backups=5)
            db = connect(os.path.join(d, "h.db"))
            for i in range(10):
                sink.write(ev(i))
            first = ingest(db, logs)
            for i in range(10, 30):            # forces several rotations
                sink.write(ev(i))
            second = ingest(db, logs)
            sink.close()
            self.assertTrue(os.path.exists(os.path.join(logs, "events.jsonl.2")))
            self.assertEqual(first + second, 30)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 30)
            self.assertEqual(ingest(db, logs), 0)


if __name__ == "__main__":
    unittest.main()
