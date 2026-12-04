"""Thread-safe JSON Lines writer with size-based rotation.

events.jsonl -> events.jsonl.1 -> ... -> events.jsonl.N (oldest dropped).
Rotation uses os.replace, so the inode of a rotated file is preserved; the
analyzer relies on that to ingest incrementally.
"""

from __future__ import annotations

import json
import os
import threading


class JsonlSink:
    def __init__(self, directory: str, max_bytes: int, backups: int,
                 filename: str = "events.jsonl", echo: bool = False):
        os.makedirs(directory, exist_ok=True)
        self.path = os.path.join(directory, filename)
        self.max_bytes = max_bytes
        self.backups = max(1, backups)
        self.echo = echo
        self._lock = threading.Lock()
        self._fh = open(self.path, "ab")
        self._size = self._fh.tell()

    def write(self, record: dict) -> None:
        line = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
        with self._lock:
            if self._size and self._size + len(line) > self.max_bytes:
                self._rotate()
            self._fh.write(line)
            self._fh.flush()
            self._size += len(line)
        if self.echo:
            print(line.decode().rstrip(), flush=True)

    def _rotate(self) -> None:
        self._fh.close()
        for i in range(self.backups - 1, 0, -1):
            src = f"{self.path}.{i}"
            if os.path.exists(src):
                os.replace(src, f"{self.path}.{i + 1}")
        os.replace(self.path, f"{self.path}.1")
        self._fh = open(self.path, "ab")
        self._size = 0

    def close(self) -> None:
        with self._lock:
            self._fh.close()
