"""HTTP front-end of the sensor (standard library only).

Hardening choices:
  * bounded concurrency - connections beyond `max_connections` are closed at once
  * per-socket timeout, capped body size, one request per connection
  * every method name is accepted and logged (bots send PROPFIND, CONNECT, junk...)
  * malformed request lines (TLS handshakes, binary probes) are logged, not lost
"""

from __future__ import annotations

import hashlib
import logging
import signal
import socket
import threading
import time
import uuid
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from . import __version__
from .classify import classify
from .config import Config
from .sink import JsonlSink
from .traps import DecoyRouter, Request, Response

log = logging.getLogger("honeylure")

INTERESTING_HEADERS_MAX = 40


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class HoneypotServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def __init__(self, cfg: Config, sink: JsonlSink):
        self.cfg = cfg
        self.sink = sink
        self.router = DecoyRouter(cfg)
        self._slots = threading.BoundedSemaphore(cfg.max_connections)
        self.dropped = 0
        family = socket.AF_INET6 if ":" in cfg.bind else socket.AF_INET
        self.address_family = family
        super().__init__((cfg.bind, cfg.port), HoneypotHandler)

    # bounded concurrency ----------------------------------------------------
    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.dropped += 1
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class HoneypotHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    sys_version = ""
    server: HoneypotServer
    # Apache-style error page: Python's default template would fingerprint the honeypot.
    error_message_format = (
        '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n'
        "<title>%(code)d %(message)s</title>\n</head><body>\n<h1>%(message)s</h1>\n"
        "<p>Your browser sent a request that this server could not understand.<br />\n</p>\n"
        "</body></html>\n")
    error_content_type = "text/html; charset=iso-8859-1"

    def setup(self):
        self.timeout = self.server.cfg.socket_timeout
        super().setup()

    # quiet the default stderr access log; our JSONL is the access log
    def log_message(self, fmt, *args):  # noqa: D401
        return

    def version_string(self) -> str:
        return self.server.cfg.server_header

    # any HTTP verb -> _dispatch
    def __getattr__(self, name: str):
        if name.startswith("do_"):
            return self._dispatch
        raise AttributeError(name)

    def parse_request(self) -> bool:
        self._parsing = True
        try:
            return super().parse_request()
        finally:
            self._parsing = False

    def send_error(self, code, message=None, explain=None):
        # Errors raised while parsing = malformed probe. Log *before* replying so the
        # event is durable even if the client disconnects right after the response.
        if getattr(self, "_parsing", False) or not getattr(self, "command", None):
            raw = getattr(self, "raw_requestline", b"") or b""
            self._emit({
                "event": "malformed_request",
                "status": code,
                "raw_preview": raw[:200].decode("latin-1"),
                "raw_hex": raw[:64].hex(),
                "tags": ["malformed"] + (["tls_on_http"] if raw[:1] == b"\x16" else []),
            })
            # Python < 3.13 treats unparseable lines as HTTP/0.9 and omits the status
            # line + headers; Apache always sends them.
            self.request_version = "HTTP/1.1"
            self.close_connection = True
        # Never reflect the client's bytes: use the canonical reason phrase only.
        try:
            phrase = HTTPStatus(code).phrase
        except ValueError:
            phrase = "Error"
        super().send_error(code, phrase, None)

    # ------------------------------------------------------------------ core
    def _client_ip(self) -> str:
        ip = self.client_address[0]
        if self.server.cfg.trust_proxy:
            fwd = self.headers.get("X-Forwarded-For", "")
            if fwd:
                ip = fwd.split(",")[0].strip()[:64]
        return ip.removeprefix("::ffff:")

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return b""
        length = max(0, min(length, self.server.cfg.max_body))
        if not length:
            return b""
        try:
            return self.rfile.read(length)
        except (socket.timeout, OSError):
            return b""

    def _dispatch(self):
        started = time.monotonic()
        cfg = self.server.cfg
        self.close_connection = True
        body = self._read_body()
        split = urlsplit(self.path)
        # absolute-form targets (proxy probes) keep the full URL in `target`
        path = split.path or "/"
        headers = {k.lower(): v[:2048] for k, v in list(self.headers.items())[:INTERESTING_HEADERS_MAX]}
        req = Request(self.command, path, split.query, headers, body, self._client_ip())

        try:
            resp = self.server.router.route(req)
        except Exception:  # a decoy must never crash; fail closed with a 404
            log.exception("router error")
            resp = Response(404, b"", trap="router_error")

        body_text = body.decode("utf-8", "replace")
        creds = resp.credentials
        if creds and not cfg.log_passwords:
            creds = {**creds, "password": "sha256:" + hashlib.sha256(
                creds["password"].encode()).hexdigest()}

        event = {
            "event": "http_request",
            "method": self.command[:16],
            "target": self.path[:2048],
            "path": path[:1024],
            "query": split.query[:2048],
            "http_version": self.request_version[:16],
            "host": headers.get("host", "")[:256],
            "user_agent": headers.get("user-agent"),
            "headers": headers,
            "body": body_text[: cfg.log_body_chars],
            "body_len": len(body),
            "body_sha256": hashlib.sha256(body).hexdigest() if body else None,
            "trap": resp.trap,
            "status": resp.status,
            "tags": classify(self.command, self.path, body_text, headers.get("user-agent"), headers),
        }
        if creds:
            event["credentials"] = creds
        event["duration_ms"] = round((time.monotonic() - started) * 1000, 2)
        self._emit(event, client_ip=req.client_ip)

        if resp.delay:
            time.sleep(resp.delay)
        self._send(resp)

    def _send(self, resp: Response):
        try:
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.content_type)
            self.send_header("Content-Length", str(len(resp.body)))
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in resp.headers.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(resp.body)
        except OSError:
            pass  # client went away; nothing to do

    def _emit(self, fields: dict, client_ip: str | None = None):
        record = {
            "id": uuid.uuid4().hex,
            "ts": utcnow(),
            "sensor": self.server.cfg.sensor_id,
            "src_ip": client_ip or self.client_address[0].removeprefix("::ffff:"),
            "src_port": self.client_address[1],
            "dst_port": self.server.cfg.port,
            **fields,
        }
        try:
            self.server.sink.write(record)
        except OSError:
            log.exception("failed to write event")


def serve(cfg: Config, echo: bool = False) -> None:
    sink = JsonlSink(cfg.log_dir, cfg.log_max_bytes, cfg.log_backups, echo=echo)
    httpd = HoneypotServer(cfg, sink)
    log.warning("honeylure %s sensor=%s listening on %s:%s, logs -> %s",
                __version__, cfg.sensor_id, cfg.bind, cfg.port, sink.path)

    def _stop(signum, _frame):
        log.warning("signal %s received, shutting down", signum)
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        httpd.serve_forever(poll_interval=0.5)
    finally:
        httpd.server_close()
        sink.close()
        log.warning("stopped (connections dropped by limiter: %d)", httpd.dropped)
