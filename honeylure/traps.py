"""The decoy surface: what a bot sees when it pokes at the sensor.

Design rules (these are what make it a *safe* honeypot):
  * Every response is a static string or a template filled with constants.
    No request data is ever reflected into a response, executed, evaluated,
    used as a filesystem path, or forwarded anywhere.
  * Nothing here touches a database, a shell, or the network.
  * Fake secrets use reserved `.invalid` domains / RFC 5737 addresses and
    formats that do not match real provider key patterns (so they never trip
    GitHub secret scanning and can never authenticate anywhere). To get real
    alerting, drop Canarytokens into HONEYLURE_DECOY_DIR instead.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from html import escape
from urllib.parse import parse_qs

from .config import Config

# ---------------------------------------------------------------- data types


@dataclass
class Request:
    method: str
    path: str               # path without query string
    query: str
    headers: dict
    body: bytes
    client_ip: str


@dataclass
class Response:
    status: int
    body: bytes
    content_type: str = "text/html; charset=UTF-8"
    headers: dict = field(default_factory=dict)
    trap: str = "not_found"
    delay: float = 0.0
    credentials: dict | None = None


# ---------------------------------------------------------------- decoy content

LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Acme Corp &middot; Staff Portal</title>
<style>
body{{margin:0;font-family:Segoe UI,Helvetica,Arial,sans-serif;background:#f1f3f6;
display:flex;align-items:center;justify-content:center;min-height:100vh}}
.card{{background:#fff;width:320px;padding:32px;border-radius:8px;box-shadow:0 4px 18px rgba(0,0,0,.08)}}
h1{{font-size:20px;margin:0 0 4px}}p.sub{{color:#6b7280;margin:0 0 20px;font-size:13px}}
label{{font-size:13px;color:#374151}}input{{width:100%;box-sizing:border-box;padding:9px;margin:6px 0 14px;
border:1px solid #d1d5db;border-radius:4px}}button{{width:100%;padding:10px;border:0;border-radius:4px;
background:#1f4fd1;color:#fff;font-weight:600}}.err{{color:#b91c1c;font-size:13px;margin:0 0 12px}}
footer{{margin-top:18px;font-size:11px;color:#9ca3af;text-align:center}}
</style></head><body>
<form class="card" method="post" action="{action}">
<h1>Staff Portal</h1><p class="sub">Sign in with your corporate account</p>{error}
<label for="u">Username</label><input id="u" name="username" autocomplete="username">
<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password">
<input type="hidden" name="csrf_token" value="{csrf}">
<button type="submit">Sign in</button>
<footer>&copy; Acme Corp &middot; IT Service Desk ext. 4400</footer>
</form></body></html>"""

LOGIN_ERROR = '<p class="err">Invalid username or password.</p>'

INDEX_PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Acme Corp Intranet</title>
<meta http-equiv="refresh" content="0; url=/admin/login"></head>
<body><p>Redirecting to <a href="/admin/login">staff portal</a>&hellip;</p></body></html>"""

ROBOTS = """User-agent: *
Disallow: /admin/
Disallow: /api/
Disallow: /backup/
Disallow: /.git/
"""

GIT_HEAD = "ref: refs/heads/main\n"

GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = https://git.acme-corp.invalid/infra/portal.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
[user]
\tname = deploy-bot
\temail = deploy-bot@acme-corp.invalid
"""

GIT_LOGS_HEAD = ("0000000000000000000000000000000000000000 9f1c2e7a4b8d3f6e0a5c1b2d7e4f8a3c6b9d0e1f "
                 "deploy-bot <deploy-bot@acme-corp.invalid> 1718035200 +0000\tclone: from "
                 "https://git.acme-corp.invalid/infra/portal.git\n")

DOTENV = """APP_NAME=acme-portal
APP_ENV=production
APP_DEBUG=false
APP_URL=https://portal.acme-corp.invalid

DB_CONNECTION=mysql
DB_HOST=192.0.2.17
DB_PORT=3306
DB_DATABASE=portal_prod
DB_USERNAME=portal_rw
DB_PASSWORD=HONEYLURE-DECOY-not-a-real-password

REDIS_HOST=192.0.2.18
MAIL_HOST=smtp.acme-corp.invalid
MAIL_USERNAME=noreply@acme-corp.invalid
MAIL_PASSWORD=HONEYLURE-DECOY-mail

STORAGE_ACCESS_KEY=HONEYLURE-DECOY-ACCESS-KEY
STORAGE_SECRET=HONEYLURE-DECOY-SECRET-0000000000000000
"""

NOT_FOUND = """<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>404 Not Found</title>
</head><body>
<h1>Not Found</h1>
<p>The requested URL was not found on this server.</p>
<hr>
<address>{server} Server at {host} Port 80</address>
</body></html>
"""

FORBIDDEN = """<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head>
<title>403 Forbidden</title>
</head><body>
<h1>Forbidden</h1>
<p>You don't have permission to access this resource.</p>
<hr>
<address>{server} Server at {host} Port 80</address>
</body></html>
"""

LOGIN_PATHS = {"/admin", "/admin/", "/admin/login", "/administrator", "/login",
               "/wp-login.php", "/user/login", "/panel", "/dashboard"}
USER_FIELDS = ("username", "user", "login", "log", "email", "name", "uname")
PASS_FIELDS = ("password", "pass", "pwd", "passwd", "pw", "secret")


# ---------------------------------------------------------------- router


class DecoyRouter:
    """Maps a parsed request to a canned response. Pure function of (request, config)."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        host = escape(cfg.hostname)
        server = escape(cfg.server_header)
        self._404 = NOT_FOUND.format(server=server, host=host).encode()
        self._403 = FORBIDDEN.format(server=server, host=host).encode()
        # Static file decoys; each may be overridden from HONEYLURE_DECOY_DIR.
        self.files = {
            "/robots.txt": ("robots", "text/plain", self._decoy("robots.txt", ROBOTS)),
            "/.git/HEAD": ("git_exposure", "text/plain", self._decoy("git_HEAD", GIT_HEAD)),
            "/.git/config": ("git_exposure", "text/plain", self._decoy("git_config", GIT_CONFIG)),
            "/.git/logs/HEAD": ("git_exposure", "text/plain",
                                self._decoy("git_logs_HEAD", GIT_LOGS_HEAD)),
            "/.env": ("env_exposure", "text/plain", self._decoy("env", DOTENV)),
        }

    def _decoy(self, name: str, default: str) -> bytes:
        """Load an override decoy from decoy_dir. `name` is a constant, never user input."""
        if self.cfg.decoy_dir:
            candidate = os.path.join(self.cfg.decoy_dir, name)
            if os.path.isfile(candidate):
                with open(candidate, "rb") as fh:
                    return fh.read(256 * 1024)
        return default.encode()

    # -- helpers ---------------------------------------------------------------
    def _login_page(self, action: str, error: bool, seed: str) -> bytes:
        csrf = hashlib.sha256(f"csrf{seed}".encode()).hexdigest()[:40]
        return LOGIN_PAGE.format(action=action, error=LOGIN_ERROR if error else "",
                                 csrf=csrf).encode()

    @staticmethod
    def extract_credentials(req: Request) -> dict | None:
        ctype = req.headers.get("content-type", "").lower()
        text = req.body.decode("utf-8", "replace")
        form: dict = {}
        if "json" in ctype or text.lstrip().startswith("{"):
            try:
                data = json.loads(text)
                if isinstance(data, dict):
                    form = {str(k).lower(): str(v) for k, v in data.items()}
            except ValueError:
                pass
        if not form:
            form = {k.lower(): v[0] for k, v in parse_qs(text, keep_blank_values=True).items()}
        user = next((form[k] for k in USER_FIELDS if k in form), None)
        pw = next((form[k] for k in PASS_FIELDS if k in form), None)
        if user is None and pw is None:
            return None
        return {"username": (user or "")[:256], "password": (pw or "")[:256]}

    def _json(self, status: int, obj: dict, trap: str, **kw) -> Response:
        return Response(status, json.dumps(obj).encode(), "application/json", trap=trap, **kw)

    # -- routing ---------------------------------------------------------------
    def route(self, req: Request) -> Response:
        path = req.path
        method = req.method

        if method == "HEAD" or method == "GET":
            if path in ("/", "/index.html", "/index.php"):
                return Response(200, INDEX_PAGE.encode(), trap="index")
            if path in self.files:
                trap, ctype, body = self.files[path]
                return Response(200, body, ctype + "; charset=UTF-8", trap=trap)
            if path in LOGIN_PATHS:
                return Response(200, self._login_page(path, False, req.client_ip), trap="admin_login")

        if method == "POST" and path in LOGIN_PATHS:
            creds = self.extract_credentials(req)
            return Response(200, self._login_page(path, True, req.client_ip),
                            trap="admin_login_attempt", delay=self.cfg.tarpit_seconds,
                            credentials=creds)

        if path.startswith("/api/"):
            if path.rstrip("/") == "/api/v1/health":
                return self._json(200, {"status": "ok", "version": "3.4.1"}, "api_health")
            if method == "POST" and path.rstrip("/") in ("/api/v1/auth/login", "/api/login",
                                                         "/api/v1/login"):
                return self._json(401, {"error": "invalid_credentials"}, "api_login_attempt",
                                  delay=self.cfg.tarpit_seconds,
                                  credentials=self.extract_credentials(req))
            return self._json(401, {"error": "unauthorized", "message": "Bearer token required"},
                              "api_probe", headers={"WWW-Authenticate": 'Bearer realm="api"'})

        if path.startswith("/.git/") or path in ("/.git", "/server-status", "/.htaccess",
                                                  "/.htpasswd", "/backup", "/backup/"):
            trap = "git_exposure" if path.startswith("/.git") else "forbidden"
            return Response(403, self._403, trap=trap)

        return Response(404, self._404, trap="not_found")
