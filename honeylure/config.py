"""Runtime configuration, read from HONEYLURE_* environment variables.

Every setting has a safe default so the sensor runs with zero configuration.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, fields

PREFIX = "HONEYLURE_"


def _coerce(raw: str, kind: type):
    if kind is bool:
        return raw.strip().lower() in ("1", "true", "yes", "on")
    return kind(raw)


@dataclass(frozen=True)
class Config:
    # --- network -----------------------------------------------------------
    bind: str = "0.0.0.0"
    port: int = 8080
    max_connections: int = 64          # concurrent sockets; extra ones are dropped
    socket_timeout: float = 10.0       # seconds of client silence before hang-up
    max_body: int = 64 * 1024          # bytes of request body we ever read

    # --- identity of the decoy ---------------------------------------------
    sensor_id: str = "sensor-01"
    server_header: str = "Apache/2.4.52 (Ubuntu)"
    hostname: str = "portal.acme-corp.invalid"
    decoy_dir: str = ""                # optional dir with override decoy files (canary tokens)

    # --- behaviour -----------------------------------------------------------
    tarpit_seconds: float = 1.5        # delay on failed logins (slows brute force)
    trust_proxy: bool = False          # honour X-Forwarded-For (only behind your own proxy!)
    log_passwords: bool = True         # False -> store sha256 of submitted passwords instead

    # --- logging ----------------------------------------------------------------
    log_dir: str = "./data/logs"
    log_max_bytes: int = 50 * 1024 * 1024
    log_backups: int = 10
    log_body_chars: int = 4096         # body text kept per event (full sha256 always kept)

    @classmethod
    def from_env(cls, env: dict | None = None) -> "Config":
        env = os.environ if env is None else env
        kwargs = {}
        for f in fields(cls):
            key = PREFIX + f.name.upper()
            if key in env:
                kwargs[f.name] = _coerce(env[key], type(f.default))
        return cls(**kwargs)
