# honeylure

**A low-interaction web/API honeypot for collecting threat intel on automated scanners and exploit bots, with zero real vulnerabilities.**

honeylure pretends to be a slightly careless corporate web portal. It has an exposed `.git/`, a leaked `.env`, an `/admin` login page and a JSON API. In reality every response is a canned string. Nothing is executed, evaluated, stored in a real database or forwarded anywhere. Every probe is logged as structured JSON, tagged by intent (SQLi, Log4Shell, LFI, IoT exploits, credential stuffing…) and turned into an enriched HTML threat report.

![Demo report (simulated traffic)](docs/report-demo.png)
<sub>Report generated from `tools/simulate_traffic.py`. Geo/ASN values are simulated, and the report itself says so.</sub>

---

## Highlights

| Area | What's inside |
|---|---|
| **Decoy surface** | `/.git/HEAD`, `/.git/config`, `/.git/logs/HEAD`, `/.env`, `/robots.txt` breadcrumbs, `/admin` + `/wp-login.php` login traps, `/api/v1/*` with 401s, Apache-identical 404/403 pages, every HTTP verb accepted |
| **Safety by design** | Standard library only (no third-party code in the sensor), no reflection of request data, bounded concurrency, body/size/timeout caps, tarpit on logins |
| **Telemetry** | One JSON object per request: IP, method, raw target, headers, body (+ sha256), captured credentials, intent tags, trap hit. Malformed and TLS-on-HTTP probes are logged too |
| **Analysis** | Rotation-safe incremental ingest into SQLite, ASN/geo/ISP enrichment (offline MaxMind or ip-api.com), `top` terminal summary, static HTML report with a strict CSP |
| **Two deployments** | **Docker:** read-only rootfs, non-root, `cap_drop: ALL`, resource and PID limits, isolated bridge, egress firewall. **Native:** venv + sandboxed systemd unit + nftables UID egress block + hourly analyzer timer |
| **Quality** | Unit and end-to-end tests (stdlib `unittest`), CI with lint, tests, Docker build and smoke test, Trivy scan |

## Architecture

```mermaid
flowchart LR
    subgraph Internet
        B["🤖 Scanners & exploit bots"]
    end

    subgraph Host["Dedicated VPS / VM (no production data)"]
        direction LR
        FW["Host firewall<br/>ingress: 80/tcp only<br/>egress from sensor: DROP"]

        subgraph Sensor["honeylure sensor (untrusted zone)"]
            direction TB
            HTTP["HTTP front-end<br/>bounded threads · timeouts · size caps"]
            R["Decoy router<br/>.git · .env · /admin · /api"]
            C["Classifier<br/>sqli · log4shell · lfi · iot · …"]
            HTTP --> R --> C
        end

        L[("events.jsonl<br/>rotating, append-only")]

        subgraph Analyzer["honeylure analyzer (on demand / hourly)"]
            direction TB
            I["Ingest<br/>inode+offset, idempotent"]
            DB[("SQLite<br/>events · tags · ip_info")]
            E["Enrich<br/>ASN · geo · ISP"]
            REP["Report<br/>static HTML, CSP: no script"]
            I --> DB --> E --> DB --> REP
        end
    end

    GEO["MaxMind GeoLite2 (offline)<br/>or ip-api.com"]
    YOU["👩‍💻 You<br/>FINDINGS.md write-ups"]

    B -- "HTTP probes" --> FW --> HTTP
    C -- "JSON event" --> L
    L -- "read-only mount" --> I
    E -. "lookups (analyzer only)" .-> GEO
    REP --> YOU
```

The internet-facing sensor and the analyzer are deliberately split. The sensor needs **no outbound network access at all**, so it is firewalled from making any. Only the analyzer, which never touches attacker connections, talks to enrichment services. It reads the logs read-only, so analysis can never tamper with evidence.

## Repository layout

```
honeylure/
├── honeylure/                 # the Python package (stdlib only)
│   ├── server.py              #   HTTP front-end, bounded concurrency, event emission
│   ├── traps.py               #   decoy surface: all static responses live here
│   ├── classify.py            #   intent tagging rules
│   ├── sink.py                #   rotating JSONL writer
│   ├── store.py               #   SQLite schema + incremental ingest
│   ├── enrich.py              #   MaxMind / ip-api enrichment providers
│   ├── report.py              #   static HTML threat report
│   ├── config.py              #   HONEYLURE_* env configuration
│   └── cli.py                 #   serve | top | ingest | enrich | report | analyze
├── tests/                     # unittest: classifier, end-to-end, rotation-safe ingest
├── tools/simulate_traffic.py  # replay scanner-like traffic against a LOCAL sensor (demo)
├── deploy/
│   ├── install.sh             # native install: users, /opt venv, units, nftables
│   ├── systemd/               # hardened sensor unit, analyzer service + timer, env examples
│   └── firewall/              # Docker DOCKER-USER egress lockdown, nftables UID egress block
├── decoys/                    # optional canary-token overrides (git-ignored contents)
├── docs/report-demo.png
├── Dockerfile                 # non-root, read-only-ready, TCP healthcheck
├── docker-compose.yml         # hardened sensor + on-demand analyzer
├── Makefile
├── FINDINGS.md                # threat-intel write-up template
├── SECURITY.md                # isolation, legal & GitHub ToS notes
└── .github/workflows/ci.yml
```

---

## Option A: Docker (recommended)

```bash
git clone https://github.com/kerimdziho/honeylure && cd honeylure
make init                          # creates ./data owned by uid 10001
docker compose up -d --build       # sensor on :8080 (set HONEYLURE_PUBLISH=80 on a VPS)
sudo ./deploy/firewall/docker-egress-lockdown.sh   # block all NEW outbound from the sensor

make top                           # live terminal summary
make report                        # ingest + enrich + HTML -> data/reports/report.html
```

What the compose file enforces:

| Control | Setting |
|---|---|
| Non-root | `user: 10001:10001`, shell-less system user, setuid bits stripped in the image |
| Immutable FS | `read_only: true`. Writes are only possible to `/data` (volume) and a `noexec` 16 MB `/tmp` |
| Privileges | `cap_drop: [ALL]`, `no-new-privileges:true`, `init: true` |
| Resources | 0.5 CPU, 128 MB RAM, 128 PIDs, 4096 file descriptors, app-level 64 concurrent connections |
| Network | dedicated bridge `br-honeylure` (fixed subnet, ICC off), one published port, egress dropped via `DOCKER-USER` |
| Evidence | logs on a bind mount, mounted **read-only** into the analyzer |

## Option B: Native host (venv + systemd)

```bash
git clone https://github.com/kerimdziho/honeylure && cd honeylure
sudo ./deploy/install.sh
sudoedit /etc/honeylure/honeylure.env    # sensor id, port (80 works), password logging
sudo systemctl restart honeylure
systemd-analyze security honeylure.service   # check the sandbox exposure score
```

The installer creates two service users: `honeylure` for the sensor and `honeylure-analyzer` for the analyzer. It puts the code and venv in root-owned `/opt/honeylure`, installs the units, enables an hourly analyzer timer, and loads an nftables rule that drops any new outbound connection from the sensor's UID. The sensor unit runs with `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp/Devices`, a syscall allow-list, `MemoryDenyWriteExecute`, and only `CAP_NET_BIND_SERVICE` so it can bind port 80. Its only writable path is `/var/log/honeylure`.

Evidence lives in `/var/log/honeylure/events.jsonl*`. The SQLite database and reports go to `/var/lib/honeylure-analyzer/`.

### Run it locally without installing anything

```bash
python3 -m honeylure serve --echo          # :8080, logs to ./data/logs
python3 -m unittest                        # tests
HONEYLURE_TRUST_PROXY=true python3 -m honeylure serve &   # demo mode only
python3 tools/simulate_traffic.py --requests 500
make local-report                          # = python3 -m honeylure analyze
```

---

## Event format

```json
{
  "id": "8f0c…", "ts": "2026-12-03T14:22:07.311Z", "sensor": "vps-fra-01",
  "src_ip": "203.0.113.24", "src_port": 51544, "dst_port": 8080,
  "event": "http_request", "method": "POST", "target": "/wp-login.php", "path": "/wp-login.php",
  "query": "", "http_version": "HTTP/1.1", "host": "203.0.113.1",
  "user_agent": "python-requests/2.31.0", "headers": { "…": "…" },
  "body": "log=admin&pwd=admin123", "body_len": 22, "body_sha256": "…",
  "trap": "admin_login_attempt", "status": 200,
  "tags": ["admin_probe", "scanner_ua"],
  "credentials": { "username": "admin", "password": "admin123" },
  "duration_ms": 0.41
}
```

Malformed request lines (such as TLS handshakes sent to plain HTTP) are logged as `"event": "malformed_request"` with a hex preview.

Useful one-liners:

```bash
jq -r 'select(.tags|index("log4shell")) | [.ts,.src_ip,.user_agent] | @tsv' data/logs/events.jsonl
jq -r '.credentials // empty | "\(.username):\(.password)"' data/logs/events.jsonl | sort | uniq -c | sort -rn | head
sqlite3 data/db/honeylure.db "SELECT tag, COUNT(*) FROM event_tags GROUP BY tag ORDER BY 2 DESC;"
```

## Configuration

All settings are `HONEYLURE_*` environment variables (see `honeylure/config.py`):

| Variable | Default | Purpose |
|---|---|---|
| `PORT` / `BIND` | `8080` / `0.0.0.0` | listen address |
| `SENSOR_ID` | `sensor-01` | tag for multi-sensor setups |
| `SERVER_HEADER` | `Apache/2.4.52 (Ubuntu)` | banner the decoy presents |
| `HOSTNAME` | `portal.acme-corp.invalid` | name shown in 404/403 pages |
| `TARPIT_SECONDS` | `1.5` | delay on failed logins |
| `LOG_PASSWORDS` | `true` | `false` stores `sha256:` hashes of submitted passwords instead |
| `MAX_CONNECTIONS` / `SOCKET_TIMEOUT` / `MAX_BODY` | `64` / `10` / `65536` | abuse limits |
| `TRUST_PROXY` | `false` | honour `X-Forwarded-For`. **Only** behind your own reverse proxy |
| `DECOY_DIR` | *(empty)* | override decoys with real canary tokens (see `decoys/README.md`) |
| `ENRICH_PROVIDER` | `ipapi` | `ipapi`, `maxmind` (needs `pip install maxminddb` + GeoLite2 DBs) or `none` |

## Safety & legal

Read **[SECURITY.md](SECURITY.md)** before exposing this to the internet. In short: use a dedicated throwaway host, block egress, never commit raw logs, defang IOCs, respect your hosting provider's AUP and GitHub's Acceptable Use Policies, and never "hack back".

## Write-ups

Use **[FINDINGS.md](FINDINGS.md)** as the template for publishing what you observe.

## License

MIT
